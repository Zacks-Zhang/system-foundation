#!/usr/bin/env python3
"""Test-only real Keycloak/PostgreSQL/Trust fixture for the T15 joint acceptance.

Creates isolated Keycloak realms/clients/users through the real Admin REST API,
seeds Foundation identity facts through the real T07 ``IdentityService``, runs
the real T08 ``ClientMappingSagaService`` client lifecycle, publishes a real
signed GLOBAL TrustBundle through ``foundation-trust publish`` and writes 0600
key, pin, material and manifest files. It never prints tokens, secrets,
private keys or raw subjects; the returned state file is 0600 and test-only.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import psycopg  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from foundation_contract.jsonio import canonicalize  # noqa: E402
from foundation_contract.snapshot import trust_root_digest  # noqa: E402
from foundation_core.config import CoreConfig  # noqa: E402
from foundation_core.identity.models import (  # noqa: E402
    ClientVerificationEvidence,
    CommandContext,
    IdentityState,
)
from foundation_core.identity.service import IdentityService  # noqa: E402
from foundation_core.identity_saga.config import (  # noqa: E402
    SCOPE_CONFIG_SCHEMA,
    TenantScopeConfig,
    load_saga_config,
)
from foundation_core.identity_saga.models import SagaRequest, SagaState  # noqa: E402
from foundation_core.identity_saga.service import ClientMappingSagaService  # noqa: E402

from support.python_ports import (  # noqa: E402
    b64url,
    read_secret_file,
    tenant_execute,
    tenant_query,
    utc_ms,
    write_protected,
    write_public_json,
)


REPO_ROOT = Path(__file__).resolve().parents[2]
API_AUDIENCE = "https://foundation-api.foundation.test"
WORKLOAD_ISSUER = "https://workloads.foundation.test/portal-bff"
VIEW_WORKLOAD_ISSUER = "https://workloads.foundation.test/portal-view-api"
ADMIN_WORKLOAD_ISSUER = "https://workloads.foundation.test/foundation-api-admin"
ACTOR_ISSUER = "https://actors.foundation.test/portal-bff"
CONTENT_ISSUER = "https://trust.foundation.test"
PORTAL_VIEW_ACTION = "urn:omni:action:foundation.portal:view.read"
PORTAL_VIEW_RESOURCE_TYPE = "urn:omni:resource:foundation.portal:view"
MANIFEST_DIGEST_DOMAIN = "omni.foundation.manifest.v1"
EFFECTIVE_ACTION_DIGEST_DOMAIN = "omni.foundation.effective-action-descriptor.v1"
FIXTURE_OBSERVER = "foundation-t15-fixture"
MAX_UINT64 = 18_446_744_073_709_551_615


class FixtureError(RuntimeError):
    pass


def _request(
    method: str,
    url: str,
    *,
    token: str | None = None,
    json_body: Any = None,
    form: dict[str, str] | None = None,
    expected: tuple[int, ...] = (200,),
    timeout: float = 30.0,
) -> Any:
    headers: dict[str, str] = {"Accept": "application/json"}
    data: bytes | None = None
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if json_body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
    elif form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urllib.parse.urlencode(form).encode("utf-8")
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            payload = response.read()
    except urllib.error.HTTPError as error:
        status = error.code
        payload = error.read(4096)
        try:
            error.close()
        except Exception:
            pass
    if status not in expected:
        raise FixtureError(f"Keycloak request {method} failed with HTTP {status}")
    if not payload:
        return None
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise FixtureError("Keycloak request returned malformed JSON") from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise FixtureError("Keycloak Admin REST redirect is forbidden")


def env_value(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise FixtureError(f"{name} is required")
    return value


def keycloak_base() -> str:
    port = env_value("FOUNDATION_TEST_KEYCLOAK_HTTP_PORT")
    return f"http://127.0.0.1:{int(port)}"


def admin_token(base_url: str) -> str:
    payload = _request(
        "POST",
        f"{base_url}/realms/master/protocol/openid-connect/token",
        form={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": env_value("KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME"),
            "password": env_value("KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD"),
        },
    )
    token = payload.get("access_token") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token:
        raise FixtureError("Keycloak bootstrap admin token was not issued")
    return token


def create_realm(base_url: str, token: str, realm: str, *, lifespan: int | None = None) -> None:
    body: dict[str, Any] = {"realm": realm, "enabled": True}
    if lifespan is not None:
        body["accessTokenLifespan"] = lifespan
    _request("POST", f"{base_url}/admin/realms", token=token, json_body=body, expected=(201,))
    components = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/components?type=org.keycloak.keys.KeyProvider",
        token=token,
    )
    for component in components or []:
        if component.get("providerId") == "rsa-enc-generated":
            _request(
                "DELETE",
                f"{base_url}/admin/realms/{realm}/components/{component['id']}",
                token=token,
                expected=(204,),
            )


def create_client(base_url: str, token: str, realm: str, body: dict[str, Any]) -> dict[str, Any]:
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients",
        token=token,
        json_body=body,
        expected=(201,),
    )
    client_id = body["clientId"]
    entries = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/clients?clientId={urllib.parse.quote(client_id)}",
        token=token,
    )
    matching = [entry for entry in entries or [] if entry.get("clientId") == client_id]
    if len(matching) != 1:
        raise FixtureError("Keycloak client lookup did not return exactly one client")
    return matching[0]


def client_secret(base_url: str, token: str, realm: str, client_uuid: str, representation: dict[str, Any]) -> str:
    secret = representation.get("secret")
    if isinstance(secret, str) and secret:
        return secret
    payload = _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/client-secret",
        token=token,
        json_body={},
    )
    value = payload.get("value") if isinstance(payload, dict) else None
    if not isinstance(value, str) or not value:
        raise FixtureError("Keycloak client secret was not issued")
    return value


def add_audience_mapper(base_url: str, token: str, realm: str, client_uuid: str) -> None:
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/protocol-mappers/models",
        token=token,
        json_body={
            "name": "foundation-api-audience",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "consentRequired": False,
            "config": {
                "included.custom.audience": API_AUDIENCE,
                "id.token.claim": "false",
                "access.token.claim": "true",
                "introspection.token.claim": "true",
            },
        },
        expected=(201,),
    )


def add_nbf_mapper(base_url: str, token: str, realm: str, client_uuid: str, not_before: str) -> None:
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/protocol-mappers/models",
        token=token,
        json_body={
            "name": "foundation-nbf",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-hardcoded-claim-mapper",
            "consentRequired": False,
            "config": {
                "claim.name": "nbf",
                "claim.value": not_before,
                "jsonType.label": "long",
                "id.token.claim": "true",
                "access.token.claim": "true",
                "userinfo.token.claim": "false",
                "introspection.token.claim": "true",
            },
        },
        expected=(201,),
    )


def _claim_mappers(consumer_client_id: str) -> list[dict[str, Any]]:
    return [
        {
            "name": "foundation-groups",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-group-membership-mapper",
            "consentRequired": False,
            "config": {
                "claim.name": "groups",
                "full.path": "false",
                "id.token.claim": "true",
                "access.token.claim": "true",
                "userinfo.token.claim": "true",
            },
        },
        {
            "name": "foundation-realm-roles",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-realm-role-mapper",
            "consentRequired": False,
            "config": {
                "claim.name": "realm_access.roles",
                "jsonType.label": "String",
                "multivalued": "true",
                "id.token.claim": "true",
                "access.token.claim": "true",
                "userinfo.token.claim": "true",
            },
        },
        {
            "name": "foundation-client-roles",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-client-role-mapper",
            "consentRequired": False,
            "config": {
                "claim.name": f"resource_access.{consumer_client_id}.roles",
                "usermodel.clientRoleMapping.clientId": consumer_client_id,
                "jsonType.label": "String",
                "multivalued": "true",
                "id.token.claim": "true",
                "access.token.claim": "true",
                "userinfo.token.claim": "true",
            },
        },
    ]


def add_claim_mappers(base_url: str, token: str, realm: str, client_uuid: str, consumer_client_id: str) -> None:
    for mapper in _claim_mappers(consumer_client_id):
        _request(
            "POST",
            f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/protocol-mappers/models",
            token=token,
            json_body=mapper,
            expected=(201,),
        )


def create_optional_claims_scope(
    base_url: str, token: str, realm: str, client_uuid: str, scope_name: str, consumer_client_id: str
) -> None:
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/client-scopes",
        token=token,
        json_body={
            "name": scope_name,
            "protocol": "openid-connect",
            "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "false"},
        },
        expected=(201,),
    )
    scopes = _request("GET", f"{base_url}/admin/realms/{realm}/client-scopes", token=token)
    matching = [item for item in scopes or [] if item.get("name") == scope_name]
    if len(matching) != 1:
        raise FixtureError("Keycloak client scope lookup failed")
    scope_uuid = str(matching[0]["id"])
    for mapper in _claim_mappers(consumer_client_id):
        _request(
            "POST",
            f"{base_url}/admin/realms/{realm}/client-scopes/{scope_uuid}/protocol-mappers/models",
            token=token,
            json_body=mapper,
            expected=(201,),
        )
    _request(
        "PUT",
        f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/optional-client-scopes/{scope_uuid}",
        token=token,
        expected=(204,),
    )
    default_scopes = _request(
        "GET", f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/default-client-scopes", token=token
    )
    for item in default_scopes or []:
        if item.get("name") == "roles":
            _request(
                "DELETE",
                f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/default-client-scopes/{item['id']}",
                token=token,
                expected=(204,),
            )


def create_service_account_client(
    base_url: str,
    token: str,
    realm: str,
    client_id: str,
    *,
    not_before: str,
    audience: bool = True,
    realm_management_roles: tuple[str, ...] = (),
    kc_admin_scope: bool = False,
    full_scope_allowed: bool = True,
) -> tuple[str, str]:
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients",
        token=token,
        json_body={
            "clientId": client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": False,
            "clientAuthenticatorType": "client-secret",
            "standardFlowEnabled": False,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": True,
            "fullScopeAllowed": full_scope_allowed,
        },
        expected=(201,),
    )
    entries = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/clients?clientId={urllib.parse.quote(client_id)}",
        token=token,
    )
    matching = [entry for entry in entries or [] if entry.get("clientId") == client_id]
    if len(matching) != 1:
        raise FixtureError("admin service client lookup did not return one client")
    uuid_value = str(matching[0]["id"])
    credential = _request(
        "GET", f"{base_url}/admin/realms/{realm}/clients/{uuid_value}/client-secret", token=token
    )
    secret = credential.get("value") if isinstance(credential, dict) else None
    if not isinstance(secret, str) or not secret:
        raise FixtureError("admin service client secret was not returned to isolated fixture")
    if audience:
        add_audience_mapper(base_url, token, realm, uuid_value)
    add_nbf_mapper(base_url, token, realm, uuid_value, not_before)
    if realm_management_roles:
        clients = _request(
            "GET", f"{base_url}/admin/realms/{realm}/clients?clientId=realm-management", token=token
        )
        rm_entries = [entry for entry in clients or [] if entry.get("clientId") == "realm-management"]
        if len(rm_entries) != 1:
            raise FixtureError("realm-management client was not found")
        rm_uuid = str(rm_entries[0]["id"])
        roles = _request("GET", f"{base_url}/admin/realms/{realm}/clients/{rm_uuid}/roles", token=token)
        by_name = {role["name"]: role for role in roles or [] if isinstance(role, dict) and "name" in role}
        selected = []
        for name in realm_management_roles:
            if name not in by_name:
                raise FixtureError(f"realm-management role is missing: {name}")
            selected.append(by_name[name])
        account = _request(
            "GET", f"{base_url}/admin/realms/{realm}/clients/{uuid_value}/service-account-user", token=token
        )
        _request(
            "POST",
            f"{base_url}/admin/realms/{realm}/users/{account['id']}/role-mappings/clients/{rm_uuid}",
            token=token,
            json_body=selected,
            expected=(204,),
        )
    if kc_admin_scope:
        scopes = _request("GET", f"{base_url}/admin/realms/{realm}/client-scopes", token=token)
        admin_scopes = [scope for scope in scopes or [] if scope.get("name") == "kc-admin-api"]
        if len(admin_scopes) != 1:
            raise FixtureError("kc-admin-api client scope was not found")
        _request(
            "PUT",
            f"{base_url}/admin/realms/{realm}/clients/{uuid_value}/default-client-scopes/{admin_scopes[0]['id']}",
            token=token,
            expected=(204,),
        )
    return uuid_value, secret


def create_user(base_url: str, token: str, realm: str, username: str, password: str) -> str:
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/users",
        token=token,
        json_body={
            "username": username,
            "email": f"{username}@example.test",
            "enabled": True,
            "emailVerified": True,
            "firstName": "Joint",
            "lastName": "User",
        },
        expected=(201,),
    )
    users = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/users?username={urllib.parse.quote(username)}&exact=true",
        token=token,
    )
    matching = [item for item in users or [] if item.get("username") == username]
    if len(matching) != 1:
        raise FixtureError("Keycloak user lookup did not return exactly one user")
    user_id = str(matching[0]["id"])
    _request(
        "PUT",
        f"{base_url}/admin/realms/{realm}/users/{urllib.parse.quote(user_id)}/reset-password",
        token=token,
        json_body={"type": "password", "value": password, "temporary": False},
        expected=(200, 204),
    )
    return user_id


def assign_group_and_roles(
    base_url: str,
    token: str,
    realm: str,
    client_uuid: str,
    user_id: str,
    *,
    suffix: str,
) -> None:
    group_name = f"t15-group-{suffix}"
    role_name = f"t15-role-{suffix}"
    client_role_name = f"t15-client-role-{suffix}"
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/groups",
        token=token,
        json_body={"name": group_name},
        expected=(201,),
    )
    groups = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/groups?search={urllib.parse.quote(group_name)}&exact=true",
        token=token,
    )
    matching = [item for item in groups or [] if item.get("name") == group_name]
    if len(matching) != 1:
        raise FixtureError("Keycloak group lookup failed")
    _request(
        "PUT",
        f"{base_url}/admin/realms/{realm}/users/{urllib.parse.quote(user_id)}/groups/{matching[0]['id']}",
        token=token,
        expected=(200, 204),
    )
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/roles",
        token=token,
        json_body={"name": role_name},
        expected=(201,),
    )
    role = _request("GET", f"{base_url}/admin/realms/{realm}/roles/{urllib.parse.quote(role_name)}", token=token)
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/users/{urllib.parse.quote(user_id)}/role-mappings/realm",
        token=token,
        json_body=[{"id": role["id"], "name": role_name}],
        expected=(200, 204),
    )
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/roles",
        token=token,
        json_body={"name": client_role_name},
        expected=(201,),
    )
    client_role = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/roles/{urllib.parse.quote(client_role_name)}",
        token=token,
    )
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/users/{urllib.parse.quote(user_id)}/role-mappings/clients/{client_uuid}",
        token=token,
        json_body=[{"id": client_role["id"], "name": client_role_name}],
        expected=(200, 204),
    )


def observed_client_config_digest(representation: dict[str, Any]) -> str:
    subset = {
        "clientId": representation.get("clientId"),
        "enabled": representation.get("enabled"),
        "protocol": representation.get("protocol"),
        "publicClient": representation.get("publicClient"),
        "clientAuthenticatorType": representation.get("clientAuthenticatorType"),
        "standardFlowEnabled": representation.get("standardFlowEnabled"),
        "implicitFlowEnabled": representation.get("implicitFlowEnabled"),
        "directAccessGrantsEnabled": representation.get("directAccessGrantsEnabled"),
        "redirectUris": sorted(representation.get("redirectUris") or []),
        "attributes": representation.get("attributes") or {},
    }
    return "sha256:" + hashlib.sha256(canonicalize(subset)).hexdigest()


def fetch_client_representation(
    base_url: str, token: str, realm: str, client_uuid: str
) -> dict[str, Any]:
    return _request("GET", f"{base_url}/admin/realms/{realm}/clients/{client_uuid}", token=token)


def make_pem_key(path: Path) -> dict[str, str]:
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    write_protected(path, pem.decode("ascii"))
    raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {"kty": "OKP", "crv": "Ed25519", "x": b64url(raw)}


def make_jwk_key(path: Path) -> dict[str, str]:
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    secret = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url(raw)}
    write_public_json(path, {**public_jwk, "d": b64url(secret)})
    return public_jwk


def public_jwk_thumbprint(jwk: dict[str, str]) -> str:
    return b64url(hashlib.sha256(canonicalize({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]})).digest())


def sign_compact_ed25519(key: Ed25519PrivateKey, header: dict[str, Any], payload: bytes) -> str:
    header_segment = b64url(canonicalize(header))
    payload_segment = b64url(payload)
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    return f"{header_segment}.{payload_segment}.{b64url(key.sign(signing_input))}"


def domain_digest(domain: str, value: Any) -> str:
    return "sha256:" + hashlib.sha256(domain.encode("utf-8") + b"\x00" + canonicalize(value)).hexdigest()


def build_manifest(
    *,
    module_id: str,
    workload_id: str,
    workload_issuer: str,
    api_base_uri: str,
    operation_path: str,
    created_at: datetime,
    content_key: Ed25519PrivateKey,
    content_kid: str,
) -> dict[str, Any]:
    resource = {
        "resource_type": PORTAL_VIEW_RESOURCE_TYPE,
        "display_name": "Portal View",
        "attributes": [],
        "data_scope_features": [],
    }
    action = {
        "action": PORTAL_VIEW_ACTION,
        "resource_type": PORTAL_VIEW_RESOURCE_TYPE,
        "declared_category": "LOCAL_READ",
        "side_effect": False,
        "max_stale_ms": 300000,
        "approval_template_id": None,
        "approval_template_revision": None,
        "idempotency_required": False,
        "request_schema": "sha256:" + "0" * 64,
    }
    body = {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": [],
        "min_reader_minor": 0,
        "publisher_id": "foundation-portal",
        "module_id": module_id,
        "module_namespace": "foundation.portal",
        "module_version": "1.0.0",
        "manifest_revision": "1",
        "created_at": utc_ms(created_at),
        "workload": {
            "workload_id": workload_id,
            "issuer": workload_issuer,
            "default_audiences": [API_AUDIENCE],
        },
        "apis": [
            {
                "api_id": f"{module_id}-api",
                "api_version": "1.0.0",
                "protocol": "HTTP",
                "base_uri": api_base_uri,
                "operations": [
                    {
                        "operation_id": "read-view",
                        "action": PORTAL_VIEW_ACTION,
                        "method": "GET",
                        "path": operation_path,
                    }
                ],
            }
        ],
        "sdk_requirements": [
            {
                "language": "TYPESCRIPT",
                "package_name": "@foundation/sdk-core",
                "package_version": ">=0.1.0",
                "min_contract_major": 1,
                "min_contract_minor": 0,
            }
        ],
        "required_capabilities": [],
        "resources": [resource],
        "actions": [action],
        "hooks": [],
        "microfrontends": [],
        "events": [],
        "usage_meters": [],
        "reconciliation": {"idempotency_scope": "MODULE", "max_clock_skew_ms": 30000},
        "extensions": {},
    }
    digest = domain_digest(MANIFEST_DIGEST_DOMAIN, body)
    signature = sign_compact_ed25519(
        content_key,
        {
            "alg": "EdDSA",
            "contract_version": "1.0",
            "digest_domain": MANIFEST_DIGEST_DOMAIN,
            "kid": content_kid,
            "typ": "omni-manifest+jws",
        },
        canonicalize(body),
    )
    manifest = dict(body)
    manifest["manifest_digest"] = digest
    manifest["signatures"] = [signature]
    return manifest


def build_material(view_manifest: dict[str, Any], *, trust_revision: str = "1") -> dict[str, Any]:
    resource_descriptor = {
        "resource_type": PORTAL_VIEW_RESOURCE_TYPE,
        "display_name": "Portal View",
        "attributes": [],
        "data_scope_features": [],
    }
    effective_body = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": PORTAL_VIEW_ACTION,
        "resource_type": PORTAL_VIEW_RESOURCE_TYPE,
        "declared_category": "LOCAL_READ",
        "effective_category": "LOCAL_READ",
        "effective_max_stale_ms": 300000,
        "approval_template_id": None,
        "approval_template_revision": None,
        "oa_capability": None,
        "approval_request_action": None,
        "approval_request_field_projection": None,
        "manifest_digest": view_manifest["manifest_digest"],
        "effective_revision": "1",
    }
    effective_action = dict(effective_body)
    effective_action["action_descriptor_digest"] = domain_digest(
        EFFECTIVE_ACTION_DIGEST_DOMAIN, effective_body
    )
    return {
        "schema": "portal-bff.material.v1",
        "manifest": view_manifest,
        "effective_action": effective_action,
        "resource_descriptor": resource_descriptor,
        "declared_fields": [],
        "policy_revision": "1",
        "trust_revision": trust_revision,
    }


def build_trust_bundle(
    *,
    trust_domain: str,
    root_id: str,
    root_jwk: dict[str, str],
    content_jwk: dict[str, str],
    actor_jwk: dict[str, str],
    workload_jwk: dict[str, str],
    view_jwk: dict[str, str],
    admin_jwk: dict[str, str],
    not_before: str,
    valid_until: str,
    issued_at: str,
) -> dict[str, Any]:
    root_usages = ["CONTENT", "ACTOR", "WORKLOAD"]
    root_descriptor = {
        "root_id": root_id,
        "root_revision": "1",
        "root_digest": trust_root_digest(
            {
                "trust_domain": trust_domain,
                "root_id": root_id,
                "usages": root_usages,
                "public_key_jwk": root_jwk,
            }
        ),
        "usages": root_usages,
        "public_key_jwk": root_jwk,
        "not_before": not_before,
        "valid_until": valid_until,
        "state": "ACTIVE",
    }

    def key_entry(kid: str, issuer: str, usage: str, jwk: dict[str, str]) -> dict[str, Any]:
        return {
            "kid": kid,
            "root_id": root_id,
            "issuer": issuer,
            "usages": [usage],
            "public_key_jwk": jwk,
            "not_before": not_before,
            "valid_until": valid_until,
            "state": "ACTIVE",
            "key_revision": "1",
        }

    keys = [
        key_entry("content-primary", CONTENT_ISSUER, "CONTENT", content_jwk),
        key_entry("actor-primary", ACTOR_ISSUER, "ACTOR", actor_jwk),
        key_entry("workload-primary", WORKLOAD_ISSUER, "WORKLOAD", workload_jwk),
        key_entry("view-workload-primary", VIEW_WORKLOAD_ISSUER, "WORKLOAD", view_jwk),
        key_entry("admin-workload-primary", ADMIN_WORKLOAD_ISSUER, "WORKLOAD", admin_jwk),
    ]

    def issuer_trust(issuer: str, usages: list[str], actor_kinds: list[str]) -> dict[str, Any]:
        return {
            "issuer": issuer,
            "allowed_usages": usages,
            "allowed_actor_kinds": actor_kinds,
            "audiences": [API_AUDIENCE],
            "state": "ACTIVE",
            "not_before": not_before,
            "valid_until": valid_until,
        }

    return {
        "schema": "omni.foundation.trust-bundle.v1",
        "contract_version": "1.0",
        "trust_domain": trust_domain,
        "trust_scope": "GLOBAL",
        "tenant_id": None,
        "trust_revision": "1",
        "issued_at": issued_at,
        "not_before": not_before,
        "valid_until": valid_until,
        "max_stale_ms": 300000,
        "roots": [root_descriptor],
        "root_rotation_proofs": [],
        "keys": keys,
        "issuer_trusts": [
            issuer_trust(ACTOR_ISSUER, ["ACTOR_ASSERTION"], ["END_USER"]),
            issuer_trust(WORKLOAD_ISSUER, ["WORKLOAD_ENVELOPE"], ["END_USER"]),
            issuer_trust(VIEW_WORKLOAD_ISSUER, ["WORKLOAD_ENVELOPE"], []),
            issuer_trust(ADMIN_WORKLOAD_ISSUER, ["WORKLOAD_ENVELOPE"], ["CALLER_ONLY"]),
        ],
    }


def core_config(env: dict[str, str]) -> CoreConfig:
    password_file = Path(env["FOUNDATION_TEST_CORE_APP_PASSWORD_FILE"])
    return CoreConfig(
        db_host=env["FOUNDATION_TEST_BOOTSTRAP_HOST"],
        db_port=int(env["FOUNDATION_TEST_BOOTSTRAP_PORT"]),
        db_name=env["FOUNDATION_TEST_CORE_DB_NAME"],
        db_user="foundation_core_app",
        db_password=read_secret_file(password_file),
        db_password_file=password_file,
        db_sslmode="disable",
        connect_timeout_seconds=10,
        statement_timeout_ms=60000,
        migrations_dir=Path(env.get("FOUNDATION_TEST_MIGRATIONS_DIR", str(REPO_ROOT / "core/migrations"))),
    )


def command_context(tenant_id: str, operation: str, now: datetime) -> CommandContext:
    return CommandContext(
        tenant_id=tenant_id,
        caller_id="operator",
        operation_id=f"t15-fixture-{operation}"[:128],
        idempotency_key=f"t15-fixture-{operation}-{uuid.uuid4().hex}",
        effective_now=now,
    )


def activate_client_mapping(
    *,
    config: CoreConfig,
    issuer: str,
    tenant_id: str,
    mapping_id: str,
    client_id: str,
    caller_id: str,
    config_digest: str,
    now: datetime,
) -> None:
    service = IdentityService(
        config,
        expected_issuer=issuer,
        expected_config_digest=config_digest,
        trusted_evidence_observers=(FIXTURE_OBSERVER,),
        clock=lambda: datetime.now(timezone.utc),
    )
    prepared = service.prepare_client_mapping(
        command_context(tenant_id, f"prepare-{mapping_id}", now),
        mapping_id,
        client_id=client_id,
        caller_id=caller_id,
        not_before=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=4),
    )
    service.activate_client_mapping(
        command_context(tenant_id, f"activate-{mapping_id}", now),
        mapping_id,
        evidence=ClientVerificationEvidence(
            issuer=issuer,
            client_id=client_id,
            caller_id=caller_id,
            mapping_id=mapping_id,
            config_digest=config_digest,
            observed_at=now - timedelta(seconds=5),
            observer=FIXTURE_OBSERVER,
        ),
        expected_revision=prepared.revision,
    )


def write_scope_config(path: Path, state: dict[str, Any], *, lease_ttl_seconds: int = 30) -> Path:
    document = {
        "schema": SCOPE_CONFIG_SCHEMA,
        "scopes": [
            {
                "tenant_id": state["tenant_id"],
                "issuer": state["issuer"],
                "realm": state["primary_realm"],
                "admin_base_url": state["keycloak_base_url"],
                "admin_realm": state["primary_realm"],
                "admin_client_id": state["admin_client_id"],
                "admin_client_secret_file": state["admin_client_secret_file"],
                "operator_caller_id": state["operator_caller_id"],
                "evidence_observer": FIXTURE_OBSERVER,
                "lease_ttl_seconds": lease_ttl_seconds,
                "max_attempts": 3,
                "retry_base_seconds": 1,
                "retry_max_seconds": 5,
                "deadline_seconds": 3600,
                "admin_timeout_seconds": 5.0,
                "admin_max_response_bytes": 1048576,
                "token_cache_ttl_seconds": 240,
                "max_client_pages": 20,
                "max_clients": 500,
            }
        ],
    }
    write_protected(path, json.dumps(document, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
    return path


def saga_config_env(state: dict[str, Any]) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "FOUNDATION_SAGA_PROFILE": "isolated-local",
            "FOUNDATION_SAGA_SCOPE_CONFIG_FILE": state["scope_config_file"],
            "FOUNDATION_DB_HOST": state["database"]["host"],
            "FOUNDATION_DB_PORT": state["database"]["port"],
            "FOUNDATION_DB_NAME": state["database"]["name"],
            "FOUNDATION_DB_USER": "foundation_core_app",
            "FOUNDATION_DB_PASSWORD_FILE": state["database"]["password_file"],
            "FOUNDATION_DB_SSLMODE": "disable",
            "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "10",
            "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": "60000",
            "FOUNDATION_MIGRATIONS_DIR": state["migrations_dir"],
        }
    )
    env.pop("FOUNDATION_DB_PASSWORD", None)
    return env


def setup(args: argparse.Namespace) -> dict[str, Any]:
    workdir = Path(args.workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    os.chmod(workdir, 0o700)
    now = datetime.now(timezone.utc)
    now = now.replace(microsecond=(now.microsecond // 1000) * 1000)
    suffix = uuid.uuid4().hex[:8]
    base_url = keycloak_base()
    token = admin_token(base_url)
    redirect_uris = [str(uri) for uri in args.redirect_uri]
    if not redirect_uris:
        raise FixtureError("at least one --redirect-uri is required")

    primary_realm = f"foundation-t15-{suffix}"
    secondary_realm = f"foundation-t15-other-{suffix}"
    short_realm = f"foundation-t15-short-{suffix}"
    create_realm(base_url, token, primary_realm)
    create_realm(base_url, token, secondary_realm)
    create_realm(base_url, token, short_realm, lifespan=1)

    nbf_past = str(int(now.timestamp()) - 60)

    # 1. BFF login client (Authorization Code + PKCE S256).
    login_client_id = f"t15-bff-{suffix}"
    login_rep = create_client(
        base_url,
        token,
        primary_realm,
        {
            "clientId": login_client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": False,
            "clientAuthenticatorType": "client-secret",
            "standardFlowEnabled": True,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": False,
            "redirectUris": redirect_uris,
            "attributes": {"pkce.code.challenge.method": "S256"},
        },
    )
    login_uuid = str(login_rep["id"])
    login_secret = client_secret(base_url, token, primary_realm, login_uuid, login_rep)
    login_secret_file = workdir / "login-client-secret.txt"
    write_protected(login_secret_file, login_secret + "\n")
    add_audience_mapper(base_url, token, primary_realm, login_uuid)
    add_nbf_mapper(base_url, token, primary_realm, login_uuid, nbf_past)

    # 2. Consumer client: password grant for SDK consumers with optional claims scope.
    consumer_client_id = f"t15-consumer-{suffix}"
    consumer_rep = create_client(
        base_url,
        token,
        primary_realm,
        {
            "clientId": consumer_client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": False,
            "clientAuthenticatorType": "client-secret",
            "standardFlowEnabled": False,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": True,
            "serviceAccountsEnabled": False,
            "fullScopeAllowed": True,
        },
    )
    consumer_uuid = str(consumer_rep["id"])
    consumer_secret = client_secret(base_url, token, primary_realm, consumer_uuid, consumer_rep)
    consumer_secret_file = workdir / "consumer-client-secret.txt"
    write_protected(consumer_secret_file, consumer_secret + "\n")
    add_audience_mapper(base_url, token, primary_realm, consumer_uuid)
    add_nbf_mapper(base_url, token, primary_realm, consumer_uuid, nbf_past)
    claims_scope_name = f"t15-claims-{suffix}"
    create_optional_claims_scope(
        base_url, token, primary_realm, consumer_uuid, claims_scope_name, consumer_client_id
    )

    # 3. Admin workload service-account client (client_credentials + T08 roles).
    admin_client_id = f"foundation-api-admin-{suffix}"
    admin_uuid, admin_secret = create_service_account_client(
        base_url,
        token,
        primary_realm,
        admin_client_id,
        not_before=nbf_past,
        realm_management_roles=("view-clients", "query-clients", "manage-clients", "manage-realm"),
        kc_admin_scope=True,
        full_scope_allowed=True,
    )
    admin_secret_file = workdir / "admin-client-secret.txt"
    write_protected(admin_secret_file, admin_secret + "\n")

    # 4. Non-allowlisted but mapped client (API 403).
    other_client_id = f"t15-other-{suffix}"
    other_uuid, other_secret = create_service_account_client(
        base_url, token, primary_realm, other_client_id, not_before=nbf_past
    )
    other_secret_file = workdir / "other-client-secret.txt"
    write_protected(other_secret_file, other_secret + "\n")

    # 5. Mapped-less client (API 401 after OIDC verification).
    unmapped_client_id = f"t15-unmapped-{suffix}"
    unmapped_uuid, unmapped_secret = create_service_account_client(
        base_url, token, primary_realm, unmapped_client_id, not_before=nbf_past
    )
    unmapped_secret_file = workdir / "unmapped-client-secret.txt"
    write_protected(unmapped_secret_file, unmapped_secret + "\n")

    # 5b. Allowlisted client without any Foundation mapping (API 401 after mapping).
    admin_unmapped_client_id = f"t15-admin-unmapped-{suffix}"
    _admin_unmapped_uuid, admin_unmapped_secret = create_service_account_client(
        base_url, token, primary_realm, admin_unmapped_client_id, not_before=nbf_past
    )
    admin_unmapped_secret_file = workdir / "admin-unmapped-client-secret.txt"
    write_protected(admin_unmapped_secret_file, admin_unmapped_secret + "\n")

    # 6. Client without audience mapper (API 401 wrong audience).
    no_audience_client_id = f"t15-noaud-{suffix}"
    _noaud_uuid, no_audience_secret = create_service_account_client(
        base_url,
        token,
        primary_realm,
        no_audience_client_id,
        not_before=nbf_past,
        audience=False,
    )
    no_audience_secret_file = workdir / "noaud-client-secret.txt"
    write_protected(no_audience_secret_file, no_audience_secret + "\n")

    # 7. Saga audience client (T08 audience mapper needs an existing client id).
    saga_audience = f"audience-{suffix}"
    create_client(
        base_url,
        token,
        primary_realm,
        {
            "clientId": saga_audience,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": True,
            "standardFlowEnabled": False,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": False,
        },
    )

    # 8. User with group and roles for PKCE login and consumer tokens.
    username = f"alice-{suffix}"
    user_password = secrets.token_urlsafe(24)
    user_password_file = workdir / "user-password.txt"
    write_protected(user_password_file, user_password + "\n")
    user_id_keycloak = create_user(base_url, token, primary_realm, username, user_password)
    assign_group_and_roles(
        base_url, token, primary_realm, login_uuid, user_id_keycloak, suffix=suffix
    )
    unmapped_username = f"unmapped-{suffix}"
    unmapped_password = secrets.token_urlsafe(24)
    create_user(base_url, token, primary_realm, unmapped_username, unmapped_password)
    unmapped_user_password_file = workdir / "unmapped-user-password.txt"
    write_protected(unmapped_user_password_file, unmapped_password + "\n")

    # 9. Secondary realm (wrong issuer) and short-lifespan realm (expired token).
    secondary_client_id = f"t15-secondary-{suffix}"
    _secondary_uuid, secondary_secret = create_service_account_client(
        base_url, token, secondary_realm, secondary_client_id, not_before=nbf_past
    )
    secondary_secret_file = workdir / "secondary-client-secret.txt"
    write_protected(secondary_secret_file, secondary_secret + "\n")
    short_client_id = f"t15-short-{suffix}"
    _short_uuid, short_secret = create_service_account_client(
        base_url, token, short_realm, short_client_id, not_before=nbf_past
    )
    short_secret_file = workdir / "short-client-secret.txt"
    write_protected(short_secret_file, short_secret + "\n")

    # 10. Foundation identity facts through the real T07 IdentityService.
    issuer = f"{base_url}/realms/{primary_realm}"
    secondary_issuer = f"{base_url}/realms/{secondary_realm}"
    tenant_id = f"tenant-t15-{suffix}"
    other_tenant_id = f"tenant-t15-other-{suffix}"
    caller_portal = "caller_portal"
    caller_admin = "caller_admin"
    operator_caller = "operator"
    org_unit_id = f"org-{suffix}"
    user_id = f"user-{suffix}"
    external_mapping_id = f"ext-{suffix}"
    membership_id = f"member-{suffix}"
    login_mapping_id = f"clientmap-login-{suffix}"
    admin_mapping_id = f"clientmap-admin-{suffix}"
    consumer_mapping_id = f"clientmap-consumer-{suffix}"
    other_mapping_id = f"clientmap-other-{suffix}"
    secondary_mapping_id = f"clientmap-secondary-{suffix}"
    other_org_unit_id = f"org-other-{suffix}"
    other_user_id = f"user-other-{suffix}"
    other_membership_id = f"member-other-{suffix}"
    other_session_id = f"sess_other_{suffix}"
    not_before = now - timedelta(hours=1)
    valid_until = now + timedelta(hours=4)

    cfg = core_config(dict(os.environ))
    seed_service = IdentityService(
        cfg,
        expected_issuer=issuer,
        trusted_evidence_observers=(FIXTURE_OBSERVER,),
        clock=lambda: datetime.now(timezone.utc),
    )
    seed_service.put_tenant(command_context(tenant_id, "put-tenant", now), state=IdentityState.ACTIVE)
    seed_service.put_org_unit(
        command_context(tenant_id, "put-org-unit", now),
        org_unit_id,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    seed_service.put_user_principal(
        command_context(tenant_id, "put-user", now),
        user_id,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    seed_service.put_external_identity_mapping(
        command_context(tenant_id, "put-external-mapping", now),
        external_mapping_id,
        user_id=user_id,
        issuer=issuer,
        subject=user_id_keycloak,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    seed_service.put_membership(
        command_context(tenant_id, "put-membership", now),
        membership_id,
        user_id=user_id,
        org_unit_ids=[org_unit_id],
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )

    def put_caller(caller_id: str) -> None:
        seed_service.put_caller(
            command_context(tenant_id, f"put-caller-{caller_id}", now),
            caller_id,
            state=IdentityState.ACTIVE,
            not_before=not_before,
            valid_until=valid_until,
        )

    for caller in (operator_caller, caller_portal, caller_admin):
        put_caller(caller)

    def digest_of(client_uuid: str, realm: str = primary_realm) -> str:
        return observed_client_config_digest(fetch_client_representation(base_url, token, realm, client_uuid))

    for mapping_id, client_id, caller_id, digest in (
        (login_mapping_id, login_client_id, caller_portal, digest_of(login_uuid)),
        (admin_mapping_id, admin_client_id, caller_admin, digest_of(admin_uuid)),
        (consumer_mapping_id, consumer_client_id, caller_portal, digest_of(consumer_uuid)),
        (other_mapping_id, other_client_id, caller_portal, digest_of(other_uuid)),
    ):
        activate_client_mapping(
            config=cfg,
            issuer=issuer,
            tenant_id=tenant_id,
            mapping_id=mapping_id,
            client_id=client_id,
            caller_id=caller_id,
            config_digest=digest,
            now=now,
        )

    # 11. Secondary tenant (cross-tenant isolation probe) with one real session row.
    other_service = IdentityService(
        cfg,
        expected_issuer=secondary_issuer,
        trusted_evidence_observers=(FIXTURE_OBSERVER,),
        clock=lambda: datetime.now(timezone.utc),
    )
    other_service.put_tenant(
        command_context(other_tenant_id, "put-tenant-other", now), state=IdentityState.ACTIVE
    )
    other_service.put_org_unit(
        command_context(other_tenant_id, "put-org-other", now),
        other_org_unit_id,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    other_service.put_user_principal(
        command_context(other_tenant_id, "put-user-other", now),
        other_user_id,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    other_service.put_caller(
        command_context(other_tenant_id, "put-caller-other", now),
        caller_portal,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    other_service.put_membership(
        command_context(other_tenant_id, "put-member-other", now),
        other_membership_id,
        user_id=other_user_id,
        org_unit_ids=[other_org_unit_id],
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    other_prepared = other_service.prepare_client_mapping(
        command_context(other_tenant_id, "prepare-secondary-mapping", now),
        secondary_mapping_id,
        client_id=secondary_client_id,
        caller_id=caller_portal,
        not_before=not_before,
        valid_until=valid_until,
    )
    del other_prepared
    tenant_execute(
        cfg,
        other_tenant_id,
        """
        INSERT INTO foundation_identity.sessions
          (tenant_id, session_id, user_id, membership_id, caller_id, client_mapping_id,
           session_epoch, revision, state, not_before, valid_until)
        VALUES (%s, %s, %s, %s, %s, %s, 1, 1, 'ACTIVE', %s, %s)
        """,
        (
            other_tenant_id,
            other_session_id,
            other_user_id,
            other_membership_id,
            caller_portal,
            secondary_mapping_id,
            not_before,
            valid_until,
        ),
    )

    # 12. Trust material (Ed25519 PEM signer + JWK keys + real foundation-trust publish).
    trust_domain = f"t15-trust-{suffix}"
    root_id = f"root-{suffix}"
    content_pem = workdir / "content-signer.pem"
    root_pem = workdir / "root-key.pem"
    content_jwk = make_pem_key(content_pem)
    root_jwk = make_pem_key(root_pem)
    actor_key_file = workdir / "actor-key.json"
    workload_key_file = workdir / "workload-key.json"
    view_workload_key_file = workdir / "view-workload-key.json"
    admin_workload_key_file = workdir / "admin-workload-key.json"
    actor_jwk = make_jwk_key(actor_key_file)
    workload_jwk = make_jwk_key(workload_key_file)
    view_workload_jwk = make_jwk_key(view_workload_key_file)
    admin_workload_jwk = make_jwk_key(admin_workload_key_file)
    window_not_before = utc_ms(now - timedelta(hours=1))
    window_valid_until = utc_ms(now + timedelta(hours=4))
    issued_at = utc_ms(now - timedelta(seconds=30))
    bundle_body = build_trust_bundle(
        trust_domain=trust_domain,
        root_id=root_id,
        root_jwk=root_jwk,
        content_jwk=content_jwk,
        actor_jwk=actor_jwk,
        workload_jwk=workload_jwk,
        view_jwk=view_workload_jwk,
        admin_jwk=admin_workload_jwk,
        not_before=window_not_before,
        valid_until=window_valid_until,
        issued_at=issued_at,
    )
    bundle_body_file = workdir / "trust-bundle-body.json"
    write_public_json(bundle_body_file, bundle_body)
    root_descriptor = bundle_body["roots"][0]
    pin_file = workdir / "root-pin.json"
    write_public_json(
        pin_file,
        {
            "trust_domain": trust_domain,
            "root_id": root_id,
            "min_root_revision": "1",
            "root_digest": root_descriptor["root_digest"],
            "public_key_jwk": root_jwk,
            "public_key_thumbprint": public_jwk_thumbprint(root_jwk),
        },
    )
    publish_env = dict(os.environ)
    publish_env.update(
        {
            "FOUNDATION_TRUST_PROFILE": "isolated-local",
            "FOUNDATION_DB_HOST": os.environ["FOUNDATION_TEST_BOOTSTRAP_HOST"],
            "FOUNDATION_DB_PORT": os.environ["FOUNDATION_TEST_BOOTSTRAP_PORT"],
            "FOUNDATION_DB_NAME": os.environ["FOUNDATION_TEST_CORE_DB_NAME"],
            "FOUNDATION_DB_USER": "foundation_trust_publisher",
            "FOUNDATION_DB_PASSWORD_FILE": os.environ["FOUNDATION_TEST_TRUST_PUBLISHER_PASSWORD_FILE"],
            "FOUNDATION_TRUST_READER_PASSWORD_FILE": os.environ["FOUNDATION_TEST_CORE_APP_PASSWORD_FILE"],
            "FOUNDATION_DB_SSLMODE": "disable",
            "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "10",
            "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": "60000",
            "FOUNDATION_MIGRATIONS_DIR": os.environ.get(
                "FOUNDATION_TEST_MIGRATIONS_DIR", str(REPO_ROOT / "core/migrations")
            ),
        }
    )
    publish_env.pop("FOUNDATION_DB_PASSWORD", None)
    publish = subprocess.run(
        [
            sys.executable,
            "-m",
            "foundation_core.trust_cli",
            "publish",
            "--bundle-body-file",
            str(bundle_body_file),
            "--pin-file",
            str(pin_file),
            "--signer-file",
            str(content_pem),
            "--signer-kid",
            "content-primary",
            "--effective-time",
            utc_ms(now),
        ],
        env=publish_env,
        text=True,
        capture_output=True,
        check=False,
    )
    if publish.returncode != 0:
        raise FixtureError("real foundation-trust publish failed")

    # 13. Closed BFF/View API Manifests and Portal view material.
    content_key = serialization.load_pem_private_key(content_pem.read_bytes(), password=None)
    if not isinstance(content_key, Ed25519PrivateKey):
        raise FixtureError("content signer is not Ed25519")
    created_at = now
    view_manifest = build_manifest(
        module_id="portal-view-api",
        workload_id="portal-view-api",
        workload_issuer=VIEW_WORKLOAD_ISSUER,
        api_base_uri="https://portal-view-api.foundation.invalid",
        operation_path="/views/{view_id}",
        created_at=created_at,
        content_key=content_key,
        content_kid="content-primary",
    )
    bff_manifest = build_manifest(
        module_id="portal-bff",
        workload_id="portal-bff",
        workload_issuer=WORKLOAD_ISSUER,
        api_base_uri="https://portal-bff.foundation.invalid",
        operation_path="/bff/session",
        created_at=created_at,
        content_key=content_key,
        content_kid="content-primary",
    )
    material = build_material(view_manifest, trust_revision="1")
    view_manifest_file = workdir / "view-manifest.json"
    bff_manifest_file = workdir / "bff-manifest.json"
    material_file = workdir / "material.json"
    write_public_json(view_manifest_file, view_manifest)
    write_public_json(bff_manifest_file, bff_manifest)
    write_public_json(material_file, material)

    # 14. Real T08 client mapping saga lifecycle in the isolated realm.
    state: dict[str, Any] = {
        "workdir": str(workdir),
        "repo_root": str(REPO_ROOT),
        "keycloak_base_url": base_url,
        "primary_realm": primary_realm,
        "secondary_realm": secondary_realm,
        "short_realm": short_realm,
        "issuer": issuer,
        "secondary_issuer": secondary_issuer,
        "tenant_id": tenant_id,
        "other_tenant_id": other_tenant_id,
        "operator_caller_id": operator_caller,
        "portal_caller_id": caller_portal,
        "admin_caller_id": caller_admin,
        "org_unit_id": org_unit_id,
        "user_id": user_id,
        "external_mapping_id": external_mapping_id,
        "membership_id": membership_id,
        "subject": user_id_keycloak,
        "not_before": not_before.isoformat(),
        "valid_until": valid_until.isoformat(),
        "client_id": login_client_id,
        "login_client_id": login_client_id,
        "login_client_uuid": login_uuid,
        "client_secret_file": str(login_secret_file),
        "consumer_client_id": consumer_client_id,
        "consumer_client_secret_file": str(consumer_secret_file),
        "claims_scope_name": claims_scope_name,
        "admin_client_id": admin_client_id,
        "admin_client_secret_file": str(admin_secret_file),
        "other_client_id": other_client_id,
        "other_client_secret_file": str(other_secret_file),
        "unmapped_client_id": unmapped_client_id,
        "unmapped_client_secret_file": str(unmapped_secret_file),
        "admin_allowlist_unmapped_client_id": admin_unmapped_client_id,
        "admin_allowlist_unmapped_client_secret_file": str(admin_unmapped_secret_file),
        "no_audience_client_id": no_audience_client_id,
        "no_audience_client_secret_file": str(no_audience_secret_file),
        "secondary_client_id": secondary_client_id,
        "secondary_client_secret_file": str(secondary_secret_file),
        "short_client_id": short_client_id,
        "short_client_secret_file": str(short_secret_file),
        "saga_audience": saga_audience,
        "primary_realm_client_uuid": login_uuid,
        "client_mapping_id": login_mapping_id,
        "login_client_mapping_id": login_mapping_id,
        "admin_client_mapping_id": admin_mapping_id,
        "consumer_client_mapping_id": consumer_mapping_id,
        "other_client_mapping_id": other_mapping_id,
        "secondary_client_mapping_id": secondary_mapping_id,
        "other_session_id": other_session_id,
        "username": username,
        "user_password_file": str(user_password_file),
        "unmapped_username": unmapped_username,
        "unmapped_user_password_file": str(unmapped_user_password_file),
        "trust_domain": trust_domain,
        "root_id": root_id,
        "root_pin_file": str(pin_file),
        "min_trust_revision": "1",
        "trust_revision": "1",
        "trust_epoch": "1",
        "material_file": str(material_file),
        "bff_manifest_file": str(bff_manifest_file),
        "view_manifest_file": str(view_manifest_file),
        "workload_id": "portal-bff",
        "workload_issuer": WORKLOAD_ISSUER,
        "workload_kid": "workload-primary",
        "workload_key_file": str(workload_key_file),
        "actor_issuer": ACTOR_ISSUER,
        "actor_kid": "actor-primary",
        "actor_key_file": str(actor_key_file),
        "view_workload_id": "portal-view-api",
        "view_workload_issuer": VIEW_WORKLOAD_ISSUER,
        "view_workload_kid": "view-workload-primary",
        "view_workload_key_file": str(view_workload_key_file),
        "admin_workload_issuer": ADMIN_WORKLOAD_ISSUER,
        "admin_workload_kid": "admin-workload-primary",
        "admin_workload_key_file": str(admin_workload_key_file),
        "api_audience": API_AUDIENCE,
        "database": {
            "host": os.environ["FOUNDATION_TEST_BOOTSTRAP_HOST"],
            "port": os.environ["FOUNDATION_TEST_BOOTSTRAP_PORT"],
            "name": os.environ["FOUNDATION_TEST_CORE_DB_NAME"],
            "password_file": os.environ["FOUNDATION_TEST_CORE_APP_PASSWORD_FILE"],
        },
        "migrations_dir": os.environ.get(
            "FOUNDATION_TEST_MIGRATIONS_DIR", str(REPO_ROOT / "core/migrations")
        ),
    }
    state_file = workdir / "state.json"
    write_public_json(state_file, state)
    scope_config_file = write_scope_config(workdir / "scopes.json", state, lease_ttl_seconds=30)
    state["scope_config_file"] = str(scope_config_file)
    write_public_json(state_file, state)

    saga_env = saga_config_env(state)
    sagas = ClientMappingSagaService(load_saga_config(saga_env))
    saga_client_id = f"t15-saga-{suffix}"
    saga_mapping_id = f"clientmap-saga-{suffix}"
    saga_secret_path = workdir / "saga-client.secret"
    request = SagaRequest(
        kind="CREATE",
        tenant_id=tenant_id,
        idempotency_key=f"fixture-saga-create-{suffix}",
        mapping_id=saga_mapping_id,
        client_id=saga_client_id,
        caller_id=operator_caller,
        not_before=not_before,
        valid_until=valid_until,
        audience=saga_audience,
        secret_output_path=str(saga_secret_path),
    )
    submitted = sagas.submit(request)
    report = sagas.run_once(worker_id="fixture-init", max_sagas=10)
    final = sagas.show(tenant_id=tenant_id, saga_id=submitted.saga_id)
    if report.completed != 1 or final is None or final.state is not SagaState.COMPLETED:
        raise FixtureError("real T08 client mapping CREATE saga did not complete")
    if not saga_secret_path.exists() or (saga_secret_path.stat().st_mode & 0o777) != 0o600:
        raise FixtureError("real T08 saga secret file was not delivered with mode 0600")
    state["saga"] = {
        "client_id": saga_client_id,
        "mapping_id": saga_mapping_id,
        "saga_id": submitted.saga_id,
        "secret_file": str(saga_secret_path),
        "audience": saga_audience,
    }
    write_public_json(state_file, state)

    return {
        "status": "ok",
        "operation": "setup",
        "state_file": str(state_file),
        "workdir": str(workdir),
        "keycloak_base_url": base_url,
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/protocol/openid-connect/auth",
        "token_endpoint": f"{issuer}/protocol/openid-connect/token",
        "revocation_endpoint": f"{issuer}/protocol/openid-connect/revoke",
        "end_session_endpoint": f"{issuer}/protocol/openid-connect/logout",
        "jwks_url": f"{issuer}/protocol/openid-connect/certs",
        "primary_realm": primary_realm,
        "secondary_realm": secondary_realm,
        "short_realm": short_realm,
        "tenant_id": tenant_id,
        "other_tenant_id": other_tenant_id,
        "other_session_id": other_session_id,
        "client_id": login_client_id,
        "client_secret_file": str(login_secret_file),
        "consumer_client_id": consumer_client_id,
        "consumer_client_secret_file": str(consumer_secret_file),
        "claims_scope_name": claims_scope_name,
        "admin_client_id": admin_client_id,
        "admin_client_secret_file": str(admin_secret_file),
        "other_client_id": other_client_id,
        "other_client_secret_file": str(other_secret_file),
        "unmapped_client_id": unmapped_client_id,
        "unmapped_client_secret_file": str(unmapped_secret_file),
        "admin_allowlist_unmapped_client_id": admin_unmapped_client_id,
        "admin_allowlist_unmapped_client_secret_file": str(admin_unmapped_secret_file),
        "no_audience_client_id": no_audience_client_id,
        "no_audience_client_secret_file": str(no_audience_secret_file),
        "secondary_client_id": secondary_client_id,
        "secondary_client_secret_file": str(secondary_secret_file),
        "short_client_id": short_client_id,
        "short_client_secret_file": str(short_secret_file),
        "username": username,
        "user_password_file": str(user_password_file),
        "unmapped_username": unmapped_username,
        "unmapped_user_password_file": str(unmapped_user_password_file),
        "trust_domain": trust_domain,
        "root_pin_file": str(pin_file),
        "min_trust_revision": "1",
        "trust_revision": "1",
        "trust_epoch": "1",
        "material_file": str(material_file),
        "bff_manifest_file": str(bff_manifest_file),
        "view_manifest_file": str(view_manifest_file),
        "workload_id": "portal-bff",
        "workload_issuer": WORKLOAD_ISSUER,
        "workload_kid": "workload-primary",
        "workload_key_file": str(workload_key_file),
        "actor_issuer": ACTOR_ISSUER,
        "actor_kid": "actor-primary",
        "actor_key_file": str(actor_key_file),
        "view_workload_id": "portal-view-api",
        "view_workload_issuer": VIEW_WORKLOAD_ISSUER,
        "view_workload_kid": "view-workload-primary",
        "view_workload_key_file": str(view_workload_key_file),
        "admin_workload_issuer": ADMIN_WORKLOAD_ISSUER,
        "admin_workload_kid": "admin-workload-primary",
        "admin_workload_key_file": str(admin_workload_key_file),
        "api_audience": API_AUDIENCE,
        "saga_client_id": saga_client_id,
        "saga_mapping_id": saga_mapping_id,
        "saga_secret_file": str(saga_secret_path),
        "database": state["database"],
    }


def current_row(config: CoreConfig, state: dict[str, Any], table: str, column: str, value: str) -> dict[str, Any]:
    rows = tenant_query(
        config,
        state["tenant_id"],
        f"SELECT * FROM foundation_identity.{table} WHERE tenant_id = %s AND {column} = %s",
        (state["tenant_id"], value),
    )
    if len(rows) != 1:
        raise FixtureError("identity row lookup failed")
    return rows[0]


def identity_op(args: argparse.Namespace) -> dict[str, Any]:
    state = json.loads(Path(args.state).read_text(encoding="utf-8"))
    config = core_config(dict(os.environ))
    now = datetime.now(timezone.utc)

    def service(expected_config_digest: str | None = None) -> IdentityService:
        return IdentityService(
            config,
            expected_issuer=state["issuer"],
            expected_config_digest=expected_config_digest,
            trusted_evidence_observers=(FIXTURE_OBSERVER,),
            clock=lambda: datetime.now(timezone.utc),
        )

    tenant_id = state["tenant_id"]
    op = args.op
    context = command_context(tenant_id, op, now)
    if op == "disable-org-unit":
        row = current_row(config, state, "org_units", "org_unit_id", state["org_unit_id"])
        result = service().put_org_unit(
            context,
            state["org_unit_id"],
            state=IdentityState.DISABLED,
            not_before=row["not_before"],
            valid_until=row["valid_until"],
            expected_revision=int(row["revision"]),
        )
    elif op == "disable-user":
        row = current_row(config, state, "user_principals", "user_id", state["user_id"])
        result = service().put_user_principal(
            context,
            state["user_id"],
            state=IdentityState.DISABLED,
            not_before=row["not_before"],
            valid_until=row["valid_until"],
            expected_revision=int(row["revision"]),
        )
    elif op == "disable-membership":
        row = current_row(config, state, "memberships", "membership_id", state["membership_id"])
        org_units = [
            str(item["org_unit_id"])
            for item in tenant_query(
                config,
                tenant_id,
                "SELECT org_unit_id FROM foundation_identity.membership_org_units WHERE tenant_id = %s AND membership_id = %s ORDER BY org_unit_id",
                (tenant_id, state["membership_id"]),
            )
        ]
        result = service().put_membership(
            context,
            state["membership_id"],
            user_id=state["user_id"],
            org_unit_ids=org_units,
            state=IdentityState.DISABLED,
            not_before=row["not_before"],
            valid_until=row["valid_until"],
            expected_revision=int(row["revision"]),
        )
    elif op == "disable-mapping":
        row = current_row(config, state, "external_identity_mappings", "mapping_id", state["external_mapping_id"])
        result = service().put_external_identity_mapping(
            context,
            state["external_mapping_id"],
            user_id=state["user_id"],
            issuer=state["issuer"],
            subject=state["subject"],
            state=IdentityState.DISABLED,
            not_before=row["not_before"],
            valid_until=row["valid_until"],
            expected_revision=int(row["revision"]),
        )
    elif op == "disable-caller":
        row = current_row(config, state, "callers", "caller_id", state["portal_caller_id"])
        result = service().put_caller(
            context,
            state["portal_caller_id"],
            state=IdentityState.DISABLED,
            not_before=row["not_before"],
            valid_until=row["valid_until"],
            expected_revision=int(row["revision"]),
        )
    elif op == "disable-client-mapping":
        row = current_row(config, state, "client_mappings", "mapping_id", state["client_mapping_id"])
        result = service().disable_client_mapping(
            context,
            state["client_mapping_id"],
            expected_revision=int(row["revision"]),
        )
    elif op == "add-membership":
        row = current_row(config, state, "org_units", "org_unit_id", state["org_unit_id"])
        result = service().put_membership(
            context,
            f"member2-{state['tenant_id'][-8:]}",
            user_id=state["user_id"],
            org_unit_ids=[state["org_unit_id"]],
            state=IdentityState.ACTIVE,
            not_before=row["not_before"],
            valid_until=row["valid_until"],
        )
    elif op == "expire-mapping":
        row = current_row(
            config, state, "external_identity_mappings", "mapping_id", state["external_mapping_id"]
        )
        result = service().put_external_identity_mapping(
            context,
            state["external_mapping_id"],
            user_id=state["user_id"],
            issuer=state["issuer"],
            subject=state["subject"],
            state=IdentityState.ACTIVE,
            not_before=now - timedelta(hours=2),
            valid_until=now - timedelta(hours=1),
            expected_revision=int(row["revision"]),
        )
    else:
        raise FixtureError("unsupported identity op")
    return {
        "status": "ok",
        "op": op,
        "identity_revision": str(result.identity_revision),
        "identity_epoch": str(result.identity_epoch),
    }


def cleanup(args: argparse.Namespace) -> dict[str, Any]:
    state = json.loads(Path(args.state).read_text(encoding="utf-8"))
    base_url = state["keycloak_base_url"]
    token = admin_token(base_url)
    for realm in (state["secondary_realm"], state["short_realm"], state["primary_realm"]):
        _request(
            "DELETE",
            f"{base_url}/admin/realms/{realm}",
            token=token,
            expected=(204, 404),
        )
    return {"status": "ok", "operation": "cleanup"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="foundation_fixture")
    subparsers = parser.add_subparsers(dest="command", required=True)
    setup_parser = subparsers.add_parser("setup")
    setup_parser.add_argument("--workdir", required=True)
    setup_parser.add_argument("--redirect-uri", action="append", default=[])
    op_parser = subparsers.add_parser("identity-op")
    op_parser.add_argument("--state", required=True)
    op_parser.add_argument("--op", required=True)
    cleanup_parser = subparsers.add_parser("cleanup")
    cleanup_parser.add_argument("--state", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "setup":
            payload = setup(args)
        elif args.command == "identity-op":
            payload = identity_op(args)
        else:
            payload = cleanup(args)
        print(json.dumps(payload, ensure_ascii=True, sort_keys=True))
        return 0
    except Exception as error:  # noqa: BLE001 - fixture reports a safe envelope only
        print(
            json.dumps({"status": "error", "error": type(error).__name__}),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
