#!/usr/bin/env python3
"""Test-only real Keycloak/PostgreSQL/Trust fixture for Portal BFF integration tests.

This helper creates isolated Keycloak realms/clients/users, seeds Foundation
identity facts through the real T07 IdentityService, publishes a real signed
TrustBundle through the `foundation-trust` CLI, and writes protected 0600 key,
material and manifest files for the BFF and Portal View API. It is never used by
production code and never prints tokens, secrets or private key material.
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

import psycopg
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from foundation_contract.jsonio import canonicalize
from foundation_contract.snapshot import trust_root_digest
from foundation_core.config import CoreConfig
from foundation_core.identity.models import (
    ClientVerificationEvidence,
    CommandContext,
    IdentityState,
)
from foundation_core.identity.service import IdentityService


API_AUDIENCE = "https://portal-bff-api.foundation.test"
WORKLOAD_ISSUER = "https://workloads.foundation.test/portal-bff"
VIEW_WORKLOAD_ISSUER = "https://workloads.foundation.test/portal-view-api"
ACTOR_ISSUER = "https://actors.foundation.test/portal-bff"
CONTENT_ISSUER = "https://trust.foundation.test"
ACTION = "urn:omni:action:foundation.portal:view.read"
RESOURCE_TYPE = "urn:omni:resource:foundation.portal:view"
MANIFEST_DIGEST_DOMAIN = "omni.foundation.manifest.v1"
EFFECTIVE_ACTION_DIGEST_DOMAIN = "omni.foundation.effective-action-descriptor.v1"
REPO_ROOT = Path(__file__).resolve().parents[4]


class FixtureError(RuntimeError):
    pass


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def utc_ms(value: datetime) -> str:
    value = value.astimezone(timezone.utc)
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"


def domain_digest(domain: str, value: Any) -> str:
    payload = canonicalize(value)
    return "sha256:" + hashlib.sha256(domain.encode("utf-8") + b"\x00" + payload).hexdigest()


def public_jwk_thumbprint(jwk: dict[str, str]) -> str:
    return b64url(hashlib.sha256(canonicalize({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]})).digest())


def write_protected(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        os.write(descriptor, data)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.chmod(path, 0o600)


def write_public_json(path: Path, value: Any) -> None:
    write_protected(path, json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")))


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


def make_jwk_key(path: Path) -> tuple[dict[str, str], Ed25519PrivateKey]:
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
    private_jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url(raw), "d": b64url(secret)}
    write_public_json(path, private_jwk)
    return public_jwk, key


def sign_compact_ed25519(key: Ed25519PrivateKey, header: dict[str, Any], payload: bytes) -> str:
    header_segment = b64url(canonicalize(header))
    payload_segment = b64url(payload)
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    return f"{header_segment}.{payload_segment}.{b64url(key.sign(signing_input))}"


def http_request(
    method: str,
    url: str,
    *,
    form: dict[str, str] | None = None,
    json_body: Any = None,
    token: str | None = None,
    expected: tuple[int, ...] = (200,),
) -> Any:
    headers: dict[str, str] = {"Accept": "application/json"}
    data: bytes | None = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=20) as response:
            status = response.status
            payload = response.read()
    except urllib.error.HTTPError as error:
        status = error.code
        payload = error.read()
    if status not in expected:
        raise FixtureError(f"request failed: {method} {url} status={status}")
    if not payload:
        return None
    return json.loads(payload.decode("utf-8"))


def env_value(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise FixtureError(f"{name} is required")
    return value


def secret_file_value(name: str) -> str:
    path = Path(env_value(name))
    return path.read_text(encoding="utf-8").rstrip("\n")


def admin_token(base_url: str) -> str:
    username = env_value("KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME")
    password = env_value("KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD")
    payload = http_request(
        "POST",
        f"{base_url}/realms/master/protocol/openid-connect/token",
        form={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": username,
            "password": password,
        },
    )
    token = payload.get("access_token") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token:
        raise FixtureError("Keycloak admin token was not issued")
    return token


def create_realm(base_url: str, token: str, realm: str, *, lifespan: int | None = None) -> None:
    body: dict[str, Any] = {"realm": realm, "enabled": True}
    if lifespan is not None:
        body["accessTokenLifespan"] = lifespan
    http_request("POST", f"{base_url}/admin/realms", token=token, json_body=body, expected=(201,))
    components = http_request(
        "GET",
        f"{base_url}/admin/realms/{realm}/components?type=org.keycloak.keys.KeyProvider",
        token=token,
    )
    for component in components or []:
        if component.get("providerId") == "rsa-enc-generated":
            http_request(
                "DELETE",
                f"{base_url}/admin/realms/{realm}/components/{component['id']}",
                token=token,
                expected=(204,),
            )


def create_client(base_url: str, token: str, realm: str, body: dict[str, Any]) -> dict[str, Any]:
    http_request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients",
        token=token,
        json_body=body,
        expected=(201,),
    )
    client_id = body["clientId"]
    clients = http_request(
        "GET",
        f"{base_url}/admin/realms/{realm}/clients?clientId={urllib.parse.quote(client_id)}",
        token=token,
    )
    if not isinstance(clients, list) or len(clients) != 1:
        raise FixtureError("Keycloak client lookup did not return exactly one client")
    return clients[0]


def add_audience_mapper(base_url: str, token: str, realm: str, client_uuid: str) -> None:
    http_request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/protocol-mappers/models",
        token=token,
        json_body={
            "name": "portal-audience",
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


def add_nbf_mapper(
    base_url: str, token: str, realm: str, client_uuid: str, not_before: str
) -> None:
    # The frozen Node SDK OidcTokenVerifier requires a numeric nbf claim. Real
    # Keycloak access tokens omit it by default, so the isolated fixture
    # registers a real Keycloak hardcoded-claim mapper with a bounded past
    # NumericDate. The token iat/exp window still enforces freshness.
    http_request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/protocol-mappers/models",
        token=token,
        json_body={
            "name": "portal-nbf",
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


def add_claim_mappers(base_url: str, token: str, realm: str, client_uuid: str) -> None:
    mappers = [
        {
            "name": "portal-groups",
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
            "name": "portal-realm-roles",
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
            "name": "portal-client-roles",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-client-role-mapper",
            "consentRequired": False,
            "config": {
                "claim.name": "resource_access.portal-bff.roles",
                "usermodel.clientRoleMapping.clientId": "portal-bff",
                "jsonType.label": "String",
                "multivalued": "true",
                "id.token.claim": "true",
                "access.token.claim": "true",
                "userinfo.token.claim": "true",
            },
        },
    ]
    for mapper in mappers:
        http_request(
            "POST",
            f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/protocol-mappers/models",
            token=token,
            json_body=mapper,
            expected=(201,),
        )


def create_user(
    base_url: str,
    token: str,
    realm: str,
    username: str,
    password: str,
) -> str:
    http_request(
        "POST",
        f"{base_url}/admin/realms/{realm}/users",
        token=token,
        json_body={
            "username": username,
            "email": f"{username}@example.test",
            "enabled": True,
            "emailVerified": True,
            "firstName": "Portal",
            "lastName": "User",
        },
        expected=(201,),
    )
    users = http_request(
        "GET",
        f"{base_url}/admin/realms/{realm}/users?username={urllib.parse.quote(username)}&exact=true",
        token=token,
    )
    if not isinstance(users, list) or len(users) != 1:
        raise FixtureError("Keycloak user lookup did not return exactly one user")
    user_id = str(users[0]["id"])
    http_request(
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
    username_suffix: str,
) -> None:
    group_name = f"portal-group-{username_suffix}"
    role_name = f"portal-role-{username_suffix}"
    client_role_name = f"portal-client-role-{username_suffix}"
    http_request(
        "POST",
        f"{base_url}/admin/realms/{realm}/groups",
        token=token,
        json_body={"name": group_name},
        expected=(201,),
    )
    groups = http_request(
        "GET",
        f"{base_url}/admin/realms/{realm}/groups?search={urllib.parse.quote(group_name)}&exact=true",
        token=token,
    )
    matching_groups = [item for item in groups if item.get("name") == group_name]
    if len(matching_groups) != 1:
        raise FixtureError("Keycloak group lookup failed")
    http_request(
        "PUT",
        f"{base_url}/admin/realms/{realm}/users/{urllib.parse.quote(user_id)}/groups/{matching_groups[0]['id']}",
        token=token,
        expected=(200, 204),
    )
    http_request(
        "POST",
        f"{base_url}/admin/realms/{realm}/roles",
        token=token,
        json_body={"name": role_name},
        expected=(201,),
    )
    role = http_request(
        "GET",
        f"{base_url}/admin/realms/{realm}/roles/{urllib.parse.quote(role_name)}",
        token=token,
    )
    http_request(
        "POST",
        f"{base_url}/admin/realms/{realm}/users/{urllib.parse.quote(user_id)}/role-mappings/realm",
        token=token,
        json_body=[{"id": role["id"], "name": role_name}],
        expected=(200, 204),
    )
    http_request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/roles",
        token=token,
        json_body={"name": client_role_name},
        expected=(201,),
    )
    client_role = http_request(
        "GET",
        f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/roles/{urllib.parse.quote(client_role_name)}",
        token=token,
    )
    http_request(
        "POST",
        f"{base_url}/admin/realms/{realm}/users/{urllib.parse.quote(user_id)}/role-mappings/clients/{client_uuid}",
        token=token,
        json_body=[{"id": client_role["id"], "name": client_role_name}],
        expected=(200, 204),
    )


def observed_client_config_digest(client_representation: dict[str, Any]) -> str:
    subset = {
        "clientId": client_representation.get("clientId"),
        "enabled": client_representation.get("enabled"),
        "protocol": client_representation.get("protocol"),
        "publicClient": client_representation.get("publicClient"),
        "clientAuthenticatorType": client_representation.get("clientAuthenticatorType"),
        "standardFlowEnabled": client_representation.get("standardFlowEnabled"),
        "implicitFlowEnabled": client_representation.get("implicitFlowEnabled"),
        "directAccessGrantsEnabled": client_representation.get("directAccessGrantsEnabled"),
        "redirectUris": sorted(client_representation.get("redirectUris") or []),
        "attributes": client_representation.get("attributes") or {},
    }
    return "sha256:" + hashlib.sha256(canonicalize(subset)).hexdigest()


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
        "resource_type": RESOURCE_TYPE,
        "display_name": "Portal View",
        "attributes": [],
        "data_scope_features": [],
    }
    action = {
        "action": ACTION,
        "resource_type": RESOURCE_TYPE,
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
                        "action": ACTION,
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


def build_material(
    view_manifest: dict[str, Any],
    content_key: Ed25519PrivateKey,
    content_kid: str,
    created_at: datetime,
) -> dict[str, Any]:
    resource_descriptor = {
        "resource_type": RESOURCE_TYPE,
        "display_name": "Portal View",
        "attributes": [],
        "data_scope_features": [],
    }
    effective_body = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": ACTION,
        "resource_type": RESOURCE_TYPE,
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
    effective_action_digest = domain_digest(EFFECTIVE_ACTION_DIGEST_DOMAIN, effective_body)
    effective_action = dict(effective_body)
    effective_action["action_descriptor_digest"] = effective_action_digest
    return {
        "schema": "portal-bff.material.v1",
        "manifest": view_manifest,
        "effective_action": effective_action,
        "resource_descriptor": resource_descriptor,
        "declared_fields": [],
        "policy_revision": "1",
        "trust_revision": "1",
    }


def build_trust_bundle(
    *,
    trust_domain: str,
    root_id: str,
    root_jwk: dict[str, str],
    content_jwk: dict[str, str],
    actor_jwk: dict[str, str],
    workload_jwk: dict[str, str],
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
    keys = [
        {
            "kid": "content-primary",
            "root_id": root_id,
            "issuer": CONTENT_ISSUER,
            "usages": ["CONTENT"],
            "public_key_jwk": content_jwk,
            "not_before": not_before,
            "valid_until": valid_until,
            "state": "ACTIVE",
            "key_revision": "1",
        },
        {
            "kid": "actor-primary",
            "root_id": root_id,
            "issuer": ACTOR_ISSUER,
            "usages": ["ACTOR"],
            "public_key_jwk": actor_jwk,
            "not_before": not_before,
            "valid_until": valid_until,
            "state": "ACTIVE",
            "key_revision": "1",
        },
        {
            "kid": "workload-primary",
            "root_id": root_id,
            "issuer": WORKLOAD_ISSUER,
            "usages": ["WORKLOAD"],
            "public_key_jwk": workload_jwk,
            "not_before": not_before,
            "valid_until": valid_until,
            "state": "ACTIVE",
            "key_revision": "1",
        },
    ]
    issuer_trusts = [
        {
            "issuer": ACTOR_ISSUER,
            "allowed_usages": ["ACTOR_ASSERTION"],
            "allowed_actor_kinds": ["END_USER"],
            "audiences": [API_AUDIENCE],
            "state": "ACTIVE",
            "not_before": not_before,
            "valid_until": valid_until,
        },
        {
            "issuer": WORKLOAD_ISSUER,
            "allowed_usages": ["WORKLOAD_ENVELOPE"],
            "allowed_actor_kinds": ["END_USER"],
            "audiences": [API_AUDIENCE],
            "state": "ACTIVE",
            "not_before": not_before,
            "valid_until": valid_until,
        },
    ]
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
        "issuer_trusts": issuer_trusts,
    }


def core_config(env: dict[str, str]) -> CoreConfig:
    password_file = Path(env["FOUNDATION_TEST_CORE_APP_PASSWORD_FILE"])
    return CoreConfig(
        db_host=env["FOUNDATION_TEST_BOOTSTRAP_HOST"],
        db_port=int(env["FOUNDATION_TEST_BOOTSTRAP_PORT"]),
        db_name=env["FOUNDATION_TEST_CORE_DB_NAME"],
        db_user="foundation_core_app",
        db_password=password_file.read_text(encoding="utf-8").rstrip("\n"),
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
        operation_id=f"portal-fixture-{operation}",
        idempotency_key=f"portal-fixture-{operation}-{uuid.uuid4().hex}",
        effective_now=now,
    )


def setup(args: argparse.Namespace) -> dict[str, Any]:
    workdir = Path(args.workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    os.chmod(workdir, 0o700)
    now = datetime.now(timezone.utc)
    suffix = uuid.uuid4().hex[:8]
    keycloak_base = f"http://127.0.0.1:{env_value('FOUNDATION_TEST_KEYCLOAK_HTTP_PORT')}"
    token = admin_token(keycloak_base)

    primary_realm = f"foundation-t10-{suffix}"
    secondary_realm = f"foundation-t10-other-{suffix}"
    short_realm = f"foundation-t10-short-{suffix}"
    create_realm(keycloak_base, token, primary_realm)
    create_realm(keycloak_base, token, secondary_realm)
    create_realm(keycloak_base, token, short_realm, lifespan=1)

    client_id = f"portal-bff-{suffix}"
    portal_client = create_client(
        keycloak_base,
        token,
        primary_realm,
        {
            "clientId": client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": False,
            "clientAuthenticatorType": "client-secret",
            "standardFlowEnabled": True,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": False,
            "redirectUris": [args.redirect_uri],
            "attributes": {"pkce.code.challenge.method": "S256"},
        },
    )
    portal_uuid = str(portal_client["id"])
    secret = portal_client.get("secret")
    if not isinstance(secret, str) or not secret:
        secret_payload = http_request(
            "POST",
            f"{keycloak_base}/admin/realms/{primary_realm}/clients/{portal_uuid}/client-secret",
            token=token,
            json_body={},
        )
        secret = str(secret_payload.get("value", ""))
    if not secret:
        raise FixtureError("Keycloak client secret was not available to the isolated fixture")
    secret_file = workdir / "client-secret.txt"
    write_protected(secret_file, secret + "\n")
    add_audience_mapper(keycloak_base, token, primary_realm, portal_uuid)
    add_nbf_mapper(
        keycloak_base, token, primary_realm, portal_uuid, str(int(now.timestamp()) - 60)
    )
    add_claim_mappers(keycloak_base, token, primary_realm, portal_uuid)
    portal_client_observed = http_request(
        "GET",
        f"{keycloak_base}/admin/realms/{primary_realm}/clients/{portal_uuid}",
        token=token,
    )
    config_digest = observed_client_config_digest(portal_client_observed)

    username = f"alice-{suffix}"
    password = secrets.token_urlsafe(24)
    user_id_keycloak = create_user(keycloak_base, token, primary_realm, username, password)
    password_file = workdir / "user-password.txt"
    write_protected(password_file, password + "\n")
    assign_group_and_roles(
        keycloak_base,
        token,
        primary_realm,
        portal_uuid,
        user_id_keycloak,
        username_suffix=suffix,
    )
    unmapped_username = f"unmapped-{suffix}"
    unmapped_password = secrets.token_urlsafe(24)
    create_user(keycloak_base, token, primary_realm, unmapped_username, unmapped_password)
    unmapped_password_file = workdir / "unmapped-password.txt"
    write_protected(unmapped_password_file, unmapped_password + "\n")

    other_client_id = f"portal-other-{suffix}"
    other_client = create_client(
        keycloak_base,
        token,
        primary_realm,
        {
            "clientId": other_client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": True,
            "standardFlowEnabled": False,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": True,
            "serviceAccountsEnabled": False,
            "redirectUris": ["http://127.0.0.1/*"],
        },
    )
    add_audience_mapper(keycloak_base, token, primary_realm, str(other_client["id"]))
    add_nbf_mapper(
        keycloak_base, token, primary_realm, str(other_client["id"]), str(int(now.timestamp()) - 60)
    )

    other_realm_client_id = f"portal-other-realm-{suffix}"
    other_realm_client = create_client(
        keycloak_base,
        token,
        secondary_realm,
        {
            "clientId": other_realm_client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": True,
            "standardFlowEnabled": False,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": True,
            "serviceAccountsEnabled": False,
            "redirectUris": ["http://127.0.0.1/*"],
        },
    )
    add_audience_mapper(keycloak_base, token, secondary_realm, str(other_realm_client["id"]))
    add_nbf_mapper(
        keycloak_base, token, secondary_realm, str(other_realm_client["id"]), str(int(now.timestamp()) - 60)
    )
    other_realm_username = f"other-{suffix}"
    other_realm_password = secrets.token_urlsafe(24)
    create_user(keycloak_base, token, secondary_realm, other_realm_username, other_realm_password)
    other_realm_password_file = workdir / "other-realm-password.txt"
    write_protected(other_realm_password_file, other_realm_password + "\n")

    short_client_id = f"portal-short-{suffix}"
    short_client = create_client(
        keycloak_base,
        token,
        short_realm,
        {
            "clientId": short_client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": True,
            "standardFlowEnabled": False,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": True,
            "serviceAccountsEnabled": False,
            "redirectUris": ["http://127.0.0.1/*"],
        },
    )
    add_audience_mapper(keycloak_base, token, short_realm, str(short_client["id"]))
    add_nbf_mapper(
        keycloak_base, token, short_realm, str(short_client["id"]), str(int(now.timestamp()) - 60)
    )
    short_username = f"short-{suffix}"
    short_password = secrets.token_urlsafe(24)
    create_user(keycloak_base, token, short_realm, short_username, short_password)
    short_password_file = workdir / "short-realm-password.txt"
    write_protected(short_password_file, short_password + "\n")

    issuer = f"{keycloak_base}/realms/{primary_realm}"
    tenant_id = f"tenant-t10-{suffix}"
    caller_id = "caller_portal"
    foundation_client_id = client_id
    org_unit_id = f"org-{suffix}"
    foundation_user_id = f"user-{suffix}"
    external_mapping_id = f"ext-{suffix}"
    membership_id = f"member-{suffix}"
    client_mapping_id = f"clientmap-{suffix}"
    not_before = now - timedelta(hours=1)
    valid_until = now + timedelta(hours=2)

    service = IdentityService(
        core_config(dict(os.environ)),
        expected_issuer=issuer,
        expected_config_digest=config_digest,
        trusted_evidence_observers=("portal-fixture",),
        clock=lambda: datetime.now(timezone.utc),
    )
    service.put_tenant(command_context(tenant_id, "put-tenant", now), state=IdentityState.ACTIVE)
    service.put_org_unit(
        command_context(tenant_id, "put-org-unit", now),
        org_unit_id,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    service.put_user_principal(
        command_context(tenant_id, "put-user", now),
        foundation_user_id,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    service.put_external_identity_mapping(
        command_context(tenant_id, "put-external-mapping", now),
        external_mapping_id,
        user_id=foundation_user_id,
        issuer=issuer,
        subject=user_id_keycloak,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    service.put_membership(
        command_context(tenant_id, "put-membership", now),
        membership_id,
        user_id=foundation_user_id,
        org_unit_ids=[org_unit_id],
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    service.put_caller(
        command_context(tenant_id, "put-caller", now),
        caller_id,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    prepared = service.prepare_client_mapping(
        command_context(tenant_id, "prepare-client-mapping", now),
        client_mapping_id,
        client_id=client_id,
        caller_id=caller_id,
        not_before=not_before,
        valid_until=valid_until,
    )
    service.activate_client_mapping(
        command_context(tenant_id, "activate-client-mapping", now),
        client_mapping_id,
        evidence=ClientVerificationEvidence(
            issuer=issuer,
            client_id=client_id,
            caller_id=caller_id,
            mapping_id=client_mapping_id,
            config_digest=config_digest,
            observed_at=now - timedelta(seconds=5),
            observer="portal-fixture",
        ),
        expected_revision=prepared.revision,
    )

    trust_domain = f"portal-trust-{suffix}"
    root_id = f"root-{suffix}"
    content_pem = workdir / "content-signer.pem"
    root_pem = workdir / "root-key.pem"
    content_jwk = make_pem_key(content_pem)
    root_jwk = make_pem_key(root_pem)
    actor_key_file = workdir / "actor-key.json"
    workload_key_file = workdir / "workload-key.json"
    view_workload_key_file = workdir / "view-workload-key.json"
    actor_jwk, actor_key = make_jwk_key(actor_key_file)
    workload_jwk, workload_key = make_jwk_key(workload_key_file)
    view_workload_jwk, view_workload_key = make_jwk_key(view_workload_key_file)
    del actor_key, workload_key, view_workload_key

    window_not_before = utc_ms(now - timedelta(hours=1))
    window_valid_until = utc_ms(now + timedelta(hours=2))
    issued_at = utc_ms(now - timedelta(seconds=30))
    bundle_body = build_trust_bundle(
        trust_domain=trust_domain,
        root_id=root_id,
        root_jwk=root_jwk,
        content_jwk=content_jwk,
        actor_jwk=actor_jwk,
        workload_jwk=workload_jwk,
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
    env = dict(os.environ)
    env.update(
        {
            "FOUNDATION_TRUST_PROFILE": "isolated-local",
            "FOUNDATION_DB_HOST": env["FOUNDATION_TEST_BOOTSTRAP_HOST"],
            "FOUNDATION_DB_PORT": env["FOUNDATION_TEST_BOOTSTRAP_PORT"],
            "FOUNDATION_DB_NAME": env["FOUNDATION_TEST_CORE_DB_NAME"],
            "FOUNDATION_DB_USER": "foundation_trust_publisher",
            "FOUNDATION_DB_PASSWORD_FILE": env["FOUNDATION_TEST_TRUST_PUBLISHER_PASSWORD_FILE"],
            "FOUNDATION_TRUST_READER_PASSWORD_FILE": env["FOUNDATION_TEST_CORE_APP_PASSWORD_FILE"],
            "FOUNDATION_DB_SSLMODE": "disable",
            "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "10",
            "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": "60000",
            "FOUNDATION_MIGRATIONS_DIR": env.get(
                "FOUNDATION_TEST_MIGRATIONS_DIR", str(REPO_ROOT / "core/migrations")
            ),
        }
    )
    env.pop("FOUNDATION_DB_PASSWORD", None)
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
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if publish.returncode != 0:
        raise FixtureError("real foundation-trust publish failed")

    content_key = serialization.load_pem_private_key(content_pem.read_bytes(), password=None)
    assert isinstance(content_key, Ed25519PrivateKey)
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
    material = build_material(view_manifest, content_key, "content-primary", created_at)
    view_manifest_file = workdir / "view-manifest.json"
    bff_manifest_file = workdir / "bff-manifest.json"
    material_file = workdir / "material.json"
    write_public_json(view_manifest_file, view_manifest)
    write_public_json(bff_manifest_file, bff_manifest)
    write_public_json(material_file, material)

    state = {
        "tenant_id": tenant_id,
        "caller_id": caller_id,
        "client_id": client_id,
        "foundation_client_id": foundation_client_id,
        "issuer": issuer,
        "config_digest": config_digest,
        "org_unit_id": org_unit_id,
        "user_id": foundation_user_id,
        "external_mapping_id": external_mapping_id,
        "membership_id": membership_id,
        "client_mapping_id": client_mapping_id,
        "subject": user_id_keycloak,
        "not_before": not_before.isoformat(),
        "valid_until": valid_until.isoformat(),
        "primary_realm": primary_realm,
        "secondary_realm": secondary_realm,
        "short_realm": short_realm,
        "keycloak_base_url": keycloak_base,
        "secondary_membership_id": f"member2-{suffix}",
        "secondary_org_unit_id": f"org2-{suffix}",
    }
    state_file = workdir / "state.json"
    write_public_json(state_file, state)

    return {
        "workdir": str(workdir),
        "state_file": str(state_file),
        "keycloak_base_url": keycloak_base,
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/protocol/openid-connect/auth",
        "token_endpoint": f"{issuer}/protocol/openid-connect/token",
        "revocation_endpoint": f"{issuer}/protocol/openid-connect/revoke",
        "end_session_endpoint": f"{issuer}/protocol/openid-connect/logout",
        "jwks_url": f"{issuer}/protocol/openid-connect/certs",
        "client_id": client_id,
        "client_secret_file": str(secret_file),
        "username": username,
        "user_password_file": str(password_file),
        "unmapped_username": unmapped_username,
        "unmapped_password_file": str(unmapped_password_file),
        "tenant_id": tenant_id,
        "caller_id": caller_id,
        "foundation_client_id": foundation_client_id,
        "org_unit_id": org_unit_id,
        "user_id": foundation_user_id,
        "external_mapping_id": external_mapping_id,
        "membership_id": membership_id,
        "client_mapping_id": client_mapping_id,
        "trust_domain": trust_domain,
        "root_pin_file": str(pin_file),
        "min_trust_revision": "1",
        "trust_epoch": "1",
        "trust_revision": "1",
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
        "api_audience": API_AUDIENCE,
        "view_workload_id": "portal-view-api",
        "view_workload_issuer": VIEW_WORKLOAD_ISSUER,
        "view_workload_kid": "view-primary",
        "view_workload_key_file": str(view_workload_key_file),
        "database": {
            "host": os.environ["FOUNDATION_TEST_BOOTSTRAP_HOST"],
            "port": os.environ["FOUNDATION_TEST_BOOTSTRAP_PORT"],
            "name": os.environ["FOUNDATION_TEST_CORE_DB_NAME"],
            "password_file": os.environ["FOUNDATION_TEST_CORE_APP_PASSWORD_FILE"],
        },
        "primary_realm": primary_realm,
        "secondary_realm": secondary_realm,
        "short_realm": short_realm,
        "other_client_id": other_client_id,
        "other_realm_client_id": other_realm_client_id,
        "other_realm_username": other_realm_username,
        "other_realm_password_file": str(other_realm_password_file),
        "short_realm_client_id": short_client_id,
        "short_realm_username": short_username,
        "short_realm_password_file": str(short_password_file),
    }


def current_row(config: CoreConfig, state: dict[str, Any], table: str, column: str, value: str) -> dict[str, Any]:
    with psycopg.connect(
        host=config.db_host,
        port=config.db_port,
        dbname=config.db_name,
        user=config.db_user,
        password=config.db_password,
        sslmode="disable",
        connect_timeout=10,
    ) as connection:
        with connection.transaction():
            connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (state["tenant_id"],))
            cursor = connection.execute(
                f"SELECT * FROM foundation_identity.{table} WHERE tenant_id = %s AND {column} = %s",
                (state["tenant_id"], value),
            )
            rows = cursor.fetchall()
            columns = [description.name for description in cursor.description]
            if len(rows) != 1:
                raise FixtureError("identity row lookup failed")
            return dict(zip(columns, rows[0], strict=True))


def identity_op(args: argparse.Namespace) -> dict[str, Any]:
    state = json.loads(Path(args.state).read_text(encoding="utf-8"))
    config = core_config(dict(os.environ))
    now = datetime.now(timezone.utc)
    service = IdentityService(
        config,
        expected_issuer=state["issuer"],
        expected_config_digest=state["config_digest"],
        trusted_evidence_observers=("portal-fixture",),
        clock=lambda: datetime.now(timezone.utc),
    )
    tenant_id = state["tenant_id"]
    op = args.op
    context = command_context(tenant_id, op, now)
    if op == "disable-org-unit":
        row = current_row(config, state, "org_units", "org_unit_id", state["org_unit_id"])
        result = service.put_org_unit(
            context,
            state["org_unit_id"],
            state=IdentityState.DISABLED,
            not_before=row["not_before"],
            valid_until=row["valid_until"],
            expected_revision=int(row["revision"]),
        )
    elif op == "disable-user":
        row = current_row(config, state, "user_principals", "user_id", state["user_id"])
        result = service.put_user_principal(
            context,
            state["user_id"],
            state=IdentityState.DISABLED,
            not_before=row["not_before"],
            valid_until=row["valid_until"],
            expected_revision=int(row["revision"]),
        )
    elif op == "disable-membership":
        row = current_row(config, state, "memberships", "membership_id", state["membership_id"])
        with psycopg.connect(
            host=config.db_host,
            port=config.db_port,
            dbname=config.db_name,
            user=config.db_user,
            password=config.db_password,
            sslmode="disable",
            connect_timeout=10,
        ) as connection:
            with connection.transaction():
                connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (tenant_id,))
                org_units = [
                    str(item[0])
                    for item in connection.execute(
                        "SELECT org_unit_id FROM foundation_identity.membership_org_units WHERE tenant_id = %s AND membership_id = %s ORDER BY org_unit_id",
                        (tenant_id, state["membership_id"]),
                    ).fetchall()
                ]
        result = service.put_membership(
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
        row = current_row(
            config, state, "external_identity_mappings", "mapping_id", state["external_mapping_id"]
        )
        result = service.put_external_identity_mapping(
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
        row = current_row(config, state, "callers", "caller_id", state["caller_id"])
        result = service.put_caller(
            context,
            state["caller_id"],
            state=IdentityState.DISABLED,
            not_before=row["not_before"],
            valid_until=row["valid_until"],
            expected_revision=int(row["revision"]),
        )
    elif op == "disable-client-mapping":
        row = current_row(
            config, state, "client_mappings", "mapping_id", state["client_mapping_id"]
        )
        result = service.disable_client_mapping(
            context,
            state["client_mapping_id"],
            expected_revision=int(row["revision"]),
        )
    elif op == "add-membership":
        row = current_row(config, state, "org_units", "org_unit_id", state["org_unit_id"])
        result = service.put_membership(
            context,
            state["secondary_membership_id"],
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
        result = service.put_external_identity_mapping(
            context,
            state["external_mapping_id"],
            user_id=state["user_id"],
            issuer=state["issuer"],
            subject=state["subject"],
            state=IdentityState.ACTIVE,
            not_before=datetime.now(timezone.utc) - timedelta(hours=2),
            valid_until=datetime.now(timezone.utc) - timedelta(hours=1),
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
        http_request(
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
    setup_parser.add_argument("--redirect-uri", required=True)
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
    except Exception as error:  # noqa: BLE001 - test fixture reports a safe envelope only
        print(json.dumps({"status": "error", "error": type(error).__name__}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
