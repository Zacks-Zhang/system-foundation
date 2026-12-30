from __future__ import annotations

import base64
import json
import os
import secrets
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

import pytest

from foundation_core.identity import oidc as oidc_module
from foundation_core.identity.config import OidcConfig
from foundation_core.identity.models import TrustedTenantScope
from foundation_core.identity.oidc import OidcTokenVerifier, OidcVerificationError


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise RuntimeError("test bootstrap request redirected")


def _request(
    method: str,
    url: str,
    *,
    token: str | None = None,
    json_body: Any = None,
    form: dict[str, str] | None = None,
    expected: tuple[int, ...] = (200,),
) -> Any:
    headers = {"Accept": "application/json"}
    data: bytes | None = None
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if json_body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
    elif form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urlencode(form).encode("utf-8")
    request = Request(url, data=data, headers=headers, method=method)
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=20) as response:
            status = response.status
            raw = response.read()
    except HTTPError as error:
        code = None
        try:
            payload = json.loads(error.read(4096).decode("utf-8"))
            if isinstance(payload, dict) and isinstance(payload.get("error"), str):
                code = payload["error"][:128]
        except Exception:
            pass
        suffix = f" ({code})" if code else ""
        raise RuntimeError(f"Keycloak test request {method} failed with HTTP {error.code}{suffix}") from None
    if status not in expected:
        raise RuntimeError(f"Keycloak test request {method} returned unexpected HTTP {status}")
    if not raw:
        return None
    return json.loads(raw.decode("utf-8"))


def _test_port() -> int:
    value = os.environ.get("FOUNDATION_TEST_KEYCLOAK_HTTP_PORT")
    if not value:
        raise RuntimeError("FOUNDATION_TEST_KEYCLOAK_HTTP_PORT is required; run through core/scripts/ci.sh")
    return int(value)


@dataclass(frozen=True)
class RealmInfo:
    realm: str
    issuer: str
    user_client_id: str
    user_client_uuid: str
    user_id: str
    username: str
    password: str = field(repr=False)


@dataclass(frozen=True)
class KeycloakStack:
    base_url: str
    admin_token: str = field(repr=False)
    primary: RealmInfo
    secondary: RealmInfo
    service_client_id: str
    service_client_uuid: str
    service_secret: str = field(repr=False)
    nbf_client_id: str
    group_id: str
    group_name: str
    realm_role_name: str
    client_role_name: str


def _admin_token(base_url: str) -> str:
    username = os.environ.get("KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME")
    password = os.environ.get("KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD")
    if not username or not password:
        raise RuntimeError("real Keycloak bootstrap admin environment is required")
    payload = _request(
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
        raise RuntimeError("real Keycloak bootstrap token was not issued")
    return token


def _add_audience_mapper(base_url: str, admin_token: str, realm: str, client_uuid: str, client_id: str) -> None:
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/protocol-mappers/models",
        token=admin_token,
        json_body={
            "name": f"foundation-audience-{client_id}",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "consentRequired": False,
            "config": {
                "included.client.audience": client_id,
                "id.token.claim": "false",
                "access.token.claim": "true",
                "introspection.token.claim": "true",
            },
        },
        expected=(201,),
    )


def _create_public_client(
    base_url: str,
    admin_token: str,
    realm: str,
    client_id: str,
) -> str:
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients",
        token=admin_token,
        json_body={
            "clientId": client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": True,
            "standardFlowEnabled": False,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": True,
            "serviceAccountsEnabled": False,
        },
        expected=(201,),
    )
    clients = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/clients?clientId={quote(client_id)}",
        token=admin_token,
    )
    if not isinstance(clients, list) or len(clients) != 1:
        raise RuntimeError("real Keycloak public client lookup did not return one client")
    return str(clients[0]["id"])


def _create_realm(base_url: str, admin_token: str, prefix: str) -> RealmInfo:
    suffix = uuid.uuid4().hex[:10]
    realm = f"{prefix}-{suffix}"
    _request(
        "POST",
        f"{base_url}/admin/realms",
        token=admin_token,
        json_body={"realm": realm, "enabled": True},
        expected=(201,),
    )
    client_id = f"foundation-user-{suffix}"
    client_uuid = _create_public_client(base_url, admin_token, realm, client_id)
    _add_audience_mapper(base_url, admin_token, realm, client_uuid, client_id)

    username = f"alice-{suffix}"
    password = secrets.token_urlsafe(24)
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/users",
        token=admin_token,
        json_body={
            "username": username,
            "email": f"{username}@example.test",
            "enabled": True,
            "emailVerified": True,
            "firstName": "Alice",
            "lastName": "Identity",
        },
        expected=(201,),
    )
    users = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/users?username={quote(username)}&exact=true",
        token=admin_token,
    )
    if not isinstance(users, list) or len(users) != 1:
        raise RuntimeError("real Keycloak user lookup did not return one user")
    user_id = str(users[0]["id"])
    _request(
        "PUT",
        f"{base_url}/admin/realms/{realm}/users/{quote(user_id)}/reset-password",
        token=admin_token,
        json_body={"type": "password", "value": password, "temporary": False},
        expected=(200, 204),
    )
    return RealmInfo(
        realm=realm,
        issuer=f"{base_url}/realms/{realm}",
        user_client_id=client_id,
        user_client_uuid=client_uuid,
        user_id=user_id,
        username=username,
        password=password,
    )


def _add_group_mapper(base_url: str, admin_token: str, realm: str, client_uuid: str) -> None:
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/protocol-mappers/models",
        token=admin_token,
        json_body={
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
        expected=(201,),
    )


def _create_stack() -> tuple[KeycloakStack, list[tuple[str, str]]]:
    base_url = f"http://127.0.0.1:{_test_port()}"
    admin_token = _admin_token(base_url)
    created: list[tuple[str, str]] = []
    primary = _create_realm(base_url, admin_token, "foundation-t07-primary")
    created.append((primary.realm, primary.issuer))
    secondary = _create_realm(base_url, admin_token, "foundation-t07-secondary")
    created.append((secondary.realm, secondary.issuer))

    _add_group_mapper(base_url, admin_token, primary.realm, primary.user_client_uuid)
    service_client_id = f"foundation-service-{uuid.uuid4().hex[:10]}"
    _request(
        "POST",
        f"{base_url}/admin/realms/{primary.realm}/clients",
        token=admin_token,
        json_body={
            "clientId": service_client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": False,
            "clientAuthenticatorType": "client-secret",
            "standardFlowEnabled": False,
            "implicitFlowEnabled": False,
            "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": True,
        },
        expected=(201,),
    )
    services = _request(
        "GET",
        f"{base_url}/admin/realms/{primary.realm}/clients?clientId={quote(service_client_id)}",
        token=admin_token,
    )
    if not isinstance(services, list) or len(services) != 1:
        raise RuntimeError("real Keycloak service client lookup did not return one client")
    service_uuid = str(services[0]["id"])
    service = _request(
        "GET",
        f"{base_url}/admin/realms/{primary.realm}/clients/{service_uuid}",
        token=admin_token,
    )
    service_secret = service.get("secret")
    if not isinstance(service_secret, str) or not service_secret:
        raise RuntimeError("real Keycloak service client secret was not returned to isolated fixture")
    _add_audience_mapper(base_url, admin_token, primary.realm, service_uuid, service_client_id)

    nbf_client_id = f"foundation-nbf-{uuid.uuid4().hex[:10]}"
    nbf_uuid = _create_public_client(base_url, admin_token, primary.realm, nbf_client_id)
    _add_audience_mapper(base_url, admin_token, primary.realm, nbf_uuid, nbf_client_id)
    _request(
        "POST",
        f"{base_url}/admin/realms/{primary.realm}/clients/{nbf_uuid}/protocol-mappers/models",
        token=admin_token,
        json_body={
            "name": "foundation-future-nbf",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-hardcoded-claim-mapper",
            "consentRequired": False,
            "config": {
                "claim.name": "nbf",
                "claim.value": "4102444800",
                "jsonType.label": "long",
                "access.token.claim": "true",
                "id.token.claim": "false",
                "userinfo.token.claim": "false",
                "introspection.token.claim": "true",
            },
        },
        expected=(201,),
    )

    suffix = uuid.uuid4().hex[:8]
    group_name = f"foundation-review-group-{suffix}"
    role_name = f"foundation-review-role-{suffix}"
    client_role_name = f"foundation-client-role-{suffix}"
    _request(
        "POST",
        f"{base_url}/admin/realms/{primary.realm}/groups",
        token=admin_token,
        json_body={"name": group_name},
        expected=(201,),
    )
    groups = _request(
        "GET",
        f"{base_url}/admin/realms/{primary.realm}/groups?search={quote(group_name)}&exact=true",
        token=admin_token,
    )
    matching_groups = [item for item in groups if item.get("name") == group_name]
    if len(matching_groups) != 1:
        raise RuntimeError("real Keycloak group lookup did not return one group")
    _request(
        "POST",
        f"{base_url}/admin/realms/{primary.realm}/roles",
        token=admin_token,
        json_body={"name": role_name},
        expected=(201,),
    )
    _request(
        "POST",
        f"{base_url}/admin/realms/{primary.realm}/clients/{primary.user_client_uuid}/roles",
        token=admin_token,
        json_body={"name": client_role_name},
        expected=(201,),
    )
    return (
        KeycloakStack(
            base_url=base_url,
            admin_token=admin_token,
            primary=primary,
            secondary=secondary,
            service_client_id=service_client_id,
            service_client_uuid=service_uuid,
            service_secret=service_secret,
            nbf_client_id=nbf_client_id,
            group_id=str(matching_groups[0]["id"]),
            group_name=group_name,
            realm_role_name=role_name,
            client_role_name=client_role_name,
        ),
        created,
    )


@pytest.fixture(scope="module")
def keycloak_stack() -> Any:
    stack, created = _create_stack()
    try:
        yield stack
    finally:
        failures: list[str] = []
        for realm, _issuer in reversed(created):
            try:
                _request(
                    "DELETE",
                    f"{stack.base_url}/admin/realms/{realm}",
                    token=stack.admin_token,
                    expected=(204,),
                )
            except Exception:
                failures.append(realm)
        if failures:
            raise RuntimeError(f"real Keycloak realm cleanup failed for {len(failures)} realm(s)")


def _token(
    stack: KeycloakStack,
    realm: RealmInfo,
    *,
    client_id: str | None = None,
    username: str | None = None,
    password: str | None = None,
    client_secret: str | None = None,
    scope: str | None = None,
) -> tuple[str, str | None]:
    form = {"grant_type": "password" if username is not None else "client_credentials"}
    form["client_id"] = client_id or realm.user_client_id
    if username is not None:
        form["username"] = username
        form["password"] = password or ""
    if client_secret is not None:
        form["client_secret"] = client_secret
    if scope is not None:
        form["scope"] = scope
    payload = _request(
        "POST",
        f"{realm.issuer}/protocol/openid-connect/token",
        form=form,
    )
    access = payload.get("access_token") if isinstance(payload, dict) else None
    if not isinstance(access, str) or not access:
        raise RuntimeError("real Keycloak endpoint did not issue an access token")
    id_token = payload.get("id_token") if isinstance(payload, dict) else None
    return access, id_token if isinstance(id_token, str) else None


def _user_token(stack: KeycloakStack, realm: RealmInfo, *, scope: str | None = None) -> tuple[str, str | None]:
    return _token(
        stack,
        realm,
        username=realm.username,
        password=realm.password,
        scope=scope,
    )


def _service_token(stack: KeycloakStack) -> str:
    token, _ = _token(
        stack,
        stack.primary,
        client_id=stack.service_client_id,
        client_secret=stack.service_secret,
    )
    return token


def _nbf_token(stack: KeycloakStack) -> str:
    token, _ = _token(
        stack,
        stack.primary,
        client_id=stack.nbf_client_id,
        username=stack.primary.username,
        password=stack.primary.password,
    )
    return token


def _config(
    issuer: str,
    *,
    audiences: tuple[str, ...],
    clients: tuple[str, ...] | None,
    **overrides: Any,
) -> OidcConfig:
    overrides.setdefault("refresh_cooldown_seconds", 1)
    return OidcConfig(
        issuer=issuer,
        allowed_audiences=audiences,
        allowed_client_ids=clients,
        **overrides,
    )


def _scope(realm: RealmInfo) -> TrustedTenantScope:
    return TrustedTenantScope(tenant_id="tenant-a", issuer=realm.issuer)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * ((4 - len(data) % 4) % 4))


def _claims(token: str) -> dict[str, Any]:
    parts = token.split(".")
    return json.loads(_b64url_decode(parts[1]).decode("utf-8"))


def _mutate_header(token: str, **changes: Any) -> str:
    parts = token.split(".")
    header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    header.update(changes)
    parts[0] = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    return ".".join(parts)


def _mutate_payload(token: str, **changes: Any) -> str:
    parts = token.split(".")
    payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    payload.update(changes)
    parts[1] = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    return ".".join(parts)


def _replace_segment(token: str, index: int, raw: bytes) -> str:
    parts = token.split(".")
    parts[index] = _b64url(raw)
    return ".".join(parts)


def _tamper_signature(token: str) -> str:
    parts = token.split(".")
    signature = bytearray(_b64url_decode(parts[2]))
    signature[0] ^= 0x01
    parts[2] = _b64url(bytes(signature))
    return ".".join(parts)


def _unsigned_token(claims: dict[str, Any]) -> str:
    header = _b64url(b'{"alg":"RS256","typ":"JWT","kid":"never-fetched"}')
    payload = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    return f"{header}.{payload}.{_b64url(b'not-a-real-signature')}"


def _assert_rejected(
    verifier: OidcTokenVerifier,
    *,
    tenant_scope: TrustedTenantScope,
    token: str,
    audience: str,
    now: datetime,
    codes: str | tuple[str, ...],
    protected: tuple[str, ...] = (),
) -> OidcVerificationError:
    with pytest.raises(OidcVerificationError) as captured:
        verifier.verify(tenant_scope=tenant_scope, access_token=token, expected_audience=audience, now=now)
    allowed = (codes,) if isinstance(codes, str) else codes
    assert captured.value.code in allowed
    text = str(captured.value)
    if token in text or any(item and item in text for item in protected):
        pytest.fail("OIDC verification error exposed protected token material")
    return captured.value


def _now() -> datetime:
    return datetime.now(timezone.utc)


def test_real_keycloak_user_and_client_credentials_tokens_verify(keycloak_stack: KeycloakStack) -> None:
    user_token, _ = _user_token(keycloak_stack, keycloak_stack.primary)
    service_token = _service_token(keycloak_stack)
    now = _now()

    user_verifier = OidcTokenVerifier(
        _config(
            keycloak_stack.primary.issuer,
            audiences=(keycloak_stack.primary.user_client_id,),
            clients=(keycloak_stack.primary.user_client_id,),
        )
    )
    verified_user = user_verifier.verify(
        tenant_scope=_scope(keycloak_stack.primary),
        access_token=user_token,
        expected_audience=keycloak_stack.primary.user_client_id,
        now=now,
    )
    assert verified_user.issuer == keycloak_stack.primary.issuer
    if verified_user.subject != keycloak_stack.primary.user_id:
        pytest.fail("verified subject did not match the real Keycloak user")
    assert verified_user.client_id == keycloak_stack.primary.user_client_id
    assert keycloak_stack.primary.user_client_id in verified_user.audiences
    assert verified_user.token_type == "Bearer"
    assert verified_user.expires_at > verified_user.issued_at
    if verified_user.subject in repr(verified_user) or user_token in repr(verified_user):
        pytest.fail("VerifiedOidcIdentity repr exposed protected identity material")

    service_verifier = OidcTokenVerifier(
        _config(
            keycloak_stack.primary.issuer,
            audiences=(keycloak_stack.service_client_id,),
            clients=(keycloak_stack.service_client_id,),
        )
    )
    verified_service = service_verifier.verify(
        tenant_scope=_scope(keycloak_stack.primary),
        access_token=service_token,
        expected_audience=keycloak_stack.service_client_id,
        now=now,
    )
    assert verified_service.client_id == keycloak_stack.service_client_id
    assert verified_service.token_type == "Bearer"
    if verified_service.subject == keycloak_stack.primary.user_id:
        pytest.fail("client_credentials token unexpectedly carried the end-user subject")
    if service_token in repr(verified_service):
        pytest.fail("VerifiedOidcIdentity repr exposed a raw token")


def test_real_group_role_and_resource_claims_never_enter_verified_identity(keycloak_stack: KeycloakStack) -> None:
    primary = keycloak_stack.primary
    before, _ = _user_token(keycloak_stack, primary)

    _request(
        "PUT",
        f"{keycloak_stack.base_url}/admin/realms/{primary.realm}/users/{primary.user_id}/groups/{keycloak_stack.group_id}",
        token=keycloak_stack.admin_token,
        expected=(204,),
    )
    realm_role = _request(
        "GET",
        f"{keycloak_stack.base_url}/admin/realms/{primary.realm}/roles/{quote(keycloak_stack.realm_role_name)}",
        token=keycloak_stack.admin_token,
    )
    _request(
        "POST",
        f"{keycloak_stack.base_url}/admin/realms/{primary.realm}/users/{primary.user_id}/role-mappings/realm",
        token=keycloak_stack.admin_token,
        json_body=[realm_role],
        expected=(204,),
    )
    client_role = _request(
        "GET",
        f"{keycloak_stack.base_url}/admin/realms/{primary.realm}/clients/{primary.user_client_uuid}/roles/{quote(keycloak_stack.client_role_name)}",
        token=keycloak_stack.admin_token,
    )
    _request(
        "POST",
        f"{keycloak_stack.base_url}/admin/realms/{primary.realm}/users/{primary.user_id}/role-mappings/clients/{primary.user_client_uuid}",
        token=keycloak_stack.admin_token,
        json_body=[client_role],
        expected=(204,),
    )
    after, _ = _user_token(keycloak_stack, primary)
    raw_after = _claims(after)
    assert keycloak_stack.group_name in raw_after.get("groups", [])
    assert keycloak_stack.realm_role_name in raw_after.get("realm_access", {}).get("roles", [])
    assert keycloak_stack.client_role_name in raw_after.get("resource_access", {}).get(primary.user_client_id, {}).get("roles", [])

    verifier = OidcTokenVerifier(
        _config(
            primary.issuer,
            audiences=(primary.user_client_id,),
            clients=(primary.user_client_id,),
        )
    )
    now = _now()
    verified_before = verifier.verify(
        tenant_scope=_scope(primary),
        access_token=before,
        expected_audience=primary.user_client_id,
        now=now,
    )
    verified_after = verifier.verify(
        tenant_scope=_scope(primary),
        access_token=after,
        expected_audience=primary.user_client_id,
        now=now,
    )
    before_allowlist = (
        verified_before.issuer,
        verified_before.client_id,
        tuple(sorted(verified_before.audiences)),
        verified_before.token_type,
        verified_before.subject_digest,
    )
    after_allowlist = (
        verified_after.issuer,
        verified_after.client_id,
        tuple(sorted(verified_after.audiences)),
        verified_after.token_type,
        verified_after.subject_digest,
    )
    if after_allowlist != before_allowlist:
        pytest.fail("group/role/resource claims changed the verified identity allowlist")
    rendered = repr(verified_after)
    assert keycloak_stack.group_name not in rendered
    assert keycloak_stack.realm_role_name not in rendered
    assert keycloak_stack.client_role_name not in rendered
    assert not hasattr(verified_after, "groups")
    assert not hasattr(verified_after, "realm_access")
    assert not hasattr(verified_after, "resource_access")


def test_wrong_issuer_audience_client_and_id_token_are_rejected(keycloak_stack: KeycloakStack) -> None:
    primary = keycloak_stack.primary
    primary_token, id_token = _user_token(keycloak_stack, primary, scope="openid")
    secondary_token, _ = _user_token(keycloak_stack, keycloak_stack.secondary)
    service_token = _service_token(keycloak_stack)
    now = _now()

    primary_verifier = OidcTokenVerifier(
        _config(
            primary.issuer,
            audiences=(primary.user_client_id, keycloak_stack.service_client_id),
            clients=(primary.user_client_id,),
        )
    )
    _assert_rejected(
        primary_verifier,
        tenant_scope=_scope(primary),
        token=secondary_token,
        audience=primary.user_client_id,
        now=now,
        codes="invalid_issuer",
        protected=(keycloak_stack.secondary.user_id,),
    )
    _assert_rejected(
        primary_verifier,
        tenant_scope=_scope(primary),
        token=service_token,
        audience=primary.user_client_id,
        now=now,
        codes="invalid_client",
        protected=(service_token,),
    )

    both_clients_verifier = OidcTokenVerifier(
        _config(
            primary.issuer,
            audiences=(primary.user_client_id, keycloak_stack.service_client_id),
            clients=(primary.user_client_id, keycloak_stack.service_client_id),
        )
    )
    _assert_rejected(
        both_clients_verifier,
        tenant_scope=_scope(primary),
        token=service_token,
        audience=primary.user_client_id,
        now=now,
        codes="invalid_audience",
        protected=(service_token,),
    )
    assert id_token is not None
    _assert_rejected(
        both_clients_verifier,
        tenant_scope=_scope(primary),
        token=id_token,
        audience=primary.user_client_id,
        now=now,
        codes=("invalid_token_type", "invalid_token_claims"),
        protected=(primary.user_id, id_token),
    )


def test_signature_algorithm_header_and_strict_json_fail_closed(keycloak_stack: KeycloakStack) -> None:
    primary = keycloak_stack.primary
    token, _ = _user_token(keycloak_stack, primary)
    verifier = OidcTokenVerifier(
        _config(
            primary.issuer,
            audiences=(primary.user_client_id,),
            clients=(primary.user_client_id,),
        )
    )
    scope = _scope(primary)
    now = _now()
    _assert_rejected(
        verifier,
        tenant_scope=scope,
        token=_tamper_signature(token),
        audience=primary.user_client_id,
        now=now,
        codes="invalid_signature",
        protected=(primary.user_id, token),
    )
    for header in (
        {"alg": "HS256"},
        {"alg": "none"},
        {"jku": "https://attacker.example/jwks"},
        {"x5u": "https://attacker.example/cert"},
        {"jwk": {"kty": "RSA", "n": "AQAB", "e": "AQAB"}},
    ):
        _assert_rejected(
            verifier,
            tenant_scope=scope,
            token=_mutate_header(token, **header),
            audience=primary.user_client_id,
            now=now,
            codes=("unsupported_algorithm", "forbidden_jws_header"),
            protected=(primary.user_id, token),
        )
    duplicate_header = _replace_segment(
        token,
        0,
        b'{"alg":"RS256","alg":"RS256","typ":"JWT","kid":"duplicate"}',
    )
    _assert_rejected(
        verifier,
        tenant_scope=scope,
        token=duplicate_header,
        audience=primary.user_client_id,
        now=now,
        codes="invalid_json",
        protected=(primary.user_id, token),
    )
    raw_payload = _b64url_decode(token.split(".")[1])
    # Rebuild a closed object retaining the original signed fields plus one duplicate key.
    payload_claims = json.loads(raw_payload.decode("utf-8"))
    duplicate_payload_raw = json.dumps(payload_claims, separators=(",", ":"))[:-1].encode("utf-8")
    duplicate_payload_raw += b',"sub":"duplicate"}'
    _assert_rejected(
        verifier,
        tenant_scope=scope,
        token=_replace_segment(token, 1, duplicate_payload_raw),
        audience=primary.user_client_id,
        now=now,
        codes="invalid_json",
        protected=(primary.user_id, token),
    )
    for change, expected in (
        ({"sub": ["not", "a", "string"]}, "invalid_token_claims"),
        ({"aud": 17}, "invalid_audience"),
        ({"azp": 9}, "invalid_token_claims"),
        ({"exp": "9999999999"}, "invalid_token_claims"),
        ({"iat": True}, "invalid_token_claims"),
    ):
        _assert_rejected(
            verifier,
            tenant_scope=scope,
            token=_mutate_payload(token, **change),
            audience=primary.user_client_id,
            now=now,
            codes=expected,
            protected=(primary.user_id, token),
        )


@pytest.mark.parametrize(
    ("claim_name", "value"),
    [
        (claim_name, value)
        for claim_name in ("iat", "exp", "nbf")
        for value in (10**308, -(10**308), 10**400, -(10**400))
    ],
)
def test_huge_integer_time_claims_fail_closed_as_invalid_token_claims(
    claim_name: str,
    value: int,
) -> None:
    issuer = "https://identity.example.test/realms/foundation"
    config = OidcConfig(
        issuer=issuer,
        allowed_audiences=("foundation-api",),
        allowed_client_ids=("foundation-web",),
    )
    verifier = OidcTokenVerifier(config)
    now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
    claims: dict[str, Any] = {
        "iss": issuer,
        "sub": "never-signed-subject",
        "typ": "Bearer",
        "azp": "foundation-web",
        "aud": ["foundation-api"],
        "iat": int(now.timestamp()) - 10,
        "exp": int(now.timestamp()) + 600,
    }
    claims[claim_name] = value
    token = _unsigned_token(claims)
    with pytest.raises(OidcVerificationError) as captured:
        verifier.verify(
            tenant_scope=TrustedTenantScope(tenant_id="tenant-a", issuer=issuer),
            access_token=token,
            expected_audience="foundation-api",
            now=now,
        )
    if captured.value.code != "invalid_token_claims":
        pytest.fail("huge integer time claim did not fail closed as invalid_token_claims")
    if token in str(captured.value) or captured.value.__cause__ is not None:
        pytest.fail("huge integer time claim exposed input or leaked a raw overflow exception")


def test_real_time_claim_boundaries_and_id_token_are_rejected(keycloak_stack: KeycloakStack) -> None:
    primary = keycloak_stack.primary
    token, _ = _user_token(keycloak_stack, primary)
    config = _config(
        primary.issuer,
        audiences=(primary.user_client_id,),
        clients=(primary.user_client_id,),
    )
    verifier = OidcTokenVerifier(config)
    scope = _scope(primary)
    verified = verifier.verify(
        tenant_scope=scope,
        access_token=token,
        expected_audience=primary.user_client_id,
        now=_now(),
    )
    _assert_rejected(
        verifier,
        tenant_scope=scope,
        token=token,
        audience=primary.user_client_id,
        now=verified.expires_at,
        codes="token_expired",
        protected=(primary.user_id, token),
    )
    _assert_rejected(
        verifier,
        tenant_scope=scope,
        token=token,
        audience=primary.user_client_id,
        now=verified.issued_at - timedelta(seconds=config.max_clock_skew_seconds + 1),
        codes="invalid_iat",
        protected=(primary.user_id, token),
    )

    nbf_config = _config(
        primary.issuer,
        audiences=(keycloak_stack.nbf_client_id,),
        clients=(keycloak_stack.nbf_client_id,),
    )
    nbf_token = _nbf_token(keycloak_stack)
    assert _claims(nbf_token)["nbf"] == 4_102_444_800
    _assert_rejected(
        OidcTokenVerifier(nbf_config),
        tenant_scope=scope,
        token=nbf_token,
        audience=keycloak_stack.nbf_client_id,
        now=_now(),
        codes="token_not_yet_valid",
        protected=(primary.user_id, nbf_token),
    )


def test_cache_ttl_and_failed_refresh_fail_closed_without_stale_keys(
    keycloak_stack: KeycloakStack,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    primary = keycloak_stack.primary
    token, _ = _user_token(keycloak_stack, primary)
    calls: list[str] = []
    real_fetch = oidc_module._fetch_json
    fail = False

    def counting_fetch(config: OidcConfig, url: str, *, maximum: int) -> Any:
        calls.append(url)
        if fail:
            raise OidcVerificationError("oidc_endpoint_unavailable", "controlled network failure")
        return real_fetch(config, url, maximum=maximum)

    monkeypatch.setattr(oidc_module, "_fetch_json", counting_fetch)
    verifier = OidcTokenVerifier(
        _config(
            primary.issuer,
            audiences=(primary.user_client_id,),
            clients=(primary.user_client_id,),
            cache_ttl_seconds=2,
        )
    )
    scope = _scope(primary)
    start = _now()
    verifier.verify(
        tenant_scope=scope,
        access_token=token,
        expected_audience=primary.user_client_id,
        now=start,
    )
    cert_calls = lambda: sum(url.endswith("/protocol/openid-connect/certs") for url in calls)
    assert cert_calls() == 1
    verifier.verify(
        tenant_scope=scope,
        access_token=token,
        expected_audience=primary.user_client_id,
        now=start + timedelta(seconds=1),
    )
    assert cert_calls() == 1
    verifier.verify(
        tenant_scope=scope,
        access_token=token,
        expected_audience=primary.user_client_id,
        now=start + timedelta(seconds=3),
    )
    assert cert_calls() == 2

    fail = True
    with pytest.raises(OidcVerificationError) as captured:
        verifier.verify(
            tenant_scope=scope,
            access_token=token,
            expected_audience=primary.user_client_id,
            now=start + timedelta(seconds=6),
        )
    assert captured.value.code == "oidc_endpoint_unavailable"
    after_failure_calls = len(calls)
    with pytest.raises(OidcVerificationError) as limited:
        verifier.verify(
            tenant_scope=scope,
            access_token=token,
            expected_audience=primary.user_client_id,
            now=start + timedelta(seconds=6, milliseconds=500),
        )
    assert limited.value.code == "jwks_refresh_limited"
    assert len(calls) == after_failure_calls


def test_unknown_kid_refresh_is_rate_limited_and_budget_bounded(
    keycloak_stack: KeycloakStack,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    primary = keycloak_stack.primary
    token, _ = _user_token(keycloak_stack, primary)
    calls: list[str] = []
    real_fetch = oidc_module._fetch_json

    def counting_fetch(config: OidcConfig, url: str, *, maximum: int) -> Any:
        calls.append(url)
        return real_fetch(config, url, maximum=maximum)

    monkeypatch.setattr(oidc_module, "_fetch_json", counting_fetch)
    verifier = OidcTokenVerifier(
        _config(
            primary.issuer,
            audiences=(primary.user_client_id,),
            clients=(primary.user_client_id,),
            refresh_cooldown_seconds=1,
            max_unknown_kid_refreshes=2,
            refresh_window_seconds=60,
        )
    )
    scope = _scope(primary)
    start = _now()
    verifier.verify(
        tenant_scope=scope,
        access_token=token,
        expected_audience=primary.user_client_id,
        now=start,
    )
    unknown = _mutate_header(token, kid="unknown-key-does-not-exist")
    cert_calls = lambda: sum(url.endswith("/protocol/openid-connect/certs") for url in calls)
    assert cert_calls() == 1
    for offset, expected in ((2, "unknown_kid"), (4, "unknown_kid")):
        with pytest.raises(OidcVerificationError) as captured:
            verifier.verify(
                tenant_scope=scope,
                access_token=unknown,
                expected_audience=primary.user_client_id,
                now=start + timedelta(seconds=offset),
            )
        assert captured.value.code == expected
    assert cert_calls() == 3
    with pytest.raises(OidcVerificationError) as limited:
        verifier.verify(
            tenant_scope=scope,
            access_token=unknown,
            expected_audience=primary.user_client_id,
            now=start + timedelta(seconds=6),
        )
    assert limited.value.code == "jwks_refresh_limited"
    assert cert_calls() == 3


def test_real_keycloak_http_failure_and_bad_jwks_endpoint_fail_closed(keycloak_stack: KeycloakStack) -> None:
    primary = keycloak_stack.primary
    token, _ = _user_token(keycloak_stack, primary)
    config = _config(
        primary.issuer,
        audiences=(primary.user_client_id,),
        clients=(primary.user_client_id,),
        jwks_url=f"{keycloak_stack.base_url}/realms/{primary.realm}/not-a-jwks-endpoint",
    )
    with pytest.raises(OidcVerificationError) as captured:
        OidcTokenVerifier(config).verify(
            tenant_scope=_scope(primary),
            access_token=token,
            expected_audience=primary.user_client_id,
            now=_now(),
        )
    assert captured.value.code in {"oidc_http_failure", "oidc_endpoint_unavailable"}
    rendered = str(captured.value)
    if token in rendered or primary.user_id in rendered:
        pytest.fail("OIDC failure message exposed protected token material")


def test_cache_and_refresh_budget_are_isolated_by_issuer(
    keycloak_stack: KeycloakStack,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    primary = keycloak_stack.primary
    secondary = keycloak_stack.secondary
    primary_token, _ = _user_token(keycloak_stack, primary)
    secondary_token, _ = _user_token(keycloak_stack, secondary)
    calls: list[str] = []
    real_fetch = oidc_module._fetch_json

    def counting_fetch(config: OidcConfig, url: str, *, maximum: int) -> Any:
        calls.append(url)
        return real_fetch(config, url, maximum=maximum)

    monkeypatch.setattr(oidc_module, "_fetch_json", counting_fetch)
    verifier = OidcTokenVerifier(
        [
            _config(
                primary.issuer,
                audiences=(primary.user_client_id,),
                clients=(primary.user_client_id,),
            ),
            _config(
                secondary.issuer,
                audiences=(secondary.user_client_id,),
                clients=(secondary.user_client_id,),
            ),
        ]
    )
    now = _now()
    verifier.verify(
        tenant_scope=_scope(primary),
        access_token=primary_token,
        expected_audience=primary.user_client_id,
        now=now,
    )
    verifier.verify(
        tenant_scope=_scope(secondary),
        access_token=secondary_token,
        expected_audience=secondary.user_client_id,
        now=now,
    )
    assert sum(primary.realm in url for url in calls) == 2
    assert sum(secondary.realm in url for url in calls) == 2
    verifier.verify(
        tenant_scope=_scope(primary),
        access_token=primary_token,
        expected_audience=primary.user_client_id,
        now=now,
    )
    verifier.verify(
        tenant_scope=_scope(secondary),
        access_token=secondary_token,
        expected_audience=secondary.user_client_id,
        now=now,
    )
    assert len(calls) == 4
    _assert_rejected(
        verifier,
        tenant_scope=_scope(secondary),
        token=primary_token,
        audience=secondary.user_client_id,
        now=now,
        codes="invalid_issuer",
        protected=(primary.user_id, primary_token),
    )
    assert len(calls) == 4


def test_slow_issuer_fetch_does_not_block_other_issuer_verification(
    keycloak_stack: KeycloakStack,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    primary = keycloak_stack.primary
    secondary = keycloak_stack.secondary
    primary_token, _ = _user_token(keycloak_stack, primary)
    secondary_token, _ = _user_token(keycloak_stack, secondary)
    entered = threading.Event()
    release = threading.Event()
    calls: list[str] = []
    real_fetch = oidc_module._fetch_json

    def gated_fetch(config: OidcConfig, url: str, *, maximum: int) -> Any:
        calls.append(url)
        if primary.realm in url:
            entered.set()
            if not release.wait(15):
                raise OidcVerificationError("oidc_endpoint_unavailable", "test gate timed out")
        return real_fetch(config, url, maximum=maximum)

    monkeypatch.setattr(oidc_module, "_fetch_json", gated_fetch)
    verifier = OidcTokenVerifier(
        [
            _config(
                primary.issuer,
                audiences=(primary.user_client_id,),
                clients=(primary.user_client_id,),
            ),
            _config(
                secondary.issuer,
                audiences=(secondary.user_client_id,),
                clients=(secondary.user_client_id,),
            ),
        ]
    )
    now = _now()
    with ThreadPoolExecutor(max_workers=2) as executor:
        slow = executor.submit(
            verifier.verify,
            tenant_scope=_scope(primary),
            access_token=primary_token,
            expected_audience=primary.user_client_id,
            now=now,
        )
        if not entered.wait(15):
            release.set()
            pytest.fail("primary issuer fetch did not start")
        try:
            other = executor.submit(
                verifier.verify,
                tenant_scope=_scope(secondary),
                access_token=secondary_token,
                expected_audience=secondary.user_client_id,
                now=now,
            )
            resolved = other.result(timeout=10)
        finally:
            release.set()
        if resolved.issuer != secondary.issuer:
            pytest.fail("secondary issuer verification returned the wrong issuer")
        verified = slow.result(timeout=15)
        if verified.issuer != primary.issuer:
            pytest.fail("primary issuer verification returned the wrong issuer")
    if sum(primary.realm in url for url in calls) != 2:
        pytest.fail("primary issuer did not perform exactly one discovery and one JWKS fetch")
    if sum(secondary.realm in url for url in calls) != 2:
        pytest.fail("secondary issuer did not perform exactly one discovery and one JWKS fetch")


def test_concurrent_same_issuer_verification_shares_one_jwks_fetch(
    keycloak_stack: KeycloakStack,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    primary = keycloak_stack.primary
    token, _ = _user_token(keycloak_stack, primary)
    entered = threading.Event()
    release = threading.Event()
    calls: list[str] = []
    real_fetch = oidc_module._fetch_json

    def gated_fetch(config: OidcConfig, url: str, *, maximum: int) -> Any:
        calls.append(url)
        if url.endswith("/protocol/openid-connect/certs"):
            entered.set()
            if not release.wait(15):
                raise OidcVerificationError("oidc_endpoint_unavailable", "test gate timed out")
        return real_fetch(config, url, maximum=maximum)

    monkeypatch.setattr(oidc_module, "_fetch_json", gated_fetch)
    verifier = OidcTokenVerifier(
        _config(
            primary.issuer,
            audiences=(primary.user_client_id,),
            clients=(primary.user_client_id,),
        )
    )
    now = _now()
    cert_calls = lambda: sum(url.endswith("/protocol/openid-connect/certs") for url in calls)
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(
            verifier.verify,
            tenant_scope=_scope(primary),
            access_token=token,
            expected_audience=primary.user_client_id,
            now=now,
        )
        if not entered.wait(15):
            release.set()
            pytest.fail("JWKS fetch did not start")
        second = None
        try:
            second = executor.submit(
                verifier.verify,
                tenant_scope=_scope(primary),
                access_token=token,
                expected_audience=primary.user_client_id,
                now=now,
            )
            time.sleep(0.2)
            if second.done():
                pytest.fail("same-issuer verification did not serialize behind the issuer refresh lock")
            if cert_calls() != 1:
                pytest.fail("same-issuer verification performed a concurrent JWKS fetch")
        finally:
            release.set()
        verified_first = first.result(timeout=15)
        assert second is not None
        verified_second = second.result(timeout=15)
    if verified_first.issuer != primary.issuer or verified_second.issuer != primary.issuer:
        pytest.fail("same-issuer concurrent verification returned the wrong issuer")
    if cert_calls() != 1:
        pytest.fail("same-issuer concurrent verification did not share a single JWKS fetch")


@pytest.mark.parametrize("segment", ["header", "payload"])
def test_deep_json_below_token_limit_is_rejected_as_invalid_json(segment: str) -> None:
    issuer = "https://identity.example.test/realms/deep-json"
    config = OidcConfig(
        issuer=issuer,
        allowed_audiences=("foundation-api",),
        allowed_client_ids=("foundation-web",),
        max_token_bytes=65_536,
    )
    verifier = OidcTokenVerifier(config)
    scope = TrustedTenantScope(tenant_id="tenant-a", issuer=issuer)
    # The C JSON scanner accepts shallow arrays beyond Python's recursion limit;
    # this depth still fits in a bounded JWS but raises RecursionError in json.loads.
    depth = 12_000
    nested = b"[" * depth + b"0" + b"]" * depth
    header = _b64url(b'{"alg":"RS256","typ":"JWT","kid":"never-fetched"}')
    payload = _b64url(b'{"iss":"never-parsed"}')
    signature = _b64url(b"not-a-real-signature")
    token = ".".join(
        (_b64url(nested), payload, signature)
        if segment == "header"
        else (header, _b64url(nested), signature)
    )
    if len(token.encode("utf-8")) >= config.max_token_bytes:
        pytest.fail("deep JSON regression token exceeded the intended size bound")
    with pytest.raises(OidcVerificationError) as captured:
        verifier.verify(
            tenant_scope=scope,
            access_token=token,
            expected_audience="foundation-api",
            now=datetime.now(timezone.utc),
        )
    if captured.value.code != "invalid_json":
        pytest.fail("deep JSON did not fail with the stable invalid_json error")
    if token in str(captured.value) or captured.value.__cause__ is not None:
        pytest.fail("deep JSON failure exposed input or leaked a raw recursion exception")


@pytest.mark.parametrize(
    ("endpoint_kind", "malformed"),
    [
        ("discovery_url", "https://[::1/realms/foundation/.well-known/openid-configuration"),
        ("discovery_url", "https://[::1]:not-a-port/realms/foundation/.well-known/openid-configuration"),
        ("jwks_url", "https://[::1/realms/foundation/protocol/openid-connect/certs"),
        ("jwks_url", "https://[::1]:not-a-port/realms/foundation/protocol/openid-connect/certs"),
    ],
)
def test_malformed_discovery_and_jwks_endpoints_fail_as_oidc_errors(
    endpoint_kind: str,
    malformed: str,
) -> None:
    issuer = "https://identity.example.test/realms/foundation"
    config = SimpleNamespace(
        issuer=issuer,
        discovery_url=malformed if endpoint_kind == "discovery_url" else f"{issuer}/.well-known/openid-configuration",
        jwks_url=malformed if endpoint_kind == "jwks_url" else None,
    )
    with pytest.raises(OidcVerificationError) as captured:
        oidc_module._discover_jwks_url(config)  # type: ignore[arg-type]
    if captured.value.code not in {"oidc_endpoint_invalid", "oidc_endpoint_origin"}:
        pytest.fail("malformed OIDC endpoint did not use a stable endpoint error")
    if malformed in str(captured.value) or captured.value.__cause__ is not None:
        pytest.fail("malformed endpoint failure exposed input or leaked a raw parser exception")


@pytest.mark.parametrize(
    "malformed",
    [
        "https://[::1",
        "https://[::1]:not-a-port/realms/foundation",
    ],
)
def test_malformed_ipv6_is_wrapped_by_endpoint_parsers(malformed: str) -> None:
    for parser in (oidc_module._origin, oidc_module._validated_endpoint):
        with pytest.raises(OidcVerificationError) as captured:
            parser(malformed)
        if captured.value.code not in {"oidc_endpoint_invalid", "oidc_endpoint_origin"}:
            pytest.fail("malformed IPv6 endpoint did not use a stable endpoint error")
        if malformed in str(captured.value) or captured.value.__cause__ is not None:
            pytest.fail("malformed IPv6 failure exposed input or leaked a raw parser exception")


def test_malformed_allowed_origin_is_reported_without_parser_exception() -> None:
    with pytest.raises(OidcVerificationError) as captured:
        oidc_module._validated_endpoint(
            "https://identity.example.test/realms/foundation/certs",
            allowed_origin="https://[::1",
        )
    if captured.value.code not in {"oidc_endpoint_invalid", "oidc_endpoint_origin"}:
        pytest.fail("malformed allowed origin did not use a stable endpoint error")
    if captured.value.__cause__ is not None:
        pytest.fail("malformed allowed origin leaked a raw parser exception")
