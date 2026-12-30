from __future__ import annotations

import base64
import json
import os
import secrets
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from foundation_core import migrations
from foundation_core.identity.models import (
    ClientVerificationEvidence,
    CommandContext,
    IdentityResolutionError,
    IdentityState,
    IdentityStateError,
    TrustedTenantScope,
    VerifiedOidcIdentity,
)
from foundation_core.identity.service import IdentityService


SCRIPT = Path(__file__).resolve().parents[1] / "examples" / "identity" / "resolve_token.py"


@dataclass(frozen=True)
class _Realm:
    issuer: str
    client_id: str
    username: str
    password: str
    realm_name: str
    admin_token: str
    http_port: int

    def close(self, opener: Any) -> None:
        request = Request(
            f"http://127.0.0.1:{self.http_port}/admin/realms/{quote(self.realm_name)}",
            headers={"Authorization": f"Bearer {self.admin_token}"},
            method="DELETE",
        )
        with opener.open(request, timeout=20) as response:
            if response.status not in {204, 404}:
                raise RuntimeError(f"Keycloak realm cleanup returned HTTP {response.status}")


def _json_request(
    opener: Any,
    method: str,
    url: str,
    *,
    bearer: str | None = None,
    form: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    headers: dict[str, str] = {}
    body: bytes | None = None
    if bearer is not None:
        headers["Authorization"] = f"Bearer {bearer}"
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        body = urlencode(form).encode("utf-8")
    elif payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    request = Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(request, timeout=20) as response:
            raw = response.read()
            parsed = json.loads(raw) if raw else None
            return response.status, parsed
    except HTTPError as error:
        raise RuntimeError(f"Keycloak request returned HTTP {error.code}") from None


def _admin_token(opener: Any, http_port: int) -> str:
    username = os.environ.get("KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME")
    password = os.environ.get("KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD")
    if not username or not password:
        raise RuntimeError("Keycloak bootstrap credentials are required; run through core/scripts/ci.sh")
    status, body = _json_request(
        opener,
        "POST",
        f"http://127.0.0.1:{http_port}/realms/master/protocol/openid-connect/token",
        form={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": username,
            "password": password,
        },
    )
    if status != 200 or not isinstance(body, dict) or not isinstance(body.get("access_token"), str):
        raise RuntimeError("Keycloak admin token request failed")
    return body["access_token"]


def _create_realm(http_port: int) -> tuple[_Realm, Any]:
    opener = build_opener(ProxyHandler({}))
    admin_token = _admin_token(opener, http_port)
    suffix = secrets.token_hex(5)
    realm_name = f"foundation-example-{suffix}"
    client_id = f"foundation-example-client-{suffix}"
    username = f"foundation-example-user-{suffix}"
    password = secrets.token_urlsafe(24)
    admin_base = f"http://127.0.0.1:{http_port}/admin/realms"
    realm = _Realm(
        issuer=f"http://127.0.0.1:{http_port}/realms/{realm_name}",
        client_id=client_id,
        username=username,
        password=password,
        realm_name=realm_name,
        admin_token=admin_token,
        http_port=http_port,
    )
    try:
        status, _ = _json_request(
            opener,
            "POST",
            admin_base,
            bearer=admin_token,
            payload={"realm": realm_name, "enabled": True},
        )
        if status != 201:
            raise RuntimeError(f"Keycloak realm creation returned HTTP {status}")

        status, _ = _json_request(
            opener,
            "POST",
            f"{admin_base}/{realm_name}/clients",
            bearer=admin_token,
            payload={
                "clientId": client_id,
                "enabled": True,
                "publicClient": True,
                "directAccessGrantsEnabled": True,
                "standardFlowEnabled": False,
                "serviceAccountsEnabled": False,
            },
        )
        if status != 201:
            raise RuntimeError(f"Keycloak client creation returned HTTP {status}")
        status, clients = _json_request(
            opener,
            "GET",
            f"{admin_base}/{realm_name}/clients?clientId={quote(client_id)}&exact=true",
            bearer=admin_token,
        )
        if status != 200 or not isinstance(clients, list) or len(clients) != 1:
            raise RuntimeError("Keycloak client lookup failed")
        internal_client_id = clients[0]["id"]

        status, _ = _json_request(
            opener,
            "POST",
            f"{admin_base}/{realm_name}/clients/{quote(str(internal_client_id))}/protocol-mappers/models",
            bearer=admin_token,
            payload={
                "name": "foundation-example-audience",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-audience-mapper",
                "consentRequired": False,
                "config": {
                    "included.client.audience": client_id,
                    "id.token.claim": "false",
                    "access.token.claim": "true",
                },
            },
        )
        if status != 201:
            raise RuntimeError(f"Keycloak audience mapper creation returned HTTP {status}")

        status, _ = _json_request(
            opener,
            "POST",
            f"{admin_base}/{realm_name}/users",
            bearer=admin_token,
            payload={
                "username": username,
                "email": f"{username}@example.test",
                "firstName": "Foundation",
                "lastName": "Example",
                "enabled": True,
                "emailVerified": True,
            },
        )
        if status != 201:
            raise RuntimeError(f"Keycloak user creation returned HTTP {status}")
        status, users = _json_request(
            opener,
            "GET",
            f"{admin_base}/{realm_name}/users?username={quote(username)}&exact=true",
            bearer=admin_token,
        )
        if status != 200 or not isinstance(users, list) or len(users) != 1:
            raise RuntimeError("Keycloak user lookup failed")
        user_id = str(users[0]["id"])
        status, _ = _json_request(
            opener,
            "PUT",
            f"{admin_base}/{realm_name}/users/{quote(user_id)}/reset-password",
            bearer=admin_token,
            payload={"type": "password", "value": password, "temporary": False},
        )
        if status not in {200, 204}:
            raise RuntimeError(f"Keycloak password reset returned HTTP {status}")
        return realm, opener
    except Exception:
        try:
            realm.close(opener)
        except Exception:
            pass
        raise


def _user_token(opener: Any, realm: _Realm) -> str:
    status, body = _json_request(
        opener,
        "POST",
        f"{realm.issuer}/protocol/openid-connect/token",
        form={
            "grant_type": "password",
            "client_id": realm.client_id,
            "username": realm.username,
            "password": realm.password,
            "scope": "openid",
        },
    )
    if status != 200 or not isinstance(body, dict) or not isinstance(body.get("access_token"), str):
        raise RuntimeError("Keycloak user token request failed")
    return body["access_token"]


def _token_claims(token: str) -> dict[str, Any]:
    payload = token.split(".")[1]
    padded = payload + "=" * ((4 - len(payload) % 4) % 4)
    value = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
    if not isinstance(value, dict):
        raise RuntimeError("Keycloak token payload is invalid")
    return value


def _mutate_payload(token: str, **changes: Any) -> str:
    header, _, signature = token.split(".")
    claims = _token_claims(token)
    claims.update(changes)
    encoded = (
        base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        .rstrip(b"=")
        .decode("ascii")
    )
    return f"{header}.{encoded}.{signature}"


def _seed(
    real_database: Any,
    *,
    issuer: str,
    client_id: str,
    subject: str,
    now: datetime,
) -> tuple[IdentityService, dict[str, str], int, int]:
    migrations.migrate(real_database.migrator, real_database.migrations_dir)
    config_digest = "sha256:" + "b" * 64
    service = IdentityService(
        real_database.app,
        expected_issuer=issuer,
        expected_config_digest=config_digest,
        trusted_evidence_observers=("keycloak-admin-readback",),
        clock=lambda: now,
    )
    suffix = secrets.token_hex(4)
    ids = {
        "tenant": f"example-{suffix}",
        "org": f"unit-{suffix}",
        "user": f"user-{suffix}",
        "membership": f"membership-{suffix}",
        "caller": f"caller-{suffix}",
        "mapping": f"mapping-{suffix}",
        "client_mapping": f"client-map-{suffix}",
    }

    def context(operation: str, key: str) -> CommandContext:
        return CommandContext(ids["tenant"], "operator", operation, key, now)

    start = now - timedelta(hours=1)
    end = now + timedelta(hours=1)
    service.put_tenant(context("put_tenant", "create-tenant"))
    org = service.put_org_unit(
        context("put_org_unit", "create-org"),
        ids["org"],
        state=IdentityState.ACTIVE,
        not_before=start,
        valid_until=end,
    )
    service.put_user_principal(
        context("put_user_principal", "create-user"),
        ids["user"],
        state=IdentityState.ACTIVE,
        not_before=start,
        valid_until=end,
    )
    service.put_external_identity_mapping(
        context("put_external_identity_mapping", "create-external-map"),
        ids["mapping"],
        user_id=ids["user"],
        issuer=issuer,
        subject=subject,
        state=IdentityState.ACTIVE,
        not_before=start,
        valid_until=end,
    )
    service.put_membership(
        context("put_membership", "create-membership"),
        ids["membership"],
        user_id=ids["user"],
        org_unit_ids=(ids["org"],),
        state=IdentityState.ACTIVE,
        not_before=start,
        valid_until=end,
    )
    service.put_caller(
        context("put_caller", "create-caller"),
        ids["caller"],
        state=IdentityState.ACTIVE,
        not_before=start,
        valid_until=end,
    )
    prepared = service.prepare_client_mapping(
        context("prepare_client_mapping", "prepare-client"),
        ids["client_mapping"],
        client_id=client_id,
        caller_id=ids["caller"],
        not_before=start,
        valid_until=end,
    )
    activated = service.activate_client_mapping(
        context("activate_client_mapping", "activate-client"),
        ids["client_mapping"],
        evidence=ClientVerificationEvidence(
            issuer=issuer,
            client_id=client_id,
            caller_id=ids["caller"],
            mapping_id=ids["client_mapping"],
            config_digest=config_digest,
            observed_at=now,
            observer="keycloak-admin-readback",
        ),
        expected_revision=prepared.revision,
    )
    return service, ids, org.revision, activated.revision


def _example_env(
    real_database: Any,
    *,
    issuer: str,
    client_id: str,
    tenant_id: str,
    membership_id: str,
) -> dict[str, str]:
    env = os.environ.copy()
    app = real_database.app
    env.update(
        {
            "FOUNDATION_DB_HOST": app.db_host,
            "FOUNDATION_DB_PORT": str(app.db_port),
            "FOUNDATION_DB_NAME": app.db_name,
            "FOUNDATION_DB_USER": app.db_user,
            "FOUNDATION_DB_PASSWORD_FILE": str(app.db_password_file),
            "FOUNDATION_DB_SSLMODE": app.db_sslmode,
            "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": str(app.connect_timeout_seconds),
            "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": str(app.statement_timeout_ms),
            "FOUNDATION_MIGRATIONS_DIR": str(app.migrations_dir),
            "FOUNDATION_OIDC_ISSUER": issuer,
            "FOUNDATION_OIDC_ALLOWED_AUDIENCES": client_id,
            "FOUNDATION_OIDC_ALLOWED_CLIENT_IDS": client_id,
            "FOUNDATION_IDENTITY_TENANT_ID": tenant_id,
            "FOUNDATION_IDENTITY_AUDIENCE": client_id,
            "FOUNDATION_IDENTITY_ACTOR_KIND": "END_USER",
            "FOUNDATION_IDENTITY_MEMBERSHIP_ID": membership_id,
        }
    )
    env.pop("FOUNDATION_DB_PASSWORD", None)
    return env


def _run_example(env: dict[str, str], token: str | None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT)],
        input="" if token is None else token + "\n",
        text=True,
        capture_output=True,
        env=env,
        timeout=60,
        check=False,
    )


def _error_code(result: subprocess.CompletedProcess[str]) -> str:
    if result.returncode == 0 or result.stdout:
        raise AssertionError("expected a nonzero example failure without stdout")
    lines = result.stderr.splitlines()
    if len(lines) != 1:
        raise AssertionError("example failure must emit one stable JSON line")
    body = json.loads(lines[0])
    if body.get("status") != "error" or not isinstance(body.get("code"), str):
        raise AssertionError("example failure envelope is invalid")
    return body["code"]


def test_identity_example_real_stack(real_database: Any) -> None:
    realm, opener = _create_realm(real_database.keycloak_http_port)
    try:
        token = _user_token(opener, realm)
        claims = _token_claims(token)
        if claims.get("iss") != realm.issuer or claims.get("azp") != realm.client_id:
            raise AssertionError("Keycloak token issuer/client binding differs from the configured realm")
        if realm.client_id not in (claims.get("aud") if isinstance(claims.get("aud"), list) else [claims.get("aud")]):
            raise AssertionError("Keycloak audience mapper did not bind the configured client")
        subject = str(claims["sub"])
        now = datetime.now(timezone.utc)
        service, ids, org_revision, mapping_revision = _seed(
            real_database,
            issuer=realm.issuer,
            client_id=realm.client_id,
            subject=subject,
            now=now,
        )
        env = _example_env(
            real_database,
            issuer=realm.issuer,
            client_id=realm.client_id,
            tenant_id=ids["tenant"],
            membership_id=ids["membership"],
        )

        missing = _run_example(env, None)
        assert _error_code(missing) == "invalid_token_input"

        success = _run_example(env, token)
        assert success.returncode == 0, success.stderr
        assert success.stderr == ""
        assert len(success.stdout.splitlines()) == 1
        output = json.loads(success.stdout)
        assert set(output) == {
            "external_subject_digest",
            "identity_epoch",
            "identity_revision",
            "org_units",
            "principal",
            "principal_digest",
        }
        assert output["principal"]["tenant_id"] == ids["tenant"]
        assert output["principal"]["actor_kind"] == "END_USER"
        assert output["principal"]["end_user"]["membership_id"] == ids["membership"]
        assert output["principal_digest"].startswith("sha256:")
        assert output["external_subject_digest"].startswith("sha256:")
        combined = success.stdout + success.stderr
        assert token not in combined
        assert subject not in combined

        for claim_name, value in (
            ("iat", 10**400),
            ("iat", -(10**400)),
            ("exp", 10**400),
            ("exp", -(10**400)),
            ("nbf", 10**400),
        ):
            mutated = _mutate_payload(token, **{claim_name: value})
            overflow = _run_example(env, mutated)
            if _error_code(overflow) != "invalid_token_claims":
                raise AssertionError(f"oversized integer {claim_name} did not fail as invalid_token_claims")
            if mutated in overflow.stdout + overflow.stderr or subject in overflow.stdout + overflow.stderr:
                raise AssertionError("oversized integer time claim example output leaked protected material")

        def context(operation: str, key: str) -> CommandContext:
            return CommandContext(ids["tenant"], "operator", operation, key, now)

        service.put_org_unit(
            context("disable_org", "disable-org"),
            ids["org"],
            state=IdentityState.DISABLED,
            not_before=now - timedelta(hours=1),
            valid_until=now + timedelta(hours=1),
            expected_revision=org_revision,
        )
        disabled_org = _run_example(env, token)
        assert _error_code(disabled_org) == "org_unit_unavailable"
        assert token not in disabled_org.stdout + disabled_org.stderr
        assert subject not in disabled_org.stdout + disabled_org.stderr

        service.put_org_unit(
            context("restore_org", "restore-org"),
            ids["org"],
            state=IdentityState.ACTIVE,
            not_before=now - timedelta(hours=1),
            valid_until=now + timedelta(hours=1),
            expected_revision=org_revision + 1,
        )
        service.disable_client_mapping(
            context("disable_client", "disable-client"),
            ids["client_mapping"],
            expected_revision=mapping_revision,
        )
        disabled_client = _run_example(env, token)
        assert _error_code(disabled_client) == "client_mapping_unavailable"
        assert token not in disabled_client.stdout + disabled_client.stderr

        scope = TrustedTenantScope(tenant_id=ids["tenant"], issuer=realm.issuer)
        verified = VerifiedOidcIdentity(
            issuer=realm.issuer,
            subject=subject,
            client_id=realm.client_id,
            audiences=(realm.client_id,),
            issued_at=now - timedelta(seconds=1),
            not_before=now - timedelta(seconds=1),
            expires_at=now + timedelta(minutes=5),
            token_type="Bearer",
        )
        unbound = IdentityService(real_database.app, clock=lambda: now)
        with pytest.raises(IdentityResolutionError) as unbound_error:
            unbound.resolve_principal(
                tenant_scope=scope,
                verified_identity=verified,
                expected_actor_kind="END_USER",
                membership_id=ids["membership"],
            )
        assert unbound_error.value.code == "issuer_binding_not_configured"

        wrong_issuer = IdentityService(
            real_database.app,
            expected_issuer="https://other-issuer.example.test/realms/other",
            clock=lambda: now,
        )
        with pytest.raises(IdentityResolutionError) as issuer_error:
            wrong_issuer.resolve_principal(
                tenant_scope=scope,
                verified_identity=verified,
                expected_actor_kind="END_USER",
                membership_id=ids["membership"],
            )
        assert issuer_error.value.code == "issuer_mismatch"

        observer_digest = "sha256:" + "c" * 64
        no_observer_allowlist = IdentityService(
            real_database.app,
            expected_issuer=realm.issuer,
            expected_config_digest=observer_digest,
            clock=lambda: now,
        )
        observerless_client = f"{realm.client_id}-noallow"
        observerless_mapping = f"{ids['client_mapping']}-noallow"
        prepared_without_allowlist = no_observer_allowlist.prepare_client_mapping(
            context("prepare_without_observer_allowlist", "prepare-observerless"),
            observerless_mapping,
            client_id=observerless_client,
            caller_id=ids["caller"],
            not_before=now - timedelta(hours=1),
            valid_until=now + timedelta(hours=1),
        )
        observer_evidence = ClientVerificationEvidence(
            issuer=realm.issuer,
            client_id=observerless_client,
            caller_id=ids["caller"],
            mapping_id=observerless_mapping,
            config_digest=observer_digest,
            observed_at=now,
            observer="keycloak-admin-readback",
        )
        with pytest.raises(IdentityStateError) as observer_error:
            no_observer_allowlist.activate_client_mapping(
                context("activate_without_observer_allowlist", "activate-observerless"),
                observerless_mapping,
                evidence=observer_evidence,
                expected_revision=prepared_without_allowlist.revision,
            )
        assert observer_error.value.code == "observer_allowlist_not_configured"

        unknown_client = f"{realm.client_id}-unknown"
        unknown_mapping = f"{ids['client_mapping']}-unknown"
        prepared_unknown = service.prepare_client_mapping(
            context("prepare_for_unknown_observer", "prepare-unknown-observer"),
            unknown_mapping,
            client_id=unknown_client,
            caller_id=ids["caller"],
            not_before=now - timedelta(hours=1),
            valid_until=now + timedelta(hours=1),
        )
        unknown_evidence = ClientVerificationEvidence(
            issuer=realm.issuer,
            client_id=unknown_client,
            caller_id=ids["caller"],
            mapping_id=unknown_mapping,
            config_digest="sha256:" + "b" * 64,
            observed_at=now,
            observer="unknown-observer",
        )
        with pytest.raises(IdentityStateError) as unknown_error:
            service.activate_client_mapping(
                context("activate_unknown_observer", "activate-unknown-observer"),
                unknown_mapping,
                evidence=unknown_evidence,
                expected_revision=prepared_unknown.revision,
            )
        assert unknown_error.value.code == "untrusted_observer"
    finally:
        realm.close(opener)
