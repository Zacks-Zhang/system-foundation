from __future__ import annotations

import json
import os
import secrets
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from foundation_core import migrations
from foundation_core.identity.config import OidcConfig
from foundation_core.identity.models import (
    CommandContext,
    IdentityState,
    TrustedTenantScope,
)
from foundation_core.identity.oidc import OidcTokenVerifier
from foundation_core.identity.service import IdentityService
from foundation_core.identity_saga.config import (
    SCOPE_CONFIG_SCHEMA,
    SagaConfig,
    TenantScopeConfig,
)
from foundation_core.identity_saga.keycloak_admin import KeycloakAdminClient
from foundation_core.identity_saga.models import KeycloakClientConfig, SagaRequest
from foundation_core.identity_saga.service import ClientMappingSagaService
from psycopg import sql as psycopg_sql


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise RuntimeError("test Keycloak bootstrap request redirected")


def utc_now_ms() -> datetime:
    value = datetime.now(timezone.utc)
    return value.replace(microsecond=(value.microsecond // 1000) * 1000)


def canonical_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _request(
    method: str,
    url: str,
    *,
    token: str | None = None,
    json_body: Any = None,
    form: dict[str, str] | None = None,
    expected: tuple[int, ...] = (200,),
    timeout: float = 20.0,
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
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            raw = response.read()
    except HTTPError as error:
        status = error.code
        raw = error.read(4096)
        try:
            error.close()
        except Exception:
            pass
        if status not in expected:
            raise RuntimeError(f"Keycloak test request {method} failed with HTTP {status}") from None
    if status not in expected:
        raise RuntimeError(f"Keycloak test request {method} returned unexpected HTTP {status}")
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise RuntimeError(f"Keycloak test request {method} returned malformed JSON") from None


def keycloak_base_url() -> str:
    port = os.environ.get("FOUNDATION_TEST_KEYCLOAK_HTTP_PORT")
    if not port:
        raise RuntimeError("FOUNDATION_TEST_KEYCLOAK_HTTP_PORT is required; run through core/scripts/ci.sh")
    return f"http://127.0.0.1:{int(port)}"


def bootstrap_admin_token(base_url: str) -> str:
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


def _create_audience_client(base_url: str, bootstrap_token: str, realm: str, client_id: str) -> None:
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients",
        token=bootstrap_token,
        json_body={
            "clientId": client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": True,
            "standardFlowEnabled": False,
            "directAccessGrantsEnabled": False,
        },
        expected=(201,),
    )


def _realm_management_roles(
    base_url: str,
    bootstrap_token: str,
    realm: str,
    client_uuid: str,
    role_names: tuple[str, ...],
) -> None:
    clients = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/clients?clientId={quote('realm-management')}",
        token=bootstrap_token,
    )
    rm_entries = [entry for entry in clients if entry.get("clientId") == "realm-management"]
    if len(rm_entries) != 1:
        raise RuntimeError("realm-management client was not found")
    rm_uuid = str(rm_entries[0]["id"])
    roles = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/clients/{rm_uuid}/roles",
        token=bootstrap_token,
    )
    by_name = {role["name"]: role for role in roles if isinstance(role, dict) and "name" in role}
    selected = []
    for name in role_names:
        if name not in by_name:
            raise RuntimeError(f"realm-management role is missing: {name}")
        selected.append(by_name[name])
    account = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/clients/{client_uuid}/service-account-user",
        token=bootstrap_token,
    )
    account_id = str(account["id"])
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/users/{account_id}/role-mappings/clients/{rm_uuid}",
        token=bootstrap_token,
        json_body=selected,
        expected=(204,),
    )


def create_service_account_client(
    base_url: str,
    bootstrap_token: str,
    realm: str,
    client_id: str,
    role_names: tuple[str, ...],
) -> tuple[str, str]:
    _request(
        "POST",
        f"{base_url}/admin/realms/{realm}/clients",
        token=bootstrap_token,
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
            "fullScopeAllowed": True,
        },
        expected=(201,),
    )
    entries = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/clients?clientId={quote(client_id)}",
        token=bootstrap_token,
    )
    matching = [entry for entry in entries if entry.get("clientId") == client_id]
    if len(matching) != 1:
        raise RuntimeError("admin service client lookup did not return one client")
    uuid = str(matching[0]["id"])
    credential = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/clients/{uuid}/client-secret",
        token=bootstrap_token,
    )
    secret = credential.get("value") if isinstance(credential, dict) else None
    if not isinstance(secret, str) or not secret:
        raise RuntimeError("admin service client secret was not returned to isolated fixture")
    _realm_management_roles(base_url, bootstrap_token, realm, uuid, role_names)
    scopes = _request(
        "GET",
        f"{base_url}/admin/realms/{realm}/client-scopes",
        token=bootstrap_token,
    )
    admin_scopes = [scope for scope in scopes if scope.get("name") == "kc-admin-api"]
    if len(admin_scopes) != 1:
        raise RuntimeError("kc-admin-api client scope was not found")
    _request(
        "PUT",
        f"{base_url}/admin/realms/{realm}/clients/{uuid}/default-client-scopes/{admin_scopes[0]['id']}",
        token=bootstrap_token,
        expected=(204,),
    )
    return uuid, secret


def _write_file(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        os.write(descriptor, content.encode("utf-8"))
    finally:
        os.close(descriptor)
    os.chmod(path, 0o600)
    return path


def _admin_sql(real_database: Any, query: str, params: Any = None) -> list[tuple[Any, ...]]:
    connection = real_database.admin_connection(real_database.db_name)
    try:
        rows = connection.execute(query, params).fetchall()
        return [tuple(row) for row in rows]
    finally:
        connection.close()


@dataclass
class SagaStack:
    real_database: Any
    base_url: str
    realm: str
    issuer: str
    suffix: str
    tenant_id: str
    operator_caller_id: str
    bootstrap_token: str = field(repr=False)
    admin_client_id: str
    admin_client_uuid: str
    admin_secret: str = field(repr=False)
    admin_secret_file: Path
    restricted_client_id: str
    restricted_client_secret: str = field(repr=False)
    temp_dir: Path
    scope_config_path: Path
    scope: TenantScopeConfig
    config: SagaConfig
    allowed_roles: tuple[str, ...] = ("view-clients", "query-clients", "manage-clients", "manage-realm")
    audience: str = ""
    owns_realm: bool = True

    def now(self) -> datetime:
        return utc_now_ms()

    def admin_client(self, **kwargs: Any) -> KeycloakAdminClient:
        return KeycloakAdminClient(**kwargs)

    def service(self, **kwargs: Any) -> ClientMappingSagaService:
        return ClientMappingSagaService(self.config, **kwargs)

    def admin_path(self, suffix_path: str) -> str:
        return f"/admin/realms/{self.realm}{suffix_path}"

    def bootstrap_request(
        self,
        method: str,
        suffix_path: str,
        *,
        json_body: Any = None,
        expected: tuple[int, ...] = (200,),
    ) -> Any:
        return _request(
            method,
            f"{self.base_url}/admin/realms/{self.realm}{suffix_path}",
            token=self.bootstrap_token,
            json_body=json_body,
            expected=expected,
        )

    def bootstrap_find_client(self, client_id: str) -> dict[str, Any] | None:
        entries = self.bootstrap_request("GET", f"/clients?clientId={quote(client_id)}")
        matching = [entry for entry in entries if entry.get("clientId") == client_id]
        if len(matching) > 1:
            raise RuntimeError("bootstrap client lookup returned duplicate clients")
        return matching[0] if matching else None

    def bootstrap_get_client(self, client_id: str) -> dict[str, Any] | None:
        entry = self.bootstrap_find_client(client_id)
        if entry is None:
            return None
        return self.bootstrap_request("GET", f"/clients/{entry['id']}")

    def bootstrap_put_client(self, client_id: str, representation: dict[str, Any]) -> None:
        entry = self.bootstrap_find_client(client_id)
        if entry is None:
            raise RuntimeError("bootstrap client was not found")
        self.bootstrap_request(
            "PUT",
            f"/clients/{entry['id']}",
            json_body=representation,
            expected=(204,),
        )

    def bootstrap_patch_client(self, client_id: str, updates: dict[str, Any]) -> None:
        representation = self.bootstrap_get_client(client_id)
        if representation is None:
            raise RuntimeError("bootstrap client was not found")
        representation.update(updates)
        self.bootstrap_put_client(client_id, representation)

    def bootstrap_mappers(self, client_id: str) -> list[dict[str, Any]]:
        entry = self.bootstrap_find_client(client_id)
        if entry is None:
            raise RuntimeError("bootstrap client was not found")
        return self.bootstrap_request("GET", f"/clients/{entry['id']}/protocol-mappers/models")

    def bootstrap_add_mapper(self, client_id: str, mapper: dict[str, Any]) -> None:
        entry = self.bootstrap_find_client(client_id)
        if entry is None:
            raise RuntimeError("bootstrap client was not found")
        self.bootstrap_request(
            "POST",
            f"/clients/{entry['id']}/protocol-mappers/models",
            json_body=mapper,
            expected=(201,),
        )

    def bootstrap_update_mapper(self, client_id: str, mapper: dict[str, Any]) -> None:
        entry = self.bootstrap_find_client(client_id)
        if entry is None:
            raise RuntimeError("bootstrap client was not found")
        self.bootstrap_request(
            "PUT",
            f"/clients/{entry['id']}/protocol-mappers/models/{mapper['id']}",
            json_body=mapper,
            expected=(204,),
        )

    def bootstrap_delete_client(self, client_id: str) -> None:
        """Test-only drift simulation: remove a client with the bootstrap admin."""
        entry = self.bootstrap_find_client(client_id)
        if entry is None:
            return
        self.bootstrap_request("DELETE", f"/clients/{entry['id']}", expected=(204,))

    def ensure_audience_client(self, audience: str) -> str:
        if not isinstance(audience, str) or not audience or any(char.isspace() for char in audience):
            raise RuntimeError("audience must be a non-empty single-token client id")
        if self.bootstrap_find_client(audience) is None:
            self.bootstrap_request(
                "POST",
                "/clients",
                json_body={
                    "clientId": audience,
                    "enabled": True,
                    "protocol": "openid-connect",
                    "publicClient": True,
                    "standardFlowEnabled": False,
                    "directAccessGrantsEnabled": False,
                },
                expected=(201,),
            )
        return audience

    def fetch_token(self, client_id: str, client_secret: str) -> str:
        payload = _request(
            "POST",
            f"{self.issuer}/protocol/openid-connect/token",
            form={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        token = payload.get("access_token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or not token:
            raise RuntimeError("real Keycloak token endpoint did not issue a token")
        return token

    def try_fetch_token(self, client_id: str, client_secret: str) -> str | None:
        try:
            return self.fetch_token(client_id, client_secret)
        except RuntimeError:
            return None

    def oidc_config(self, *, audience: str, client_id: str) -> OidcConfig:
        return OidcConfig(
            issuer=self.issuer,
            allowed_audiences=(audience,),
            allowed_client_ids=(client_id,),
        )

    def resolve_client_token(
        self,
        token: str,
        *,
        audience: str,
        client_id: str,
        tenant_id: str | None = None,
    ) -> Any:
        tenant = tenant_id or self.tenant_id
        now = self.now()
        scope = TrustedTenantScope(tenant_id=tenant, issuer=self.issuer)
        verifier = OidcTokenVerifier(self.oidc_config(audience=audience, client_id=client_id))
        verified = verifier.verify(
            tenant_scope=scope,
            access_token=token,
            expected_audience=audience,
            now=now,
        )
        identity = IdentityService(
            self.real_database.app,
            expected_issuer=self.issuer,
            clock=lambda: now,
        )
        return identity.resolve_principal(
            tenant_scope=scope,
            verified_identity=verified,
            expected_actor_kind="CALLER_ONLY",
        )

    def request(
        self,
        kind: str,
        *,
        idempotency_key: str,
        client_id: str,
        mapping_id: str | None = None,
        caller_id: str | None = None,
        audience: str | None = None,
        secret_output_path: str | None = None,
        not_before: datetime | None = None,
        valid_until: datetime | None = None,
        tenant_id: str | None = None,
    ) -> SagaRequest:
        if kind in {"CREATE", "ROTATE"}:
            now = self.now()
            if not_before is None:
                not_before = now - timedelta(hours=1)
            if valid_until is None:
                valid_until = now + timedelta(hours=1)
            return SagaRequest(
                kind=kind,
                tenant_id=tenant_id or self.tenant_id,
                idempotency_key=idempotency_key,
                mapping_id=mapping_id,
                client_id=client_id,
                caller_id=caller_id or self.operator_caller_id,
                not_before=not_before,
                valid_until=valid_until,
                audience=audience or self.audience,
                secret_output_path=secret_output_path,
            )
        return SagaRequest(
            kind="DISABLE",
            tenant_id=tenant_id or self.tenant_id,
            idempotency_key=idempotency_key,
            mapping_id=mapping_id,
            client_id=client_id,
        )

    def secret_path(self, name: str) -> str:
        return str(self.temp_dir / f"{name}.secret")

    def scope_env(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        env = os.environ.copy()
        env.update(
            {
                "FOUNDATION_SAGA_PROFILE": self.config.profile,
                "FOUNDATION_SAGA_SCOPE_CONFIG_FILE": str(self.scope_config_path),
                "FOUNDATION_DB_HOST": self.real_database.app.db_host,
                "FOUNDATION_DB_PORT": str(self.real_database.app.db_port),
                "FOUNDATION_DB_NAME": self.real_database.app.db_name,
                "FOUNDATION_DB_USER": "foundation_core_app",
                "FOUNDATION_DB_PASSWORD_FILE": str(self.real_database.app.db_password_file),
                "FOUNDATION_DB_SSLMODE": "disable",
                "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "10",
                "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": "60000",
                "FOUNDATION_MIGRATIONS_DIR": str(self.real_database.migrations_dir),
            }
        )
        if extra:
            env.update(extra)
        return env

    def add_admin_client(
        self,
        client_id: str,
        *,
        role_names: tuple[str, ...] = ("view-clients", "query-clients", "manage-clients", "manage-realm"),
    ) -> tuple[str, str]:
        return create_service_account_client(
            self.base_url,
            self.bootstrap_token,
            self.realm,
            client_id,
            role_names,
        )

    def close(self) -> None:
        failures: list[str] = []
        if self.owns_realm:
            try:
                _request(
                    "DELETE",
                    f"{self.base_url}/admin/realms/{self.realm}",
                    token=self.bootstrap_token,
                    expected=(204,),
                )
            except Exception:
                failures.append("realm")
        try:
            shutil.rmtree(self.temp_dir)
        except OSError:
            failures.append("temp")
        if failures:
            raise RuntimeError(f"real Keycloak/tenant fixture cleanup failed: {','.join(failures)}")


@dataclass
class KeycloakRealmFixture:
    base_url: str
    realm: str
    issuer: str
    suffix: str
    bootstrap_token: str = field(repr=False)
    admin_client_id: str = ""
    admin_client_uuid: str = ""
    admin_secret: str = field(default="", repr=False)
    admin_secret_file: Path | None = None
    restricted_client_id: str = ""
    restricted_client_secret: str = field(default="", repr=False)
    temp_dir: Path | None = None

    def close(self) -> None:
        failures: list[str] = []
        try:
            _request(
                "DELETE",
                f"{self.base_url}/admin/realms/{self.realm}",
                token=self.bootstrap_token,
                expected=(204,),
            )
        except Exception:
            failures.append("realm")
        if self.temp_dir is not None:
            try:
                shutil.rmtree(self.temp_dir)
            except OSError:
                failures.append("temp")
        if failures:
            raise RuntimeError(f"real Keycloak realm fixture cleanup failed: {','.join(failures)}")


def create_keycloak_realm(prefix: str) -> KeycloakRealmFixture:
    base_url = keycloak_base_url()
    bootstrap_token = bootstrap_admin_token(base_url)
    suffix = secrets.token_hex(4)
    realm = f"{prefix}-{suffix}"
    issuer = f"{base_url}/realms/{realm}"
    temp_dir = Path(tempfile.mkdtemp(prefix=f"foundation-t08-{suffix}-", dir=os.environ.get("TMPDIR")))
    os.chmod(temp_dir, 0o700)
    created = False
    try:
        _request(
            "POST",
            f"{base_url}/admin/realms",
            token=bootstrap_token,
            json_body={"realm": realm, "enabled": True},
            expected=(201,),
        )
        created = True
        admin_client_id = f"foundation-saga-admin-{suffix}"
        admin_uuid, admin_secret = create_service_account_client(
            base_url,
            bootstrap_token,
            realm,
            admin_client_id,
            ("view-clients", "query-clients", "manage-clients", "manage-realm"),
        )
        restricted_client_id = f"foundation-saga-viewer-{suffix}"
        _restricted_uuid, restricted_secret = create_service_account_client(
            base_url,
            bootstrap_token,
            realm,
            restricted_client_id,
            ("view-clients", "query-clients"),
        )
        admin_secret_file = _write_file(temp_dir / "admin.secret", admin_secret)
        _create_audience_client(base_url, bootstrap_token, realm, f"audience-{suffix}")
        return KeycloakRealmFixture(
            base_url=base_url,
            realm=realm,
            issuer=issuer,
            suffix=suffix,
            bootstrap_token=bootstrap_token,
            admin_client_id=admin_client_id,
            admin_client_uuid=admin_uuid,
            admin_secret=admin_secret,
            admin_secret_file=admin_secret_file,
            restricted_client_id=restricted_client_id,
            restricted_client_secret=restricted_secret,
            temp_dir=temp_dir,
        )
    except Exception:
        if created:
            try:
                _request(
                    "DELETE",
                    f"{base_url}/admin/realms/{realm}",
                    token=bootstrap_token,
                    expected=(204,),
                )
            except Exception:
                pass
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise


def attach_saga_stack(
    realm: KeycloakRealmFixture,
    real_database: Any,
    *,
    tenant_id: str | None = None,
    seed: bool = True,
    seed_caller: bool = True,
    scope_overrides: Mapping[str, Any] | None = None,
    admin_client_id: str | None = None,
    admin_client_secret: str | None = None,
) -> SagaStack:
    migrations.migrate(real_database.migrator, real_database.migrations_dir)
    align_database_acl(real_database)
    assert realm.admin_secret_file is not None and realm.temp_dir is not None
    suffix = tenant_id or f"tenant-{secrets.token_hex(4)}"
    temp_dir = Path(tempfile.mkdtemp(prefix=f"saga-{suffix}-", dir=str(realm.temp_dir)))
    os.chmod(temp_dir, 0o700)
    if admin_client_id is None:
        resolved_admin_id = realm.admin_client_id
        resolved_admin_secret = realm.admin_secret
        resolved_secret_file = realm.admin_secret_file
        resolved_admin_uuid = realm.admin_client_uuid
    else:
        if admin_client_secret is None:
            raise RuntimeError("admin_client_secret is required with admin_client_id")
        resolved_admin_id = admin_client_id
        resolved_admin_secret = admin_client_secret
        resolved_secret_file = _write_file(temp_dir / "admin.secret", admin_client_secret)
        resolved_admin_uuid = ""
    overrides = dict(scope_overrides or {})
    scope_kwargs: dict[str, Any] = dict(
        tenant_id=suffix,
        issuer=realm.issuer,
        realm=realm.realm,
        admin_base_url=realm.base_url,
        admin_client_id=resolved_admin_id,
        admin_client_secret=resolved_admin_secret,
        admin_client_secret_file=resolved_secret_file,
        operator_caller_id="operator",
        evidence_observer="foundation-saga-test",
        lease_ttl_seconds=30,
        max_attempts=3,
        retry_base_seconds=0,
        retry_max_seconds=0,
        deadline_seconds=600,
    )
    scope_kwargs.update(overrides)
    scope = build_scope(**scope_kwargs)
    scope_config_path = write_scope_file(temp_dir / "scopes.json", [scope_document_entry(scope)])
    config = SagaConfig(profile="isolated-local", db=real_database.app, scopes=(scope,))
    if seed:
        seed_foundation_identity(
            real_database,
            tenant_id=scope.tenant_id,
            issuer=realm.issuer,
            caller_id=scope.operator_caller_id,
            put_caller=seed_caller,
        )
    return SagaStack(
        real_database=real_database,
        base_url=realm.base_url,
        realm=realm.realm,
        issuer=realm.issuer,
        suffix=realm.suffix,
        tenant_id=scope.tenant_id,
        operator_caller_id=scope.operator_caller_id,
        bootstrap_token=realm.bootstrap_token,
        admin_client_id=resolved_admin_id,
        admin_client_uuid=resolved_admin_uuid,
        admin_secret=resolved_admin_secret,
        admin_secret_file=resolved_secret_file,
        restricted_client_id=realm.restricted_client_id,
        restricted_client_secret=realm.restricted_client_secret,
        temp_dir=temp_dir,
        scope_config_path=scope_config_path,
        scope=scope,
        config=config,
        audience=f"audience-{realm.suffix}",
        owns_realm=False,
    )


def seed_foundation_identity(
    real_database: Any,
    *,
    tenant_id: str,
    issuer: str,
    caller_id: str = "operator",
    put_caller: bool = True,
    not_before: datetime | None = None,
    valid_until: datetime | None = None,
) -> None:
    now = utc_now_ms()
    if not_before is None:
        not_before = now - timedelta(hours=2)
    if valid_until is None:
        valid_until = now + timedelta(hours=4)
    identity = IdentityService(real_database.app, expected_issuer=issuer, clock=utc_now_ms)
    context = CommandContext(
        tenant_id=tenant_id,
        caller_id=caller_id,
        operation_id="seed_tenant",
        idempotency_key=f"seed-tenant:{tenant_id}",
        effective_now=now,
    )
    identity.put_tenant(context)
    if put_caller:
        identity.put_caller(
            CommandContext(
                tenant_id=tenant_id,
                caller_id=caller_id,
                operation_id="seed_caller",
                idempotency_key=f"seed-caller:{tenant_id}:{caller_id}",
                effective_now=now,
            ),
            caller_id,
            state=IdentityState.ACTIVE,
            not_before=not_before,
            valid_until=valid_until,
        )


def seed_foundation_caller(
    real_database: Any,
    *,
    tenant_id: str,
    issuer: str,
    caller_id: str = "operator",
    not_before: datetime | None = None,
    valid_until: datetime | None = None,
) -> None:
    now = utc_now_ms()
    if not_before is None:
        not_before = now - timedelta(hours=2)
    if valid_until is None:
        valid_until = now + timedelta(hours=4)
    identity = IdentityService(real_database.app, expected_issuer=issuer, clock=utc_now_ms)
    identity.put_caller(
        CommandContext(
            tenant_id=tenant_id,
            caller_id=caller_id,
            operation_id="seed_caller",
            idempotency_key=f"seed-caller:{tenant_id}:{caller_id}",
            effective_now=now,
        ),
        caller_id,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )


def build_scope(
    *,
    tenant_id: str,
    issuer: str,
    realm: str,
    admin_base_url: str,
    admin_client_id: str,
    admin_client_secret: str,
    admin_client_secret_file: Path,
    operator_caller_id: str = "operator",
    evidence_observer: str = "foundation-saga-test",
    lease_ttl_seconds: int = 30,
    max_attempts: int = 3,
    retry_base_seconds: int = 0,
    retry_max_seconds: int = 0,
    deadline_seconds: int = 600,
    admin_timeout_seconds: float = 5.0,
    admin_max_response_bytes: int = 1_048_576,
    token_cache_ttl_seconds: int = 240,
    max_client_pages: int = 20,
    max_clients: int = 500,
) -> TenantScopeConfig:
    return TenantScopeConfig(
        tenant_id=tenant_id,
        issuer=issuer,
        realm=realm,
        admin_base_url=admin_base_url,
        admin_realm=realm,
        admin_client_id=admin_client_id,
        admin_client_secret=admin_client_secret,
        admin_client_secret_file=admin_client_secret_file,
        operator_caller_id=operator_caller_id,
        evidence_observer=evidence_observer,
        lease_ttl_seconds=lease_ttl_seconds,
        max_attempts=max_attempts,
        retry_base_seconds=retry_base_seconds,
        retry_max_seconds=retry_max_seconds,
        deadline_seconds=deadline_seconds,
        admin_timeout_seconds=admin_timeout_seconds,
        admin_max_response_bytes=admin_max_response_bytes,
        token_cache_ttl_seconds=token_cache_ttl_seconds,
        max_client_pages=max_client_pages,
        max_clients=max_clients,
    )


def write_scope_file(
    path: Path,
    scopes: list[Mapping[str, Any]],
) -> Path:
    document = {"schema": SCOPE_CONFIG_SCHEMA, "scopes": list(scopes)}
    return _write_file(path, json.dumps(document, sort_keys=True, separators=(",", ":")))


def scope_document_entry(scope: TenantScopeConfig) -> dict[str, Any]:
    return {
        "tenant_id": scope.tenant_id,
        "issuer": scope.issuer,
        "realm": scope.realm,
        "admin_base_url": scope.admin_base_url,
        "admin_realm": scope.admin_realm,
        "admin_client_id": scope.admin_client_id,
        "admin_client_secret_file": str(scope.admin_client_secret_file),
        "operator_caller_id": scope.operator_caller_id,
        "evidence_observer": scope.evidence_observer,
        "lease_ttl_seconds": scope.lease_ttl_seconds,
        "max_attempts": scope.max_attempts,
        "retry_base_seconds": scope.retry_base_seconds,
        "retry_max_seconds": scope.retry_max_seconds,
        "deadline_seconds": scope.deadline_seconds,
        "admin_timeout_seconds": scope.admin_timeout_seconds,
        "admin_max_response_bytes": scope.admin_max_response_bytes,
        "token_cache_ttl_seconds": scope.token_cache_ttl_seconds,
        "max_client_pages": scope.max_client_pages,
        "max_clients": scope.max_clients,
    }


def align_database_acl(real_database: Any) -> None:
    admin = real_database.admin_connection()
    try:
        database = psycopg_sql.Identifier(real_database.db_name)
        admin.execute(psycopg_sql.SQL("ALTER DATABASE {} OWNER TO foundation_migrator").format(database))
        admin.execute(psycopg_sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(database))
        for role in ("foundation_core_app", "foundation_trust_publisher", "foundation_keycloak"):
            admin.execute(
                psycopg_sql.SQL("REVOKE ALL ON DATABASE {} FROM {}").format(
                    database, psycopg_sql.Identifier(role)
                )
            )
        admin.execute(
            psycopg_sql.SQL("GRANT CONNECT ON DATABASE {} TO foundation_core_app").format(database)
        )
        admin.execute(
            psycopg_sql.SQL("GRANT CONNECT ON DATABASE {} TO foundation_trust_publisher").format(database)
        )
    finally:
        admin.close()


def create_saga_stack(
    real_database: Any,
    *,
    prefix: str,
    seed: bool = True,
    seed_caller: bool = True,
    scope_overrides: Mapping[str, Any] | None = None,
) -> SagaStack:
    migrations.migrate(real_database.migrator, real_database.migrations_dir)
    align_database_acl(real_database)
    base_url = keycloak_base_url()
    bootstrap_token = bootstrap_admin_token(base_url)
    suffix = secrets.token_hex(4)
    realm = f"{prefix}-{suffix}"
    issuer = f"{base_url}/realms/{realm}"
    created_realm = False
    temp_dir = Path(tempfile.mkdtemp(prefix=f"foundation-t08-{suffix}-", dir=os.environ.get("TMPDIR")))
    os.chmod(temp_dir, 0o700)
    try:
        _request(
            "POST",
            f"{base_url}/admin/realms",
            token=bootstrap_token,
            json_body={"realm": realm, "enabled": True},
            expected=(201,),
        )
        created_realm = True
        admin_client_id = f"foundation-saga-admin-{suffix}"
        admin_uuid, admin_secret = create_service_account_client(
            base_url,
            bootstrap_token,
            realm,
            admin_client_id,
            ("view-clients", "query-clients", "manage-clients", "manage-realm"),
        )
        restricted_client_id = f"foundation-saga-viewer-{suffix}"
        restricted_uuid, restricted_secret = create_service_account_client(
            base_url,
            bootstrap_token,
            realm,
            restricted_client_id,
            ("view-clients", "query-clients"),
        )
        _create_audience_client(base_url, bootstrap_token, realm, f"audience-{suffix}")
        admin_secret_file = _write_file(temp_dir / "admin.secret", admin_secret)
        tenant_id = f"tenant-{suffix}"
        overrides = dict(scope_overrides or {})
        scope_kwargs: dict[str, Any] = dict(
            tenant_id=tenant_id,
            issuer=issuer,
            realm=realm,
            admin_base_url=base_url,
            admin_client_id=admin_client_id,
            admin_client_secret=admin_secret,
            admin_client_secret_file=admin_secret_file,
            operator_caller_id="operator",
            evidence_observer="foundation-saga-test",
            lease_ttl_seconds=30,
            max_attempts=3,
            retry_base_seconds=0,
            retry_max_seconds=0,
            deadline_seconds=600,
        )
        scope_kwargs.update(overrides)
        scope = build_scope(**scope_kwargs)
        scope_config_path = write_scope_file(temp_dir / "scopes.json", [scope_document_entry(scope)])
        config = SagaConfig(profile="isolated-local", db=real_database.app, scopes=(scope,))
        if seed:
            seed_foundation_identity(
                real_database,
                tenant_id=tenant_id,
                issuer=issuer,
                caller_id=scope.operator_caller_id,
                put_caller=seed_caller,
            )
        return SagaStack(
            real_database=real_database,
            base_url=base_url,
            realm=realm,
            issuer=issuer,
            suffix=suffix,
            tenant_id=tenant_id,
            operator_caller_id=scope.operator_caller_id,
            bootstrap_token=bootstrap_token,
            admin_client_id=admin_client_id,
            admin_client_uuid=admin_uuid,
            admin_secret=admin_secret,
            admin_secret_file=admin_secret_file,
            restricted_client_id=restricted_client_id,
            restricted_client_secret=restricted_secret,
            temp_dir=temp_dir,
            scope_config_path=scope_config_path,
            scope=scope,
            config=config,
            audience=f"audience-{suffix}",
        )
    except Exception:
        if created_realm:
            try:
                _request(
                    "DELETE",
                    f"{base_url}/admin/realms/{realm}",
                    token=bootstrap_token,
                    expected=(204,),
                )
            except Exception:
                pass
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise


def admin_query(real_database: Any, query: str, params: Any = None) -> list[tuple[Any, ...]]:
    rows = _admin_sql(real_database, query, params)
    if params is None:
        return rows
    return rows


def admin_update_lease_expired(
    real_database: Any,
    *,
    tenant_id: str,
    work_kind: str,
    work_id: str,
) -> None:
    connection = real_database.admin_connection(real_database.db_name)
    try:
        connection.execute(
            "UPDATE foundation_identity.work_leases "
            "SET expires_at = clock_timestamp() - interval '1 second', updated_at = clock_timestamp() "
            "WHERE tenant_id = %s AND work_kind = %s AND work_id = %s",
            (tenant_id, work_kind, work_id),
        )
    finally:
        connection.close()


def admin_set_deadline_past(real_database: Any, *, tenant_id: str, saga_id: str) -> None:
    connection = real_database.admin_connection(real_database.db_name)
    try:
        connection.execute(
            "UPDATE foundation_identity.client_sagas "
            "SET deadline_at = clock_timestamp() - interval '1 second', revision = revision + 1 "
            "WHERE tenant_id = %s AND saga_id = %s",
            (tenant_id, saga_id),
        )
    finally:
        connection.close()


def count_rows(real_database: Any, table: str, tenant_id: str, extra: str = "", params: tuple[Any, ...] = ()) -> int:
    connection = real_database.admin_connection(real_database.db_name)
    try:
        row = connection.execute(
            f"SELECT count(*) FROM foundation_identity.{table} WHERE tenant_id = %s {extra}",
            (tenant_id, *params),
        ).fetchone()
        return int(row[0]) if row else 0
    finally:
        connection.close()
