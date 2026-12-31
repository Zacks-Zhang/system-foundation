from __future__ import annotations

import json
import threading
import time
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

import pytest

from foundation_core.identity_saga import keycloak_admin as admin_module
from foundation_core.identity_saga.config import TenantScopeConfig
from foundation_core.identity_saga.keycloak_admin import KeycloakAdminClient
from foundation_core.identity_saga.models import KeycloakClientConfig, SagaError
from saga_support import build_scope, create_saga_stack


UNKNOWN_UUID = "00000000-0000-0000-0000-000000000000"


@pytest.fixture
def stack(real_database: Any) -> Iterator[Any]:
    created = create_saga_stack(real_database, prefix="foundation-t08-admin")
    try:
        yield created
    finally:
        created.close()


class _CountingAdmin(KeycloakAdminClient):
    def __init__(self) -> None:
        super().__init__()
        self.token_fetches = 0

    def _fetch_token(self, scope: TenantScopeConfig) -> str:
        self.token_fetches += 1
        return super()._fetch_token(scope)


def _client_config(stack: Any, client_id: str, *, audience: str | None = None) -> KeycloakClientConfig:
    return KeycloakClientConfig(
        issuer=stack.issuer,
        realm=stack.realm,
        client_id=client_id,
        audience=audience or stack.audience,
        tenant_id=stack.tenant_id,
        mapping_id="mapping-admin",
    )


def test_real_keycloak_admin_client_full_lifecycle_without_delete(stack: Any) -> None:
    scope = stack.scope
    admin = KeycloakAdminClient()
    client_id = f"client-{stack.suffix}"
    config = _client_config(stack, client_id)
    assert admin.lookup_client(scope, client_id) is None

    uuid = admin.create_client(scope, config)
    assert uuid
    readback = admin.lookup_client(scope, client_id)
    assert readback is not None
    assert readback.client_uuid == uuid
    assert readback.managed is True
    assert readback.enabled is True
    assert readback.projection_valid is True
    assert readback.config_digest == config.digest()
    assert readback.matches(config.digest())

    raw = stack.bootstrap_get_client(client_id)
    assert raw is not None
    assert raw["enabled"] is True
    assert raw["publicClient"] is False
    assert raw["serviceAccountsEnabled"] is True
    assert raw["fullScopeAllowed"] is False
    assert raw["attributes"]["foundation.managed_by"] == "foundation-saga"
    assert raw["attributes"]["foundation.mapping_id"] == "mapping-admin"
    assert raw["attributes"]["foundation.tenant_id"] == stack.tenant_id
    mappers = stack.bootstrap_mappers(client_id)
    assert [mapper["name"] for mapper in mappers] == ["foundation-audience"]
    assert mappers[0]["protocolMapper"] == "oidc-audience-mapper"
    assert mappers[0]["config"]["included.client.audience"] == stack.audience

    assert admin.create_client(scope, config) == uuid
    with pytest.raises(SagaError) as error:
        admin.create_client(scope, _client_config(stack, client_id, audience=stack.audience + "-other"))
    assert error.value.code == "client_state_mismatch"

    secret = admin.get_client_secret(scope, uuid)
    assert stack.try_fetch_token(client_id, secret) is not None
    rotated_config = _client_config(stack, client_id, audience=stack.audience + "-v2")
    admin.update_client(scope, uuid, rotated_config)
    readback = admin.readback_client(scope, client_id)
    assert readback is not None and readback.matches(rotated_config.digest())
    assert stack.try_fetch_token(client_id, secret) is not None

    rotated_secret = admin.regenerate_client_secret(scope, uuid)
    assert rotated_secret != secret
    assert stack.try_fetch_token(client_id, secret) is None
    assert stack.try_fetch_token(client_id, rotated_secret) is not None
    assert admin.get_client_secret(scope, uuid) == rotated_secret

    page = admin.list_client_page(scope, first=0, max_results=100)
    entry = next(item for item in page if item["client_id"] == client_id)
    assert set(entry) == {"client_uuid", "client_id", "enabled"}
    assert entry == {"client_uuid": uuid, "client_id": client_id, "enabled": True}
    for first, maximum in ((-1, 100), (0, 0), (0, 1001), (True, 100)):
        with pytest.raises(SagaError) as error:
            admin.list_client_page(scope, first=first, max_results=maximum)
        assert error.value.code == "validation_error"

    admin.disable_client(scope, uuid)
    disabled = admin.lookup_client(scope, client_id)
    assert disabled is not None and disabled.enabled is False
    assert stack.try_fetch_token(client_id, rotated_secret) is None
    admin.disable_client(scope, uuid)

    assert admin.readback_client(scope, "missing-client") is None
    admin.disable_client(scope, UNKNOWN_UUID)
    with pytest.raises(SagaError) as error:
        admin.get_client_secret(scope, UNKNOWN_UUID)
    assert error.value.code == "client_not_found"

    unmanaged_id = f"unmanaged-{stack.suffix}"
    stack.bootstrap_request(
        "POST",
        "/clients",
        json_body={
            "clientId": unmanaged_id,
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": True,
        },
        expected=(201,),
    )
    unmanaged_entry = stack.bootstrap_find_client(unmanaged_id)
    assert unmanaged_entry is not None
    with pytest.raises(SagaError) as error:
        admin.update_client(
            scope,
            str(unmanaged_entry["id"]),
            _client_config(stack, unmanaged_id),
        )
    assert error.value.code == "client_state_mismatch"


def test_real_keycloak_admin_negative_auth_403_cache_and_no_secret_leak(stack: Any) -> None:
    scope = stack.scope
    package_dir = Path(admin_module.__file__).resolve().parent
    for source in package_dir.glob("*.py"):
        assert "DELETE" not in source.read_text(encoding="utf-8"), source.name

    wrong_scope = replace(scope, admin_client_secret="wrong-admin-secret-value")
    wrong_admin = KeycloakAdminClient()
    with pytest.raises(SagaError) as error:
        wrong_admin.lookup_client(wrong_scope, "missing-client")
    assert error.value.code == "keycloak_auth_failed"
    assert "wrong-admin-secret-value" not in str(error.value)
    assert "wrong-admin-secret-value" not in repr(wrong_admin)

    restricted_scope = replace(
        scope,
        admin_client_id=stack.restricted_client_id,
        admin_client_secret=stack.restricted_client_secret,
    )
    restricted_admin = _CountingAdmin()
    assert restricted_admin.lookup_client(restricted_scope, "missing-client") is None
    assert restricted_admin.token_fetches == 1
    assert restricted_admin.lookup_client(restricted_scope, "missing-client") is None
    assert restricted_admin.token_fetches == 1
    with pytest.raises(SagaError) as error:
        restricted_admin.create_client(
            restricted_scope,
            _client_config(stack, f"client-{stack.suffix}"),
        )
    assert error.value.code == "keycloak_auth_failed"
    assert stack.restricted_client_secret not in str(error.value)
    assert "Bearer" not in repr(restricted_admin)
    assert "Bearer" not in str(error.value)


class _TransportHandler(BaseHTTPRequestHandler):
    mode = "ok"
    lock = threading.Lock()
    token_posts = 0
    client_gets = 0

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, status: int, content_type: str, body: bytes, *, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _token(self) -> None:
        mode = self.mode
        if mode == "timeout":
            time.sleep(1.0)
            self._send(200, "application/json", b'{"access_token":"token","expires_in":60,"token_type":"Bearer"}')
            return
        if mode == "token_503":
            self._send(503, "application/json", b'{"error":"temporarily_unavailable"}')
            return
        if mode == "token_401":
            self._send(401, "application/json", b'{"error":"invalid_client"}')
            return
        if mode == "token_malformed":
            self._send(200, "application/json", b"{not-json")
            return
        if mode == "token_wrong_type":
            self._send(200, "text/html", b"<html>no</html>")
            return
        if mode == "token_oversize":
            self._send(200, "application/json", b'{"access_token":"' + b"a" * 4096 + b'"}')
            return
        if mode == "401_retry_once":
            with self.lock:
                type(self).token_posts += 1
                count = type(self).token_posts
            token = "token-1" if count == 1 else "token-2"
            self._send(
                200,
                "application/json",
                json.dumps({"access_token": token, "expires_in": 60, "token_type": "Bearer"}).encode(),
            )
            return
        self._send(200, "application/json", b'{"access_token":"token","expires_in":60,"token_type":"Bearer"}')

    def _clients(self) -> None:
        mode = self.mode
        if mode == "401_retry_once":
            with self.lock:
                type(self).client_gets += 1
                count = type(self).client_gets
            if self.headers.get("Authorization") == "Bearer token-1":
                self._send(401, "application/json", b'{"error":"unauthorized"}')
                return
            assert count == 2
            self._send(200, "application/json", b"[]")
            return
        if mode == "redirect":
            self._send(302, "", b"", headers={"Location": "http://127.0.0.1:1/evil"})
            return
        if mode == "clients_malformed":
            self._send(200, "application/json", b"[not-json")
            return
        if mode == "clients_wrong_type":
            self._send(200, "text/html", b"<html>no</html>")
            return
        if mode == "clients_oversize":
            self._send(200, "application/json", b"[" + b" " * 4096 + b"]")
            return
        self._send(200, "application/json", b"[]")

    def do_POST(self) -> None:
        if self.path == "/realms/foundation/protocol/openid-connect/token":
            self._token()
            return
        self._send(404, "application/json", b"{}")

    def do_GET(self) -> None:
        if self.path.startswith("/admin/realms/foundation/clients"):
            self._clients()
            return
        self._send(404, "application/json", b"{}")


def _run_transport_case(mode: str, tmp_path: Path, expected: str) -> None:
    _TransportHandler.mode = mode
    _TransportHandler.token_posts = 0
    _TransportHandler.client_gets = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _TransportHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        secret_file = tmp_path / f"{mode}.secret"
        secret_file.write_text("admin-secret", encoding="utf-8")
        secret_file.chmod(0o600)
        scope = build_scope(
            tenant_id="acme",
            issuer=f"http://127.0.0.1:{port}/realms/foundation",
            realm="foundation",
            admin_base_url=f"http://127.0.0.1:{port}",
            admin_client_id="foundation-saga-admin",
            admin_client_secret="admin-secret",
            admin_client_secret_file=secret_file,
            admin_timeout_seconds=0.5,
            admin_max_response_bytes=1024,
        )
        admin = KeycloakAdminClient()
        with pytest.raises(SagaError) as error:
            admin.lookup_client(scope, "client-a")
        assert error.value.code == expected
        if mode == "401_retry_once":
            assert _TransportHandler.token_posts == 2
            assert _TransportHandler.client_gets == 2
        assert "admin-secret" not in str(error.value)
        assert "token-1" not in str(error.value)
        assert "token-2" not in str(error.value)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("redirect", "keycloak_protocol_error"),
        ("clients_malformed", "keycloak_protocol_error"),
        ("clients_wrong_type", "keycloak_protocol_error"),
        ("clients_oversize", "keycloak_protocol_error"),
        ("timeout", "keycloak_unavailable"),
        ("token_503", "keycloak_unavailable"),
        ("token_401", "keycloak_auth_failed"),
        ("token_malformed", "keycloak_protocol_error"),
        ("token_wrong_type", "keycloak_protocol_error"),
        ("token_oversize", "keycloak_protocol_error"),
        ("401_retry_once", "keycloak_unavailable"),
    ],
)
def test_transport_fail_closed_with_loopback_harness_not_keycloak(
    mode: str,
    expected: str,
    tmp_path: Path,
) -> None:
    if mode == "401_retry_once":
        # The retry succeeds with an empty page; exercise the retry count separately.
        _TransportHandler.mode = mode
        _TransportHandler.token_posts = 0
        _TransportHandler.client_gets = 0
        server = ThreadingHTTPServer(("127.0.0.1", 0), _TransportHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            secret_file = tmp_path / "retry.secret"
            secret_file.write_text("admin-secret", encoding="utf-8")
            secret_file.chmod(0o600)
            scope = build_scope(
                tenant_id="acme",
                issuer=f"http://127.0.0.1:{port}/realms/foundation",
                realm="foundation",
                admin_base_url=f"http://127.0.0.1:{port}",
                admin_client_id="foundation-saga-admin",
                admin_client_secret="admin-secret",
                admin_client_secret_file=secret_file,
                admin_timeout_seconds=0.5,
                admin_max_response_bytes=1024,
            )
            assert KeycloakAdminClient().lookup_client(scope, "client-a") is None
            assert _TransportHandler.token_posts == 2
            assert _TransportHandler.client_gets == 2
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        return
    _run_transport_case(mode, tmp_path, expected)
