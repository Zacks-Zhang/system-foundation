"""Real-process and HTTP helpers for the T15 joint acceptance stack.

Drives the real Portal BFF PKCE login through HTTP (Keycloak login form and
callback), starts/stop real API/worker/BFF/View API processes, runs the real
T10 maintenance CLI and controls the unique task Compose project for fault
injection. Missing components or environment variables fail closed.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping


REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = Path(__file__).resolve().parent / "foundation_fixture.py"
PORTAL_CLI = REPO_ROOT / "portal" / "bff" / "dist" / "cli.js"

REQUIRED_ENV = (
    "FOUNDATION_TEST_BOOTSTRAP_HOST",
    "FOUNDATION_TEST_BOOTSTRAP_PORT",
    "FOUNDATION_TEST_CORE_DB_NAME",
    "FOUNDATION_TEST_CORE_APP_PASSWORD_FILE",
    "FOUNDATION_TEST_TRUST_PUBLISHER_PASSWORD_FILE",
    "FOUNDATION_TEST_KEYCLOAK_HTTP_PORT",
    "FOUNDATION_TEST_KEYCLOAK_MANAGEMENT_PORT",
    "FOUNDATION_TEST_MIGRATIONS_DIR",
    "KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME",
    "KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD",
)


class StackError(RuntimeError):
    pass


def require_stack_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    values = dict(os.environ if env is None else env)
    missing = [name for name in REQUIRED_ENV if not values.get(name)]
    if missing:
        raise StackError(f"real component test environment is incomplete: {', '.join(missing)}")
    if "FOUNDATION_INTEGRATION_COMPOSE_PROJECT" not in values:
        raise StackError("FOUNDATION_INTEGRATION_COMPOSE_PROJECT is required; run through integration/scripts/ci.sh")
    return values


def api_bin() -> str:
    value = os.environ.get("FOUNDATION_API_BIN")
    if value:
        return value
    return str(REPO_ROOT / "api" / ".venv" / "bin" / "foundation-api")


def worker_bin() -> str:
    value = os.environ.get("FOUNDATION_WORKER_BIN")
    if value:
        return value
    return str(REPO_ROOT / "api" / ".venv" / "bin" / "foundation-worker")


def pick_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_port(host: str, port: int, *, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return
        except OSError:
            if time.monotonic() >= deadline:
                raise StackError(f"port did not become ready: {host}:{port}") from None
            time.sleep(0.1)


def wait_for_http(url: str, *, timeout: float = 30.0, accept: tuple[int, ...] = (200,)) -> None:
    deadline = time.monotonic() + timeout
    last_error: str | None = None
    while True:
        try:
            request = urllib.request.Request(url, method="GET")
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
            try:
                with opener.open(request, timeout=2) as response:
                    status = response.status
            except urllib.error.HTTPError as error:
                status = error.code
                error.close()
            if status in accept:
                return
            last_error = f"status={status}"
        except Exception as error:  # noqa: BLE001 - probe reports failure
            last_error = type(error).__name__
        if time.monotonic() >= deadline:
            raise StackError(f"HTTP endpoint did not become ready: {url} ({last_error})")
        time.sleep(0.1)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise StackError("HTTP redirect is not followed by this helper")


@dataclass
class HttpResponse:
    status: int
    headers: list[tuple[str, str]]
    body: bytes

    def header(self, name: str) -> str | None:
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return None

    def header_values(self, name: str) -> list[str]:
        lowered = name.lower()
        return [value for key, value in self.headers if key.lower() == lowered]

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


def raw_http(
    host: str,
    port: int,
    method: str,
    target: str,
    *,
    headers: list[tuple[str, str]] | None = None,
    body: bytes | None = None,
    timeout: float = 20.0,
) -> HttpResponse:
    connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        connection.putrequest(method, target, skip_host=False, skip_accept_encoding=True)
        for name, value in headers or []:
            connection.putheader(name, value)
        if body is not None:
            connection.putheader("Content-Length", str(len(body)))
        connection.endheaders()
        if body:
            connection.send(body)
        response = connection.getresponse()
        payload = response.read()
        return HttpResponse(response.status, list(response.getheaders()), payload)
    finally:
        connection.close()


def http_json(
    host: str,
    port: int,
    method: str,
    target: str,
    *,
    headers: list[tuple[str, str]] | None = None,
    json_body: Any = None,
    timeout: float = 20.0,
) -> HttpResponse:
    pairs = list(headers or [])
    body: bytes | None = None
    if json_body is not None:
        body = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        pairs.append(("Content-Type", "application/json"))
    return raw_http(host, port, method, target, headers=pairs, body=body, timeout=timeout)


def keycloak_token(
    token_endpoint: str,
    form: dict[str, str],
    *,
    timeout: float = 20.0,
) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(token_endpoint)
    response = raw_http(
        parsed.hostname or "127.0.0.1",
        parsed.port or 80,
        "POST",
        parsed.path,
        headers=[("Content-Type", "application/x-www-form-urlencoded"), ("Accept", "application/json")],
        body=urllib.parse.urlencode(form).encode("utf-8"),
        timeout=timeout,
    )
    if response.status != 200:
        raise StackError(f"Keycloak token request failed with HTTP {response.status}")
    payload = response.json()
    if not isinstance(payload, dict) or not payload.get("access_token"):
        raise StackError("Keycloak token response is malformed")
    return payload


def client_credentials_token(state: Mapping[str, Any], client_id: str, secret_file: str) -> str:
    secret = Path(secret_file).read_text(encoding="utf-8").rstrip("\n")
    payload = keycloak_token(
        f"{state['issuer']}/protocol/openid-connect/token",
        {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": secret,
        },
    )
    return str(payload["access_token"])


def password_token(
    state: Mapping[str, Any],
    client_id: str,
    secret_file: str,
    username: str,
    password: str,
    *,
    scope: str = "openid",
) -> dict[str, Any]:
    secret = Path(secret_file).read_text(encoding="utf-8").rstrip("\n")
    return keycloak_token(
        f"{state['issuer']}/protocol/openid-connect/token",
        {
            "grant_type": "password",
            "client_id": client_id,
            "client_secret": secret,
            "username": username,
            "password": password,
            "scope": scope,
        },
    )


def refresh_token_request(state: Mapping[str, Any], refresh_token: str, *, client_id: str, secret_file: str) -> int:
    secret = Path(secret_file).read_text(encoding="utf-8").rstrip("\n")
    parsed = urllib.parse.urlsplit(f"{state['issuer']}/protocol/openid-connect/token")
    response = raw_http(
        parsed.hostname or "127.0.0.1",
        parsed.port or 80,
        "POST",
        parsed.path,
        headers=[("Content-Type", "application/x-www-form-urlencoded"), ("Accept", "application/json")],
        body=urllib.parse.urlencode(
            {
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": client_id,
                "client_secret": secret,
            }
        ).encode("utf-8"),
    )
    return response.status


def run_fixture(args: list[str], *, env: Mapping[str, str] | None = None) -> dict[str, Any]:
    result = subprocess.run(
        [sys.executable, str(FIXTURE_PATH), *args],
        cwd=REPO_ROOT,
        env=dict(os.environ if env is None else env),
        text=True,
        capture_output=True,
        check=False,
        timeout=180,
    )
    if result.returncode != 0:
        detail = (result.stderr or "").strip().splitlines()
        raise StackError(f"foundation_fixture {args[0]} failed: {(detail[-1] if detail else 'unknown')[:200]}")
    try:
        return json.loads(result.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise StackError("foundation_fixture returned malformed output") from None


@dataclass
class Fixture:
    workdir: Path
    state: dict[str, Any]
    data: dict[str, Any]

    @property
    def state_file(self) -> str:
        return str(self.state_file_path)

    state_file_path: Path

    def identity_op(self, op: str) -> dict[str, Any]:
        return run_fixture(["identity-op", "--state", str(self.state_file_path), "--op", op])

    def cleanup(self) -> None:
        try:
            run_fixture(["cleanup", "--state", str(self.state_file_path)])
        finally:
            pass


def setup_fixture(env: Mapping[str, str] | None = None, *, redirect_uris: list[str]) -> Fixture:
    values = require_stack_env(env)
    base = Path(values.get("TMPDIR") or tempfile.gettempdir()).resolve()
    base.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="t15-fixture-", dir=str(base)))
    os.chmod(workdir, 0o700)
    args = ["setup", "--workdir", str(workdir)]
    for uri in redirect_uris:
        args.extend(["--redirect-uri", uri])
    data = run_fixture(args, env=values)
    state_path = Path(str(data["state_file"])).resolve()
    state = json.loads(state_path.read_text(encoding="utf-8"))
    resolved_workdir = Path(str(data["workdir"])).resolve()
    return Fixture(workdir=resolved_workdir, state=state, data=data, state_file_path=state_path)


def read_secret(path: str) -> str:
    return Path(path).read_text(encoding="utf-8").rstrip("\n")


def ensure_state_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def db_env(state: Mapping[str, Any]) -> dict[str, str]:
    database = state["database"]
    return {
        "FOUNDATION_DB_HOST": str(database["host"]),
        "FOUNDATION_DB_PORT": str(database["port"]),
        "FOUNDATION_DB_NAME": str(database["name"]),
        "FOUNDATION_DB_USER": "foundation_core_app",
        "FOUNDATION_DB_PASSWORD_FILE": str(database["password_file"]),
        "FOUNDATION_DB_SSLMODE": "disable",
        "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "10",
        "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": "60000",
        "FOUNDATION_MIGRATIONS_DIR": str(state["migrations_dir"]),
    }


def make_api_env(
    state: Mapping[str, Any],
    *,
    port: int,
    overrides: Mapping[str, str] | None = None,
) -> dict[str, str]:
    env = dict(os.environ)
    env.update(db_env(state))
    env.update(
        {
            "FOUNDATION_API_PROFILE": "isolated-test",
            "FOUNDATION_API_BIND_HOST": "127.0.0.1",
            "FOUNDATION_API_PORT": str(port),
            "FOUNDATION_API_TENANT_ID": str(state["tenant_id"]),
            "FOUNDATION_API_API_AUDIENCE": str(state["api_audience"]),
            "FOUNDATION_API_ADMIN_CLIENT_IDS": ",".join(
                [str(state["admin_client_id"]), str(state["admin_allowlist_unmapped_client_id"])]
            ),
            "FOUNDATION_API_TRUST_DOMAIN": str(state["trust_domain"]),
            "FOUNDATION_API_ROOT_PIN_FILE": str(state["root_pin_file"]),
            "FOUNDATION_API_MIN_TRUST_REVISION": str(state["min_trust_revision"]),
            "FOUNDATION_API_REQUEST_TIMEOUT_MS": "5000",
            "FOUNDATION_OIDC_ISSUER": str(state["issuer"]),
            "FOUNDATION_OIDC_ALLOWED_AUDIENCES": str(state["api_audience"]),
            "FOUNDATION_OIDC_ALLOWED_CLIENT_IDS": ",".join(
                [
                    str(state["admin_client_id"]),
                    str(state["admin_allowlist_unmapped_client_id"]),
                    str(state["other_client_id"]),
                    str(state["unmapped_client_id"]),
                    str(state["no_audience_client_id"]),
                ]
            ),
            "FOUNDATION_OIDC_JWKS_URL": f"{state['issuer']}/protocol/openid-connect/certs",
            "FOUNDATION_OIDC_TIMEOUT_SECONDS": "2.0",
            "FOUNDATION_OIDC_REFRESH_COOLDOWN_SECONDS": "1",
        }
    )
    if overrides:
        env.update(overrides)
    return env


def make_bff_env(
    state: Mapping[str, Any],
    *,
    port: int,
    view_base_url: str,
    state_dir: Path,
    overrides: Mapping[str, str] | None = None,
) -> dict[str, str]:
    env = dict(os.environ)
    env.update(db_env(state))
    origin = f"http://127.0.0.1:{port}"
    env.update(
        {
            "FOUNDATION_PORTAL_PROFILE": "isolated-test",
            "FOUNDATION_PORTAL_HTTP_HOST": "127.0.0.1",
            "FOUNDATION_PORTAL_PORT": str(port),
            "FOUNDATION_PORTAL_ORIGIN": origin,
            "FOUNDATION_PORTAL_REDIRECT_URI": f"{origin}/bff/callback",
            "FOUNDATION_PORTAL_STATE_DIR": str(state_dir),
            "FOUNDATION_PORTAL_OIDC_ISSUER": str(state["issuer"]),
            "FOUNDATION_PORTAL_OIDC_AUTHORIZATION_ENDPOINT": f"{state['issuer']}/protocol/openid-connect/auth",
            "FOUNDATION_PORTAL_OIDC_TOKEN_ENDPOINT": f"{state['issuer']}/protocol/openid-connect/token",
            "FOUNDATION_PORTAL_OIDC_REVOCATION_ENDPOINT": f"{state['issuer']}/protocol/openid-connect/revoke",
            "FOUNDATION_PORTAL_OIDC_END_SESSION_ENDPOINT": f"{state['issuer']}/protocol/openid-connect/logout",
            "FOUNDATION_PORTAL_OIDC_JWKS_URL": f"{state['issuer']}/protocol/openid-connect/certs",
            "FOUNDATION_PORTAL_OIDC_CLIENT_ID": str(state["client_id"]),
            "FOUNDATION_PORTAL_OIDC_CLIENT_SECRET_FILE": str(state["client_secret_file"]),
            "FOUNDATION_PORTAL_OIDC_ALLOWED_AUDIENCES": str(state["api_audience"]),
            "FOUNDATION_PORTAL_OIDC_ALLOWED_CLIENT_IDS": str(state["client_id"]),
            "FOUNDATION_PORTAL_OIDC_CLOCK_SKEW_SECONDS": "30",
            "FOUNDATION_PORTAL_OIDC_TIMEOUT_MS": "5000",
            "FOUNDATION_PORTAL_TENANT_ID": str(state["tenant_id"]),
            "FOUNDATION_PORTAL_CALLER_ID": str(state["portal_caller_id"]),
            "FOUNDATION_PORTAL_FOUNDATION_CLIENT_ID": str(state["client_id"]),
            "FOUNDATION_PORTAL_TRUST_DOMAIN": str(state["trust_domain"]),
            "FOUNDATION_PORTAL_ROOT_PIN_FILE": str(state["root_pin_file"]),
            "FOUNDATION_PORTAL_MIN_TRUST_REVISION": str(state["min_trust_revision"]),
            "FOUNDATION_PORTAL_TRUST_EPOCH": str(state["trust_epoch"]),
            "FOUNDATION_PORTAL_MATERIAL_FILE": str(state["material_file"]),
            "FOUNDATION_PORTAL_BFF_MANIFEST_FILE": str(state["bff_manifest_file"]),
            "FOUNDATION_PORTAL_WORKLOAD_ID": str(state["workload_id"]),
            "FOUNDATION_PORTAL_WORKLOAD_ISSUER": str(state["workload_issuer"]),
            "FOUNDATION_PORTAL_WORKLOAD_KID": str(state["workload_kid"]),
            "FOUNDATION_PORTAL_WORKLOAD_KEY_FILE": str(state["workload_key_file"]),
            "FOUNDATION_PORTAL_ACTOR_ISSUER": str(state["actor_issuer"]),
            "FOUNDATION_PORTAL_ACTOR_KID": str(state["actor_kid"]),
            "FOUNDATION_PORTAL_ACTOR_KEY_FILE": str(state["actor_key_file"]),
            "FOUNDATION_PORTAL_API_AUDIENCE": str(state["api_audience"]),
            "FOUNDATION_PORTAL_VIEW_API_BASE_URL": view_base_url,
            "FOUNDATION_PORTAL_SESSION_TTL_SECONDS": "3600",
            "FOUNDATION_PORTAL_SESSION_IDLE_SECONDS": "900",
            "FOUNDATION_PORTAL_LOGIN_TTL_SECONDS": "300",
            "FOUNDATION_PORTAL_CONTEXT_TTL_SECONDS": "30",
            "FOUNDATION_PORTAL_ACTOR_ASSERTION_TTL_SECONDS": "60",
            "FOUNDATION_PORTAL_REVOCATION_RETRY_MAX_ATTEMPTS": "5",
            "FOUNDATION_PORTAL_REVOCATION_RETRY_BACKOFF_MS": "1000",
            "FOUNDATION_PORTAL_UPSTREAM_TIMEOUT_MS": "5000",
            "FOUNDATION_PORTAL_MAX_RESPONSE_BYTES": "1048576",
        }
    )
    if overrides:
        env.update(overrides)
    return env


def make_view_api_env(
    state: Mapping[str, Any],
    *,
    port: int,
    public_origin: str,
    state_dir: Path,
    overrides: Mapping[str, str] | None = None,
) -> dict[str, str]:
    env = dict(os.environ)
    env.update(db_env(state))
    env.update(
        {
            "FOUNDATION_VIEW_API_PROFILE": "isolated-test",
            "FOUNDATION_VIEW_API_BIND_HOST": "127.0.0.1",
            "FOUNDATION_VIEW_API_PORT": str(port),
            "FOUNDATION_VIEW_API_PUBLIC_ORIGIN": public_origin,
            "FOUNDATION_VIEW_API_STATE_DIR": str(state_dir),
            "FOUNDATION_VIEW_API_TENANT_ID": str(state["tenant_id"]),
            "FOUNDATION_VIEW_API_TRUST_DOMAIN": str(state["trust_domain"]),
            "FOUNDATION_VIEW_API_ROOT_PIN_FILE": str(state["root_pin_file"]),
            "FOUNDATION_VIEW_API_MIN_TRUST_REVISION": str(state["min_trust_revision"]),
            "FOUNDATION_VIEW_API_TRUST_EPOCH": str(state["trust_epoch"]),
            "FOUNDATION_VIEW_API_MATERIAL_FILE": str(state["material_file"]),
            "FOUNDATION_VIEW_API_MANIFEST_FILE": str(state["view_manifest_file"]),
            "FOUNDATION_VIEW_API_WORKLOAD_ID": str(state["view_workload_id"]),
            "FOUNDATION_VIEW_API_WORKLOAD_ISSUER": str(state["view_workload_issuer"]),
            "FOUNDATION_VIEW_API_WORKLOAD_KID": str(state["view_workload_kid"]),
            "FOUNDATION_VIEW_API_WORKLOAD_KEY_FILE": str(state["view_workload_key_file"]),
            "FOUNDATION_VIEW_API_EXPECTED_BFF_ISSUER": str(state["workload_issuer"]),
            "FOUNDATION_VIEW_API_EXPECTED_BFF_WORKLOAD_ID": str(state["workload_id"]),
            "FOUNDATION_VIEW_API_AUDIENCE": str(state["api_audience"]),
        }
    )
    if overrides:
        env.update(overrides)
    return env


def make_worker_env(
    state: Mapping[str, Any],
    *,
    scope_file: str | None = None,
    overrides: Mapping[str, str] | None = None,
) -> dict[str, str]:
    env = dict(os.environ)
    env.update(db_env(state))
    env.update(
        {
            "FOUNDATION_SAGA_PROFILE": "isolated-local",
            "FOUNDATION_SAGA_SCOPE_CONFIG_FILE": scope_file or str(state["scope_config_file"]),
        }
    )
    if overrides:
        env.update(overrides)
    return env


def write_scope_config(state: Mapping[str, Any], path: Path, *, lease_ttl_seconds: int = 30) -> Path:
    document = {
        "schema": "foundation-core.saga-scope-config.v1",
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
                "evidence_observer": "foundation-t15-fixture",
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
    from support.python_ports import write_protected

    write_protected(path, json.dumps(document, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
    return path


class ManagedProcess:
    """Supervises one real child process and captures its combined log."""

    def __init__(self, name: str, argv: list[str], *, env: Mapping[str, str], cwd: Path, log_path: Path) -> None:
        self.name = name
        self.argv = argv
        self.env = dict(env)
        self.cwd = cwd
        self.log_path = log_path
        self.process: subprocess.Popen[bytes] | None = None
        self._descriptor = -1

    def start(self) -> "ManagedProcess":
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._descriptor = os.open(self.log_path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        self.process = subprocess.Popen(
            self.argv,
            cwd=self.cwd,
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=self._descriptor,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        return self

    def alive(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def log_text(self) -> str:
        try:
            return self.log_path.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return ""

    def wait_for_log(self, pattern: str, *, timeout: float = 30.0) -> str:
        compiled = re.compile(pattern)
        deadline = time.monotonic() + timeout
        while True:
            text = self.log_text()
            if compiled.search(text):
                return text
            if self.process is not None and self.process.poll() is not None and not compiled.search(text):
                raise StackError(f"{self.name} exited before log pattern matched: {self.log_text()[-400:]}")
            if time.monotonic() >= deadline:
                raise StackError(f"{self.name} log pattern timed out: {pattern}")
            time.sleep(0.05)

    def terminate(self, *, timeout: float = 10.0) -> None:
        if self.process is None:
            return
        if self.process.poll() is None:
            try:
                self.process.terminate()
            except ProcessLookupError:
                pass
            try:
                self.process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.kill()
        self._close_log()

    def kill(self) -> None:
        if self.process is None:
            return
        if self.process.poll() is None:
            try:
                os.killpg(os.getpgid(self.process.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                try:
                    self.process.kill()
                except ProcessLookupError:
                    pass
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        self._close_log()

    def _close_log(self) -> None:
        if self._descriptor >= 0:
            try:
                os.close(self._descriptor)
            except OSError:
                pass
            self._descriptor = -1

    def __enter__(self) -> "ManagedProcess":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.terminate()


@dataclass
class ApiInstance:
    process: ManagedProcess
    port: int
    origin: str

    def request(self, method: str, target: str, **kwargs: Any) -> HttpResponse:
        return raw_http("127.0.0.1", self.port, method, target, **kwargs)

    def close(self) -> None:
        self.process.terminate()


def start_api(state: Mapping[str, Any], workdir: Path, *, name: str, port: int | None = None, overrides: Mapping[str, str] | None = None, wait_ready: bool = True) -> ApiInstance:
    chosen = port or pick_port()
    env = make_api_env(state, port=chosen, overrides=overrides)
    log_path = workdir / "logs" / f"{name}.log"
    process = ManagedProcess(name, [api_bin(), "serve"], env=env, cwd=REPO_ROOT, log_path=log_path)
    process.start()
    try:
        process.wait_for_log(r'"status":\s*"listening"', timeout=20)
        wait_for_port("127.0.0.1", chosen, timeout=20)
        if wait_ready:
            wait_for_http(f"http://127.0.0.1:{chosen}/readyz", timeout=20)
    except Exception:
        process.terminate()
        raise
    return ApiInstance(process=process, port=chosen, origin=f"http://127.0.0.1:{chosen}")


@dataclass
class BffInstance:
    process: ManagedProcess
    port: int
    origin: str
    env: dict[str, str]

    def request(self, method: str, target: str, **kwargs: Any) -> HttpResponse:
        return raw_http("127.0.0.1", self.port, method, target, **kwargs)

    def close(self) -> None:
        self.process.terminate()


def start_bff(
    state: Mapping[str, Any],
    workdir: Path,
    *,
    name: str,
    port: int | None = None,
    view_base_url: str,
    overrides: Mapping[str, str] | None = None,
) -> BffInstance:
    chosen = port or pick_port()
    state_dir = ensure_state_dir(workdir / f"{name}-state")
    env = make_bff_env(
        state,
        port=chosen,
        view_base_url=view_base_url,
        state_dir=state_dir,
        overrides=overrides,
    )
    process = ManagedProcess(
        name,
        ["node", str(PORTAL_CLI), "serve"],
        env=env,
        cwd=REPO_ROOT,
        log_path=workdir / "logs" / f"{name}.log",
    )
    process.start()
    try:
        process.wait_for_log(r'"status":\s*"listening"', timeout=20)
        wait_for_http(f"http://127.0.0.1:{chosen}/bff/readyz", timeout=20)
    except Exception:
        process.terminate()
        raise
    return BffInstance(process=process, port=chosen, origin=f"http://127.0.0.1:{chosen}", env=env)


@dataclass
class ViewApiInstance:
    process: ManagedProcess
    port: int
    origin: str

    def close(self) -> None:
        self.process.terminate()


def start_view_api(
    state: Mapping[str, Any],
    workdir: Path,
    *,
    name: str,
    port: int | None = None,
    public_origin: str | None = None,
    overrides: Mapping[str, str] | None = None,
) -> ViewApiInstance:
    chosen = port or pick_port()
    origin = public_origin or f"http://127.0.0.1:{chosen}"
    state_dir = ensure_state_dir(workdir / f"{name}-state")
    env = make_view_api_env(state, port=chosen, public_origin=origin, state_dir=state_dir, overrides=overrides)
    process = ManagedProcess(
        name,
        ["node", str(PORTAL_CLI), "view-api", "serve"],
        env=env,
        cwd=REPO_ROOT,
        log_path=workdir / "logs" / f"{name}.log",
    )
    process.start()
    try:
        process.wait_for_log(r'"status":\s*"listening"', timeout=20)
        wait_for_port("127.0.0.1", chosen, timeout=20)
    except Exception:
        process.terminate()
        raise
    return ViewApiInstance(process=process, port=chosen, origin=origin)


@dataclass
class WorkerInstance:
    process: ManagedProcess
    worker_id: str

    def close(self) -> None:
        self.process.terminate()

    def kill(self) -> None:
        self.process.kill()


def start_worker(
    state: Mapping[str, Any],
    workdir: Path,
    *,
    name: str,
    worker_id: str,
    scope_file: str | None = None,
    overrides: Mapping[str, str] | None = None,
    poll_interval_ms: int = 200,
) -> WorkerInstance:
    env = make_worker_env(state, scope_file=scope_file, overrides=overrides)
    process = ManagedProcess(
        name,
        [worker_bin(), "run", "--worker-id", worker_id, "--poll-interval-ms", str(poll_interval_ms), "--max-sagas", "10"],
        env=env,
        cwd=REPO_ROOT,
        log_path=workdir / "logs" / f"{name}.log",
    )
    process.start()
    return WorkerInstance(process=process, worker_id=worker_id)


def run_worker_once(
    state: Mapping[str, Any],
    workdir: Path,
    *,
    name: str,
    worker_id: str,
    kind: str = "run",
    extra_args: list[str] | None = None,
    scope_file: str | None = None,
    timeout: float = 60.0,
) -> tuple[int, dict[str, Any], str]:
    env = make_worker_env(state, scope_file=scope_file)
    if kind == "run":
        argv = [worker_bin(), "run", "--worker-id", worker_id, "--once", "--max-sagas", "10"]
    else:
        argv = [worker_bin(), "reconcile", "--once", "--worker-id", worker_id]
    argv.extend(extra_args or [])
    result = subprocess.run(
        argv,
        cwd=REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout,
    )
    payload: dict[str, Any] = {}
    lines = [line for line in (result.stdout or "").splitlines() if line.strip()]
    if not lines:
        lines = [line for line in (result.stderr or "").splitlines() if line.strip()]
    if lines:
        try:
            payload = json.loads(lines[-1])
        except json.JSONDecodeError:
            payload = {}
    return result.returncode, payload, (result.stderr or "")


def run_maintenance_revoke_pending(
    bff_env: Mapping[str, str],
    *,
    limit: int = 10,
    timeout: float = 30.0,
) -> tuple[int, dict[str, Any], str]:
    result = subprocess.run(
        ["node", str(PORTAL_CLI), "maintenance", "revoke-pending", "--once", "--limit", str(limit)],
        cwd=REPO_ROOT,
        env=dict(bff_env),
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout,
    )
    payload: dict[str, Any] = {}
    lines = [line for line in (result.stdout or "").splitlines() if line.strip()]
    if not lines:
        lines = [line for line in (result.stderr or "").splitlines() if line.strip()]
    if lines:
        try:
            payload = json.loads(lines[-1])
        except json.JSONDecodeError:
            payload = {}
    return result.returncode, payload, (result.stderr or "")


def parse_login_form(html: str) -> tuple[str, dict[str, str]]:
    form_match = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', html)
    if form_match is None:
        form_match = re.search(r'<form[^>]*action="([^"]+)"', html)
    if form_match is None:
        raise StackError("Keycloak login form action was not found")
    action = _decode_html(form_match.group(1))
    fields: dict[str, str] = {}
    for tag in re.findall(r"<input\b[^>]*>", html):
        name_match = re.search(r'\bname="([^"]*)"', tag)
        type_match = re.search(r'\btype="([^"]*)"', tag)
        value_match = re.search(r'\bvalue="([^"]*)"', tag)
        if name_match is None:
            continue
        name = _decode_html(name_match.group(1))
        input_type = (type_match.group(1).lower() if type_match else "")
        if input_type and input_type != "hidden" and name not in {"username", "password"}:
            continue
        if input_type == "hidden":
            fields[name] = _decode_html(value_match.group(1)) if value_match else ""
    return action, fields


def _decode_html(value: str) -> str:
    return (
        value.replace("&amp;", "&")
        .replace("&quot;", '"')
        .replace("&#x27;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
    )


def _set_cookie_values(headers: list[tuple[str, str]]) -> list[str]:
    return [value for name, value in headers if name.lower() == "set-cookie"]


def _cookie_value(headers: list[tuple[str, str]], name: str) -> str | None:
    for header in _set_cookie_values(headers):
        pair = header.split(";", 1)[0]
        cookie_name, _, value = pair.partition("=")
        if cookie_name.strip() == name:
            return value.strip()
    return None


@dataclass
class LoginResult:
    login_status: int
    login_location: str | None
    login_cookie: str | None
    authorize_url: str | None
    callback_status: int
    callback_location: str | None
    callback_body: str
    session_cookie: str | None
    session: dict[str, Any] | None
    session_status: int
    session_response_body: str
    csrf_token: str | None
    session_id: str | None


@dataclass
class LoginBegin:
    status: int
    location: str | None
    login_cookie: str | None


def begin_login(bff_origin: str, *, return_to: str = "/") -> LoginBegin:
    parsed = urllib.parse.urlsplit(bff_origin)
    response = raw_http(
        parsed.hostname or "127.0.0.1",
        parsed.port or 80,
        "GET",
        f"/bff/login?return_to={urllib.parse.quote(return_to)}",
    )
    cookie_value = _cookie_value(response.headers, "__Host-portal_login")
    cookie = None if cookie_value is None else f"__Host-portal_login={cookie_value}"
    return LoginBegin(status=response.status, location=response.header("Location"), login_cookie=cookie)


def authorize_at_keycloak(authorize_url: str, *, username: str, password: str) -> str:
    """Walk the real Keycloak login form and return the BFF callback URL."""

    cookies: dict[str, str] = {}
    current_url = authorize_url
    login_form_html: str | None = None
    current_action: str | None = None
    for _hop in range(6):
        parts = urllib.parse.urlsplit(current_url)
        headers: list[tuple[str, str]] = []
        if cookies:
            headers.append(("Cookie", "; ".join(f"{name}={value}" for name, value in cookies.items())))
        target = f"{parts.path}?{parts.query}" if parts.query else parts.path
        response = raw_http(parts.hostname or "127.0.0.1", parts.port or 80, "GET", target, headers=headers)
        _store_keycloak_cookies(cookies, response.headers)
        if response.status == 200:
            html = response.text()
            if "kc-form-login" not in html and 'name="password"' not in html:
                raise StackError("Keycloak did not return a login form")
            action, fields = parse_login_form(html)
            login_form_html = html
            current_action = urllib.parse.urljoin(current_url, action)
            break
        if response.status == 302:
            next_location = response.header("Location")
            if next_location is None:
                raise StackError("Keycloak authorize redirect omitted Location")
            current_url = urllib.parse.urljoin(current_url, next_location)
            continue
        raise StackError(f"Keycloak authorize returned HTTP {response.status}")
    if login_form_html is None or current_action is None:
        raise StackError("Keycloak login form was not reached")
    action_parts = urllib.parse.urlsplit(current_action)
    form = dict(fields)
    form["username"] = username
    form["password"] = password
    submit_headers = [
        ("Content-Type", "application/x-www-form-urlencoded"),
        ("Cookie", "; ".join(f"{name}={value}" for name, value in cookies.items())),
    ]
    submit = raw_http(
        action_parts.hostname or "127.0.0.1",
        action_parts.port or 80,
        "POST",
        f"{action_parts.path}?{action_parts.query}" if action_parts.query else action_parts.path,
        headers=submit_headers,
        body=urllib.parse.urlencode(form).encode("utf-8"),
    )
    _store_keycloak_cookies(cookies, submit.headers)
    current = current_action
    response = submit
    for _hop in range(6):
        if response.status != 302:
            break
        next_location = response.header("Location")
        if next_location is None:
            raise StackError("Keycloak login redirect omitted Location")
        next_url = urllib.parse.urljoin(current, next_location)
        next_parts = urllib.parse.urlsplit(next_url)
        if next_parts.path == "/bff/callback":
            return next_url
        headers = []
        if cookies:
            headers.append(("Cookie", "; ".join(f"{name}={value}" for name, value in cookies.items())))
        response = raw_http(
            next_parts.hostname or "127.0.0.1",
            next_parts.port or 80,
            "GET",
            f"{next_parts.path}?{next_parts.query}" if next_parts.query else next_parts.path,
            headers=headers,
        )
        _store_keycloak_cookies(cookies, response.headers)
        current = next_url
    raise StackError("Keycloak login did not redirect to the BFF callback")


def submit_callback(
    bff_origin: str,
    callback_url: str,
    *,
    login_cookie: str | None = None,
    extra_headers: list[tuple[str, str]] | None = None,
) -> HttpResponse:
    parsed = urllib.parse.urlsplit(bff_origin)
    callback_parts = urllib.parse.urlsplit(callback_url)
    target = (
        f"{callback_parts.path}?{callback_parts.query}"
        if callback_parts.query
        else callback_parts.path
    )
    headers = list(extra_headers or [])
    if login_cookie is not None:
        headers.append(("Cookie", login_cookie))
    return raw_http(parsed.hostname or "127.0.0.1", parsed.port or 80, "GET", target, headers=headers)


def login_portal(
    state: Mapping[str, Any],
    bff_origin: str,
    *,
    username: str | None = None,
    password: str | None = None,
    return_to: str = "/",
) -> LoginResult:
    parsed_bff = urllib.parse.urlsplit(bff_origin)
    bff_host = parsed_bff.hostname or "127.0.0.1"
    bff_port = parsed_bff.port or 80
    begin = begin_login(bff_origin, return_to=return_to)
    login_cookie = begin.login_cookie
    authorize_url = begin.location
    if begin.status != 302 or authorize_url is None or login_cookie is None:
        return LoginResult(
            begin.status,
            authorize_url,
            login_cookie,
            authorize_url,
            0,
            None,
            "",
            None,
            None,
            0,
            "",
            None,
            None,
        )
    actual_username = username if username is not None else str(state["username"])
    actual_password = password if password is not None else read_secret(str(state["user_password_file"]))
    callback_url = authorize_at_keycloak(
        authorize_url, username=actual_username, password=actual_password
    )
    callback = submit_callback(bff_origin, callback_url, login_cookie=login_cookie)
    session_cookie_value = _cookie_value(callback.headers, "__Host-portal_session")
    session_cookie = None if session_cookie_value is None else f"__Host-portal_session={session_cookie_value}"
    if callback.status != 302 or session_cookie is None:
        return LoginResult(
            begin.status,
            authorize_url,
            login_cookie,
            authorize_url,
            callback.status,
            callback.header("Location"),
            callback.text(),
            session_cookie,
            None,
            0,
            "",
            None,
            None,
        )
    session_response = raw_http(bff_host, bff_port, "GET", "/bff/session", headers=[("Cookie", session_cookie)])
    session: dict[str, Any] | None = None
    csrf_token: str | None = None
    session_id: str | None = None
    if session_response.status == 200:
        session = session_response.json()
        csrf_token = session.get("csrf_token")
        session_id = session.get("session_id")
    return LoginResult(
        begin.status,
        authorize_url,
        login_cookie,
        authorize_url,
        callback.status,
        callback.header("Location"),
        callback.text(),
        session_cookie,
        session,
        session_response.status,
        session_response.text(),
        csrf_token,
        session_id,
    )


def _store_keycloak_cookies(cookies: dict[str, str], headers: list[tuple[str, str]]) -> None:
    for header in _set_cookie_values(headers):
        pair = header.split(";", 1)[0]
        name, _, value = pair.partition("=")
        name = name.strip()
        value = value.strip()
        if not name:
            continue
        if value == "":
            cookies.pop(name, None)
        else:
            cookies[name] = value


class RecordingProxy:
    """Loopback proxy in front of the real View API that records upstream calls."""

    def __init__(self, target_port: int) -> None:
        self.requests: list[dict[str, Any]] = []
        self._target_port = target_port
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.port = int(self._server.server_address[1])
        self.origin = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _forward(self) -> None:
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    length = 0
                body = self.rfile.read(length) if length > 0 else b""
                proxy.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "body_length": len(body),
                    }
                )
                connection = http.client.HTTPConnection("127.0.0.1", proxy._target_port, timeout=15)
                try:
                    connection.putrequest(self.command, self.path, skip_host=False, skip_accept_encoding=True)
                    for name, value in self.headers.items():
                        if name.lower() in {"host", "content-length", "connection", "transfer-encoding"}:
                            continue
                        connection.putheader(name, value)
                    if body:
                        connection.putheader("Content-Length", str(len(body)))
                    connection.endheaders()
                    if body:
                        connection.send(body)
                    upstream = connection.getresponse()
                    payload = upstream.read()
                    self.send_response_only(upstream.status)
                    for name, value in upstream.getheaders():
                        if name.lower() in {"transfer-encoding", "content-length", "connection"}:
                            continue
                        self.send_header(name, value)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    if self.command != "HEAD" and payload:
                        self.wfile.write(payload)
                    self.wfile.flush()
                except Exception:
                    error_body = b'{"error_code":"upstream_failed"}'
                    self.send_response_only(502)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(error_body)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(error_body)
                    self.wfile.flush()
                finally:
                    connection.close()

            def do_GET(self) -> None:  # noqa: N802
                self._forward()

            def do_POST(self) -> None:  # noqa: N802
                self._forward()

            def do_PUT(self) -> None:  # noqa: N802
                self._forward()

            def do_DELETE(self) -> None:  # noqa: N802
                self._forward()

            def do_HEAD(self) -> None:  # noqa: N802
                self._forward()

        return Handler

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


def compose_control(env: Mapping[str, str], action: str, service: str) -> None:
    project = env["FOUNDATION_INTEGRATION_COMPOSE_PROJECT"]
    compose_file = env.get("FOUNDATION_INTEGRATION_COMPOSE_FILE", str(REPO_ROOT / "core" / "deploy" / "compose.yaml"))
    if action not in {"stop", "start"}:
        raise StackError("unsupported compose control action")
    result = subprocess.run(
        [
            "docker",
            "compose",
            "--project-name",
            project,
            "--file",
            compose_file,
            "--profile",
            "test",
            action,
            service,
        ],
        cwd=REPO_ROOT,
        env=dict(os.environ),
        text=True,
        capture_output=True,
        check=False,
        timeout=120,
    )
    if result.returncode != 0:
        raise StackError(f"docker compose {action} {service} failed: {result.stderr.strip()[:200]}")


def wait_for_keycloak_ready(env: Mapping[str, str], *, timeout: float = 90.0) -> None:
    port = int(env["FOUNDATION_TEST_KEYCLOAK_MANAGEMENT_PORT"])
    wait_for_http(f"http://127.0.0.1:{port}/health/ready", timeout=timeout)


def wait_for_postgres_ready(env: Mapping[str, str], *, timeout: float = 60.0) -> None:
    port = int(env["FOUNDATION_TEST_BOOTSTRAP_PORT"])
    wait_for_port("127.0.0.1", port, timeout=timeout)
    from support.python_ports import _connect

    # Probe through a real app connection once the port is open.
    deadline = time.monotonic() + timeout
    while True:
        try:
            import psycopg

            conn = psycopg.connect(
                host=env["FOUNDATION_TEST_BOOTSTRAP_HOST"],
                port=int(env["FOUNDATION_TEST_BOOTSTRAP_PORT"]),
                dbname=env["FOUNDATION_TEST_CORE_DB_NAME"],
                user="foundation_core_app",
                password=read_secret(env["FOUNDATION_TEST_CORE_APP_PASSWORD_FILE"]),
                sslmode="disable",
                connect_timeout=2,
            )
            try:
                conn.execute("SELECT 1").fetchone()
            finally:
                conn.close()
            return
        except Exception:
            if time.monotonic() >= deadline:
                raise StackError("PostgreSQL did not become ready") from None
            time.sleep(0.2)


__all__ = [
    "ApiInstance",
    "BffInstance",
    "LoginBegin",
    "Fixture",
    "FIXTURE_PATH",
    "LoginResult",
    "ManagedProcess",
    "PORTAL_CLI",
    "REPO_ROOT",
    "RecordingProxy",
    "StackError",
    "ViewApiInstance",
    "WorkerInstance",
    "authorize_at_keycloak",
    "begin_login",
    "client_credentials_token",
    "compose_control",
    "db_env",
    "ensure_state_dir",
    "http_json",
    "keycloak_token",
    "login_portal",
    "make_api_env",
    "make_bff_env",
    "make_view_api_env",
    "make_worker_env",
    "parse_login_form",
    "password_token",
    "pick_port",
    "raw_http",
    "read_secret",
    "refresh_token_request",
    "require_stack_env",
    "run_fixture",
    "run_maintenance_revoke_pending",
    "run_worker_once",
    "setup_fixture",
    "start_api",
    "submit_callback",
    "start_bff",
    "start_view_api",
    "start_worker",
    "wait_for_http",
    "wait_for_keycloak_ready",
    "wait_for_port",
    "wait_for_postgres_ready",
    "write_scope_config",
]
