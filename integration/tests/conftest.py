"""Shared real-component fixtures and helpers for the T15 integration suite.

Every component is real: the isolated Compose stack (PostgreSQL 17.12 +
Keycloak 26.8.4), the Foundation API/worker processes, the Portal BFF and
View API processes and the dual SDK consumers. Missing environment variables,
missing binaries or unreachable components fail the tests instead of skipping.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

import pytest

INTEGRATION_ROOT = Path(__file__).resolve().parents[1]
if str(INTEGRATION_ROOT) not in sys.path:
    sys.path.insert(0, str(INTEGRATION_ROOT))

from support import component_record  # noqa: E402
from support import portal_flow as pf  # noqa: E402
from support import python_ports as ports  # noqa: E402
from support.python_ports import (  # noqa: E402
    REPO_ROOT,
    read_secret_file,
    tenant_query,
    utc_ms,
    write_protected,
)

CONSUMER_PY = INTEGRATION_ROOT / "consumers" / "python_consumer.py"
CONSUMER_MJS = INTEGRATION_ROOT / "consumers" / "node_consumer.mjs"
API_SOURCE = REPO_ROOT / "api" / "src"
if str(API_SOURCE) not in sys.path:
    sys.path.insert(0, str(API_SOURCE))


_RECORD_CONTEXT: dict[str, Any] = {}


@pytest.fixture(scope="session")
def stack_env() -> dict[str, str]:
    return pf.require_stack_env()


@pytest.fixture(scope="session")
def session_results(stack_env: dict[str, str]):
    results: dict[str, Any] = {
        "dual_sdk": {},
        "fault_injection": {"cases": []},
        "component_trust": {"cases": []},
    }
    yield results
    path = stack_env.get("FOUNDATION_INTEGRATION_RESULTS_PATH")
    if path:
        evidence_dir = Path(path).parent
        evidence_dir.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(
            json.dumps(results, ensure_ascii=True, sort_keys=True, indent=1) + "\n", encoding="utf-8"
        )
        state = _RECORD_CONTEXT.get("state")
        if isinstance(state, dict):
            try:
                bundle = ports.read_trust_bundle(state)
            except Exception:
                bundle = {}
            roots = bundle.get("roots") if isinstance(bundle.get("roots"), list) else [{}]
            record_base = {
                "config": component_record.config_section(state),
                "fixtures": component_record.fixtures_section(
                    state, session_id=_RECORD_CONTEXT.get("session_id")
                ),
                "trust": {
                    "trust_revision": str(state.get("trust_revision", "")),
                    "bundle_content_digest": str(bundle.get("content_digest", "")),
                    "root_digest": str((roots[0] or {}).get("root_digest", "")),
                },
            }
            (evidence_dir / "record-base.json").write_text(
                json.dumps(record_base, ensure_ascii=True, sort_keys=True, indent=1) + "\n",
                encoding="utf-8",
            )


class Stack:
    """Owns one real fixture plus its supervised component processes."""

    def __init__(self, fixture: pf.Fixture) -> None:
        self.fixture = fixture
        self.processes: list[Any] = []
        self.proxies: list[pf.RecordingProxy] = []
        self._closed = False

    @property
    def state(self) -> dict[str, Any]:
        return self.fixture.state

    @property
    def workdir(self) -> Path:
        return self.fixture.workdir

    @property
    def env(self) -> dict[str, str]:
        return pf.require_stack_env()

    def api(self, name: str, **kwargs: Any) -> pf.ApiInstance:
        instance = pf.start_api(self.state, self.workdir, name=name, **kwargs)
        self.processes.append(instance)
        return instance

    def bff(self, name: str, **kwargs: Any) -> pf.BffInstance:
        instance = pf.start_bff(self.state, self.workdir, name=name, **kwargs)
        self.processes.append(instance)
        return instance

    def view_api(self, name: str, **kwargs: Any) -> pf.ViewApiInstance:
        instance = pf.start_view_api(self.state, self.workdir, name=name, **kwargs)
        self.processes.append(instance)
        return instance

    def worker(self, name: str, **kwargs: Any) -> pf.WorkerInstance:
        instance = pf.start_worker(self.state, self.workdir, name=name, **kwargs)
        self.processes.append(instance)
        return instance

    def proxy(self, target_port: int) -> pf.RecordingProxy:
        proxy = pf.RecordingProxy(target_port)
        self.proxies.append(proxy)
        return proxy

    def login(
        self,
        bff: pf.BffInstance,
        *,
        username: str | None = None,
        password: str | None = None,
    ) -> pf.LoginResult:
        result = pf.login_portal(self.state, bff.origin, username=username, password=password)
        if result.session is None or result.session_cookie is None:
            raise AssertionError(f"real Portal PKCE login did not create a session: status={result.callback_status}")
        _RECORD_CONTEXT["state"] = self.state
        _RECORD_CONTEXT["session_id"] = result.session["session_id"]
        return result

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for process in reversed(self.processes):
            try:
                process.close()
            except Exception:
                pass
        for proxy in reversed(self.proxies):
            try:
                proxy.close()
            except Exception:
                pass
        try:
            self.fixture.cleanup()
        finally:
            shutil.rmtree(self.workdir, ignore_errors=True)


def create_stack(stack_env: Mapping[str, str], *, redirect_uris: list[str] | None = None) -> Stack:
    fixture = pf.setup_fixture(stack_env, redirect_uris=list(redirect_uris or []))
    _RECORD_CONTEXT["state"] = fixture.state
    return Stack(fixture)


def core_config(state: Mapping[str, Any]):
    return ports.state_core_config(state)


def db_roles(state: Mapping[str, Any]) -> list[str]:
    import psycopg

    database = state["database"]
    password = read_secret_file(str(database["password_file"]))
    connection = psycopg.connect(
        host=str(database["host"]),
        port=int(database["port"]),
        dbname=str(database["name"]),
        user="foundation_core_app",
        password=password,
        connect_timeout=10,
    )
    try:
        rows = connection.execute(
            "SELECT rolname FROM pg_roles WHERE rolname NOT LIKE 'pg\\_%' AND rolname <> 'postgres' ORDER BY rolname"
        ).fetchall()
        return [str(row[0]) for row in rows]
    finally:
        connection.close()


def secret_inventory(state: Mapping[str, Any]) -> list[str]:
    """Collect real secret values for leak scans; never print them."""

    values: list[str] = []
    for name in (
        "FOUNDATION_TEST_CORE_APP_PASSWORD_FILE",
        "FOUNDATION_TEST_TRUST_PUBLISHER_PASSWORD_FILE",
        "FOUNDATION_TEST_KEYCLOAK_PASSWORD_FILE",
        "FOUNDATION_TEST_BOOTSTRAP_PASSWORD_FILE",
    ):
        path = os.environ.get(name)
        if path and Path(path).exists():
            values.append(read_secret_file(path))
    for name in ("KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD",):
        if os.environ.get(name):
            values.append(os.environ[name])
    for key in (
        "client_secret_file",
        "consumer_client_secret_file",
        "admin_client_secret_file",
        "other_client_secret_file",
        "unmapped_client_secret_file",
        "admin_allowlist_unmapped_client_secret_file",
        "no_audience_client_secret_file",
        "secondary_client_secret_file",
        "short_client_secret_file",
        "user_password_file",
        "unmapped_user_password_file",
    ):
        path = state.get(key)
        if isinstance(path, str) and path:
            values.append(read_secret_file(path))
    for key in ("actor_key_file", "workload_key_file", "view_workload_key_file", "admin_workload_key_file"):
        path = state.get(key)
        if isinstance(path, str) and path:
            try:
                document = json.loads(Path(path).read_text(encoding="utf-8"))
                if isinstance(document.get("d"), str):
                    values.append(str(document["d"]))
            except (OSError, ValueError):
                pass
    saga_secret = state.get("saga", {}).get("secret_file") if isinstance(state.get("saga"), Mapping) else None
    if isinstance(saga_secret, str) and Path(saga_secret).exists():
        values.append(read_secret_file(saga_secret))
    return [value for value in values if isinstance(value, str) and len(value) >= 8]


def make_consumer_inputs(
    state: Mapping[str, Any],
    session: Mapping[str, Any],
    *,
    view_api_origin: str,
    base: datetime | None = None,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    origin_time = base or (now - timedelta(seconds=1)).replace(microsecond=0)
    session_view = {
        key: session[key]
        for key in ("session_id", "session_epoch", "session_revision", "identity_revision", "identity_epoch")
    }
    return {
        "session": session_view,
        "base_time": utc_ms(origin_time),
        "not_after": utc_ms(origin_time + timedelta(seconds=50)),
        "ttl": 60,
        "assertion_id": "asrt_" + secrets.token_hex(16),
        "assertion_issued_at": utc_ms(origin_time - timedelta(seconds=10)),
        "assertion_not_before": utc_ms(origin_time - timedelta(seconds=10)),
        "assertion_expires_at": utc_ms(origin_time + timedelta(seconds=100)),
        "assertion_verified_at": utc_ms(origin_time - timedelta(seconds=5)),
        "source_request_id": "req_" + secrets.token_hex(16),
        "http_request_id": "req_" + secrets.token_hex(16),
        "view_api_origin": view_api_origin,
    }


def write_inputs(workdir: Path, inputs: Mapping[str, Any], tag: str) -> Path:
    path = workdir / f"consumer-inputs-{tag}.json"
    write_protected(path, json.dumps(inputs, ensure_ascii=True, sort_keys=True) + "\n")
    return path


def run_python_consumer(
    state_file: Path,
    inputs_path: Path,
    *,
    out: Path,
    artifacts: Path | None = None,
    skip_http: bool = False,
    timeout: float = 120.0,
) -> dict[str, Any]:
    argv = [
        sys.executable,
        str(CONSUMER_PY),
        "--state",
        str(state_file),
        "--input",
        str(inputs_path),
        "--out",
        str(out),
    ]
    if artifacts is not None:
        argv.extend(["--artifacts", str(artifacts)])
    if skip_http:
        argv.append("--skip-http")
    result = subprocess.run(argv, cwd=REPO_ROOT, text=True, capture_output=True, check=False, timeout=timeout)
    if result.returncode != 0:
        raise AssertionError(f"Python consumer failed: {result.stderr.strip()[-400:]}")
    return json.loads(out.read_text(encoding="utf-8"))


def run_node_consumer(
    state_file: Path,
    inputs_path: Path,
    *,
    out: Path,
    artifacts: Path | None = None,
    skip_http: bool = False,
    timeout: float = 120.0,
) -> dict[str, Any]:
    argv = [
        "node",
        str(CONSUMER_MJS),
        "--state",
        str(state_file),
        "--input",
        str(inputs_path),
        "--out",
        str(out),
    ]
    if artifacts is not None:
        argv.extend(["--artifacts", str(artifacts)])
    if skip_http:
        argv.append("--skip-http")
    result = subprocess.run(argv, cwd=REPO_ROOT, text=True, capture_output=True, check=False, timeout=timeout)
    if result.returncode != 0:
        raise AssertionError(f"Node consumer failed: {result.stderr.strip()[-400:]}")
    return json.loads(out.read_text(encoding="utf-8"))


def run_python_cross(
    state_file: Path,
    inputs_path: Path,
    external: Path,
    cross_out: Path,
    *,
    timeout: float = 120.0,
) -> dict[str, Any]:
    result = subprocess.run(
        [
            sys.executable,
            str(CONSUMER_PY),
            "--state",
            str(state_file),
            "--input",
            str(inputs_path),
            "--verify-external",
            str(external),
            "--cross-out",
            str(cross_out),
        ],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise AssertionError(f"Python cross verification failed: {result.stderr.strip()[-400:]}")
    return json.loads(cross_out.read_text(encoding="utf-8"))


def run_node_cross(
    state_file: Path,
    inputs_path: Path,
    external: Path,
    cross_out: Path,
    *,
    timeout: float = 120.0,
) -> dict[str, Any]:
    result = subprocess.run(
        [
            "node",
            str(CONSUMER_MJS),
            "--state",
            str(state_file),
            "--input",
            str(inputs_path),
            "--verify-external",
            str(external),
            "--cross-out",
            str(cross_out),
        ],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise AssertionError(f"Node cross verification failed: {result.stderr.strip()[-400:]}")
    return json.loads(cross_out.read_text(encoding="utf-8"))


def run_trust_tool(language: str, state_file: Path, *, timeout: float = 60.0) -> dict[str, Any]:
    if language == "python":
        argv = [sys.executable, str(CONSUMER_PY), "--state", str(state_file), "--trust-only"]
    else:
        argv = ["node", str(CONSUMER_MJS), "--state", str(state_file), "--trust-only"]
    result = subprocess.run(argv, cwd=REPO_ROOT, text=True, capture_output=True, check=False, timeout=timeout)
    if result.returncode != 0:
        raise AssertionError(f"{language} trust tool failed: {result.stderr.strip()[-400:]}")
    return json.loads(result.stdout.strip().splitlines()[-1])["trust"]


def read_evidence_json(name: str) -> Any:
    run_tmp = os.environ.get("FOUNDATION_INTEGRATION_RUN_TMP")
    if not run_tmp:
        raise AssertionError("FOUNDATION_INTEGRATION_RUN_TMP is required; run through integration/scripts/ci.sh")
    path = Path(run_tmp) / "evidence" / name
    if not path.exists():
        raise AssertionError(f"required real-stack evidence file is missing: {name}")
    return json.loads(path.read_text(encoding="utf-8"))


def node_verify_pin(pin: Mapping[str, Any], bundle: Mapping[str, Any], *, workdir: Path) -> dict[str, Any]:
    """Validate one pin/bundle pair with the real Node SDK (relative built import)."""

    pin_path = workdir / "node-pin-check.json"
    bundle_path = workdir / "node-bundle-check.json"
    write_protected(pin_path, json.dumps(pin, ensure_ascii=True, sort_keys=True))
    write_protected(bundle_path, json.dumps(bundle, ensure_ascii=True, sort_keys=True))
    script = (
        'const sdk = await import("./sdks/node/dist/index.js");'
        'import { readFileSync } from "node:fs";'
        "const pinDoc = JSON.parse(readFileSync(process.env.T15_PIN_FILE, 'utf8'));"
        "const bundle = JSON.parse(readFileSync(process.env.T15_BUNDLE_FILE, 'utf8'));"
        "try {"
        "  const pin = sdk.BootstrapTrustPin.fromMapping(pinDoc);"
        "  const material = sdk.verifyBootstrapPin(pin, { trustBundle: bundle, effectiveNow: new Date() });"
        "  console.log(JSON.stringify({ ok: true, verified_kid: material.verifiedKid }));"
        "} catch (error) {"
        "  console.log(JSON.stringify({ ok: false, error_code: error && error.error_code ? String(error.error_code) : 'error' }));"
        "}"
    )
    env = dict(os.environ, T15_PIN_FILE=str(pin_path), T15_BUNDLE_FILE=str(bundle_path))
    result = subprocess.run(
        ["node", "--input-type=module", "-e", script],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
    )
    if result.returncode != 0:
        raise AssertionError(f"node pin check failed: {result.stderr.strip()[-300:]}")
    return json.loads(result.stdout.strip().splitlines()[-1])


def t07_resolve_end_user(state: Mapping[str, Any], access_token: str) -> Any:
    from foundation_core.identity.config import OidcConfig
    from foundation_core.identity.models import TrustedTenantScope
    from foundation_core.identity.oidc import OidcTokenVerifier
    from foundation_core.identity.service import IdentityService

    issuer = str(state["issuer"])
    config = OidcConfig(
        issuer=issuer,
        allowed_audiences=(str(state["api_audience"]),),
        allowed_client_ids=(str(state["consumer_client_id"]),),
        jwks_url=f"{issuer}/protocol/openid-connect/certs",
    )
    verifier = OidcTokenVerifier(config)
    scope = TrustedTenantScope(tenant_id=str(state["tenant_id"]), issuer=issuer)
    verified = verifier.verify(
        tenant_scope=scope,
        access_token=access_token,
        expected_audience=str(state["api_audience"]),
        now=datetime.now(timezone.utc),
    )
    service = IdentityService(
        ports.state_core_config(state),
        expected_issuer=issuer,
        clock=lambda: datetime.now(timezone.utc),
    )
    return service.resolve_principal(
        tenant_scope=scope,
        verified_identity=verified,
        expected_actor_kind="END_USER",
    )


def session_row(state: Mapping[str, Any], session_id: str) -> dict[str, Any]:
    rows = tenant_query(
        ports.state_core_config(state),
        str(state["tenant_id"]),
        "SELECT * FROM foundation_identity.sessions WHERE tenant_id = %s AND session_id = %s",
        (str(state["tenant_id"]), session_id),
    )
    if len(rows) != 1:
        raise AssertionError("session row is missing")
    return rows[0]


def portal_session_row(state: Mapping[str, Any], session_id: str) -> dict[str, Any]:
    rows = tenant_query(
        ports.state_core_config(state),
        str(state["tenant_id"]),
        "SELECT * FROM foundation_identity.portal_sessions WHERE tenant_id = %s AND session_id = %s",
        (str(state["tenant_id"]), session_id),
    )
    if len(rows) != 1:
        raise AssertionError("portal session row is missing")
    return rows[0]


def revocation_rows(state: Mapping[str, Any], session_id: str) -> list[dict[str, Any]]:
    return tenant_query(
        ports.state_core_config(state),
        str(state["tenant_id"]),
        "SELECT * FROM foundation_identity.portal_session_revocations WHERE tenant_id = %s AND session_id = %s ORDER BY created_at",
        (str(state["tenant_id"]), session_id),
    )


def receipt_rows(state: Mapping[str, Any], caller_id: str | None = None) -> list[dict[str, Any]]:
    if caller_id is None:
        return tenant_query(
            ports.state_core_config(state),
            str(state["tenant_id"]),
            "SELECT * FROM foundation_identity.command_receipts WHERE tenant_id = %s ORDER BY created_at",
            (str(state["tenant_id"]),),
        )
    return tenant_query(
        ports.state_core_config(state),
        str(state["tenant_id"]),
        "SELECT * FROM foundation_identity.command_receipts WHERE tenant_id = %s AND caller_id = %s ORDER BY created_at",
        (str(state["tenant_id"]), caller_id),
    )


def api_revoke(
    api: pf.ApiInstance,
    *,
    token: str | None,
    session_id: str,
    idempotency_key: str | None,
    body: bytes = b'{"request":{}}',
    request_id: str | None = None,
    content_type: str | None = "application/json",
    extra_headers: list[tuple[str, str]] | None = None,
    method: str = "POST",
    target: str | None = None,
) -> pf.HttpResponse:
    headers: list[tuple[str, str]] = []
    if token is not None:
        headers.append(("Authorization", f"Bearer {token}"))
    if idempotency_key is not None:
        headers.append(("Idempotency-Key", idempotency_key))
    if content_type is not None:
        headers.append(("Content-Type", content_type))
    if request_id is not None:
        headers.append(("X-Request-Id", request_id))
    for name, value in extra_headers or []:
        headers.append((name, value))
    path = target if target is not None else f"/v1/foundation/sessions/{session_id}:revoke"
    return pf.raw_http("127.0.0.1", api.port, method, path, headers=headers, body=body if method not in {"GET", "HEAD"} else None)


def submit_create_saga(
    state: Mapping[str, Any],
    *,
    client_id: str,
    mapping_id: str,
    secret_path: str,
    idempotency_key: str | None = None,
):
    from foundation_core.identity_saga import ClientMappingSagaService, SagaRequest, load_saga_config

    config = load_saga_config(pf.make_worker_env(state))
    service = ClientMappingSagaService(config)
    now = datetime.now(timezone.utc)
    now = now.replace(microsecond=(now.microsecond // 1000) * 1000)
    request = SagaRequest(
        kind="CREATE",
        tenant_id=str(state["tenant_id"]),
        idempotency_key=idempotency_key or f"t15-saga-{secrets.token_hex(8)}",
        mapping_id=mapping_id,
        client_id=client_id,
        caller_id=str(state["operator_caller_id"]),
        not_before=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=2),
        audience=str(state["saga_audience"]),
        secret_output_path=secret_path,
    )
    return service.submit(request)


def wait_port_closed(port: int, *, timeout: float = 30.0) -> None:
    import socket

    deadline = datetime.now(timezone.utc) + timedelta(seconds=timeout)
    while True:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                pass
        except OSError:
            return
        if datetime.now(timezone.utc) >= deadline:
            raise AssertionError(f"port did not close: {port}")
        time.sleep(0.1)


def wait_keycloak_token(state: Mapping[str, Any], *, timeout: float = 60.0) -> None:
    deadline = datetime.now(timezone.utc) + timedelta(seconds=timeout)
    while True:
        try:
            pf.client_credentials_token(state, state["admin_client_id"], state["admin_client_secret_file"])
            return
        except Exception:
            if datetime.now(timezone.utc) >= deadline:
                raise
            time.sleep(0.5)


def new_idempotency_key() -> str:
    return "idem-" + secrets.token_hex(12)


def new_request_id() -> str:
    return secrets.token_hex(16)
