from __future__ import annotations

import json
import os
import secrets
import stat
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterator

import pytest

from foundation_core.identity_saga.models import SagaStage, SagaState
from saga_support import (
    admin_query,
    attach_saga_stack,
    canonical_time,
    create_keycloak_realm,
    utc_now_ms,
)


REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = REPO_ROOT / "core" / "examples" / "identity_saga" / "run_saga.py"
EXAMPLE_README = REPO_ROOT / "core" / "examples" / "identity_saga" / "README.md"
REQUIRED_EXAMPLE_ENV = (
    "FOUNDATION_SAGA_PROFILE",
    "FOUNDATION_SAGA_SCOPE_CONFIG_FILE",
    "FOUNDATION_DB_HOST",
    "FOUNDATION_DB_PORT",
    "FOUNDATION_DB_NAME",
    "FOUNDATION_DB_USER",
    "FOUNDATION_DB_PASSWORD_FILE",
    "FOUNDATION_DB_SSLMODE",
    "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS",
    "FOUNDATION_DB_STATEMENT_TIMEOUT_MS",
    "FOUNDATION_MIGRATIONS_DIR",
)


@pytest.fixture(scope="module")
def keycloak_realm() -> Iterator[Any]:
    realm = create_keycloak_realm("foundation-t08-example")
    try:
        yield realm
    finally:
        realm.close()


@pytest.fixture
def stack(real_database: Any, keycloak_realm: Any) -> Iterator[Any]:
    created = attach_saga_stack(keycloak_realm, real_database)
    try:
        yield created
    finally:
        created.close()


def test_example_readme_matches_verified_minimal_permissions_and_command() -> None:
    text = EXAMPLE_README.read_text(encoding="utf-8")
    for role in ("view-clients", "query-clients", "manage-clients", "manage-realm"):
        assert role in text
    assert "kc-admin-api" in text
    assert "docs/operations/foundation-identity-saga.md" in text
    assert "uv run --project core --frozen python core/examples/identity_saga/run_saga.py" in text
    assert "python3 core/examples/identity_saga/run_saga.py" not in text
    for name in REQUIRED_EXAMPLE_ENV:
        assert name in text


def test_example_rejects_fifo_request_file_without_blocking(stack: Any) -> None:
    fifo_path = stack.temp_dir / f"request-{secrets.token_hex(4)}.fifo"
    os.mkfifo(fifo_path, 0o600)
    env = stack.scope_env()
    try:
        result = subprocess.run(
            [
                sys.executable,
                str(EXAMPLE),
                "--request-file",
                str(fifo_path),
                "--worker-id",
                "example-worker",
            ],
            cwd=REPO_ROOT,
            env=env,
            text=True,
            capture_output=True,
            check=False,
            timeout=20,
        )
    except subprocess.TimeoutExpired:
        pytest.fail("example blocked on a FIFO request file instead of failing fast")
    assert result.returncode == 2
    assert result.stdout == ""
    payload = json.loads(result.stderr)
    assert payload["status"] == "error"
    assert payload["error"] == "configuration_error"


def test_example_runs_real_stack_without_printing_secrets(stack: Any) -> None:
    assert EXAMPLE.is_file()
    uid = secrets.token_hex(5)
    client_id = f"client-{uid}"
    mapping_id = f"mapping-{uid}"
    secret_path = stack.secret_path(f"example-{uid}")
    now = utc_now_ms()
    request = {
        "kind": "CREATE",
        "tenant_id": stack.tenant_id,
        "idempotency_key": f"example-create-{uid}",
        "mapping_id": mapping_id,
        "client_id": client_id,
        "caller_id": stack.operator_caller_id,
        "not_before": canonical_time(now - timedelta(hours=1)),
        "valid_until": canonical_time(now + timedelta(hours=1)),
        "audience": stack.audience,
        "secret_output_path": secret_path,
    }
    request_path = stack.temp_dir / f"example-{uid}.json"
    request_path.write_text(json.dumps(request, sort_keys=True), encoding="utf-8")
    env = stack.scope_env()
    result = subprocess.run(
        [sys.executable, str(EXAMPLE), "--request-file", str(request_path), "--worker-id", "example-worker"],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["status"] == "ok"
    assert payload["operation"] == "example"
    assert payload["submitted"]["saga_id"] == payload["saga"]["saga_id"]
    assert payload["run"]["claimed"] == 1
    assert payload["saga"]["state"] == "COMPLETED"
    assert payload["saga"]["stage"] == "ACTIVATED"
    secret = Path(secret_path).read_text(encoding="utf-8")
    assert stat.S_IMODE(Path(secret_path).stat().st_mode) == 0o600
    assert "secret_output_path" not in result.stdout
    assert secret not in result.stdout + result.stderr
    assert stack.admin_secret not in result.stdout + result.stderr
    token = stack.fetch_token(client_id, secret)
    resolved = stack.resolve_client_token(token, audience=stack.audience, client_id=client_id)
    assert resolved.principal["client"] == {"client_id": client_id, "mapping_id": mapping_id}
    raw = stack.bootstrap_get_client(client_id)
    assert raw is not None and raw["enabled"] is True
    assert stack.bootstrap_mappers(client_id)[0]["name"] == "foundation-audience"
    rows = admin_query(
        stack.real_database,
        "SELECT state, stage FROM foundation_identity.client_sagas WHERE tenant_id = %s",
        (stack.tenant_id,),
    )
    assert rows == [("COMPLETED", "ACTIVATED")]
    admin_token = stack.fetch_token(stack.admin_client_id, stack.admin_secret)
    assert admin_token not in result.stdout + result.stderr

    missing_env = {
        key: value
        for key, value in env.items()
        if key not in {"FOUNDATION_SAGA_PROFILE", "FOUNDATION_SAGA_SCOPE_CONFIG_FILE"}
    }
    failed = subprocess.run(
        [sys.executable, str(EXAMPLE), "--request-file", str(request_path)],
        cwd=REPO_ROOT,
        env=missing_env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert failed.returncode == 2
    assert json.loads(failed.stderr)["error"] == "configuration_error"
    assert secret not in failed.stdout + failed.stderr
    assert stack.admin_secret not in failed.stdout + failed.stderr
