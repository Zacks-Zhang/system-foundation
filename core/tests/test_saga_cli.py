from __future__ import annotations

import json
import secrets
import socket
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterator

import pytest

from foundation_core.identity_saga.config import SagaConfig
from foundation_core.identity_saga.models import SagaError, SagaStage, SagaState
from foundation_core.identity_saga.service import ClientMappingSagaService
from saga_support import (
    admin_query,
    attach_saga_stack,
    canonical_time,
    create_keycloak_realm,
    scope_document_entry,
    utc_now_ms,
    write_scope_file,
)


REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def keycloak_realm() -> Iterator[Any]:
    realm = create_keycloak_realm("foundation-t08-cli")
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


def _uid() -> str:
    return secrets.token_hex(5)


def _run_cli(
    stack: Any,
    args: list[str],
    *,
    env_updates: dict[str, str] | None = None,
    env_remove: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    env = stack.scope_env(env_updates)
    for key in env_remove:
        env.pop(key, None)
    return subprocess.run(
        [sys.executable, "-m", "foundation_core.identity_saga.cli", *args],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def _write_request(stack: Any, name: str, fields: dict[str, Any]) -> str:
    path = stack.temp_dir / f"{name}.request.json"
    path.write_text(json.dumps(fields, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    return str(path)


def _create_fields(stack: Any, *, uid: str, client_id: str, idempotency_key: str, audience: str | None = None) -> dict[str, Any]:
    now = utc_now_ms()
    return {
        "kind": "CREATE",
        "tenant_id": stack.tenant_id,
        "idempotency_key": idempotency_key,
        "mapping_id": f"mapping-{uid}",
        "client_id": client_id,
        "caller_id": stack.operator_caller_id,
        "not_before": canonical_time(now - timedelta(hours=1)),
        "valid_until": canonical_time(now + timedelta(hours=1)),
        "audience": audience or stack.audience,
        "secret_output_path": stack.secret_path(f"cli-{uid}"),
    }


def _assert_no_secrets_in_database(stack: Any, needles: list[str]) -> None:
    admin = stack.real_database.admin_connection(stack.real_database.db_name)
    try:
        tables = [
            str(row[0])
            for row in admin.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'foundation_identity' ORDER BY tablename"
            ).fetchall()
        ]
        blobs: list[bytes] = []
        for table in tables:
            for row in admin.execute(f"SELECT * FROM foundation_identity.{table}").fetchall():
                for value in row:
                    if isinstance(value, (bytes, bytearray, memoryview)):
                        blobs.append(bytes(value))
                    else:
                        blobs.append(str(value).encode("utf-8"))
        joined = b"\x00".join(blobs)
        for needle in needles:
            assert needle.encode("utf-8") not in joined
    finally:
        admin.close()


def test_cli_submit_show_run_reconcile_allowlist_and_exit_codes(stack: Any) -> None:
    uid = _uid()
    client_id = f"client-{uid}"
    request_path = _write_request(
        stack,
        f"create-{uid}",
        _create_fields(stack, uid=uid, client_id=client_id, idempotency_key=f"cli-create-{uid}"),
    )
    outputs: list[str] = []

    submitted = _run_cli(stack, ["submit", "--request-file", request_path])
    assert submitted.returncode == 0, submitted.stderr
    payload = json.loads(submitted.stdout)
    outputs.append(submitted.stdout + submitted.stderr)
    assert payload["status"] == "ok"
    assert payload["operation"] == "submit"
    saga = payload["saga"]
    assert set(saga) == {
        "tenant_id",
        "saga_id",
        "kind",
        "state",
        "stage",
        "revision",
        "request_digest",
        "config_digest",
        "mapping_id",
        "client_id",
        "caller_id",
        "mapping_revision",
        "attempts",
        "last_error_code",
        "lease_fencing",
        "replayed",
    }
    assert saga["state"] == "PENDING" and saga["replayed"] is False
    assert "secret_output_path" not in submitted.stdout
    saga_id = saga["saga_id"]

    shown = _run_cli(stack, ["show", "--tenant-id", stack.tenant_id, "--saga-id", saga_id])
    assert shown.returncode == 0
    outputs.append(shown.stdout + shown.stderr)
    assert json.loads(shown.stdout)["saga"]["state"] == "PENDING"

    duplicate = _run_cli(stack, ["submit", "--request-file", request_path])
    assert duplicate.returncode == 0
    outputs.append(duplicate.stdout + duplicate.stderr)
    assert json.loads(duplicate.stdout)["saga"]["replayed"] is True

    conflict_fields = _create_fields(
        stack,
        uid=uid,
        client_id=client_id,
        idempotency_key=f"cli-create-{uid}",
        audience=stack.audience + "-conflict",
    )
    conflict_path = _write_request(stack, f"conflict-{uid}", conflict_fields)
    conflict = _run_cli(stack, ["submit", "--request-file", conflict_path])
    outputs.append(conflict.stdout + conflict.stderr)
    assert conflict.returncode == 1
    assert json.loads(conflict.stderr)["error"] == "idempotency_conflict"

    ran = _run_cli(stack, ["run", "--worker-id", "cli-worker"])
    assert ran.returncode == 0, ran.stderr
    outputs.append(ran.stdout + ran.stderr)
    run_payload = json.loads(ran.stdout)
    assert run_payload["status"] == "ok"
    assert run_payload["claimed"] == 1
    assert run_payload["completed"] == 1
    assert set(run_payload) == {
        "status",
        "operation",
        "worker_id",
        "claimed",
        "completed",
        "aborted",
        "failed",
        "retried",
        "lease_lost",
        "outcomes",
    }

    shown = _run_cli(stack, ["show", "--tenant-id", stack.tenant_id, "--saga-id", saga_id])
    assert shown.returncode == 0
    outputs.append(shown.stdout + shown.stderr)
    final = json.loads(shown.stdout)["saga"]
    assert final["state"] == "COMPLETED"
    assert final["stage"] == "ACTIVATED"
    assert final["mapping_revision"] == 2

    reconciled = _run_cli(stack, ["reconcile", "--once", "--worker-id", "cli-recon"])
    assert reconciled.returncode == 0, reconciled.stderr
    outputs.append(reconciled.stdout + reconciled.stderr)
    reconcile_payload = json.loads(reconciled.stdout)
    assert reconcile_payload["state"] == "COMPLETED"
    assert reconcile_payload["finding_count"] == 0
    assert reconcile_payload["skipped"] is False

    secret_path = Path(json.loads(Path(request_path).read_text())["secret_output_path"])
    assert stat.S_IMODE(secret_path.stat().st_mode) == 0o600
    secret = secret_path.read_text(encoding="utf-8")
    token = stack.fetch_token(client_id, secret)
    resolved = stack.resolve_client_token(token, audience=stack.audience, client_id=client_id)
    assert resolved.principal["client"]["client_id"] == client_id
    admin_token = stack.fetch_token(stack.admin_client_id, stack.admin_secret)

    # Pre-existing mismatched client causes a failed run and exit code 1.
    mismatch_client = f"client-{uid}-mismatch"
    stack.bootstrap_request(
        "POST",
        "/clients",
        json_body={"clientId": mismatch_client, "enabled": True, "protocol": "openid-connect", "publicClient": True},
        expected=(201,),
    )
    mismatch_fields = _create_fields(
        stack,
        uid=f"{uid}-mismatch",
        client_id=mismatch_client,
        idempotency_key=f"cli-mismatch-{uid}",
    )
    mismatch_path = _write_request(stack, f"mismatch-{uid}", mismatch_fields)
    assert _run_cli(stack, ["submit", "--request-file", mismatch_path]).returncode == 0
    failed_run = _run_cli(stack, ["run", "--worker-id", "cli-worker"])
    outputs.append(failed_run.stdout + failed_run.stderr)
    assert failed_run.returncode == 1
    failed_payload = json.loads(failed_run.stderr)
    assert failed_payload["status"] == "error"
    assert failed_payload["failed"] == 1
    assert failed_payload["outcomes"][0]["last_error_code"] == "client_state_mismatch"

    unknown_field = dict(_create_fields(stack, uid=f"{uid}-bad", client_id=f"client-{uid}-bad", idempotency_key=f"bad-{uid}"))
    unknown_field["unknown"] = True
    bad_path = _write_request(stack, f"bad-{uid}", unknown_field)
    bad = _run_cli(stack, ["submit", "--request-file", bad_path])
    outputs.append(bad.stdout + bad.stderr)
    assert bad.returncode == 2
    assert json.loads(bad.stderr)["error"] == "validation_error"

    bad_args = _run_cli(stack, ["run"])
    assert bad_args.returncode == 2

    missing_profile = _run_cli(
        stack,
        ["show", "--tenant-id", stack.tenant_id, "--saga-id", saga_id],
        env_remove=("FOUNDATION_SAGA_PROFILE",),
    )
    outputs.append(missing_profile.stdout + missing_profile.stderr)
    assert missing_profile.returncode == 2
    assert json.loads(missing_profile.stderr)["error"] == "configuration_error"

    no_once = _run_cli(stack, ["reconcile", "--worker-id", "cli-recon"])
    outputs.append(no_once.stdout + no_once.stderr)
    assert no_once.returncode == 2
    assert json.loads(no_once.stderr)["error"] == "configuration_error"

    missing_show = _run_cli(
        stack,
        ["show", "--tenant-id", stack.tenant_id, "--saga-id", "saga_" + "0" * 32],
    )
    assert missing_show.returncode == 0
    outputs.append(missing_show.stdout + missing_show.stderr)
    assert json.loads(missing_show.stdout)["saga"] is None

    wrong_secret_file = stack.temp_dir / "wrong-admin.secret"
    wrong_secret_file.write_text("wrong-secret-value", encoding="utf-8")
    wrong_secret_file.chmod(0o600)
    wrong_scope_doc = dict(scope_document_entry(stack.scope))
    wrong_scope_doc["admin_client_secret_file"] = str(wrong_secret_file)
    wrong_scope_path = write_scope_file(stack.temp_dir / "wrong-scopes.json", [wrong_scope_doc])
    failed_reconcile = _run_cli(
        stack,
        ["reconcile", "--once", "--worker-id", "cli-recon-bad"],
        env_updates={"FOUNDATION_SAGA_SCOPE_CONFIG_FILE": str(wrong_scope_path)},
    )
    outputs.append(failed_reconcile.stdout + failed_reconcile.stderr)
    assert failed_reconcile.returncode == 1
    failed_reconcile_payload = json.loads(failed_reconcile.stderr)
    assert failed_reconcile_payload["state"] == "FAILED"
    assert failed_reconcile_payload["last_error_code"] == "keycloak_auth_failed"

    joined_outputs = "\n".join(outputs)
    for needle in (secret, admin_token, stack.admin_secret, "wrong-secret-value"):
        assert needle not in joined_outputs
    _assert_no_secrets_in_database(stack, [secret, admin_token, stack.admin_secret, "wrong-secret-value"])
    rows = admin_query(
        stack.real_database,
        "SELECT state, stage FROM foundation_identity.client_sagas "
        "WHERE tenant_id = %s AND saga_id = %s",
        (stack.tenant_id, saga_id),
    )
    assert rows == [("COMPLETED", "ACTIVATED")]


def _closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def test_unreachable_database_maps_to_database_error_allowlist_json(stack: Any) -> None:
    bad_db = replace(stack.real_database.app, db_port=_closed_port(), connect_timeout_seconds=2)
    bad_service = ClientMappingSagaService(
        SagaConfig(profile="isolated-local", db=bad_db, scopes=(stack.scope,))
    )
    saga_id = "saga_" + "0" * 32
    for call in (
        lambda: bad_service.show(tenant_id=stack.tenant_id, saga_id=saga_id),
        lambda: bad_service.run_once(worker_id="worker-a"),
        lambda: bad_service.reconcile_once(worker_id="recon-a"),
    ):
        with pytest.raises(SagaError) as error:
            call()
        assert error.value.code == "database_error"

    env_updates = {
        "FOUNDATION_DB_PORT": str(bad_db.db_port),
        "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "2",
    }
    for args in (
        ["show", "--tenant-id", stack.tenant_id, "--saga-id", saga_id],
        ["run", "--worker-id", "cli-worker"],
        ["reconcile", "--once", "--worker-id", "cli-recon"],
    ):
        failed = _run_cli(stack, args, env_updates=env_updates)
        assert failed.returncode == 1
        assert failed.stdout == ""
        payload = json.loads(failed.stderr)
        assert payload["status"] == "error"
        assert payload["error"] == "database_error"
        assert "Traceback" not in failed.stderr
        assert "OperationalError" not in failed.stderr


def test_cli_concurrent_workers_have_single_owner(stack: Any) -> None:
    uid = _uid()
    client_id = f"client-{uid}"
    request_path = _write_request(
        stack,
        f"race-{uid}",
        _create_fields(stack, uid=uid, client_id=client_id, idempotency_key=f"cli-race-{uid}"),
    )
    submitted = _run_cli(stack, ["submit", "--request-file", request_path])
    assert submitted.returncode == 0, submitted.stderr
    saga_id = json.loads(submitted.stdout)["saga"]["saga_id"]

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(
            executor.map(
                lambda worker: _run_cli(stack, ["run", "--worker-id", worker]),
                ["cli-race-a", "cli-race-b"],
            )
        )
    payloads = []
    for result in results:
        assert result.returncode == 0, result.stderr
        payloads.append(json.loads(result.stdout))
    assert sum(payload["claimed"] for payload in payloads) == 1
    assert sum(payload["completed"] for payload in payloads) == 1
    assert sum(payload["failed"] for payload in payloads) == 0

    shown = _run_cli(stack, ["show", "--tenant-id", stack.tenant_id, "--saga-id", saga_id])
    assert shown.returncode == 0
    final = json.loads(shown.stdout)["saga"]
    assert final["state"] == "COMPLETED"
    assert final["stage"] == "ACTIVATED"
    assert final["revision"] == 4
    assert len(
        admin_query(
            stack.real_database,
            "SELECT revision FROM foundation_identity.client_saga_history WHERE tenant_id = %s AND saga_id = %s",
            (stack.tenant_id, saga_id),
        )
    ) == 4
    assert admin_query(
        stack.real_database,
        "SELECT state, revision::text FROM foundation_identity.client_mappings WHERE tenant_id = %s AND client_id = %s",
        (stack.tenant_id, client_id),
    ) == [("ACTIVE", "2")]
    secret_path = Path(json.loads(Path(request_path).read_text())["secret_output_path"])
    assert stat.S_IMODE(secret_path.stat().st_mode) == 0o600
    secret = secret_path.read_text(encoding="utf-8")
    token = stack.fetch_token(client_id, secret)
    resolved = stack.resolve_client_token(token, audience=stack.audience, client_id=client_id)
    assert resolved.principal["client"]["client_id"] == client_id
