"""Foundation worker (T08 saga wrapper): lifecycle, dual workers, leases and drift."""

from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from conftest import (
    Stack,
    core_config,
    create_stack,
    secret_inventory,
)
from foundation_core.identity_saga import (
    ClientMappingSagaService,
    SagaError,
    SagaRepository,
    SagaRequest,
    SagaStage,
    SagaState,
    load_saga_config,
)
from support import foundation_fixture as ff
from support import portal_flow as pf
from support.python_ports import read_secret_file, tenant_query


@pytest.fixture(scope="module")
def ctx(stack_env: dict[str, str]):
    stack = create_stack(stack_env, redirect_uris=["http://127.0.0.1:9/bff/callback"])
    context = SimpleNamespace(stack=stack, state=stack.state, workdir=stack.workdir)
    try:
        yield context
    finally:
        stack.close()


def _canonical_ms_now() -> datetime:
    now = datetime.now(timezone.utc)
    return now.replace(microsecond=(now.microsecond // 1000) * 1000)


def _saga_service(state, scope_file: str | None = None):
    env = pf.make_worker_env(state, scope_file=scope_file)
    config = load_saga_config(env)
    return ClientMappingSagaService(config)


def _submit_create(
    state,
    *,
    client_id: str,
    mapping_id: str,
    secret_path: str,
    scope_file: str | None = None,
    idempotency_key: str | None = None,
):
    service = _saga_service(state, scope_file)
    now = _canonical_ms_now()
    request = SagaRequest(
        kind="CREATE",
        tenant_id=str(state["tenant_id"]),
        idempotency_key=idempotency_key or f"t15-{kind_key(client_id)}",
        mapping_id=mapping_id,
        client_id=client_id,
        caller_id=str(state["operator_caller_id"]),
        not_before=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=2),
        audience=str(state["saga_audience"]),
        secret_output_path=secret_path,
    )
    return service.submit(request)


def kind_key(value: str) -> str:
    return "saga-" + secrets.token_hex(8) + "-" + value[-6:]


def _submit_rotate(
    state,
    *,
    client_id: str,
    mapping_id: str,
    secret_path: str,
    scope_file: str | None = None,
    idempotency_key: str | None = None,
):
    service = _saga_service(state, scope_file)
    now = _canonical_ms_now()
    request = SagaRequest(
        kind="ROTATE",
        tenant_id=str(state["tenant_id"]),
        idempotency_key=idempotency_key or f"t15-rotate-{secrets.token_hex(8)}",
        mapping_id=mapping_id,
        client_id=client_id,
        caller_id=str(state["operator_caller_id"]),
        not_before=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=2),
        audience=str(state["saga_audience"]),
        secret_output_path=secret_path,
    )
    return service.submit(request)


def _submit_disable(state, *, client_id: str, mapping_id: str):
    service = _saga_service(state)
    request = SagaRequest(
        kind="DISABLE",
        tenant_id=str(state["tenant_id"]),
        idempotency_key=f"t15-disable-{secrets.token_hex(8)}",
        mapping_id=mapping_id,
        client_id=client_id,
    )
    return service.submit(request)


def _saga_row(state, saga_id: str) -> dict:
    rows = tenant_query(
        core_config(state),
        str(state["tenant_id"]),
        "SELECT * FROM foundation_identity.client_sagas WHERE tenant_id = %s AND saga_id = %s",
        (str(state["tenant_id"]), saga_id),
    )
    assert len(rows) == 1
    return rows[0]


def _mapping_row(state, mapping_id: str) -> dict | None:
    rows = tenant_query(
        core_config(state),
        str(state["tenant_id"]),
        "SELECT * FROM foundation_identity.client_mappings WHERE tenant_id = %s AND mapping_id = %s",
        (str(state["tenant_id"]), mapping_id),
    )
    return rows[0] if rows else None


def _admin_client_representation(state, client_id: str) -> dict | None:
    base = str(state["keycloak_base_url"])
    token = ff.admin_token(base)
    entries = ff._request(
        "GET",
        f"{base}/admin/realms/{state['primary_realm']}/clients?clientId={client_id}",
        token=token,
    )
    matching = [entry for entry in entries or [] if entry.get("clientId") == client_id]
    if not matching:
        return None
    return ff._request(
        "GET",
        f"{base}/admin/realms/{state['primary_realm']}/clients/{matching[0]['id']}",
        token=token,
    )


def test_fixture_saga_completed_and_reconcile_is_clean(ctx) -> None:
    state = ctx.state
    saga = state["saga"]
    row = _saga_row(state, saga["saga_id"])
    assert row["state"] == "COMPLETED"
    assert row["stage"] == "ACTIVATED"
    mapping = _mapping_row(state, saga["mapping_id"])
    assert mapping is not None and mapping["state"] == "ACTIVE"
    secret_path = saga["secret_file"]
    assert (__import__("os").stat(secret_path).st_mode & 0o777) == 0o600
    representation = _admin_client_representation(state, saga["client_id"])
    assert representation is not None and representation["enabled"] is True
    attributes = representation.get("attributes") or {}
    assert attributes.get("foundation.managed_by") == "foundation-saga"

    rc, payload, stderr = pf.run_worker_once(
        state, ctx.workdir, name="reconcile-clean", worker_id="worker-rec-clean", kind="reconcile"
    )
    assert rc == 0, stderr
    assert payload["status"] == "ok"
    assert payload["operation"] == "reconcile"
    assert payload["state"] == "COMPLETED"
    assert payload["finding_count"] == 0
    assert payload["new_finding_count"] == 0
    assert payload["remediation_saga_ids"] == []

    rc, payload, stderr = pf.run_worker_once(
        state, ctx.workdir, name="run-clean", worker_id="worker-run-clean", kind="run"
    )
    assert rc == 0, stderr
    assert payload["status"] == "ok"
    assert payload["claimed"] == 0


def test_rotate_and_disable_lifecycle_via_worker_cli(ctx) -> None:
    state = ctx.state
    saga = state["saga"]
    before_secret = read_secret_file(saga["secret_file"])
    rotated_secret_file = ctx.workdir / "saga-client-rotated.secret"
    rotate = _submit_rotate(
        state,
        client_id=saga["client_id"],
        mapping_id=saga["mapping_id"],
        secret_path=str(rotated_secret_file),
    )
    rc, payload, stderr = pf.run_worker_once(
        state, ctx.workdir, name="run-rotate", worker_id="worker-rotate", kind="run"
    )
    assert rc == 0, stderr
    assert payload["claimed"] == 1
    assert payload["completed"] == 1
    assert payload["failed"] == 0
    rotate_row = _saga_row(state, rotate.saga_id)
    assert rotate_row["state"] == "COMPLETED"
    assert rotate_row["stage"] == "ACTIVATED"
    assert rotated_secret_file.exists()
    assert (rotated_secret_file.stat().st_mode & 0o777) == 0o600
    rotated_secret = read_secret_file(rotated_secret_file)
    assert rotated_secret != before_secret
    representation = _admin_client_representation(state, saga["client_id"])
    assert representation is not None
    base = str(state["keycloak_base_url"])
    token = ff.admin_token(base)
    current = ff._request(
        "GET",
        f"{base}/admin/realms/{state['primary_realm']}/clients/{representation['id']}/client-secret",
        token=token,
    )
    assert current["value"] == rotated_secret
    mapping_after_rotate = _mapping_row(state, saga["mapping_id"])
    assert mapping_after_rotate is not None and mapping_after_rotate["state"] == "ACTIVE"

    disable = _submit_disable(
        state, client_id=saga["client_id"], mapping_id=saga["mapping_id"]
    )
    rc, payload, stderr = pf.run_worker_once(
        state, ctx.workdir, name="run-disable", worker_id="worker-disable", kind="run"
    )
    assert rc == 0, stderr
    assert payload["completed"] == 1
    disable_row = _saga_row(state, disable.saga_id)
    assert disable_row["state"] == "COMPLETED"
    assert disable_row["stage"] == "CLIENT_DISABLED"
    mapping_after_disable = _mapping_row(state, saga["mapping_id"])
    assert mapping_after_disable is not None
    assert mapping_after_disable["state"] == "DISABLED"
    disabled_representation = _admin_client_representation(state, saga["client_id"])
    assert disabled_representation is not None and disabled_representation["enabled"] is False


def test_dual_worker_competition_claims_each_saga_once(ctx) -> None:
    state = ctx.state
    suffix = secrets.token_hex(4)
    created = []
    for index in range(4):
        client_id = f"t15-race-{index}-{suffix}"
        mapping_id = f"clientmap-race-{index}-{suffix}"
        secret_path = ctx.workdir / f"race-{index}.secret"
        record = _submit_create(
            state,
            client_id=client_id,
            mapping_id=mapping_id,
            secret_path=str(secret_path),
            idempotency_key=f"t15-race-{index}-{suffix}",
        )
        created.append((record.saga_id, mapping_id, secret_path))
    worker_a = ctx.stack.worker(
        "worker-a", worker_id="worker-a", poll_interval_ms=100
    )
    worker_b = ctx.stack.worker(
        "worker-b", worker_id="worker-b", poll_interval_ms=100
    )
    try:
        deadline = time.monotonic() + 90
        while True:
            states = [_saga_row(state, saga_id)["state"] for saga_id, _, _ in created]
            if all(item == "COMPLETED" for item in states):
                break
            if time.monotonic() >= deadline:
                raise AssertionError(f"dual workers did not complete sagas: {states}")
            time.sleep(0.25)
    finally:
        worker_a.close()
        worker_b.close()
    assert worker_a.process.process is not None and worker_a.process.process.returncode == 0
    assert worker_b.process.process is not None and worker_b.process.process.returncode == 0

    outcomes = {}
    for worker in (worker_a, worker_b):
        for line in worker.process.log_text().splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            payload = json.loads(line)
            for outcome in payload.get("outcomes", []):
                outcomes.setdefault(outcome["saga_id"], []).append(
                    (payload.get("worker_id"), outcome["state"], outcome["outcome"])
                )
    for saga_id, mapping_id, secret_path in created:
        entries = outcomes.get(saga_id, [])
        assert len(entries) == 1, (saga_id, entries)
        assert entries[0][1] == "COMPLETED"
        assert entries[0][2] == "completed"
        assert _saga_row(state, saga_id)["state"] == "COMPLETED"
        mapping = _mapping_row(state, mapping_id)
        assert mapping is not None and mapping["state"] == "ACTIVE"
        assert secret_path.exists()
        assert (secret_path.stat().st_mode & 0o777) == 0o600
    distinct_workers = {entries[0][0] for entries in outcomes.values()}
    assert distinct_workers.issubset({"worker-a", "worker-b"})


def test_killed_worker_lease_expiry_takeover_and_stale_owner(ctx) -> None:
    state = ctx.state
    short_scope = pf.write_scope_config(
        state, ctx.workdir / "scopes-short-lease.json", lease_ttl_seconds=3
    )
    suffix = secrets.token_hex(4)
    client_id = f"t15-takeover-{suffix}"
    mapping_id = f"clientmap-takeover-{suffix}"
    secret_path = ctx.workdir / f"takeover-{suffix}.secret"
    saga = _submit_create(
        state,
        client_id=client_id,
        mapping_id=mapping_id,
        secret_path=str(secret_path),
        scope_file=str(short_scope),
        idempotency_key=f"t15-takeover-{suffix}",
    )
    repository = SagaRepository(core_config(state))
    claimed = repository.claim_saga(
        str(state["tenant_id"]), owner="dead-worker", lease_ttl_seconds=3, excluded=[]
    )
    assert claimed is not None
    claimed_saga, stale_handle = claimed
    assert claimed_saga.saga_id == saga.saga_id
    lease_before = tenant_query(
        core_config(state),
        str(state["tenant_id"]),
        "SELECT owner, fencing FROM foundation_identity.work_leases WHERE tenant_id = %s AND work_kind = 'CLIENT_SAGA' AND work_id = %s",
        (str(state["tenant_id"]), saga.saga_id),
    )
    assert lease_before == [{"owner": "dead-worker", "fencing": 1}]

    worker_b = ctx.stack.worker(
        "worker-takeover",
        worker_id="worker-b",
        scope_file=str(short_scope),
        poll_interval_ms=150,
    )
    try:
        deadline = time.monotonic() + 30
        while True:
            if _saga_row(state, saga.saga_id)["state"] == "COMPLETED":
                break
            if time.monotonic() >= deadline:
                raise AssertionError("worker-b did not take over the expired lease")
            time.sleep(0.2)
    finally:
        worker_b.close()
    assert worker_b.process.process is not None and worker_b.process.process.returncode == 0
    lease_rows = tenant_query(
        core_config(state),
        str(state["tenant_id"]),
        "SELECT owner, fencing, expires_at > clock_timestamp() AS live FROM foundation_identity.work_leases WHERE tenant_id = %s AND work_kind = 'CLIENT_SAGA' AND work_id = %s",
        (str(state["tenant_id"]), saga.saga_id),
    )
    assert len(lease_rows) == 1
    assert lease_rows[0]["owner"] == "worker-b"
    assert int(lease_rows[0]["fencing"]) == 2
    mapping = _mapping_row(state, mapping_id)
    assert mapping is not None and mapping["state"] == "ACTIVE"

    assert repository.renew_lease(stale_handle, 30) is False
    with pytest.raises(SagaError) as error:
        repository.transition_saga(
            stale_handle,
            expected_revision=claimed_saga.revision,
            new_state=SagaState.FAILED,
            new_stage=SagaStage.CLIENT_APPLIED,
            last_error_code="client_state_mismatch",
            attempts=1,
        )
    assert error.value.code == "lease_lost"
    final_row = _saga_row(state, saga.saga_id)
    assert final_row["state"] == "COMPLETED"
    assert final_row["stage"] == "ACTIVATED"
    assert _mapping_row(state, mapping_id)["state"] == "ACTIVE"


def test_reconcile_detects_drift_and_remediates_without_enabling(ctx) -> None:
    state = ctx.state
    suffix = secrets.token_hex(4)
    client_id = f"t15-drift-{suffix}"
    mapping_id = f"clientmap-drift-{suffix}"
    secret_path = ctx.workdir / f"drift-{suffix}.secret"
    saga = _submit_create(
        state,
        client_id=client_id,
        mapping_id=mapping_id,
        secret_path=str(secret_path),
        idempotency_key=f"t15-drift-{suffix}",
    )
    rc, created, stderr = pf.run_worker_once(
        state, ctx.workdir, name="run-drift-setup", worker_id="worker-drift-setup", kind="run"
    )
    assert rc == 0, stderr
    assert created["completed"] == 1
    assert _saga_row(state, saga.saga_id)["state"] == "COMPLETED"
    base = str(state["keycloak_base_url"])
    token = ff.admin_token(base)
    representation = _admin_client_representation(state, client_id)
    assert representation is not None
    ff._request(
        "DELETE",
        f"{base}/admin/realms/{state['primary_realm']}/clients/{representation['id']}",
        token=token,
        expected=(204,),
    )
    assert _admin_client_representation(state, client_id) is None

    findings_before = tenant_query(
        core_config(state),
        str(state["tenant_id"]),
        "SELECT finding_id FROM foundation_identity.reconciliation_findings WHERE tenant_id = %s",
        (str(state["tenant_id"]),),
    )
    rc, payload, stderr = pf.run_worker_once(
        state, ctx.workdir, name="reconcile-drift", worker_id="worker-rec-drift", kind="reconcile"
    )
    assert rc == 0, stderr
    assert payload["status"] == "ok"
    assert payload["state"] == "COMPLETED"
    assert payload["finding_count"] >= 1
    assert payload["new_finding_count"] >= 1
    assert len(payload["remediation_saga_ids"]) >= 1
    findings_after = tenant_query(
        core_config(state),
        str(state["tenant_id"]),
        "SELECT finding_id FROM foundation_identity.reconciliation_findings WHERE tenant_id = %s",
        (str(state["tenant_id"]),),
    )
    assert len(findings_after) > len(findings_before)

    rc, repeat, stderr = pf.run_worker_once(
        state, ctx.workdir, name="reconcile-drift-repeat", worker_id="worker-rec-drift", kind="reconcile"
    )
    assert rc == 0, stderr
    assert repeat["new_finding_count"] == 0
    assert repeat["remediation_saga_ids"] == []
    findings_repeat = tenant_query(
        core_config(state),
        str(state["tenant_id"]),
        "SELECT finding_id FROM foundation_identity.reconciliation_findings WHERE tenant_id = %s",
        (str(state["tenant_id"]),),
    )
    assert len(findings_repeat) == len(findings_after)

    rc, remediation, stderr = pf.run_worker_once(
        state, ctx.workdir, name="reconcile-remediate", worker_id="worker-rec-remediate", kind="run"
    )
    assert rc == 0, stderr
    assert remediation["completed"] >= 1
    mapping = _mapping_row(state, mapping_id)
    assert mapping is not None and mapping["state"] == "DISABLED"
    rc, idle, _ = pf.run_worker_once(
        state, ctx.workdir, name="reconcile-remediate-idle", worker_id="worker-rec-remediate", kind="run"
    )
    assert rc == 0
    assert idle["claimed"] == 0


def test_worker_logs_and_outputs_contain_no_secrets(ctx) -> None:
    state = ctx.state
    secrets = secret_inventory(state)
    texts = []
    for process in ctx.stack.processes:
        if hasattr(process, "process"):
            texts.append(process.process.log_text())
    combined = "\n".join(texts)
    for value in secrets:
        assert value not in combined
    for marker in ("PRIVATE KEY", "access_token", "refresh_token", "id_token", "client_secret"):
        assert marker not in combined
