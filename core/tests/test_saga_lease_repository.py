from __future__ import annotations

import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any

import pytest

from foundation_core import migrations
from foundation_core.identity_saga.models import (
    LeaseHandle,
    SagaError,
    SagaRequest,
    SagaStage,
    SagaState,
    disable_config,
)
from foundation_core.identity_saga.repository import SagaRepository
from saga_support import (
    admin_update_lease_expired,
    count_rows,
    seed_foundation_identity,
)


ISSUER = "https://keycloak.foundation.test/realms/foundation"
NOW = datetime(2026, 12, 31, 0, 0, tzinfo=timezone.utc)


def _repo(real_database: Any) -> SagaRepository:
    migrations.migrate(real_database.migrator, real_database.migrations_dir)
    return SagaRepository(real_database.app)


def _seed(real_database: Any, tenant_id: str = "acme") -> None:
    seed_foundation_identity(real_database, tenant_id=tenant_id, issuer=ISSUER)


def _request(
    *,
    tenant_id: str = "acme",
    idempotency_key: str = "key-1",
    client_id: str = "client-a",
    kind: str = "DISABLE",
) -> SagaRequest:
    if kind == "DISABLE":
        return SagaRequest(
            kind="DISABLE",
            tenant_id=tenant_id,
            idempotency_key=idempotency_key,
            client_id=client_id,
        )
    return SagaRequest(
        kind=kind,
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
        client_id=client_id,
        mapping_id="mapping-a",
        caller_id="operator",
        not_before=NOW,
        valid_until=NOW.replace(hour=23),
        audience="audience-a",
        secret_output_path="/run/secrets/client-a.secret",
    )


def _submit(
    repo: SagaRepository,
    *,
    tenant_id: str = "acme",
    idempotency_key: str = "key-1",
    client_id: str = "client-a",
    kind: str = "DISABLE",
    desired_bytes: bytes | None = None,
    desired_digest: str | None = None,
):
    request = _request(
        tenant_id=tenant_id,
        idempotency_key=idempotency_key,
        client_id=client_id,
        kind=kind,
    )
    raw, digest = disable_config(ISSUER, "foundation", client_id)
    return repo.submit_saga(
        request,
        issuer=ISSUER,
        realm="foundation",
        desired_config_bytes=raw if desired_bytes is None else desired_bytes,
        desired_config_digest=digest if desired_digest is None else desired_digest,
        deadline_seconds=600,
    )


def _history_count(real_database: Any, tenant_id: str, saga_id: str) -> int:
    return count_rows(
        real_database,
        "client_saga_history",
        tenant_id,
        "AND saga_id = %s",
        (saga_id,),
    )


def test_submit_idempotency_conflict_and_active_uniqueness(real_database: Any) -> None:
    repo = _repo(real_database)
    _seed(real_database)
    created = _submit(repo)
    assert created.state is SagaState.PENDING
    assert created.stage is SagaStage.REQUESTED
    assert created.revision == 1
    assert created.replayed is False
    assert _history_count(real_database, "acme", created.saga_id) == 1

    replayed = _submit(repo)
    assert replayed.saga_id == created.saga_id
    assert replayed.replayed is True
    assert _history_count(real_database, "acme", created.saga_id) == 1

    with pytest.raises(SagaError) as error:
        _submit(repo, client_id="client-other-conflict")
    assert error.value.code == "idempotency_conflict"

    with pytest.raises(SagaError) as error:
        _submit(repo, idempotency_key="key-2")
    assert error.value.code == "state_conflict"

    other = _submit(repo, idempotency_key="key-4", client_id="client-b")
    assert other.saga_id != created.saga_id
    assert _history_count(real_database, "acme", other.saga_id) == 1


def test_claim_renew_expiry_takeover_and_old_owner_late_write(real_database: Any) -> None:
    repo = _repo(real_database)
    _seed(real_database)
    created = _submit(repo)
    assert repo.get_saga("acme", created.saga_id).state is SagaState.PENDING

    claimed = repo.claim_saga("acme", owner="worker-a", lease_ttl_seconds=30)
    assert claimed is not None
    saga, handle = claimed
    assert saga.saga_id == created.saga_id
    assert handle.fencing == 1
    assert handle.owner == "worker-a"
    assert repo.claim_saga("acme", owner="worker-b", lease_ttl_seconds=30) is None

    assert repo.renew_lease(handle, 30) is True
    stale = LeaseHandle("acme", "CLIENT_SAGA", created.saga_id, "worker-a", 99)
    assert repo.renew_lease(stale, 30) is False

    with pytest.raises(SagaError) as error:
        repo.transition_saga(
            handle,
            expected_revision=99,
            new_state=SagaState.RUNNING,
            new_stage=SagaStage.MAPPING_DISABLED,
            last_error_code=None,
            attempts=0,
        )
    assert error.value.code == "state_conflict"

    updated = repo.transition_saga(
        handle,
        expected_revision=1,
        new_state=SagaState.RUNNING,
        new_stage=SagaStage.MAPPING_DISABLED,
        last_error_code=None,
        attempts=0,
    )
    assert updated.revision == 2
    assert updated.lease_fencing == 1
    assert _history_count(real_database, "acme", created.saga_id) == 2

    admin_update_lease_expired(
        real_database,
        tenant_id="acme",
        work_kind="CLIENT_SAGA",
        work_id=created.saga_id,
    )
    takeover = repo.claim_saga("acme", owner="worker-b", lease_ttl_seconds=30)
    assert takeover is not None
    taken_saga, new_handle = takeover
    assert new_handle.fencing == 2
    assert taken_saga.revision == 2

    history_before = _history_count(real_database, "acme", created.saga_id)
    assert repo.renew_lease(handle, 30) is False
    with pytest.raises(SagaError) as error:
        repo.transition_saga(
            handle,
            expected_revision=2,
            new_state=SagaState.COMPLETED,
            new_stage=SagaStage.CLIENT_DISABLED,
            last_error_code=None,
            attempts=0,
        )
    assert error.value.code == "lease_lost"
    assert _history_count(real_database, "acme", created.saga_id) == history_before
    assert repo.get_saga("acme", created.saga_id).revision == 2

    completed = repo.transition_saga(
        new_handle,
        expected_revision=2,
        new_state=SagaState.COMPLETED,
        new_stage=SagaStage.CLIENT_DISABLED,
        last_error_code=None,
        attempts=0,
    )
    assert completed.state is SagaState.COMPLETED
    assert completed.revision == 3
    repo.expire_lease(new_handle)
    with pytest.raises(SagaError) as error:
        repo.transition_saga(
            new_handle,
            expected_revision=3,
            new_state=SagaState.FAILED,
            new_stage=SagaStage.CLIENT_DISABLED,
            last_error_code="state_conflict",
            attempts=0,
        )
    assert error.value.code == "lease_lost"


def test_concurrent_claims_have_single_owner_and_fencing_is_monotonic(real_database: Any) -> None:
    repo = _repo(real_database)
    _seed(real_database)
    _submit(repo)
    barrier = threading.Barrier(2)

    def claim(worker: str):
        barrier.wait(timeout=10)
        return repo.claim_saga("acme", owner=worker, lease_ttl_seconds=30)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = [
            future.result(timeout=30)
            for future in [executor.submit(claim, "worker-a"), executor.submit(claim, "worker-b")]
        ]
    claimed = [item for item in results if item is not None]
    assert len(claimed) == 1
    handle = claimed[0][1]
    assert handle.fencing == 1
    admin_update_lease_expired(
        real_database,
        tenant_id="acme",
        work_kind="CLIENT_SAGA",
        work_id=handle.work_id,
    )
    next_claim = repo.claim_saga("acme", owner="worker-c", lease_ttl_seconds=30)
    assert next_claim is not None
    assert next_claim[1].fencing == 2


def test_retry_schedule_blocks_claim_until_due_and_tenant_rls_isolates(real_database: Any) -> None:
    repo = _repo(real_database)
    _seed(real_database, "acme")
    _seed(real_database, "globex")
    created = _submit(repo)
    claimed = repo.claim_saga("acme", owner="worker-a", lease_ttl_seconds=30)
    assert claimed is not None
    saga, handle = claimed
    retried = repo.transition_saga(
        handle,
        expected_revision=saga.revision,
        new_state=SagaState.RUNNING,
        new_stage=SagaStage.REQUESTED,
        last_error_code="keycloak_unavailable",
        attempts=1,
        delay_seconds=60,
    )
    assert retried.last_error_code == "keycloak_unavailable"
    assert retried.attempts == 1
    repo.expire_lease(handle)
    assert repo.claim_saga("acme", owner="worker-b", lease_ttl_seconds=30) is None
    assert repo.get_saga("globex", created.saga_id) is None
    assert repo.claim_saga("globex", owner="worker-b", lease_ttl_seconds=30) is None
    assert count_rows(real_database, "client_sagas", "globex") == 0
    assert count_rows(real_database, "client_saga_history", "globex") == 0


def test_invalid_state_stage_transition_is_rejected_as_state_conflict(real_database: Any) -> None:
    repo = _repo(real_database)
    _seed(real_database)
    _submit(repo)
    claimed = repo.claim_saga("acme", owner="worker-a", lease_ttl_seconds=30)
    assert claimed is not None
    saga, handle = claimed
    with pytest.raises(SagaError) as error:
        repo.transition_saga(
            handle,
            expected_revision=saga.revision,
            new_state=SagaState.COMPLETED,
            new_stage=SagaStage.ACTIVATED,
            last_error_code=None,
            attempts=0,
        )
    assert error.value.code == "state_conflict"
    assert repo.get_saga("acme", saga.saga_id).state is SagaState.PENDING


def _closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def test_read_helpers_map_unreachable_database_to_database_error(real_database: Any) -> None:
    bad_db = replace(real_database.app, db_port=_closed_port(), connect_timeout_seconds=2)
    repo = SagaRepository(bad_db)
    calls = (
        lambda: repo.get_saga("acme", "saga_" + "0" * 32),
        lambda: repo.get_saga_row("acme", "saga_" + "0" * 32),
        lambda: repo.get_saga_deadline("acme", "saga_" + "0" * 32),
        lambda: repo.database_now("acme"),
        lambda: repo.get_mapping_by_mapping_id("acme", "mapping-a"),
        lambda: repo.get_mapping_by_client_id("acme", "client-a"),
        lambda: repo.reconciliation_snapshot("acme"),
    )
    for call in calls:
        with pytest.raises(SagaError) as error:
            call()
        assert error.value.code == "database_error"
        assert "Traceback" not in str(error.value)
