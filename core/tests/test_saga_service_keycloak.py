from __future__ import annotations

import secrets
import stat
import threading
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Iterator

import pytest

from foundation_core.identity.models import (
    ClientVerificationEvidence,
    CommandContext,
    IdentityResolutionError,
    IdentityState,
)
from foundation_core.identity.service import IdentityService
from foundation_core.identity_saga.guard import GuardedSagaTransition, SagaCommitGuard
from foundation_core.identity_saga.keycloak_admin import KeycloakAdminClient
from foundation_core.identity_saga.models import (
    KeycloakClientConfig,
    SagaError,
    SagaStage,
    SagaState,
)
from foundation_core.identity_saga.repository import SagaRepository
from foundation_core.identity_saga.service import SagaHooks
from saga_support import (
    admin_query,
    admin_set_deadline_past,
    admin_update_lease_expired,
    attach_saga_stack,
    create_keycloak_realm,
    seed_foundation_caller,
    utc_now_ms,
)


DIRECT_DIGEST = "sha256:" + "a" * 64
LISTENER = "foundation-saga-test"


@pytest.fixture(scope="module")
def keycloak_realm() -> Iterator[Any]:
    realm = create_keycloak_realm("foundation-t08-service")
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


@contextmanager
def _stack(real_database: Any, keycloak_realm: Any, **kwargs: Any) -> Iterator[Any]:
    created = attach_saga_stack(keycloak_realm, real_database, **kwargs)
    try:
        yield created
    finally:
        created.close()


class _FaultyAdmin:
    def __init__(
        self,
        inner: KeycloakAdminClient,
        *,
        failures: dict[str, list[Exception | None]] | None = None,
        persistent: dict[str, Exception] | None = None,
    ) -> None:
        self._inner = inner
        self._failures = {name: list(items) for name, items in (failures or {}).items()}
        self._persistent = dict(persistent or {})
        self.calls: dict[str, int] = {}

    def __getattr__(self, name: str) -> Any:
        attribute = getattr(self._inner, name)
        if not callable(attribute):
            return attribute

        def wrapper(*args: Any, **kwargs: Any) -> Any:
            self.calls[name] = self.calls.get(name, 0) + 1
            if name in self._persistent:
                raise self._persistent[name]
            queue = self._failures.get(name)
            if queue:
                failure = queue.pop(0)
                if failure is not None:
                    raise failure
            return attribute(*args, **kwargs)

        return wrapper


class _SpyAdmin:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def __getattr__(self, name: str) -> Any:
        def fail(*args: Any, **kwargs: Any) -> Any:
            self.calls.append(name)
            raise AssertionError(f"unexpected admin call: {name}")

        return fail


def _new_names() -> str:
    return secrets.token_hex(5)


def _mapping(stack: Any, client_id: str) -> tuple[str, str, int] | None:
    rows = admin_query(
        stack.real_database,
        "SELECT mapping_id, state, revision::text FROM foundation_identity.client_mappings "
        "WHERE tenant_id = %s AND client_id = %s",
        (stack.tenant_id, client_id),
    )
    if not rows:
        return None
    mapping_id, state, revision = rows[0]
    return str(mapping_id), str(state), int(revision)


def _saga_history(stack: Any, saga_id: str) -> list[tuple[int, str, str, int]]:
    rows = admin_query(
        stack.real_database,
        "SELECT revision::text, state, stage, fencing::text FROM foundation_identity.client_saga_history "
        "WHERE tenant_id = %s AND saga_id = %s ORDER BY revision",
        (stack.tenant_id, saga_id),
    )
    return [(int(row[0]), str(row[1]), str(row[2]), int(row[3])) for row in rows]


def _receipt_keys(stack: Any, saga_id: str) -> list[str]:
    rows = admin_query(
        stack.real_database,
        "SELECT operation_id || ':' || idempotency_key FROM foundation_identity.command_receipts "
        "WHERE tenant_id = %s AND left(idempotency_key, %s) = %s ORDER BY 1",
        (stack.tenant_id, len(saga_id) + 1, saga_id + ":"),
    )
    return [str(row[0]) for row in rows]


def _head_revision(stack: Any) -> int:
    rows = admin_query(
        stack.real_database,
        "SELECT identity_revision::text FROM foundation_identity.identity_heads WHERE tenant_id = %s",
        (stack.tenant_id,),
    )
    return int(rows[0][0])


def _entity_counts(stack: Any, mapping_id: str) -> tuple[int, int]:
    rows = admin_query(
        stack.real_database,
        "SELECT "
        "(SELECT count(*) FROM foundation_identity.identity_record_history WHERE tenant_id = %s AND entity_id = %s), "
        "(SELECT count(*) FROM foundation_identity.identity_outbox WHERE tenant_id = %s AND aggregate_id = %s)",
        (stack.tenant_id, mapping_id, stack.tenant_id, mapping_id),
    )
    return int(rows[0][0]), int(rows[0][1])


def _resolution_code(stack: Any, client_id: str, secret: str, audience: str) -> str | None:
    token = stack.try_fetch_token(client_id, secret)
    if token is None:
        return "keycloak_rejected"
    try:
        stack.resolve_client_token(token, audience=audience, client_id=client_id)
        return None
    except Exception as error:  # noqa: BLE001
        return str(getattr(error, "code", type(error).__name__))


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


def _direct_mapping(stack: Any, mapping_id: str, client_id: str, *, activate: bool = True) -> None:
    now = utc_now_ms()
    identity = IdentityService(
        stack.real_database.app,
        expected_issuer=stack.issuer,
        expected_config_digest=DIRECT_DIGEST,
        trusted_evidence_observers=(LISTENER,),
        clock=utc_now_ms,
    )
    prepared = identity.prepare_client_mapping(
        CommandContext(
            tenant_id=stack.tenant_id,
            caller_id=stack.operator_caller_id,
            operation_id="direct_prepare",
            idempotency_key=f"direct-prepare:{mapping_id}",
            effective_now=now,
        ),
        mapping_id,
        client_id=client_id,
        caller_id=stack.operator_caller_id,
        not_before=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=1),
    )
    if activate:
        evidence = ClientVerificationEvidence(
            issuer=stack.issuer,
            client_id=client_id,
            caller_id=stack.operator_caller_id,
            mapping_id=mapping_id,
            config_digest=DIRECT_DIGEST,
            observed_at=now,
            observer=LISTENER,
        )
        identity.activate_client_mapping(
            CommandContext(
                tenant_id=stack.tenant_id,
                caller_id=stack.operator_caller_id,
                operation_id="direct_activate",
                idempotency_key=f"direct-activate:{mapping_id}",
                effective_now=now,
            ),
            mapping_id,
            evidence=evidence,
            expected_revision=prepared.revision,
        )


def _run_rounds(service: Any, stack: Any, saga_id: str, worker_id: str = "worker-a", rounds: int = 6):
    reports = []
    for _ in range(rounds):
        report = service.run_once(worker_id=worker_id)
        reports.append(report)
        saga = service.show(tenant_id=stack.tenant_id, saga_id=saga_id)
        if saga.state in {SagaState.COMPLETED, SagaState.ABORTED, SagaState.FAILED}:
            break
        if report.claimed == 0:
            break
    return reports


def test_create_end_to_end_real_keycloak_token_t07_allowlist_and_secret_file(stack: Any) -> None:
    uid = _new_names()
    client_id = f"client-{uid}"
    mapping_id = f"mapping-{uid}"
    secret_path = stack.secret_path(f"create-{uid}")
    request = stack.request(
        "CREATE",
        idempotency_key=f"create-{uid}",
        client_id=client_id,
        mapping_id=mapping_id,
        secret_output_path=secret_path,
    )
    service = stack.service()
    created = service.submit(request)
    assert created.state is SagaState.PENDING
    assert created.stage is SagaStage.REQUESTED
    assert created.replayed is False
    replayed = service.submit(request)
    assert replayed.saga_id == created.saga_id
    assert replayed.replayed is True
    with pytest.raises(SagaError) as error:
        service.submit(
            stack.request(
                "CREATE",
                idempotency_key=f"create-{uid}",
                client_id=client_id,
                mapping_id=mapping_id,
                audience=stack.audience + "-conflict",
                secret_output_path=secret_path,
            )
        )
    assert error.value.code == "idempotency_conflict"

    report = service.run_once(worker_id="worker-a")
    assert report.claimed == 1
    assert report.completed == 1
    saga = service.show(tenant_id=stack.tenant_id, saga_id=created.saga_id)
    assert saga is not None
    assert saga.state is SagaState.COMPLETED
    assert saga.stage is SagaStage.ACTIVATED
    assert saga.mapping_revision == 2
    assert saga.lease_fencing == 1
    assert saga.attempts == 0
    assert saga.last_error_code is None
    assert saga.revision == 4
    assert _mapping(stack, client_id) == (mapping_id, "ACTIVE", 2)
    assert _saga_history(stack, created.saga_id) == [
        (1, "PENDING", "REQUESTED", 0),
        (2, "RUNNING", "CLIENT_APPLIED", 1),
        (3, "RUNNING", "MAPPING_PREPARED", 1),
        (4, "COMPLETED", "ACTIVATED", 1),
    ]
    assert _receipt_keys(stack, created.saga_id) == [
        f"CLIENT_MAPPING_ACTIVATE:{created.saga_id}:activate",
        f"CLIENT_MAPPING_PREPARE:{created.saga_id}:prepare",
    ]
    os_stat = Path(secret_path).stat()
    assert stat.S_ISREG(os_stat.st_mode)
    assert stat.S_IMODE(os_stat.st_mode) == 0o600
    secret = Path(secret_path).read_text(encoding="utf-8")
    assert secret and secret != stack.admin_secret
    token = stack.fetch_token(client_id, secret)
    resolved = stack.resolve_client_token(token, audience=stack.audience, client_id=client_id)
    assert resolved.principal["tenant_id"] == stack.tenant_id
    assert resolved.principal["caller_id"] == stack.operator_caller_id
    assert resolved.principal["client"] == {"client_id": client_id, "mapping_id": mapping_id}
    raw = stack.bootstrap_get_client(client_id)
    assert raw is not None and raw["enabled"] is True
    assert raw["attributes"]["foundation.managed_by"] == "foundation-saga"
    mappers = stack.bootstrap_mappers(client_id)
    assert [mapper["name"] for mapper in mappers] == ["foundation-audience"]
    assert mappers[0]["config"]["included.client.audience"] == stack.audience
    assert service.run_once(worker_id="worker-a").claimed == 0
    admin_token = stack.fetch_token(stack.admin_client_id, stack.admin_secret)
    _assert_no_secrets_in_database(stack, [secret, stack.admin_secret, admin_token])
    rendered = repr(saga) + repr(request) + repr(service) + repr(resolved)
    for needle in (secret, admin_token, stack.admin_secret):
        assert needle not in rendered


def test_create_pre_existing_client_and_mapping_are_not_taken_over(
    real_database: Any,
    keycloak_realm: Any,
) -> None:
    with _stack(real_database, keycloak_realm) as stack:
        service = stack.service()
        uid = _new_names()
        client_id = f"client-{uid}"
        stack.bootstrap_request(
            "POST",
            "/clients",
            json_body={"clientId": client_id, "enabled": True, "protocol": "openid-connect", "publicClient": True},
            expected=(201,),
        )
        request = stack.request(
            "CREATE",
            idempotency_key=f"preexisting-client-{uid}",
            client_id=client_id,
            mapping_id=f"mapping-{uid}",
            secret_output_path=stack.secret_path(f"pre-client-{uid}"),
        )
        saga = service.submit(request)
        report = service.run_once(worker_id="worker-a")
        assert report.failed == 1
        failed = service.show(tenant_id=stack.tenant_id, saga_id=saga.saga_id)
        assert failed.state is SagaState.FAILED
        assert failed.stage is SagaStage.REQUESTED
        assert failed.last_error_code == "client_state_mismatch"
        assert _mapping(stack, client_id) is None
        raw = stack.bootstrap_get_client(client_id)
        assert raw is not None and raw["enabled"] is True
        assert "foundation.managed_by" not in (raw.get("attributes") or {})
        assert not Path(stack.secret_path(f"pre-client-{uid}")).exists()
        assert _receipt_keys(stack, saga.saga_id) == []

        uid2 = _new_names()
        client2 = f"client-{uid2}"
        mapping2 = f"mapping-{uid2}"
        _direct_mapping(stack, mapping2, client2, activate=False)
        request2 = stack.request(
            "CREATE",
            idempotency_key=f"preexisting-mapping-{uid2}",
            client_id=client2,
            mapping_id=mapping2,
            secret_output_path=stack.secret_path(f"pre-mapping-{uid2}"),
        )
        saga2 = service.submit(request2)
        report2 = service.run_once(worker_id="worker-a")
        assert report2.aborted == 1
        aborted = service.show(tenant_id=stack.tenant_id, saga_id=saga2.saga_id)
        assert aborted.state is SagaState.ABORTED
        assert aborted.stage is SagaStage.CLIENT_DISABLED
        assert aborted.last_error_code == "state_conflict"
        assert _mapping(stack, client2) == (mapping2, "DISABLED", 1)
        raw2 = stack.bootstrap_get_client(client2)
        assert raw2 is not None and raw2["enabled"] is False
        assert _receipt_keys(stack, saga2.saga_id) == []


def test_create_failure_injection_recovers_without_duplicate_facts(stack: Any) -> None:
    inner = KeycloakAdminClient()
    uid = _new_names()

    # Failure 1: Keycloak unavailable while creating the client.
    client1 = f"client-{uid}-1"
    faulty1 = _FaultyAdmin(inner, failures={"create_client": [SagaError("keycloak_unavailable", "injected")]})
    service1 = stack.service(admin=faulty1)
    saga1 = service1.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"fi1-{uid}",
            client_id=client1,
            mapping_id=f"mapping-{uid}-1",
            secret_output_path=stack.secret_path(f"fi1-{uid}"),
        )
    )
    report1 = service1.run_once(worker_id="worker-a")
    assert report1.retried == 1
    mid1 = service1.show(tenant_id=stack.tenant_id, saga_id=saga1.saga_id)
    assert mid1.state is SagaState.RUNNING and mid1.stage is SagaStage.REQUESTED
    assert mid1.attempts == 1 and mid1.last_error_code == "keycloak_unavailable"
    assert _mapping(stack, client1) is None
    assert service1.run_once(worker_id="worker-b").completed == 1
    done1 = service1.show(tenant_id=stack.tenant_id, saga_id=saga1.saga_id)
    assert done1.state is SagaState.COMPLETED
    assert failing_count(faulty1, "create_client") == 2
    secret1 = Path(stack.secret_path(f"fi1-{uid}")).read_text(encoding="utf-8")
    assert _resolution_code(stack, client1, secret1, stack.audience) is None

    # Failure 2: get_client_secret fails after the client was created.
    client2 = f"client-{uid}-2"
    faulty2 = _FaultyAdmin(inner, failures={"get_client_secret": [SagaError("keycloak_unavailable", "injected")]})
    service2 = stack.service(admin=faulty2)
    saga2 = service2.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"fi2-{uid}",
            client_id=client2,
            mapping_id=f"mapping-{uid}-2",
            secret_output_path=stack.secret_path(f"fi2-{uid}"),
        )
    )
    assert service2.run_once(worker_id="worker-a").retried == 1
    assert _mapping(stack, client2) is None
    assert not Path(stack.secret_path(f"fi2-{uid}")).exists()
    assert stack.bootstrap_get_client(client2) is not None
    assert service2.run_once(worker_id="worker-a").completed == 1
    assert faulty2.calls.get("create_client", 0) == 1
    secret2 = Path(stack.secret_path(f"fi2-{uid}")).read_text(encoding="utf-8")
    assert _resolution_code(stack, client2, secret2, stack.audience) is None

    # Failure 3: failure after secret delivery and before prepare.
    client3 = f"client-{uid}-3"
    gate3 = {"seen": 0}

    def hook3(checkpoint: str, saga_id: str, fencing: int) -> None:
        if checkpoint == "create_after_secret_delivery" and gate3["seen"] == 0:
            gate3["seen"] += 1
            raise SagaError("keycloak_unavailable", "injected")

    service3 = stack.service(hooks=SagaHooks(checkpoint=hook3))
    saga3 = service3.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"fi3-{uid}",
            client_id=client3,
            mapping_id=f"mapping-{uid}-3",
            secret_output_path=stack.secret_path(f"fi3-{uid}"),
        )
    )
    assert service3.run_once(worker_id="worker-a").retried == 1
    assert _mapping(stack, client3) is None
    assert Path(stack.secret_path(f"fi3-{uid}")).stat().st_mode & 0o777 == 0o600
    assert service3.run_once(worker_id="worker-a").completed == 1
    secret3 = Path(stack.secret_path(f"fi3-{uid}")).read_text(encoding="utf-8")
    assert _resolution_code(stack, client3, secret3, stack.audience) is None

    # Failure 4: failure after prepare and before activate keeps mapping DISABLED.
    client4 = f"client-{uid}-4"
    mapping4 = f"mapping-{uid}-4"
    gate4 = {"seen": 0}

    def hook4(checkpoint: str, saga_id: str, fencing: int) -> None:
        if checkpoint == "prepare_after_identity" and gate4["seen"] == 0:
            gate4["seen"] += 1
            raise SagaError("keycloak_unavailable", "injected")

    service4 = stack.service(hooks=SagaHooks(checkpoint=hook4))
    saga4 = service4.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"fi4-{uid}",
            client_id=client4,
            mapping_id=mapping4,
            secret_output_path=stack.secret_path(f"fi4-{uid}"),
        )
    )
    assert service4.run_once(worker_id="worker-a").retried == 1
    mid4 = service4.show(tenant_id=stack.tenant_id, saga_id=saga4.saga_id)
    assert mid4.state is SagaState.RUNNING and mid4.stage is SagaStage.MAPPING_PREPARED
    assert mid4.mapping_revision == 1
    assert _mapping(stack, client4) == (mapping4, "DISABLED", 1)
    secret4 = Path(stack.secret_path(f"fi4-{uid}")).read_text(encoding="utf-8")
    assert _resolution_code(stack, client4, secret4, stack.audience) == "client_mapping_unavailable"
    assert service4.run_once(worker_id="worker-a").completed == 1
    assert _mapping(stack, client4) == (mapping4, "ACTIVE", 2)
    assert _receipt_keys(stack, saga4.saga_id) == [
        f"CLIENT_MAPPING_ACTIVATE:{saga4.saga_id}:activate",
        f"CLIENT_MAPPING_PREPARE:{saga4.saga_id}:prepare",
    ]
    assert _resolution_code(stack, client4, secret4, stack.audience) is None


def failing_count(faulty: _FaultyAdmin, name: str) -> int:
    return faulty.calls.get(name, 0)


def test_create_activate_guard_lease_loss_rolls_back_and_retry_completes(stack: Any) -> None:
    uid = _new_names()
    client_id = f"client-{uid}"
    mapping_id = f"mapping-{uid}"
    snapshot: dict[str, Any] = {}

    def hook(checkpoint: str, saga_id: str, fencing: int) -> None:
        if checkpoint == "activate_before_identity" and not snapshot.get("injected"):
            snapshot["injected"] = True
            snapshot["head"] = _head_revision(stack)
            snapshot["history"] = len(_saga_history(stack, saga_id))
            snapshot["receipts"] = _receipt_keys(stack, saga_id)
            snapshot["entities"] = _entity_counts(stack, mapping_id)
            admin_update_lease_expired(
                stack.real_database,
                tenant_id=stack.tenant_id,
                work_kind="CLIENT_SAGA",
                work_id=saga_id,
            )

    service = stack.service(hooks=SagaHooks(checkpoint=hook))
    saga = service.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"guard-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
            secret_output_path=stack.secret_path(f"guard-{uid}"),
        )
    )
    first = service.run_once(worker_id="worker-a")
    assert first.lease_lost == 1
    after_loss = service.show(tenant_id=stack.tenant_id, saga_id=saga.saga_id)
    assert after_loss.state is SagaState.RUNNING
    assert after_loss.stage is SagaStage.MAPPING_PREPARED
    assert after_loss.revision == 3
    assert _mapping(stack, client_id) == (mapping_id, "DISABLED", 1)
    assert _receipt_keys(stack, saga.saga_id) == [f"CLIENT_MAPPING_PREPARE:{saga.saga_id}:prepare"]
    assert _head_revision(stack) == snapshot["head"]
    assert len(_saga_history(stack, saga.saga_id)) == snapshot["history"]
    assert _entity_counts(stack, mapping_id) == snapshot["entities"]

    second = service.run_once(worker_id="worker-b")
    assert second.completed == 1
    done = service.show(tenant_id=stack.tenant_id, saga_id=saga.saga_id)
    assert done.state is SagaState.COMPLETED
    assert done.revision == 4
    assert _mapping(stack, client_id) == (mapping_id, "ACTIVE", 2)
    assert _saga_history(stack, saga.saga_id) == [
        (1, "PENDING", "REQUESTED", 0),
        (2, "RUNNING", "CLIENT_APPLIED", 1),
        (3, "RUNNING", "MAPPING_PREPARED", 1),
        (4, "COMPLETED", "ACTIVATED", 2),
    ]
    secret = Path(stack.secret_path(f"guard-{uid}")).read_text(encoding="utf-8")
    assert _resolution_code(stack, client_id, secret, stack.audience) is None


def test_inactive_caller_compensation_and_compensation_failure_retry(
    real_database: Any,
    keycloak_realm: Any,
) -> None:
    with _stack(real_database, keycloak_realm, seed_caller=False) as stack:
        now = utc_now_ms()
        seed_foundation_caller(
            real_database,
            tenant_id=stack.tenant_id,
            issuer=stack.issuer,
            not_before=now - timedelta(hours=4),
            valid_until=now - timedelta(hours=2),
        )
        uid = _new_names()
        client_id = f"client-{uid}"
        mapping_id = f"mapping-{uid}"
        service = stack.service()
        saga = service.submit(
            stack.request(
                "CREATE",
                idempotency_key=f"inactive-{uid}",
                client_id=client_id,
                mapping_id=mapping_id,
                secret_output_path=stack.secret_path(f"inactive-{uid}"),
            )
        )
        report = service.run_once(worker_id="worker-a")
        assert report.aborted == 1
        aborted = service.show(tenant_id=stack.tenant_id, saga_id=saga.saga_id)
        assert aborted.state is SagaState.ABORTED
        assert aborted.stage is SagaStage.CLIENT_DISABLED
        assert aborted.last_error_code == "caller_inactive"
        assert _mapping(stack, client_id) == (mapping_id, "DISABLED", 1)
        raw = stack.bootstrap_get_client(client_id)
        assert raw is not None and raw["enabled"] is False
        assert _receipt_keys(stack, saga.saga_id) == [f"CLIENT_MAPPING_PREPARE:{saga.saga_id}:prepare"]

        uid2 = _new_names()
        client2 = f"client-{uid2}"
        mapping2 = f"mapping-{uid2}"
        faulty = _FaultyAdmin(
            KeycloakAdminClient(),
            failures={"disable_client": [SagaError("keycloak_unavailable", "injected")]},
        )
        service_faulty = stack.service(admin=faulty)
        saga2 = service_faulty.submit(
            stack.request(
                "CREATE",
                idempotency_key=f"compfail-{uid2}",
                client_id=client2,
                mapping_id=mapping2,
                secret_output_path=stack.secret_path(f"compfail-{uid2}"),
            )
        )
        first = service_faulty.run_once(worker_id="worker-a")
        assert first.retried == 1
        mid = service_faulty.show(tenant_id=stack.tenant_id, saga_id=saga2.saga_id)
        assert mid.state is SagaState.COMPENSATING
        assert mid.last_error_code == "keycloak_unavailable"
        assert _mapping(stack, client2) == (mapping2, "DISABLED", 1)
        active = stack.bootstrap_get_client(client2)
        assert active is not None and active["enabled"] is True
        secret = Path(stack.secret_path(f"compfail-{uid2}")).read_text(encoding="utf-8")
        assert _resolution_code(stack, client2, secret, stack.audience) == "client_mapping_unavailable"
        second = service_faulty.run_once(worker_id="worker-b")
        assert second.aborted == 1
        aborted2 = service_faulty.show(tenant_id=stack.tenant_id, saga_id=saga2.saga_id)
        assert aborted2.state is SagaState.ABORTED
        assert aborted2.stage is SagaStage.CLIENT_DISABLED
        disabled = stack.bootstrap_get_client(client2)
        assert disabled is not None and disabled["enabled"] is False
        assert stack.try_fetch_token(client2, secret) is None
        assert _receipt_keys(stack, saga2.saga_id) == [f"CLIENT_MAPPING_PREPARE:{saga2.saga_id}:prepare"]


def test_retry_budget_deadline_exhaustion_and_disable_budget(
    real_database: Any,
    keycloak_realm: Any,
) -> None:
    with _stack(real_database, keycloak_realm, scope_overrides={"max_attempts": 2}) as stack:
        _retry_budget_scenarios(stack)


def _retry_budget_scenarios(stack: Any) -> None:
    uid = _new_names()
    # CREATE budget exhaustion.
    faulty = _FaultyAdmin(
        KeycloakAdminClient(),
        persistent={"create_client": SagaError("keycloak_unavailable", "injected")},
    )
    service_bad = stack.service(admin=faulty)
    saga1 = service_bad.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"budget-{uid}",
            client_id=f"client-{uid}-b",
            mapping_id=f"mapping-{uid}-b",
            secret_output_path=stack.secret_path(f"budget-{uid}"),
        )
    )
    assert service_bad.run_once(worker_id="worker-a").retried == 1
    second = service_bad.run_once(worker_id="worker-a")
    assert second.aborted == 1
    aborted = service_bad.show(tenant_id=stack.tenant_id, saga_id=saga1.saga_id)
    assert aborted.state is SagaState.ABORTED
    assert aborted.last_error_code == "retry_limit_exceeded"
    assert _mapping(stack, f"client-{uid}-b") is None
    assert stack.bootstrap_get_client(f"client-{uid}-b") is None

    # Deadline exhaustion.
    faulty2 = _FaultyAdmin(
        KeycloakAdminClient(),
        failures={"create_client": [SagaError("keycloak_unavailable", "injected")]},
    )
    service_deadline = stack.service(admin=faulty2)
    saga2 = service_deadline.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"deadline-{uid}",
            client_id=f"client-{uid}-d",
            mapping_id=f"mapping-{uid}-d",
            secret_output_path=stack.secret_path(f"deadline-{uid}"),
        )
    )
    admin_set_deadline_past(stack.real_database, tenant_id=stack.tenant_id, saga_id=saga2.saga_id)
    report = service_deadline.run_once(worker_id="worker-a")
    assert report.aborted == 1
    expired = service_deadline.show(tenant_id=stack.tenant_id, saga_id=saga2.saga_id)
    assert expired.state is SagaState.ABORTED
    assert expired.last_error_code == "saga_deadline_exceeded"
    assert _mapping(stack, f"client-{uid}-d") is None

    # DISABLE budget exhaustion keeps Foundation disabled and leaves manual recovery.
    good_client = f"client-{uid}-good"
    good_mapping = f"mapping-{uid}-good"
    service_good = stack.service()
    create_saga = service_good.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"good-create-{uid}",
            client_id=good_client,
            mapping_id=good_mapping,
            secret_output_path=stack.secret_path(f"good-{uid}"),
        )
    )
    assert service_good.run_once(worker_id="worker-a").completed == 1
    assert service_good.show(tenant_id=stack.tenant_id, saga_id=create_saga.saga_id).state is SagaState.COMPLETED
    secret = Path(stack.secret_path(f"good-{uid}")).read_text(encoding="utf-8")
    disable_saga = service_good.submit(
        stack.request(
            "DISABLE",
            idempotency_key=f"disable-budget-{uid}",
            client_id=good_client,
            mapping_id=good_mapping,
        )
    )
    faulty_disable = _FaultyAdmin(
        KeycloakAdminClient(),
        persistent={"disable_client": SagaError("keycloak_unavailable", "injected")},
    )
    service_bad_disable = stack.service(admin=faulty_disable)
    assert service_bad_disable.run_once(worker_id="worker-a").retried == 1
    assert service_bad_disable.run_once(worker_id="worker-a").failed == 1
    failed = service_bad_disable.show(tenant_id=stack.tenant_id, saga_id=disable_saga.saga_id)
    assert failed.state is SagaState.FAILED
    assert failed.stage is SagaStage.MAPPING_DISABLED
    assert failed.last_error_code == "retry_limit_exceeded"
    assert _mapping(stack, good_client) == (good_mapping, "DISABLED", 3)
    assert stack.bootstrap_get_client(good_client)["enabled"] is True
    assert _resolution_code(stack, good_client, secret, stack.audience) == "client_mapping_unavailable"
    remediation = service_good.submit(
        stack.request(
            "DISABLE",
            idempotency_key=f"disable-remediate-{uid}",
            client_id=good_client,
            mapping_id=good_mapping,
        )
    )
    assert service_good.run_once(worker_id="worker-a").completed == 1
    assert service_good.show(tenant_id=stack.tenant_id, saga_id=remediation.saga_id).state is SagaState.COMPLETED
    assert stack.bootstrap_get_client(good_client)["enabled"] is False
    assert stack.try_fetch_token(good_client, secret) is None


def test_double_worker_and_old_owner_late_writes(stack: Any) -> None:
    uid = _new_names()
    # Double-worker claim competition.
    started = threading.Event()
    release = threading.Event()

    def blocking_hook(checkpoint: str, saga_id: str, fencing: int) -> None:
        if checkpoint == "create_before_keycloak":
            started.set()
            assert release.wait(timeout=15)

    service_a = stack.service(hooks=SagaHooks(checkpoint=blocking_hook))
    service_b = stack.service()
    saga1 = service_a.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"double-{uid}",
            client_id=f"client-{uid}-double",
            mapping_id=f"mapping-{uid}-double",
            secret_output_path=stack.secret_path(f"double-{uid}"),
        )
    )
    result: dict[str, Any] = {}

    def run_a() -> None:
        result["a"] = service_a.run_once(worker_id="worker-a")

    thread = threading.Thread(target=run_a, daemon=True)
    thread.start()
    assert started.wait(timeout=15)
    report_b = service_b.run_once(worker_id="worker-b")
    assert report_b.claimed == 0
    release.set()
    thread.join(timeout=30)
    assert not thread.is_alive()
    assert result["a"].claimed == 1 and result["a"].completed == 1
    done1 = service_a.show(tenant_id=stack.tenant_id, saga_id=saga1.saga_id)
    assert done1.state is SagaState.COMPLETED
    assert _saga_history(stack, saga1.saga_id) == [
        (1, "PENDING", "REQUESTED", 0),
        (2, "RUNNING", "CLIENT_APPLIED", 1),
        (3, "RUNNING", "MAPPING_PREPARED", 1),
        (4, "COMPLETED", "ACTIVATED", 1),
    ]

    # Old owner paused before guarded activate; new owner takes over.
    started2 = threading.Event()
    release2 = threading.Event()

    def hook2(checkpoint: str, saga_id: str, fencing: int) -> None:
        if checkpoint == "activate_before_identity":
            started2.set()
            assert release2.wait(timeout=15)

    old_service = stack.service(hooks=SagaHooks(checkpoint=hook2))
    new_service = stack.service()
    client2 = f"client-{uid}-takeover"
    mapping2 = f"mapping-{uid}-takeover"
    saga2 = old_service.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"takeover-{uid}",
            client_id=client2,
            mapping_id=mapping2,
            secret_output_path=stack.secret_path(f"takeover-{uid}"),
        )
    )
    old_result: dict[str, Any] = {}

    def run_old() -> None:
        old_result["report"] = old_service.run_once(worker_id="worker-old")

    old_thread = threading.Thread(target=run_old, daemon=True)
    old_thread.start()
    assert started2.wait(timeout=15)
    admin_update_lease_expired(
        stack.real_database,
        tenant_id=stack.tenant_id,
        work_kind="CLIENT_SAGA",
        work_id=saga2.saga_id,
    )
    takeover = new_service.run_once(worker_id="worker-new")
    assert takeover.completed == 1
    release2.set()
    old_thread.join(timeout=30)
    assert not old_thread.is_alive()
    assert old_result["report"].lease_lost == 1
    final2 = old_service.show(tenant_id=stack.tenant_id, saga_id=saga2.saga_id)
    assert final2.state is SagaState.COMPLETED
    assert final2.revision == 4
    assert _mapping(stack, client2) == (mapping2, "ACTIVE", 2)
    assert _saga_history(stack, saga2.saga_id) == [
        (1, "PENDING", "REQUESTED", 0),
        (2, "RUNNING", "CLIENT_APPLIED", 1),
        (3, "RUNNING", "MAPPING_PREPARED", 1),
        (4, "COMPLETED", "ACTIVATED", 2),
    ]
    assert _receipt_keys(stack, saga2.saga_id) == [
        f"CLIENT_MAPPING_ACTIVATE:{saga2.saga_id}:activate",
        f"CLIENT_MAPPING_PREPARE:{saga2.saga_id}:prepare",
    ]

    # Old owner paused after Keycloak create before its fenced transition.
    started3 = threading.Event()
    release3 = threading.Event()

    def hook3(checkpoint: str, saga_id: str, fencing: int) -> None:
        if checkpoint == "create_after_client":
            started3.set()
            assert release3.wait(timeout=15)

    old_service3 = stack.service(hooks=SagaHooks(checkpoint=hook3))
    new_service3 = stack.service()
    client3 = f"client-{uid}-transition"
    mapping3 = f"mapping-{uid}-transition"
    saga3 = old_service3.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"late-transition-{uid}",
            client_id=client3,
            mapping_id=mapping3,
            secret_output_path=stack.secret_path(f"late-transition-{uid}"),
        )
    )
    late_result: dict[str, Any] = {}

    def run_late_old() -> None:
        late_result["report"] = old_service3.run_once(worker_id="worker-late")

    late_thread = threading.Thread(target=run_late_old, daemon=True)
    late_thread.start()
    assert started3.wait(timeout=15)
    admin_update_lease_expired(
        stack.real_database,
        tenant_id=stack.tenant_id,
        work_kind="CLIENT_SAGA",
        work_id=saga3.saga_id,
    )
    assert new_service3.run_once(worker_id="worker-new").completed == 1
    release3.set()
    late_thread.join(timeout=30)
    assert not late_thread.is_alive()
    assert late_result["report"].lease_lost == 1
    final3 = old_service3.show(tenant_id=stack.tenant_id, saga_id=saga3.saga_id)
    assert final3.state is SagaState.COMPLETED
    assert final3.revision == 4
    assert _saga_history(stack, saga3.saga_id) == [
        (1, "PENDING", "REQUESTED", 0),
        (2, "RUNNING", "CLIENT_APPLIED", 2),
        (3, "RUNNING", "MAPPING_PREPARED", 2),
        (4, "COMPLETED", "ACTIVATED", 2),
    ]
    assert _receipt_keys(stack, saga3.saga_id) == [
        f"CLIENT_MAPPING_ACTIVATE:{saga3.saga_id}:activate",
        f"CLIENT_MAPPING_PREPARE:{saga3.saga_id}:prepare",
    ]


def test_rotate_end_to_end_secret_rotation_and_revision_monotonic(stack: Any) -> None:
    uid = _new_names()
    client_id = f"client-{uid}"
    mapping_id = f"mapping-{uid}"
    secret1_path = stack.secret_path(f"rotate-{uid}-1")
    secret2_path = stack.secret_path(f"rotate-{uid}-2")
    service = stack.service()
    create_saga = service.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"rotate-create-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
            secret_output_path=secret1_path,
        )
    )
    assert service.run_once(worker_id="worker-a").completed == 1
    secret1 = Path(secret1_path).read_text(encoding="utf-8")
    assert _resolution_code(stack, client_id, secret1, stack.audience) is None
    new_audience = stack.audience + "-rotated"
    stack.ensure_audience_client(new_audience)
    rotate_saga = service.submit(
        stack.request(
            "ROTATE",
            idempotency_key=f"rotate-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
            audience=new_audience,
            secret_output_path=secret2_path,
        )
    )
    assert service.run_once(worker_id="worker-a").completed == 1
    rotated = service.show(tenant_id=stack.tenant_id, saga_id=rotate_saga.saga_id)
    assert rotated.state is SagaState.COMPLETED
    assert rotated.stage is SagaStage.ACTIVATED
    assert rotated.mapping_revision == 4
    assert rotated.config_digest != service.show(
        tenant_id=stack.tenant_id, saga_id=create_saga.saga_id
    ).config_digest
    assert _mapping(stack, client_id) == (mapping_id, "ACTIVE", 4)
    assert _saga_history(stack, rotate_saga.saga_id) == [
        (1, "PENDING", "REQUESTED", 0),
        (2, "RUNNING", "MAPPING_DISABLED", 1),
        (3, "RUNNING", "CLIENT_APPLIED", 1),
        (4, "COMPLETED", "ACTIVATED", 1),
    ]
    secret2 = Path(secret2_path).read_text(encoding="utf-8")
    assert secret2 != secret1
    assert Path(secret2_path).stat().st_mode & 0o777 == 0o600
    assert stack.try_fetch_token(client_id, secret1) is None
    assert _resolution_code(stack, client_id, secret2, new_audience) is None
    mappers = stack.bootstrap_mappers(client_id)
    assert mappers[0]["config"]["included.client.audience"] == new_audience
    assert _receipt_keys(stack, rotate_saga.saga_id) == [
        f"CLIENT_MAPPING_ACTIVATE:{rotate_saga.saga_id}:activate",
        f"CLIENT_MAPPING_DISABLE:{rotate_saga.saga_id}:disable",
    ]
    admin_token = stack.fetch_token(stack.admin_client_id, stack.admin_secret)
    _assert_no_secrets_in_database(stack, [secret1, secret2, admin_token, stack.admin_secret])


def test_rotate_failure_windows_compensation_and_retry(stack: Any) -> None:
    uid = _new_names()
    client_id = f"client-{uid}"
    mapping_id = f"mapping-{uid}"
    secret1_path = stack.secret_path(f"rf-{uid}-1")
    service_good = stack.service()
    service_good.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"rf-create-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
            secret_output_path=secret1_path,
        )
    )
    assert service_good.run_once(worker_id="worker-a").completed == 1
    secret1 = Path(secret1_path).read_text(encoding="utf-8")

    # Update failure is retryable; mapping remains DISABLED until recovery.
    stack.ensure_audience_client(stack.audience + "-v2")
    stack.ensure_audience_client(stack.audience + "-v3")
    secret2_path = stack.secret_path(f"rf-{uid}-2")
    faulty_update = _FaultyAdmin(
        KeycloakAdminClient(),
        failures={"update_client": [SagaError("keycloak_unavailable", "injected")]},
    )
    service_faulty = stack.service(admin=faulty_update)
    rotate1 = service_faulty.submit(
        stack.request(
            "ROTATE",
            idempotency_key=f"rf-rotate-1-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
            audience=stack.audience + "-v2",
            secret_output_path=secret2_path,
        )
    )
    assert service_faulty.run_once(worker_id="worker-a").retried == 1
    assert _mapping(stack, client_id) == (mapping_id, "DISABLED", 3)
    assert _resolution_code(stack, client_id, secret1, stack.audience) == "client_mapping_unavailable"
    assert _resolution_code(stack, client_id, secret1, stack.audience + "-v2") == "invalid_audience"
    assert service_good.run_once(worker_id="worker-a").completed == 1
    assert _mapping(stack, client_id) == (mapping_id, "ACTIVE", 4)
    secret2 = Path(secret2_path).read_text(encoding="utf-8")
    assert stack.try_fetch_token(client_id, secret1) is None
    assert _resolution_code(stack, client_id, secret2, stack.audience + "-v2") is None

    # Regenerate failure after update; retry resumes from desired configuration.
    secret3_path = stack.secret_path(f"rf-{uid}-3")
    faulty_regen = _FaultyAdmin(
        KeycloakAdminClient(),
        failures={"regenerate_client_secret": [SagaError("keycloak_unavailable", "injected")]},
    )
    service_regen = stack.service(admin=faulty_regen)
    rotate2 = service_regen.submit(
        stack.request(
            "ROTATE",
            idempotency_key=f"rf-rotate-2-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
            audience=stack.audience + "-v3",
            secret_output_path=secret3_path,
        )
    )
    assert service_regen.run_once(worker_id="worker-a").retried == 1
    assert _mapping(stack, client_id) == (mapping_id, "DISABLED", 5)
    assert _resolution_code(stack, client_id, secret2, stack.audience + "-v3") == "client_mapping_unavailable"
    assert service_good.run_once(worker_id="worker-a").completed == 1
    assert _mapping(stack, client_id) == (mapping_id, "ACTIVE", 6)
    secret3 = Path(secret3_path).read_text(encoding="utf-8")
    assert _resolution_code(stack, client_id, secret3, stack.audience + "-v3") is None
    assert stack.try_fetch_token(client_id, secret2) is None

    # Delivery conflict is non-retryable and compensates by disabling the client.
    secret4_path = stack.secret_path(f"rf-{uid}-4")
    Path(secret4_path).write_text("preexisting-different-secret", encoding="utf-8")
    Path(secret4_path).chmod(0o600)
    rotate3 = service_good.submit(
        stack.request(
            "ROTATE",
            idempotency_key=f"rf-rotate-3-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
            audience=stack.audience + "-v4",
            secret_output_path=secret4_path,
        )
    )
    report3 = service_good.run_once(worker_id="worker-a")
    assert report3.aborted == 1
    aborted3 = service_good.show(tenant_id=stack.tenant_id, saga_id=rotate3.saga_id)
    assert aborted3.state is SagaState.ABORTED
    assert aborted3.last_error_code == "secret_delivery_conflict"
    assert _mapping(stack, client_id) == (mapping_id, "DISABLED", 7)
    assert stack.bootstrap_get_client(client_id)["enabled"] is False
    assert stack.try_fetch_token(client_id, secret3) is None

    # Activate failure compensates and keeps the mapping disabled.
    uid2 = _new_names()
    client2 = f"client-{uid2}"
    mapping2 = f"mapping-{uid2}"
    service_good.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"rf2-create-{uid2}",
            client_id=client2,
            mapping_id=mapping2,
            secret_output_path=stack.secret_path(f"rf2-{uid2}-1"),
        )
    )
    assert service_good.run_once(worker_id="worker-a").completed == 1

    def activate_hook(checkpoint: str, saga_id: str, fencing: int) -> None:
        if checkpoint == "activate_before_identity":
            raise SagaError("evidence_mismatch", "injected")

    service_hook = stack.service(hooks=SagaHooks(checkpoint=activate_hook))
    rotate4 = service_hook.submit(
        stack.request(
            "ROTATE",
            idempotency_key=f"rf-rotate-4-{uid2}",
            client_id=client2,
            mapping_id=mapping2,
            audience=stack.audience + "-v5",
            secret_output_path=stack.secret_path(f"rf2-{uid2}-2"),
        )
    )
    assert service_hook.run_once(worker_id="worker-a").aborted == 1
    aborted4 = service_hook.show(tenant_id=stack.tenant_id, saga_id=rotate4.saga_id)
    assert aborted4.state is SagaState.ABORTED
    assert aborted4.last_error_code == "evidence_mismatch"
    assert _mapping(stack, client2) == (mapping2, "DISABLED", 3)
    assert stack.bootstrap_get_client(client2)["enabled"] is False


def test_rotate_disabled_mapping_skips_disable_and_missing_or_revoked_mapping_is_rejected(
    stack: Any,
) -> None:
    uid = _new_names()
    client_id = f"client-{uid}"
    mapping_id = f"mapping-{uid}"
    _direct_mapping(stack, mapping_id, client_id, activate=False)
    admin = KeycloakAdminClient()
    old_config = KeycloakClientConfig(
        issuer=stack.issuer,
        realm=stack.realm,
        client_id=client_id,
        audience=stack.audience,
        tenant_id=stack.tenant_id,
        mapping_id=mapping_id,
    )
    admin.create_client(stack.scope, old_config)
    service = stack.service()
    stack.ensure_audience_client(stack.audience + "-new")
    rotate = service.submit(
        stack.request(
            "ROTATE",
            idempotency_key=f"rotate-disabled-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
            audience=stack.audience + "-new",
            secret_output_path=stack.secret_path(f"rotate-disabled-{uid}"),
        )
    )
    assert service.run_once(worker_id="worker-a").completed == 1
    assert _mapping(stack, client_id) == (mapping_id, "ACTIVE", 2)
    assert _saga_history(stack, rotate.saga_id) == [
        (1, "PENDING", "REQUESTED", 0),
        (2, "RUNNING", "MAPPING_DISABLED", 1),
        (3, "RUNNING", "CLIENT_APPLIED", 1),
        (4, "COMPLETED", "ACTIVATED", 1),
    ]
    assert _receipt_keys(stack, rotate.saga_id) == [
        f"CLIENT_MAPPING_ACTIVATE:{rotate.saga_id}:activate"
    ]
    secret = Path(stack.secret_path(f"rotate-disabled-{uid}")).read_text(encoding="utf-8")
    assert _resolution_code(stack, client_id, secret, stack.audience + "-new") is None

    spy = _SpyAdmin()
    service_spy = stack.service(admin=spy)
    missing = service_spy.submit(
        stack.request(
            "ROTATE",
            idempotency_key=f"rotate-missing-{uid}",
            client_id=f"client-missing-{uid}",
            mapping_id=f"mapping-missing-{uid}",
            secret_output_path=stack.secret_path(f"rotate-missing-{uid}"),
        )
    )
    report = service_spy.run_once(worker_id="worker-a")
    assert report.failed == 1
    failed = service_spy.show(tenant_id=stack.tenant_id, saga_id=missing.saga_id)
    assert failed.state is SagaState.FAILED and failed.stage is SagaStage.REQUESTED
    assert failed.last_error_code == "mapping_state_mismatch"
    assert spy.calls == []

    revoked_client = f"client-revoked-{uid}"
    revoked_mapping = f"mapping-revoked-{uid}"
    now = utc_now_ms()
    app_connection = stack.real_database.connect_app()
    try:
        with app_connection.transaction():
            app_connection.execute(
                "SELECT set_config('foundation.tenant_id', %s, true)", (stack.tenant_id,)
            )
            app_connection.execute(
                """
                INSERT INTO foundation_identity.client_mappings
                  (tenant_id, mapping_id, client_id, caller_id, state, revision,
                   not_before, valid_until, canonical_bytes)
                VALUES (%s, %s, %s, %s, 'REVOKED', 1, %s, %s, %s)
                """,
                (
                    stack.tenant_id,
                    revoked_mapping,
                    revoked_client,
                    stack.operator_caller_id,
                    now - timedelta(hours=1),
                    now + timedelta(hours=1),
                    b"{}",
                ),
            )
    finally:
        app_connection.close()
    revoked = service_spy.submit(
        stack.request(
            "ROTATE",
            idempotency_key=f"rotate-revoked-{uid}",
            client_id=revoked_client,
            mapping_id=revoked_mapping,
            secret_output_path=stack.secret_path(f"rotate-revoked-{uid}"),
        )
    )
    assert service_spy.run_once(worker_id="worker-a").failed == 1
    revoked_saga = service_spy.show(tenant_id=stack.tenant_id, saga_id=revoked.saga_id)
    assert revoked_saga.state is SagaState.FAILED
    assert revoked_saga.last_error_code == "mapping_state_mismatch"
    assert spy.calls == []


def test_disable_end_to_end_order_404_and_retry(stack: Any) -> None:
    uid = _new_names()
    client_id = f"client-{uid}"
    mapping_id = f"mapping-{uid}"
    secret_path = stack.secret_path(f"disable-{uid}")
    service = stack.service()
    service.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"disable-create-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
            secret_output_path=secret_path,
        )
    )
    assert service.run_once(worker_id="worker-a").completed == 1
    secret = Path(secret_path).read_text(encoding="utf-8")
    order: dict[str, Any] = {}

    def hook(checkpoint: str, saga_id: str, fencing: int) -> None:
        if checkpoint == "disable_before_identity":
            order["before_identity"] = _mapping(stack, client_id)
        if checkpoint == "disable_before_keycloak":
            order["before_keycloak_mapping"] = _mapping(stack, client_id)
            order["before_keycloak_client"] = stack.bootstrap_get_client(client_id)["enabled"]

    service_hook = stack.service(hooks=SagaHooks(checkpoint=hook))
    disable = service_hook.submit(
        stack.request(
            "DISABLE",
            idempotency_key=f"disable-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
        )
    )
    assert service_hook.run_once(worker_id="worker-a").completed == 1
    assert order["before_identity"] == (mapping_id, "ACTIVE", 2)
    assert order["before_keycloak_mapping"] == (mapping_id, "DISABLED", 3)
    assert order["before_keycloak_client"] is True
    done = service_hook.show(tenant_id=stack.tenant_id, saga_id=disable.saga_id)
    assert done.state is SagaState.COMPLETED
    assert done.stage is SagaStage.CLIENT_DISABLED
    assert _mapping(stack, client_id) == (mapping_id, "DISABLED", 3)
    assert stack.bootstrap_get_client(client_id)["enabled"] is False
    assert stack.try_fetch_token(client_id, secret) is None
    assert _receipt_keys(stack, disable.saga_id) == [
        f"CLIENT_MAPPING_DISABLE:{disable.saga_id}:disable"
    ]
    assert _resolution_code(stack, client_id, secret, stack.audience) == "keycloak_rejected"

    uid2 = _new_names()
    direct_client = f"client-{uid2}"
    direct_mapping = f"mapping-{uid2}"
    _direct_mapping(stack, direct_mapping, direct_client, activate=True)
    disable_404 = service.submit(
        stack.request(
            "DISABLE",
            idempotency_key=f"disable-404-{uid2}",
            client_id=direct_client,
            mapping_id=direct_mapping,
        )
    )
    assert service.run_once(worker_id="worker-a").completed == 1
    assert _mapping(stack, direct_client) == (direct_mapping, "DISABLED", 3)
    assert service.show(tenant_id=stack.tenant_id, saga_id=disable_404.saga_id).state is SagaState.COMPLETED


def test_disable_keycloak_unavailable_foundation_rejects_first_then_retry(stack: Any) -> None:
    uid = _new_names()
    client_id = f"client-{uid}"
    mapping_id = f"mapping-{uid}"
    secret_path = stack.secret_path(f"disable-unavail-{uid}")
    service_good = stack.service()
    service_good.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"disable-unavail-create-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
            secret_output_path=secret_path,
        )
    )
    assert service_good.run_once(worker_id="worker-a").completed == 1
    secret = Path(secret_path).read_text(encoding="utf-8")
    faulty = _FaultyAdmin(
        KeycloakAdminClient(),
        failures={"disable_client": [SagaError("keycloak_unavailable", "injected")]},
    )
    service_faulty = stack.service(admin=faulty)
    disable = service_faulty.submit(
        stack.request(
            "DISABLE",
            idempotency_key=f"disable-unavail-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
        )
    )
    assert service_faulty.run_once(worker_id="worker-a").retried == 1
    assert _mapping(stack, client_id) == (mapping_id, "DISABLED", 3)
    assert stack.bootstrap_get_client(client_id)["enabled"] is True
    assert _resolution_code(stack, client_id, secret, stack.audience) == "client_mapping_unavailable"
    assert service_good.run_once(worker_id="worker-a").completed == 1
    assert service_good.show(tenant_id=stack.tenant_id, saga_id=disable.saga_id).state is SagaState.COMPLETED
    assert stack.bootstrap_get_client(client_id)["enabled"] is False
    assert stack.try_fetch_token(client_id, secret) is None


def test_t07_guard_default_rollback_replay_and_same_transaction(stack: Any) -> None:
    now = utc_now_ms()

    def identity_service() -> IdentityService:
        return IdentityService(
            stack.real_database.app,
            expected_issuer=stack.issuer,
            expected_config_digest=DIRECT_DIGEST,
            trusted_evidence_observers=(LISTENER,),
            clock=utc_now_ms,
        )

    def context(operation: str, key: str) -> CommandContext:
        return CommandContext(
            tenant_id=stack.tenant_id,
            caller_id=stack.operator_caller_id,
            operation_id=operation,
            idempotency_key=key,
            effective_now=now,
        )

    def prepare(mapping_id: str, client_id: str, key: str, guard: Any = None) -> Any:
        return identity_service().prepare_client_mapping(
            context("CLIENT_MAPPING_PREPARE", key),
            mapping_id,
            client_id=client_id,
            caller_id=stack.operator_caller_id,
            not_before=now - timedelta(hours=1),
            valid_until=now + timedelta(hours=1),
            guard=guard,
        )

    client_direct = f"client-{_new_names()}"
    direct = prepare("guard-direct", client_direct, f"guard-direct:{now.timestamp()}")
    assert direct.revision == 1
    assert _mapping(stack, client_direct) == ("guard-direct", "DISABLED", 1)

    class _FailBefore:
        def before(self, connection: Any, context: Any) -> None:
            raise SagaError("lease_lost", "injected")

        def after(self, connection: Any, context: Any, result: Any) -> None:
            raise AssertionError("after must not run")

    class _FailAfter:
        def before(self, connection: Any, context: Any) -> None:
            return None

        def after(self, connection: Any, context: Any, result: Any) -> None:
            raise SagaError("state_conflict", "injected")

    history_before = len(admin_query(stack.real_database, "SELECT 1 FROM foundation_identity.identity_record_history WHERE tenant_id=%s", (stack.tenant_id,)))
    outbox_before = len(admin_query(stack.real_database, "SELECT 1 FROM foundation_identity.identity_outbox WHERE tenant_id=%s", (stack.tenant_id,)))
    receipts_before = len(admin_query(stack.real_database, "SELECT 1 FROM foundation_identity.command_receipts WHERE tenant_id=%s", (stack.tenant_id,)))
    head_before = _head_revision(stack)

    client_before = f"client-before-{_new_names()}"
    with pytest.raises(SagaError) as error:
        prepare("guard-before", client_before, "guard-before:1", _FailBefore())
    assert error.value.code == "lease_lost"
    assert _mapping(stack, client_before) is None

    client_after = f"client-after-{_new_names()}"
    with pytest.raises(SagaError) as error:
        prepare("guard-after", client_after, "guard-after:1", _FailAfter())
    assert error.value.code == "state_conflict"
    assert _mapping(stack, client_after) is None

    assert _head_revision(stack) == head_before
    assert len(admin_query(stack.real_database, "SELECT 1 FROM foundation_identity.identity_record_history WHERE tenant_id=%s", (stack.tenant_id,))) == history_before
    assert len(admin_query(stack.real_database, "SELECT 1 FROM foundation_identity.identity_outbox WHERE tenant_id=%s", (stack.tenant_id,))) == outbox_before
    assert len(admin_query(stack.real_database, "SELECT 1 FROM foundation_identity.command_receipts WHERE tenant_id=%s", (stack.tenant_id,))) == receipts_before

    repo = SagaRepository(stack.real_database.app)
    saga = stack.service().submit(
        stack.request("DISABLE", idempotency_key=f"guard-saga-{_new_names()}", client_id=f"client-{_new_names()}")
    )
    claimed = repo.claim_saga(stack.tenant_id, owner="worker-guard", lease_ttl_seconds=60)
    assert claimed is not None
    current, handle = claimed
    assert current.saga_id == saga.saga_id
    guard = SagaCommitGuard(
        repo,
        handle,
        GuardedSagaTransition(
            expected_revision=current.revision,
            state=SagaState.RUNNING,
            stage=SagaStage.MAPPING_PREPARED,
        ),
    )
    client_ok = f"client-ok-{_new_names()}"
    key_ok = f"{saga.saga_id}:prepare"
    prepared = identity_service().prepare_client_mapping(
        context("CLIENT_MAPPING_PREPARE", key_ok),
        "guard-ok",
        client_id=client_ok,
        caller_id=stack.operator_caller_id,
        not_before=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=1),
        guard=guard,
    )
    assert prepared.revision == 1
    updated = repo.get_saga(stack.tenant_id, saga.saga_id)
    assert updated.state is SagaState.RUNNING
    assert updated.stage is SagaStage.MAPPING_PREPARED
    assert updated.mapping_revision == 1
    assert updated.revision == 2
    assert _mapping(stack, client_ok) == ("guard-ok", "DISABLED", 1)

    replay = identity_service().prepare_client_mapping(
        context("CLIENT_MAPPING_PREPARE", key_ok),
        "guard-ok",
        client_id=client_ok,
        caller_id=stack.operator_caller_id,
        not_before=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=1),
        guard=SagaCommitGuard(
            repo,
            handle,
            GuardedSagaTransition(
                expected_revision=updated.revision,
                state=SagaState.RUNNING,
                stage=SagaStage.MAPPING_PREPARED,
            ),
        ),
    )
    assert replay.replayed is True
    assert repo.get_saga(stack.tenant_id, saga.saga_id).revision == 2
    with pytest.raises(SagaError) as error:
        identity_service().prepare_client_mapping(
            context("CLIENT_MAPPING_PREPARE", key_ok),
            "guard-ok",
            client_id=client_ok,
            caller_id=stack.operator_caller_id,
            not_before=now - timedelta(hours=1),
            valid_until=now + timedelta(hours=1),
            guard=_FailBefore(),
        )
    assert error.value.code == "lease_lost"
    assert repo.get_saga(stack.tenant_id, saga.saga_id).revision == 2


def test_create_existing_or_symlink_secret_path_is_rejected_and_compensated(stack: Any) -> None:
    service = stack.service()
    uid = _new_names()
    client_id = f"client-{uid}"
    mapping_id = f"mapping-{uid}"
    secret_path = stack.secret_path(f"conflict-{uid}")
    Path(secret_path).write_text("preexisting-different-secret", encoding="utf-8")
    Path(secret_path).chmod(0o600)
    saga = service.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"secret-conflict-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
            secret_output_path=secret_path,
        )
    )
    report = service.run_once(worker_id="worker-a")
    assert report.aborted == 1
    aborted = service.show(tenant_id=stack.tenant_id, saga_id=saga.saga_id)
    assert aborted.state is SagaState.ABORTED
    assert aborted.stage is SagaStage.CLIENT_DISABLED
    assert aborted.last_error_code == "secret_delivery_conflict"
    assert _mapping(stack, client_id) is None
    assert stack.bootstrap_get_client(client_id)["enabled"] is False
    assert Path(secret_path).read_text(encoding="utf-8") == "preexisting-different-secret"

    uid2 = _new_names()
    client2 = f"client-{uid2}"
    mapping2 = f"mapping-{uid2}"
    target = Path(stack.secret_path(f"target-{uid2}"))
    target.write_text("target-secret", encoding="utf-8")
    target.chmod(0o600)
    link = Path(stack.secret_path(f"link-{uid2}"))
    link.symlink_to(target)
    saga2 = service.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"secret-link-{uid2}",
            client_id=client2,
            mapping_id=mapping2,
            secret_output_path=str(link),
        )
    )
    report2 = service.run_once(worker_id="worker-a")
    assert report2.aborted == 1
    aborted2 = service.show(tenant_id=stack.tenant_id, saga_id=saga2.saga_id)
    assert aborted2.state is SagaState.ABORTED
    assert aborted2.last_error_code == "secret_delivery_conflict"
    assert _mapping(stack, client2) is None
    assert stack.bootstrap_get_client(client2)["enabled"] is False
    assert target.read_text(encoding="utf-8") == "target-secret"
    assert link.is_symlink()
