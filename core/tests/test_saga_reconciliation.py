from __future__ import annotations

import secrets
import threading
from contextlib import ExitStack, contextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterator

import pytest

from foundation_core.identity.models import CommandContext
from foundation_core.identity.service import IdentityService
from foundation_core.identity_saga.keycloak_admin import KeycloakAdminClient
from foundation_core.identity_saga.models import (
    FindingFact,
    KeycloakClientConfig,
    SagaError,
    SagaKind,
    SagaState,
    derive_saga_id,
)
from foundation_core.identity_saga.repository import SagaRepository
from foundation_core.identity_saga.service import SagaHooks
from saga_support import (
    admin_query,
    admin_update_lease_expired,
    attach_saga_stack,
    create_keycloak_realm,
    create_service_account_client,
    utc_now_ms,
)


DIRECT_DIGEST = "sha256:" + "c" * 64


@pytest.fixture(scope="module")
def keycloak_realm() -> Iterator[Any]:
    realm = create_keycloak_realm("foundation-t08-reconcile")
    try:
        yield realm
    finally:
        realm.close()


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


class _PageBudgetAdmin:
    def __init__(self, inner: KeycloakAdminClient) -> None:
        self._inner = inner

    def list_client_page(self, scope: Any, *, first: int, max_results: int) -> list[dict[str, Any]]:
        return [
            {"client_uuid": f"uuid-{index}", "client_id": f"client-{index}", "enabled": False}
            for index in range(100)
        ]

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _uid() -> str:
    return secrets.token_hex(5)


def _create_active(stack: Any, service: Any, uid: str) -> tuple[str, str, str]:
    client_id = f"client-{uid}"
    mapping_id = f"mapping-{uid}"
    secret_path = stack.secret_path(f"recon-{uid}")
    service.submit(
        stack.request(
            "CREATE",
            idempotency_key=f"recon-create-{uid}",
            client_id=client_id,
            mapping_id=mapping_id,
            secret_output_path=secret_path,
        )
    )
    report = service.run_once(worker_id="worker-a")
    assert report.completed == 1
    return client_id, mapping_id, secret_path


def _direct_disabled_mapping(stack: Any, mapping_id: str, client_id: str) -> None:
    now = utc_now_ms()
    identity = IdentityService(
        stack.real_database.app,
        expected_issuer=stack.issuer,
        expected_config_digest=DIRECT_DIGEST,
        trusted_evidence_observers=("foundation-saga-test",),
        clock=utc_now_ms,
    )
    identity.prepare_client_mapping(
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


def _managed_client(stack: Any, client_id: str, mapping_id: str) -> str:
    admin = KeycloakAdminClient()
    config = KeycloakClientConfig(
        issuer=stack.issuer,
        realm=stack.realm,
        client_id=client_id,
        audience=stack.audience,
        tenant_id=stack.tenant_id,
        mapping_id=mapping_id,
    )
    return admin.create_client(stack.scope, config)


def _tamper_drift(stack: Any, client_id: str) -> None:
    raw = stack.bootstrap_get_client(client_id)
    assert raw is not None
    attributes = dict(raw.get("attributes") or {})
    attributes["foundation.tampered"] = "yes"
    stack.bootstrap_patch_client(client_id, {"attributes": attributes})


def _disable_and_reenable(stack: Any, service: Any, client_id: str, mapping_id: str) -> None:
    review = service.submit(
        stack.request(
            "DISABLE",
            idempotency_key=f"recon-disable-{mapping_id}",
            client_id=client_id,
            mapping_id=mapping_id,
        )
    )
    report = service.run_once(worker_id="worker-a")
    assert report.completed == 1
    assert service.show(tenant_id=stack.tenant_id, saga_id=review.saga_id).state is SagaState.COMPLETED
    stack.bootstrap_patch_client(client_id, {"enabled": True})


def _runs(stack: Any) -> list[tuple[str, str, int, int, str | None]]:
    rows = admin_query(
        stack.real_database,
        "SELECT run_id, state, finding_count, new_finding_count, last_error_code "
        "FROM foundation_identity.reconciliation_runs WHERE tenant_id = %s ORDER BY started_at, run_id",
        (stack.tenant_id,),
    )
    return [(str(r[0]), str(r[1]), int(r[2]), int(r[3]), None if r[4] is None else str(r[4])) for r in rows]


def _findings(stack: Any) -> list[tuple[str, str, str, str | None, int | None, str | None, bool]]:
    rows = admin_query(
        stack.real_database,
        "SELECT finding_id, kind, client_id, mapping_id, mapping_revision::text, "
        "observed_config_digest, observed_enabled "
        "FROM foundation_identity.reconciliation_findings WHERE tenant_id = %s "
        "ORDER BY kind, client_id",
        (stack.tenant_id,),
    )
    return [
        (
            str(r[0]),
            str(r[1]),
            str(r[2]),
            None if r[3] is None else str(r[3]),
            None if r[4] is None else int(r[4]),
            None if r[5] is None else str(r[5]),
            bool(r[6]),
        )
        for r in rows
    ]


def _sagas(stack: Any) -> list[tuple[str, str, str, str, str, str | None, str, str]]:
    rows = admin_query(
        stack.real_database,
        "SELECT saga_id, saga_kind, state, stage, idempotency_key, mapping_id, client_id, request_digest "
        "FROM foundation_identity.client_sagas WHERE tenant_id = %s ORDER BY created_at, saga_id",
        (stack.tenant_id,),
    )
    return [
        (
            str(r[0]),
            str(r[1]),
            str(r[2]),
            str(r[3]),
            str(r[4]),
            None if r[5] is None else str(r[5]),
            str(r[6]),
            str(r[7]),
        )
        for r in rows
    ]


def _mapping_state(stack: Any, client_id: str) -> tuple[str, int] | None:
    rows = admin_query(
        stack.real_database,
        "SELECT state, revision::text FROM foundation_identity.client_mappings "
        "WHERE tenant_id = %s AND client_id = %s",
        (stack.tenant_id, client_id),
    )
    return None if not rows else (str(rows[0][0]), int(rows[0][1]))


def test_clean_state_and_repeat_reconcile_is_idempotent(real_database: Any, keycloak_realm: Any) -> None:
    with _stack(real_database, keycloak_realm) as stack:
        service = stack.service()
        _create_active(stack, service, _uid())
        report = service.reconcile_once(worker_id="recon-a")
        assert report.state == "COMPLETED"
        assert report.skipped is False
        assert report.finding_count == 0
        assert report.new_finding_count == 0
        assert report.remediation_saga_ids == ()
        assert report.last_error_code is None
        assert report.run_id is not None and report.run_id.startswith("run_")
        assert report.scanned_mappings == 1
        assert report.scanned_clients >= 1
        assert report.skipped_unmanaged >= 1
        runs = _runs(stack)
        assert runs == [(report.run_id, "COMPLETED", 0, 0, None)]
        second = service.reconcile_once(worker_id="recon-b")
        assert second.state == "COMPLETED"
        assert second.run_id != report.run_id
        assert second.finding_count == 0
        assert second.new_finding_count == 0
        assert len(_runs(stack)) == 2
        assert _findings(stack) == []
        assert [row[1] for row in _sagas(stack)] == ["CREATE"]


def test_rotate_then_reconcile_selects_latest_completed_config(
    real_database: Any,
    keycloak_realm: Any,
) -> None:
    with _stack(real_database, keycloak_realm) as stack:
        service = stack.service()
        admin = KeycloakAdminClient()
        uid = _uid()
        client_id, mapping_id, _ = _create_active(stack, service, uid)
        create_digest = str(
            admin_query(
                stack.real_database,
                "SELECT desired_config_digest FROM foundation_identity.client_sagas "
                "WHERE tenant_id = %s AND saga_kind = 'CREATE' AND mapping_id = %s",
                (stack.tenant_id, mapping_id),
            )[0][0]
        )
        rotated_audience = f"{stack.audience}-rotated-{uid}"
        stack.ensure_audience_client(rotated_audience)
        service.submit(
            stack.request(
                "ROTATE",
                idempotency_key=f"recon-rotate-{uid}",
                client_id=client_id,
                mapping_id=mapping_id,
                audience=rotated_audience,
                secret_output_path=stack.secret_path(f"recon-rotate-{uid}"),
            )
        )
        assert service.run_once(worker_id="worker-a").completed == 1
        rotate_digest = str(
            admin_query(
                stack.real_database,
                "SELECT desired_config_digest FROM foundation_identity.client_sagas "
                "WHERE tenant_id = %s AND saga_kind = 'ROTATE' AND mapping_id = %s",
                (stack.tenant_id, mapping_id),
            )[0][0]
        )
        assert rotate_digest != create_digest
        terminal = admin_query(
            stack.real_database,
            "SELECT saga_kind, revision::text FROM foundation_identity.client_sagas "
            "WHERE tenant_id = %s AND mapping_id = %s AND state = 'COMPLETED' ORDER BY saga_kind",
            (stack.tenant_id, mapping_id),
        )
        # CREATE and ROTATE both finish at revision 4; per-saga revision cannot order them.
        assert terminal == [("CREATE", "4"), ("ROTATE", "4")]
        assert _mapping_state(stack, client_id) == ("ACTIVE", 4)

        snapshot = SagaRepository(stack.real_database.app).reconciliation_snapshot(stack.tenant_id)
        assert snapshot.latest_configs[mapping_id] == rotate_digest
        clean = service.reconcile_once(worker_id="recon-rotate")
        assert clean.state == "COMPLETED"
        assert clean.finding_count == 0
        assert clean.new_finding_count == 0
        assert clean.remediation_saga_ids == ()
        assert _findings(stack) == []
        assert _mapping_state(stack, client_id) == ("ACTIVE", 4)
        raw = stack.bootstrap_get_client(client_id)
        assert raw is not None and raw["enabled"] is True

        # Reverting the managed Keycloak client to the old CREATE config is real drift
        # even though its digest equals the stale completed CREATE saga digest.
        create_config = KeycloakClientConfig(
            issuer=stack.issuer,
            realm=stack.realm,
            client_id=client_id,
            audience=stack.audience,
            tenant_id=stack.tenant_id,
            mapping_id=mapping_id,
        )
        assert create_config.digest() == create_digest
        current = admin.lookup_client(stack.scope, client_id)
        assert current is not None
        admin.update_client(stack.scope, current.client_uuid, create_config)
        reverted = admin.readback_client(stack.scope, client_id)
        assert reverted is not None and reverted.matches(create_digest)

        drift = service.reconcile_once(worker_id="recon-rotate-drift")
        assert drift.state == "COMPLETED"
        assert drift.finding_count == 1
        assert drift.new_finding_count == 1
        assert len(drift.remediation_saga_ids) == 1
        findings = _findings(stack)
        assert len(findings) == 1
        finding_id, kind, finding_client, finding_mapping, finding_revision, observed_digest, enabled = findings[0]
        assert kind == "MAPPING_ACTIVE_CONFIG_DRIFT"
        assert finding_client == client_id
        assert finding_mapping == mapping_id
        assert finding_revision == 4
        assert observed_digest == create_digest
        assert enabled is True
        assert finding_id == FindingFact(
            tenant_id=stack.tenant_id,
            kind=kind,
            client_id=client_id,
            mapping_id=mapping_id,
            mapping_revision=4,
            observed_config_digest=create_digest,
            observed_enabled=True,
        ).finding_id()

        remediation = service.run_once(worker_id="worker-a", max_sagas=10)
        assert remediation.completed == 1
        assert _mapping_state(stack, client_id) == ("DISABLED", 5)
        raw = stack.bootstrap_get_client(client_id)
        assert raw is not None and raw["enabled"] is False
        after = service.reconcile_once(worker_id="recon-rotate-after")
        assert after.state == "COMPLETED"
        assert after.finding_count == 0
        assert after.remediation_saga_ids == ()


def test_four_finding_kinds_idempotent_remediation_and_repeat_reconcile(
    real_database: Any,
    keycloak_realm: Any,
) -> None:
    with _stack(real_database, keycloak_realm) as stack:
        service = stack.service()
        admin = KeycloakAdminClient()
        uid = _uid()
        missing_client, missing_mapping, _ = _create_active(stack, service, f"{uid}-missing")
        disabled_client, disabled_mapping, _ = _create_active(stack, service, f"{uid}-disabled")
        drift_client, drift_mapping, _ = _create_active(stack, service, f"{uid}-drift")
        inactive_client = f"client-{uid}-inactive"
        inactive_mapping = f"mapping-{uid}-inactive"
        _create_active(stack, service, f"{uid}-inactive")
        _disable_and_reenable(stack, service, inactive_client, inactive_mapping)
        orphan_client = f"client-{uid}-orphan"
        _managed_client(stack, orphan_client, f"mapping-{uid}-orphan")

        stack.bootstrap_delete_client(missing_client)
        disabled_readback = admin.lookup_client(stack.scope, disabled_client)
        assert disabled_readback is not None
        admin.disable_client(stack.scope, disabled_readback.client_uuid)
        _tamper_drift(stack, drift_client)

        report = service.reconcile_once(worker_id="recon-a")
        assert report.state == "COMPLETED"
        assert report.finding_count == 5
        assert report.new_finding_count == 5
        assert len(report.remediation_saga_ids) == 5
        findings = _findings(stack)
        assert len(findings) == 5
        by_kind: dict[str, list[tuple[Any, ...]]] = {}
        for row in findings:
            by_kind.setdefault(row[1], []).append(row)
        assert set(by_kind) == {
            "MAPPING_ACTIVE_CLIENT_MISSING",
            "MAPPING_ACTIVE_CLIENT_DISABLED",
            "MAPPING_ACTIVE_CONFIG_DRIFT",
            "MAPPING_INACTIVE_CLIENT_ENABLED",
        }
        assert len(by_kind["MAPPING_INACTIVE_CLIENT_ENABLED"]) == 2
        for row in findings:
            finding_id, kind, client_id, mapping_id, revision, digest, enabled = row
            expected = FindingFact(
                tenant_id=stack.tenant_id,
                kind=kind,
                client_id=client_id,
                mapping_id=mapping_id,
                mapping_revision=revision,
                observed_config_digest=digest,
                observed_enabled=enabled,
            ).finding_id()
            assert finding_id == expected
        missing_row = by_kind["MAPPING_ACTIVE_CLIENT_MISSING"][0]
        assert missing_row[2] == missing_client and missing_row[3] == missing_mapping
        assert missing_row[6] is False and missing_row[5] is None
        disabled_row = by_kind["MAPPING_ACTIVE_CLIENT_DISABLED"][0]
        assert disabled_row[2] == disabled_client and disabled_row[6] is False
        drift_row = by_kind["MAPPING_ACTIVE_CONFIG_DRIFT"][0]
        assert drift_row[2] == drift_client and drift_row[6] is True
        inactive_rows = by_kind["MAPPING_INACTIVE_CLIENT_ENABLED"]
        assert {row[2] for row in inactive_rows} == {inactive_client, orphan_client}
        assert {row[3] for row in inactive_rows} == {inactive_mapping, None}
        assert all(row[6] is True for row in inactive_rows)

        sagas = _sagas(stack)
        # Four CREATE, one DISABLE baseline for the inactive mapping, five remediation DISABLE.
        assert len(sagas) == 10
        remediation = [row for row in sagas if row[1] == "DISABLE" and row[4].startswith("reconcile:")]
        assert len(remediation) == 5
        for row in remediation:
            assert row[2] == "PENDING" and row[3] == "REQUESTED"
            assert row[4].startswith("reconcile:find_")
            assert row[7].startswith("sha256:")
        assert {row[0] for row in _sagas(stack)} == {
            row[0] for row in remediation
        } | {row[0] for row in sagas if row[1] == "CREATE"} | {
            row[0] for row in sagas if row[1] == "DISABLE" and not row[4].startswith("reconcile:")
        }

        repeat = service.reconcile_once(worker_id="recon-b")
        assert repeat.state == "COMPLETED"
        assert repeat.finding_count == 0
        assert repeat.new_finding_count == 0
        assert repeat.remediation_saga_ids == ()
        assert len(_runs(stack)) == 2
        assert len(_findings(stack)) == 5
        assert len(_sagas(stack)) == 10

        remediation_report = service.run_once(worker_id="worker-a", max_sagas=100)
        assert remediation_report.claimed == 5
        assert remediation_report.completed == 5
        for client_id in (missing_client, disabled_client, drift_client, inactive_client, orphan_client):
            if client_id == missing_client:
                assert stack.bootstrap_get_client(client_id) is None
            else:
                raw = stack.bootstrap_get_client(client_id)
                assert raw is not None and raw["enabled"] is False
        assert _mapping_state(stack, disabled_client) == ("DISABLED", 3)
        assert _mapping_state(stack, drift_client) == ("DISABLED", 3)
        assert _mapping_state(stack, missing_client) == ("DISABLED", 3)
        assert _mapping_state(stack, inactive_client) == ("DISABLED", 3)

        after = service.reconcile_once(worker_id="recon-c")
        assert after.state == "COMPLETED"
        assert after.finding_count == 0
        assert after.new_finding_count == 0
        assert after.remediation_saga_ids == ()
        assert len(_findings(stack)) == 5
        assert all(
            row[2] == "COMPLETED"
            for row in _sagas(stack)
            if row[1] == "DISABLE" and row[4].startswith("reconcile:")
        )


def test_failed_remediation_generation_appends_next_idempotent_saga(
    real_database: Any,
    keycloak_realm: Any,
) -> None:
    with _stack(real_database, keycloak_realm, scope_overrides={"max_attempts": 2}) as stack:
        uid = _uid()
        client_id = f"client-{uid}"
        mapping_id = f"mapping-{uid}"
        service_good = stack.service()
        _create_active(stack, service_good, uid)
        _disable_and_reenable(stack, service_good, client_id, mapping_id)
        first = service_good.reconcile_once(worker_id="recon-a")
        assert first.state == "COMPLETED"
        assert first.finding_count == 1
        assert first.new_finding_count == 1
        assert len(first.remediation_saga_ids) == 1
        finding_id = _findings(stack)[0][0]
        gen1_id = first.remediation_saga_ids[0]
        gen1_key = f"reconcile:{finding_id}:1"
        assert gen1_id == derive_saga_id(stack.tenant_id, SagaKind.DISABLE, gen1_key)

        faulty = _FaultyAdmin(
            KeycloakAdminClient(),
            persistent={"disable_client": SagaError("keycloak_unavailable", "injected")},
        )
        service_bad = stack.service(admin=faulty)
        assert service_bad.run_once(worker_id="worker-a").retried == 1
        assert service_bad.run_once(worker_id="worker-a").failed == 1
        failed = service_bad.show(tenant_id=stack.tenant_id, saga_id=gen1_id)
        assert failed.state is SagaState.FAILED
        assert failed.stage.value == "MAPPING_DISABLED"
        assert failed.last_error_code == "retry_limit_exceeded"
        assert _mapping_state(stack, client_id) == ("DISABLED", 3)
        assert stack.bootstrap_get_client(client_id)["enabled"] is True

        second = service_good.reconcile_once(worker_id="recon-b")
        assert second.state == "COMPLETED"
        assert second.finding_count == 1
        assert second.new_finding_count == 0
        assert len(second.remediation_saga_ids) == 1
        gen2_id = second.remediation_saga_ids[0]
        gen2_key = f"reconcile:{finding_id}:2"
        assert gen2_id == derive_saga_id(stack.tenant_id, SagaKind.DISABLE, gen2_key)
        assert gen2_id != gen1_id
        assert len(_findings(stack)) == 1
        assert len([row for row in _sagas(stack) if row[1] == "DISABLE" and row[4].startswith("reconcile:")]) == 2
        assert service_good.run_once(worker_id="worker-a").completed == 1
        assert stack.bootstrap_get_client(client_id)["enabled"] is False
        third = service_good.reconcile_once(worker_id="recon-c")
        assert third.state == "COMPLETED"
        assert third.finding_count == 0
        assert third.remediation_saga_ids == ()
        assert len(_findings(stack)) == 1
        assert len(_runs(stack)) == 3


def test_reconciliation_skips_unmanaged_and_active_sagas(real_database: Any, keycloak_realm: Any) -> None:
    with _stack(real_database, keycloak_realm) as stack:
        uid = _uid()
        direct_client = f"client-{uid}-direct"
        direct_mapping = f"mapping-{uid}-direct"
        now = utc_now_ms()
        identity = IdentityService(
            stack.real_database.app,
            expected_issuer=stack.issuer,
            expected_config_digest=DIRECT_DIGEST,
            trusted_evidence_observers=("foundation-saga-test",),
            clock=utc_now_ms,
        )
        prepared = identity.prepare_client_mapping(
            CommandContext(
                tenant_id=stack.tenant_id,
                caller_id=stack.operator_caller_id,
                operation_id="direct_prepare",
                idempotency_key=f"direct-prepare:{direct_mapping}",
                effective_now=now,
            ),
            direct_mapping,
            client_id=direct_client,
            caller_id=stack.operator_caller_id,
            not_before=now - timedelta(hours=1),
            valid_until=now + timedelta(hours=1),
        )
        from foundation_core.identity.models import ClientVerificationEvidence

        identity.activate_client_mapping(
            CommandContext(
                tenant_id=stack.tenant_id,
                caller_id=stack.operator_caller_id,
                operation_id="direct_activate",
                idempotency_key=f"direct-activate:{direct_mapping}",
                effective_now=now,
            ),
            direct_mapping,
            evidence=ClientVerificationEvidence(
                issuer=stack.issuer,
                client_id=direct_client,
                caller_id=stack.operator_caller_id,
                mapping_id=direct_mapping,
                config_digest=DIRECT_DIGEST,
                observed_at=now,
                observer="foundation-saga-test",
            ),
            expected_revision=prepared.revision,
        )
        unmanaged_client = f"unmanaged-{uid}"
        stack.bootstrap_request(
            "POST",
            "/clients",
            json_body={
                "clientId": unmanaged_client,
                "enabled": True,
                "protocol": "openid-connect",
                "publicClient": True,
            },
            expected=(201,),
        )
        active_client = f"client-{uid}-active"
        active_mapping = f"mapping-{uid}-active"
        _managed_client(stack, active_client, active_mapping)
        service = stack.service()
        service.submit(
            stack.request(
                "CREATE",
                idempotency_key=f"active-saga-{uid}",
                client_id=active_client,
                mapping_id=active_mapping,
                secret_output_path=stack.secret_path(f"active-{uid}"),
            )
        )
        report = service.reconcile_once(worker_id="recon-a")
        assert report.state == "COMPLETED"
        assert report.finding_count == 0
        assert report.new_finding_count == 0
        assert report.remediation_saga_ids == ()
        assert report.skipped_unmanaged >= 3
        assert _findings(stack) == []
        assert [row[1] for row in _sagas(stack)] == ["CREATE"]


def test_transport_and_protocol_failures_produce_failed_run_and_zero_findings(
    real_database: Any,
    keycloak_realm: Any,
) -> None:
    with _stack(real_database, keycloak_realm, scope_overrides={"max_client_pages": 1}) as stack:
        uid = _uid()
        client_id = f"client-{uid}"
        mapping_id = f"mapping-{uid}"
        service = stack.service()
        _create_active(stack, service, uid)
        cases = [
            ("keycloak_unavailable", _FaultyAdmin(KeycloakAdminClient(), persistent={"list_client_page": SagaError("keycloak_unavailable", "x")})),
            ("keycloak_auth_failed", _FaultyAdmin(KeycloakAdminClient(), persistent={"list_client_page": SagaError("keycloak_auth_failed", "x")})),
            ("keycloak_protocol_error", _FaultyAdmin(KeycloakAdminClient(), persistent={"list_client_page": SagaError("keycloak_protocol_error", "x")})),
            ("integrity_error", _PageBudgetAdmin(KeycloakAdminClient())),
        ]
        for index, (expected_code, admin) in enumerate(cases, start=1):
            failing_service = stack.service(admin=admin)
            report = failing_service.reconcile_once(worker_id=f"recon-fail-{index}")
            assert report.state == "FAILED"
            assert report.last_error_code == expected_code
            assert report.finding_count == 0
            assert report.new_finding_count == 0
            assert report.remediation_saga_ids == ()
            assert report.run_id is not None
        runs = _runs(stack)
        assert len(runs) == 4
        assert all(run[1] == "FAILED" and run[2] == 0 and run[3] == 0 and run[4] is not None for run in runs)
        assert _findings(stack) == []
        assert [row[1] for row in _sagas(stack)] == ["CREATE"]
        assert _mapping_state(stack, client_id) == ("ACTIVE", 2)
        good = service.reconcile_once(worker_id="recon-good")
        assert good.state == "COMPLETED"
        assert good.finding_count == 0
        assert len(_runs(stack)) == 5
        assert _runs(stack)[-1][1] == "COMPLETED"

    with _stack(real_database, keycloak_realm, scope_overrides={"max_clients": 2}) as stack:
        service = stack.service()
        report = service.reconcile_once(worker_id="recon-budget")
        assert report.state == "FAILED"
        assert report.last_error_code == "integrity_error"
        assert report.finding_count == 0
        assert _findings(stack) == []
        assert _runs(stack) == [(report.run_id, "FAILED", 0, 0, "integrity_error")]


def test_reconciliation_lease_single_flight_and_old_owner_late_commit(
    real_database: Any,
    keycloak_realm: Any,
) -> None:
    with _stack(real_database, keycloak_realm) as stack:
        uid = _uid()
        client_id = f"client-{uid}"
        mapping_id = f"mapping-{uid}"
        service_seed = stack.service()
        _create_active(stack, service_seed, uid)
        _tamper_drift(stack, client_id)
        started = threading.Event()
        release = threading.Event()

        def hook(name: str, tenant_id: str, scope_key: str) -> None:
            if name == "reconcile_before_commit":
                started.set()
                assert release.wait(timeout=15)

        old_service = stack.service(hooks=SagaHooks(reconcile_checkpoint=hook))
        new_service = stack.service()
        old_result: dict[str, Any] = {}

        def run_old() -> None:
            old_result["report"] = old_service.reconcile_once(worker_id="recon-old")

        thread = threading.Thread(target=run_old, daemon=True)
        thread.start()
        assert started.wait(timeout=15)
        held = new_service.reconcile_once(worker_id="recon-new")
        assert held.skipped is True
        assert held.run_id is None
        assert held.last_error_code is None
        assert _runs(stack) == []
        admin_update_lease_expired(
            stack.real_database,
            tenant_id=stack.tenant_id,
            work_kind="RECONCILIATION",
            work_id=stack.scope.scope_key,
        )
        takeover = new_service.reconcile_once(worker_id="recon-new")
        assert takeover.state == "COMPLETED"
        assert takeover.finding_count == 1
        assert takeover.new_finding_count == 1
        assert len(takeover.remediation_saga_ids) == 1
        release.set()
        thread.join(timeout=30)
        assert not thread.is_alive()
        old_report = old_result["report"]
        assert old_report.skipped is True
        assert old_report.last_error_code == "lease_lost"
        assert old_report.run_id is None
        assert len(_runs(stack)) == 1
        assert len(_findings(stack)) == 1
        assert len([row for row in _sagas(stack) if row[1] == "DISABLE"]) == 1


def test_reconciliation_cross_tenant_rls_isolation(real_database: Any, keycloak_realm: Any) -> None:
    with ExitStack() as exit_stack:
        stack_a = exit_stack.enter_context(_stack(real_database, keycloak_realm))
        uid = _uid()
        admin_b_id = f"foundation-saga-admin-b-{uid}"
        _uuid_b, secret_b = create_service_account_client(
            keycloak_realm.base_url,
            keycloak_realm.bootstrap_token,
            keycloak_realm.realm,
            admin_b_id,
            ("view-clients", "query-clients", "manage-clients", "manage-realm"),
        )
        stack_b = exit_stack.enter_context(
            _stack(
                real_database,
                keycloak_realm,
                admin_client_id=admin_b_id,
                admin_client_secret=secret_b,
            )
        )
        service_a = stack_a.service()
        service_b = stack_b.service()
        _create_active(stack_a, service_a, f"{uid}-a")
        client_b = f"client-{uid}-b"
        _create_active(stack_b, service_b, f"{uid}-b")
        _tamper_drift(stack_b, client_b)

        report_a = service_a.reconcile_once(worker_id="recon-a")
        assert report_a.state == "COMPLETED"
        assert report_a.finding_count == 0
        assert report_a.remediation_saga_ids == ()
        report_b = service_b.reconcile_once(worker_id="recon-b")
        assert report_b.state == "COMPLETED"
        assert report_b.finding_count == 1
        assert report_b.new_finding_count == 1
        remediation_b = report_b.remediation_saga_ids[0]
        assert len(_findings(stack_a)) == 0
        assert len(_runs(stack_a)) == 1
        assert len(_findings(stack_b)) == 1
        assert len(_runs(stack_b)) == 1
        assert service_a.show(tenant_id=stack_a.tenant_id, saga_id=remediation_b) is None
        assert service_b.show(tenant_id=stack_b.tenant_id, saga_id=remediation_b) is not None
        for stack, expected_findings, expected_runs in (
            (stack_a, 0, 1),
            (stack_b, 1, 1),
        ):
            app = stack.real_database.connect_app()
            try:
                with app.transaction():
                    app.execute("SELECT set_config('foundation.tenant_id', %s, true)", (stack.tenant_id,))
                    findings = app.execute(
                        "SELECT count(*) FROM foundation_identity.reconciliation_findings"
                    ).fetchone()[0]
                    runs = app.execute(
                        "SELECT count(*) FROM foundation_identity.reconciliation_runs"
                    ).fetchone()[0]
                    assert int(findings) == expected_findings
                    assert int(runs) == expected_runs
            finally:
                app.close()
