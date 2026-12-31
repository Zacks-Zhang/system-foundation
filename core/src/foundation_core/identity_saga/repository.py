from __future__ import annotations

import secrets
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator, Mapping, Sequence

import psycopg
from psycopg.rows import dict_row

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize

from foundation_core.config import CoreConfig
from foundation_core.db import connect
from foundation_core.identity_saga.models import (
    ACTIVE_STATES,
    ERROR_CODE,
    TERMINAL_STATES,
    WORKER_ID,
    FindingFact,
    LeaseHandle,
    SagaError,
    SagaKind,
    SagaRecord,
    SagaRequest,
    SagaStage,
    SagaState,
    canonical_time,
    derive_saga_id,
    disable_config,
)


_UNSET = object()


class _ClaimAbort(Exception):
    pass


@dataclass(frozen=True)
class ReconciliationCommit:
    run_id: str
    finding_count: int
    new_finding_count: int
    remediation_saga_ids: tuple[str, ...]
    started_at: datetime
    finished_at: datetime


@dataclass(frozen=True)
class ReconciliationSnapshot:
    mappings: tuple[dict[str, Any], ...]
    latest_configs: dict[str, str]
    active_mappings: frozenset[str]
    active_clients: frozenset[str]
    active_sagas: tuple[dict[str, Any], ...]


def _utc_ms(value: datetime) -> datetime:
    utc = value.astimezone(timezone.utc)
    return utc.replace(microsecond=(utc.microsecond // 1000) * 1000)


def _history_bytes(
    record: SagaRecord,
    *,
    revision: int,
    state: SagaState,
    stage: SagaStage,
    fencing: int,
    mapping_revision: int | None,
    last_error_code: str | None,
) -> bytes:
    return canonicalize(
        {
            "schema": "foundation-core.client-saga-history.v1",
            "tenant_id": record.tenant_id,
            "saga_id": record.saga_id,
            "kind": record.kind.value,
            "revision": revision,
            "state": state.value,
            "stage": stage.value,
            "fencing": fencing,
            "mapping_revision": mapping_revision,
            "last_error_code": last_error_code,
        }
    )


class SagaRepository:
    def __init__(self, config: CoreConfig) -> None:
        if config.db_user != "foundation_core_app":
            raise SagaError("configuration_error", "saga runtime requires foundation_core_app")
        self._config = config

    @contextmanager
    def write_transaction(self, tenant_id: str) -> Iterator[psycopg.Connection[Any]]:
        with connect(self._config, application_name="foundation-saga-write") as connection:
            with connection.transaction():
                connection.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                self._set_tenant(connection, tenant_id)
                yield connection

    @contextmanager
    def read_snapshot(self, tenant_id: str) -> Iterator[psycopg.Connection[Any]]:
        try:
            with connect(self._config, application_name="foundation-saga-read") as connection:
                with connection.transaction():
                    connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                    self._set_tenant(connection, tenant_id)
                    yield connection
        except SagaError:
            raise
        except psycopg.Error:
            raise SagaError("database_error", "client saga storage is unavailable") from None

    @staticmethod
    def _set_tenant(connection: psycopg.Connection[Any], tenant_id: str) -> None:
        connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (tenant_id,))
        row = connection.execute("SELECT foundation_identity.current_tenant_id()").fetchone()
        if row is None or row[0] != tenant_id:
            raise SagaError("integrity_error", "tenant scope was not applied")

    @staticmethod
    def _one(connection: psycopg.Connection[Any], query: str, params: Any = None) -> dict[str, Any] | None:
        with connection.cursor(row_factory=dict_row) as cursor:
            cursor.execute(query, params)
            row = cursor.fetchone()
        return dict(row) if row is not None else None

    @staticmethod
    def _all(connection: psycopg.Connection[Any], query: str, params: Any = None) -> list[dict[str, Any]]:
        with connection.cursor(row_factory=dict_row) as cursor:
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]

    @staticmethod
    def _record(row: Mapping[str, Any], *, replayed: bool = False) -> SagaRecord:
        mapping_revision = row["mapping_revision"]
        lease_fencing = row["lease_fencing"]
        return SagaRecord(
            tenant_id=str(row["tenant_id"]),
            saga_id=str(row["saga_id"]),
            kind=SagaKind(str(row["saga_kind"])),
            state=SagaState(str(row["state"])),
            stage=SagaStage(str(row["stage"])),
            revision=int(row["revision"]),
            request_digest=str(row["request_digest"]),
            config_digest=str(row["desired_config_digest"]),
            mapping_id=None if row["mapping_id"] is None else str(row["mapping_id"]),
            client_id=str(row["client_id"]),
            caller_id=None if row["caller_id"] is None else str(row["caller_id"]),
            mapping_revision=None if mapping_revision is None else int(mapping_revision),
            attempts=int(row["attempts"]),
            last_error_code=None if row["last_error_code"] is None else str(row["last_error_code"]),
            lease_fencing=None if lease_fencing is None else int(lease_fencing),
            replayed=replayed,
        )

    def _insert_history(self, connection: psycopg.Connection[Any], record: SagaRecord) -> None:
        canonical = _history_bytes(
            record,
            revision=record.revision,
            state=record.state,
            stage=record.stage,
            fencing=record.lease_fencing or 0,
            mapping_revision=record.mapping_revision,
            last_error_code=record.last_error_code,
        )
        connection.execute(
            """
            INSERT INTO foundation_identity.client_saga_history
              (tenant_id, saga_id, revision, state, stage, fencing, canonical_bytes)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                record.tenant_id,
                record.saga_id,
                record.revision,
                record.state.value,
                record.stage.value,
                record.lease_fencing or 0,
                canonical,
            ),
        )

    def submit_saga(
        self,
        request: SagaRequest,
        *,
        issuer: str,
        realm: str,
        desired_config_bytes: bytes,
        desired_config_digest: str,
        deadline_seconds: int,
    ) -> SagaRecord:
        kind = request.normalized_kind
        saga_id = request.saga_id()
        request_digest = request.digest()
        try:
            with self.write_transaction(request.tenant_id) as connection:
                row = self._one(
                    connection,
                    """
                    INSERT INTO foundation_identity.client_sagas
                      (tenant_id, saga_id, saga_kind, idempotency_key, request_digest,
                       mapping_id, client_id, caller_id, issuer, realm,
                       desired_config_bytes, desired_config_digest,
                       not_before, valid_until, secret_output_path,
                       state, stage, mapping_revision, attempts, deadline_at,
                       last_error_code, lease_fencing, revision)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                            'PENDING', 'REQUESTED', NULL, 0,
                            clock_timestamp() + (%s * interval '1 second'), NULL, NULL, 1)
                    ON CONFLICT (tenant_id, saga_id) DO NOTHING
                    RETURNING *
                    """,
                    (
                        request.tenant_id,
                        saga_id,
                        kind.value,
                        request.idempotency_key,
                        request_digest,
                        request.mapping_id,
                        request.client_id,
                        request.caller_id,
                        issuer,
                        realm,
                        desired_config_bytes,
                        desired_config_digest,
                        request.not_before,
                        request.valid_until,
                        request.secret_output_path,
                        float(deadline_seconds),
                    ),
                )
                if row is None:
                    existing = self._one(
                        connection,
                        "SELECT * FROM foundation_identity.client_sagas WHERE tenant_id = %s AND saga_id = %s",
                        (request.tenant_id, saga_id),
                    )
                    if existing is None:
                        raise SagaError("integrity_error", "client saga submission was not observable")
                    if str(existing["request_digest"]) != request_digest:
                        raise SagaError(
                            "idempotency_conflict",
                            "idempotency key was already used with a different request digest",
                        )
                    return self._record(existing, replayed=True)
                record = self._record(row)
                self._insert_history(connection, record)
                return record
        except psycopg.Error as error:
            sqlstate = getattr(error, "sqlstate", None)
            if sqlstate == "23505":
                raise SagaError("state_conflict", "another active saga exists for this mapping or client") from None
            if sqlstate in {"23503", "23514", "55000"}:
                raise SagaError("state_conflict", "client saga constraints rejected the request") from None
            raise SagaError("database_error", "client saga storage rejected the request") from None

    def get_saga(self, tenant_id: str, saga_id: str) -> SagaRecord | None:
        with self.read_snapshot(tenant_id) as connection:
            row = self._one(
                connection,
                "SELECT * FROM foundation_identity.client_sagas WHERE tenant_id = %s AND saga_id = %s",
                (tenant_id, saga_id),
            )
        return None if row is None else self._record(row)

    def get_saga_row(self, tenant_id: str, saga_id: str) -> dict[str, Any] | None:
        with self.read_snapshot(tenant_id) as connection:
            return self._one(
                connection,
                "SELECT * FROM foundation_identity.client_sagas WHERE tenant_id = %s AND saga_id = %s",
                (tenant_id, saga_id),
            )

    def get_saga_deadline(self, tenant_id: str, saga_id: str) -> datetime | None:
        with self.read_snapshot(tenant_id) as connection:
            row = self._one(
                connection,
                "SELECT deadline_at FROM foundation_identity.client_sagas "
                "WHERE tenant_id = %s AND saga_id = %s",
                (tenant_id, saga_id),
            )
        if row is None:
            return None
        return _utc_ms(row["deadline_at"])

    def database_now(self, tenant_id: str) -> datetime:
        with self.read_snapshot(tenant_id) as connection:
            row = connection.execute("SELECT clock_timestamp()").fetchone()
        if row is None:
            raise SagaError("database_error", "database clock is unavailable")
        return _utc_ms(row[0])

    def claim_saga(
        self,
        tenant_id: str,
        *,
        owner: str,
        lease_ttl_seconds: int,
        excluded: Sequence[str] = (),
    ) -> tuple[SagaRecord, LeaseHandle] | None:
        if not isinstance(owner, str) or WORKER_ID.fullmatch(owner) is None:
            raise SagaError("validation_error", "worker identifier is invalid")
        try:
            with self.write_transaction(tenant_id) as connection:
                candidate = self._one(
                    connection,
                    """
                    SELECT s.saga_id
                    FROM foundation_identity.client_sagas s
                    LEFT JOIN foundation_identity.work_leases l
                      ON l.tenant_id = s.tenant_id
                     AND l.work_kind = 'CLIENT_SAGA'
                     AND l.work_id = s.saga_id
                    WHERE s.tenant_id = %s
                      AND s.state IN ('PENDING', 'RUNNING', 'COMPENSATING')
                      AND s.next_attempt_at <= clock_timestamp()
                      AND (l.work_id IS NULL OR l.expires_at <= clock_timestamp())
                      AND NOT (s.saga_id = ANY(%s::text[]))
                    ORDER BY s.created_at, s.saga_id
                    LIMIT 1
                    """,
                    (tenant_id, list(excluded)),
                )
                if candidate is None:
                    return None
                saga_id = str(candidate["saga_id"])
                lease = self._one(
                    connection,
                    """
                    INSERT INTO foundation_identity.work_leases
                      (tenant_id, work_kind, work_id, owner, fencing, expires_at, updated_at)
                    VALUES (%s, 'CLIENT_SAGA', %s, %s, 1,
                            clock_timestamp() + (%s * interval '1 second'), clock_timestamp())
                    ON CONFLICT (tenant_id, work_kind, work_id) DO UPDATE
                      SET owner = EXCLUDED.owner,
                          fencing = foundation_identity.work_leases.fencing + 1,
                          expires_at = EXCLUDED.expires_at,
                          updated_at = clock_timestamp()
                      WHERE foundation_identity.work_leases.expires_at <= clock_timestamp()
                    RETURNING fencing
                    """,
                    (tenant_id, saga_id, owner, float(lease_ttl_seconds)),
                )
                if lease is None:
                    raise _ClaimAbort()
                fencing = int(lease["fencing"])
                row = self._one(
                    connection,
                    "SELECT * FROM foundation_identity.client_sagas "
                    "WHERE tenant_id = %s AND saga_id = %s FOR UPDATE",
                    (tenant_id, saga_id),
                )
                if (
                    row is None
                    or str(row["state"]) not in ACTIVE_STATES
                    or row["next_attempt_at"] > _now(connection)
                ):
                    raise _ClaimAbort()
                handle = LeaseHandle(
                    tenant_id=tenant_id,
                    work_kind="CLIENT_SAGA",
                    work_id=saga_id,
                    owner=owner,
                    fencing=fencing,
                )
                return self._record(row), handle
        except _ClaimAbort:
            return None
        except psycopg.Error as error:
            raise SagaError("database_error", "saga lease claim failed") from None

    def _lock_lease_row(self, connection: psycopg.Connection[Any], handle: LeaseHandle) -> None:
        row = self._one(
            connection,
            """
            SELECT owner, fencing, expires_at, clock_timestamp() AS database_now
            FROM foundation_identity.work_leases
            WHERE tenant_id = %s AND work_kind = %s AND work_id = %s
            FOR UPDATE
            """,
            (handle.tenant_id, handle.work_kind, handle.work_id),
        )
        if row is None:
            raise SagaError("lease_lost", "work lease is missing")
        if (
            str(row["owner"]) != handle.owner
            or int(row["fencing"]) != handle.fencing
            or row["expires_at"] <= row["database_now"]
        ):
            raise SagaError("lease_lost", "work lease is no longer owned by this fencing token")

    def lock_and_verify_lease(self, connection: psycopg.Connection[Any], handle: LeaseHandle) -> None:
        self._lock_lease_row(connection, handle)

    def renew_lease(self, handle: LeaseHandle, lease_ttl_seconds: int) -> bool:
        try:
            with self.write_transaction(handle.tenant_id) as connection:
                row = self._one(
                    connection,
                    """
                    UPDATE foundation_identity.work_leases
                       SET expires_at = clock_timestamp() + (%s * interval '1 second'),
                           updated_at = clock_timestamp()
                     WHERE tenant_id = %s AND work_kind = %s AND work_id = %s
                       AND owner = %s AND fencing = %s
                       AND expires_at > clock_timestamp()
                    RETURNING fencing
                    """,
                    (
                        float(lease_ttl_seconds),
                        handle.tenant_id,
                        handle.work_kind,
                        handle.work_id,
                        handle.owner,
                        handle.fencing,
                    ),
                )
                return row is not None
        except psycopg.Error as error:
            raise SagaError("database_error", "work lease renewal failed") from error

    def expire_lease(self, handle: LeaseHandle) -> None:
        try:
            with self.write_transaction(handle.tenant_id) as connection:
                connection.execute(
                    """
                    UPDATE foundation_identity.work_leases
                       SET expires_at = clock_timestamp(),
                           updated_at = clock_timestamp()
                     WHERE tenant_id = %s AND work_kind = %s AND work_id = %s
                       AND owner = %s AND fencing = %s
                    """,
                    (
                        handle.tenant_id,
                        handle.work_kind,
                        handle.work_id,
                        handle.owner,
                        handle.fencing,
                    ),
                )
        except psycopg.Error as error:
            raise SagaError("database_error", "work lease release failed") from error

    def _apply_transition(
        self,
        connection: psycopg.Connection[Any],
        handle: LeaseHandle,
        *,
        expected_revision: int,
        new_state: SagaState,
        new_stage: SagaStage,
        mapping_revision: Any = _UNSET,
        last_error_code: str | None,
        attempts: int,
        delay_seconds: float = 0.0,
    ) -> SagaRecord:
        if last_error_code is not None and ERROR_CODE.fullmatch(last_error_code) is None:
            raise SagaError("integrity_error", "error code is not a stable internal code")
        self._lock_lease_row(connection, handle)
        row = self._one(
            connection,
            "SELECT * FROM foundation_identity.client_sagas "
            "WHERE tenant_id = %s AND saga_id = %s FOR UPDATE",
            (handle.tenant_id, handle.work_id),
        )
        if row is None:
            raise SagaError("state_conflict", "client saga does not exist")
        if str(row["state"]) in TERMINAL_STATES:
            raise SagaError("state_conflict", "client saga is already terminal")
        if int(row["revision"]) != expected_revision:
            raise SagaError("state_conflict", "client saga revision changed")
        new_revision = expected_revision + 1
        final_mapping_revision = row["mapping_revision"] if mapping_revision is _UNSET else mapping_revision
        try:
            updated = self._one(
                connection,
                """
                UPDATE foundation_identity.client_sagas
                   SET state = %s,
                       stage = %s,
                       revision = %s,
                       mapping_revision = %s,
                       attempts = %s,
                       next_attempt_at = clock_timestamp() + (%s * interval '1 second'),
                       last_error_code = %s,
                       lease_fencing = %s,
                       updated_at = clock_timestamp()
                 WHERE tenant_id = %s AND saga_id = %s AND revision = %s
                RETURNING *
                """,
                (
                    new_state.value,
                    new_stage.value,
                    new_revision,
                    final_mapping_revision,
                    attempts,
                    float(delay_seconds),
                    last_error_code,
                    handle.fencing,
                    handle.tenant_id,
                    handle.work_id,
                    expected_revision,
                ),
            )
        except psycopg.Error as error:
            sqlstate = getattr(error, "sqlstate", None)
            if sqlstate in {"23514", "23505", "55000"}:
                raise SagaError("state_conflict", "client saga transition was rejected") from None
            raise SagaError("database_error", "client saga transition failed") from None
        if updated is None:
            raise SagaError("state_conflict", "client saga revision changed")
        record = self._record(updated)
        self._insert_history(connection, record)
        return record

    def transition_saga(
        self,
        handle: LeaseHandle,
        *,
        expected_revision: int,
        new_state: SagaState,
        new_stage: SagaStage,
        mapping_revision: Any = _UNSET,
        last_error_code: str | None,
        attempts: int,
        delay_seconds: float = 0.0,
    ) -> SagaRecord:
        try:
            with self.write_transaction(handle.tenant_id) as connection:
                return self._apply_transition(
                    connection,
                    handle,
                    expected_revision=expected_revision,
                    new_state=new_state,
                    new_stage=new_stage,
                    mapping_revision=mapping_revision,
                    last_error_code=last_error_code,
                    attempts=attempts,
                    delay_seconds=delay_seconds,
                )
        except SagaError:
            raise
        except psycopg.Error:
            raise SagaError("database_error", "client saga transition failed") from None

    def apply_guard_transition(
        self,
        connection: psycopg.Connection[Any],
        handle: LeaseHandle,
        *,
        expected_revision: int,
        new_state: SagaState,
        new_stage: SagaStage,
        mapping_revision: Any = _UNSET,
        last_error_code: str | None,
        attempts: int,
    ) -> SagaRecord:
        return self._apply_transition(
            connection,
            handle,
            expected_revision=expected_revision,
            new_state=new_state,
            new_stage=new_stage,
            mapping_revision=mapping_revision,
            last_error_code=last_error_code,
            attempts=attempts,
            delay_seconds=0.0,
        )

    def get_mapping_by_mapping_id(self, tenant_id: str, mapping_id: str) -> dict[str, Any] | None:
        with self.read_snapshot(tenant_id) as connection:
            return self._one(
                connection,
                "SELECT * FROM foundation_identity.client_mappings WHERE tenant_id = %s AND mapping_id = %s",
                (tenant_id, mapping_id),
            )

    def get_mapping_by_client_id(self, tenant_id: str, client_id: str) -> dict[str, Any] | None:
        with self.read_snapshot(tenant_id) as connection:
            return self._one(
                connection,
                "SELECT * FROM foundation_identity.client_mappings WHERE tenant_id = %s AND client_id = %s",
                (tenant_id, client_id),
            )

    def reconciliation_snapshot(self, tenant_id: str) -> ReconciliationSnapshot:
        with self.read_snapshot(tenant_id) as connection:
            mappings = self._all(
                connection,
                """
                SELECT mapping_id, client_id, caller_id, state, revision
                FROM foundation_identity.client_mappings
                WHERE tenant_id = %s
                ORDER BY mapping_id
                """,
                (tenant_id,),
            )
            # revision is a per-saga counter: successful CREATE and ROTATE both end at
            # revision 4, so it cannot order sagas for one mapping. A mapping admits at
            # most one active saga, so the latest completed config is the one whose
            # terminal transition (updated_at on an immutable terminal row) is latest.
            latest_rows = self._all(
                connection,
                """
                SELECT DISTINCT ON (mapping_id) mapping_id, desired_config_digest
                FROM foundation_identity.client_sagas
                WHERE tenant_id = %s
                  AND state = 'COMPLETED'
                  AND saga_kind IN ('CREATE', 'ROTATE')
                  AND mapping_id IS NOT NULL
                ORDER BY mapping_id, updated_at DESC, created_at DESC, saga_id DESC
                """,
                (tenant_id,),
            )
            active_rows = self._all(
                connection,
                """
                SELECT saga_id, mapping_id, client_id, state, stage
                FROM foundation_identity.client_sagas
                WHERE tenant_id = %s AND state IN ('PENDING', 'RUNNING', 'COMPENSATING')
                ORDER BY saga_id
                """,
                (tenant_id,),
            )
        latest = {str(row["mapping_id"]): str(row["desired_config_digest"]) for row in latest_rows}
        active_mappings = frozenset(
            str(row["mapping_id"]) for row in active_rows if row["mapping_id"] is not None
        )
        active_clients = frozenset(str(row["client_id"]) for row in active_rows)
        return ReconciliationSnapshot(
            mappings=tuple(mappings),
            latest_configs=latest,
            active_mappings=active_mappings,
            active_clients=active_clients,
            active_sagas=tuple(active_rows),
        )

    def acquire_reconciliation_lease(
        self,
        tenant_id: str,
        *,
        scope_key: str,
        owner: str,
        lease_ttl_seconds: int,
    ) -> LeaseHandle | None:
        if not isinstance(owner, str) or WORKER_ID.fullmatch(owner) is None:
            raise SagaError("validation_error", "worker identifier is invalid")
        try:
            with self.write_transaction(tenant_id) as connection:
                row = self._one(
                    connection,
                    """
                    INSERT INTO foundation_identity.work_leases
                      (tenant_id, work_kind, work_id, owner, fencing, expires_at, updated_at)
                    VALUES (%s, 'RECONCILIATION', %s, %s, 1,
                            clock_timestamp() + (%s * interval '1 second'), clock_timestamp())
                    ON CONFLICT (tenant_id, work_kind, work_id) DO UPDATE
                      SET owner = EXCLUDED.owner,
                          fencing = foundation_identity.work_leases.fencing + 1,
                          expires_at = EXCLUDED.expires_at,
                          updated_at = clock_timestamp()
                      WHERE foundation_identity.work_leases.expires_at <= clock_timestamp()
                    RETURNING fencing
                    """,
                    (tenant_id, scope_key, owner, float(lease_ttl_seconds)),
                )
                if row is None:
                    return None
                return LeaseHandle(
                    tenant_id=tenant_id,
                    work_kind="RECONCILIATION",
                    work_id=scope_key,
                    owner=owner,
                    fencing=int(row["fencing"]),
                )
        except psycopg.Error as error:
            raise SagaError("database_error", "reconciliation lease claim failed") from error

    def commit_reconciliation_failure(
        self,
        handle: LeaseHandle,
        *,
        issuer: str,
        realm: str,
        started_at: datetime,
        scanned_mappings: int,
        scanned_clients: int,
        skipped_unmanaged: int,
        last_error_code: str,
    ) -> str:
        if ERROR_CODE.fullmatch(last_error_code) is None:
            raise SagaError("integrity_error", "error code is not a stable internal code")
        started = _utc_ms(started_at)
        try:
            with self.write_transaction(handle.tenant_id) as connection:
                self._lock_lease_row(connection, handle)
                finished = max(_utc_ms(_now(connection)), started)
                run_id = "run_" + secrets.token_hex(16)
                canonical = canonicalize(
                    {
                        "schema": "foundation-core.reconciliation-run.v1",
                        "tenant_id": handle.tenant_id,
                        "run_id": run_id,
                        "issuer": issuer,
                        "realm": realm,
                        "state": "FAILED",
                        "scanned_mappings": scanned_mappings,
                        "scanned_clients": scanned_clients,
                        "skipped_unmanaged": skipped_unmanaged,
                        "finding_count": 0,
                        "new_finding_count": 0,
                        "last_error_code": last_error_code,
                        "started_at": canonical_time(started),
                        "finished_at": canonical_time(finished),
                    }
                )
                connection.execute(
                    """
                    INSERT INTO foundation_identity.reconciliation_runs
                      (tenant_id, run_id, issuer, realm, state, scanned_mappings,
                       scanned_clients, skipped_unmanaged, finding_count, new_finding_count,
                       last_error_code, started_at, finished_at, canonical_bytes)
                    VALUES (%s, %s, %s, %s, 'FAILED', %s, %s, %s, 0, 0, %s, %s, %s, %s)
                    """,
                    (
                        handle.tenant_id,
                        run_id,
                        issuer,
                        realm,
                        scanned_mappings,
                        scanned_clients,
                        skipped_unmanaged,
                        last_error_code,
                        started,
                        finished,
                        canonical,
                    ),
                )
                return run_id
        except SagaError:
            raise
        except psycopg.Error as error:
            raise SagaError("database_error", "reconciliation failure record was rejected") from error

    def commit_reconciliation(
        self,
        handle: LeaseHandle,
        *,
        issuer: str,
        realm: str,
        started_at: datetime,
        scanned_mappings: int,
        scanned_clients: int,
        skipped_unmanaged: int,
        findings: Sequence[FindingFact],
        deadline_seconds: int,
    ) -> ReconciliationCommit:
        started = _utc_ms(started_at)
        try:
            with self.write_transaction(handle.tenant_id) as connection:
                self._lock_lease_row(connection, handle)
                finished = max(_utc_ms(_now(connection)), started)
                run_id = "run_" + secrets.token_hex(16)
                finding_ids = [finding.finding_id() for finding in findings]
                existing_ids: set[str] = set()
                if finding_ids:
                    rows = self._all(
                        connection,
                        "SELECT finding_id FROM foundation_identity.reconciliation_findings "
                        "WHERE tenant_id = %s AND finding_id = ANY(%s::text[])",
                        (handle.tenant_id, finding_ids),
                    )
                    existing_ids = {str(row["finding_id"]) for row in rows}
                new_finding_count = sum(1 for finding_id in finding_ids if finding_id not in existing_ids)
                canonical = canonicalize(
                    {
                        "schema": "foundation-core.reconciliation-run.v1",
                        "tenant_id": handle.tenant_id,
                        "run_id": run_id,
                        "issuer": issuer,
                        "realm": realm,
                        "state": "COMPLETED",
                        "scanned_mappings": scanned_mappings,
                        "scanned_clients": scanned_clients,
                        "skipped_unmanaged": skipped_unmanaged,
                        "finding_count": len(findings),
                        "new_finding_count": new_finding_count,
                        "last_error_code": None,
                        "started_at": canonical_time(started),
                        "finished_at": canonical_time(finished),
                    }
                )
                connection.execute(
                    """
                    INSERT INTO foundation_identity.reconciliation_runs
                      (tenant_id, run_id, issuer, realm, state, scanned_mappings,
                       scanned_clients, skipped_unmanaged, finding_count, new_finding_count,
                       last_error_code, started_at, finished_at, canonical_bytes)
                    VALUES (%s, %s, %s, %s, 'COMPLETED', %s, %s, %s, %s, %s, NULL, %s, %s, %s)
                    """,
                    (
                        handle.tenant_id,
                        run_id,
                        issuer,
                        realm,
                        scanned_mappings,
                        scanned_clients,
                        skipped_unmanaged,
                        len(findings),
                        new_finding_count,
                        started,
                        finished,
                        canonical,
                    ),
                )
                remediation_ids: list[str] = []
                for finding in findings:
                    finding_id = finding.finding_id()
                    finding_canonical = canonicalize(finding.fact())
                    connection.execute(
                        """
                        INSERT INTO foundation_identity.reconciliation_findings
                          (tenant_id, finding_id, run_id, kind, client_id, mapping_id,
                           mapping_revision, observed_config_digest, observed_enabled,
                           canonical_bytes)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (tenant_id, finding_id) DO NOTHING
                        """,
                        (
                            handle.tenant_id,
                            finding_id,
                            run_id,
                            finding.kind,
                            finding.client_id,
                            finding.mapping_id,
                            finding.mapping_revision,
                            finding.observed_config_digest,
                            finding.observed_enabled,
                            finding_canonical,
                        ),
                    )
                    active = self._one(
                        connection,
                        """
                        SELECT saga_id FROM foundation_identity.client_sagas
                        WHERE tenant_id = %s
                          AND state IN ('PENDING', 'RUNNING', 'COMPENSATING')
                          AND (client_id = %s OR (%s::text IS NOT NULL AND mapping_id = %s))
                        LIMIT 1
                        """,
                        (handle.tenant_id, finding.client_id, finding.mapping_id, finding.mapping_id),
                    )
                    if active is not None:
                        continue
                    prefix = f"reconcile:{finding_id}:"
                    count_row = connection.execute(
                        """
                        SELECT count(*) FROM foundation_identity.client_sagas
                        WHERE tenant_id = %s AND saga_kind = 'DISABLE'
                          AND left(idempotency_key, %s) = %s
                        """,
                        (handle.tenant_id, len(prefix), prefix),
                    ).fetchone()
                    generation = int(count_row[0]) + 1
                    idempotency_key = f"{prefix}{generation}"
                    saga_id = derive_saga_id(handle.tenant_id, SagaKind.DISABLE, idempotency_key)
                    desired_bytes, desired_digest = disable_config(issuer, realm, finding.client_id)
                    inserted = self._one(
                        connection,
                        """
                        INSERT INTO foundation_identity.client_sagas
                          (tenant_id, saga_id, saga_kind, idempotency_key, request_digest,
                           mapping_id, client_id, caller_id, issuer, realm,
                           desired_config_bytes, desired_config_digest,
                           not_before, valid_until, secret_output_path,
                           state, stage, mapping_revision, attempts, deadline_at,
                           last_error_code, lease_fencing, revision)
                        VALUES (%s, %s, 'DISABLE', %s, %s, %s, %s, NULL, %s, %s, %s, %s,
                                NULL, NULL, NULL, 'PENDING', 'REQUESTED', NULL, 0,
                                clock_timestamp() + (%s * interval '1 second'), NULL, NULL, 1)
                        ON CONFLICT (tenant_id, saga_id) DO NOTHING
                        RETURNING *
                        """,
                        (
                            handle.tenant_id,
                            saga_id,
                            idempotency_key,
                            finding.remediation_request_digest(),
                            finding.mapping_id,
                            finding.client_id,
                            issuer,
                            realm,
                            desired_bytes,
                            desired_digest,
                            float(deadline_seconds),
                        ),
                    )
                    if inserted is None:
                        continue
                    record = self._record(inserted)
                    self._insert_history(connection, record)
                    remediation_ids.append(saga_id)
                return ReconciliationCommit(
                    run_id=run_id,
                    finding_count=len(findings),
                    new_finding_count=new_finding_count,
                    remediation_saga_ids=tuple(remediation_ids),
                    started_at=started,
                    finished_at=finished,
                )
        except SagaError:
            raise
        except psycopg.Error as error:
            raise SagaError("database_error", "reconciliation commit failed") from error


def _now(connection: psycopg.Connection[Any]) -> datetime:
    row = connection.execute("SELECT clock_timestamp()").fetchone()
    if row is None:
        raise SagaError("database_error", "database clock is unavailable")
    return row[0].astimezone(timezone.utc)
