from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Sequence

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import parse_json

from foundation_core.identity.models import (
    ClientVerificationEvidence,
    CommandContext,
    IdentityError,
)
from foundation_core.identity.service import IdentityService
from foundation_core.identity_saga.config import SagaConfig, TenantScopeConfig
from foundation_core.identity_saga.guard import GuardedSagaTransition, SagaCommitGuard
from foundation_core.identity_saga.keycloak_admin import KeycloakAdminClient
from foundation_core.identity_saga.models import (
    ENTITY_ID,
    SAGA_ID,
    STABLE_ERROR_CODES,
    TENANT_ID,
    TERMINAL_STATES,
    WORKER_ID,
    FindingFact,
    KeycloakClientConfig,
    LeaseHandle,
    Readback,
    ReconciliationReport,
    RunReport,
    SagaError,
    SagaKind,
    SagaOutcome,
    SagaRecord,
    SagaRequest,
    SagaStage,
    SagaState,
    disable_config,
    is_retryable,
)
from foundation_core.identity_saga.repository import (
    ReconciliationSnapshot,
    SagaRepository,
)
from foundation_core.identity_saga.secret_sink import ClientSecretSink, ProtectedFileSecretSink


_IDENTITY_CODE_MAP = {
    "mapping_not_found": "mapping_state_mismatch",
    "mapping_exists": "state_conflict",
    "caller_not_found": "caller_inactive",
    "tenant_not_found": "state_conflict",
    "tenant_inactive": "state_conflict",
    "revoked_terminal": "state_conflict",
    "verification_not_configured": "state_conflict",
    "observer_allowlist_not_configured": "state_conflict",
    "receipt_corrupt": "integrity_error",
    "unique_conflict": "state_conflict",
    "expected_revision_required": "state_conflict",
    "invalid_request": "validation_error",
    "invalid_window": "validation_error",
    "invalid_evidence": "evidence_mismatch",
    "invalid_configuration": "configuration_error",
    "invalid_revision": "validation_error",
    "storage_constraint": "state_conflict",
    "storage_failure": "database_error",
}
_NO_COMPENSATE_CODES = frozenset(
    {
        "client_state_mismatch",
        "keycloak_auth_failed",
        "keycloak_protocol_error",
        "integrity_error",
        "validation_error",
        "configuration_error",
    }
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _now(clock: Callable[[], datetime]) -> datetime:
    value = clock()
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise SagaError("configuration_error", "saga clock must return a timezone-aware datetime")
    utc = value.astimezone(timezone.utc)
    return utc.replace(microsecond=(utc.microsecond // 1000) * 1000)


class _LeaseLost(Exception):
    pass


@dataclass(frozen=True)
class SagaHooks:
    """Test-only checkpoints for failure injection; never used by the CLI."""

    checkpoint: Callable[[str, str, int], None] | None = None
    reconcile_checkpoint: Callable[[str, str, str], None] | None = None


@dataclass
class _AttemptState:
    client_written: bool = False
    adopted_client: bool = False


def _identity_saga_error(error: IdentityError) -> SagaError:
    code = getattr(error, "code", None)
    if isinstance(code, str) and code in STABLE_ERROR_CODES:
        return SagaError(code, "identity command failed")
    if isinstance(code, str) and code in _IDENTITY_CODE_MAP:
        return SagaError(_IDENTITY_CODE_MAP[code], "identity command failed")
    return SagaError("identity_error", "identity command failed")


class ClientMappingSagaService:
    """Recoverable Keycloak client create/rotate/disable sagas and drift reconciliation."""

    def __init__(
        self,
        config: SagaConfig,
        *,
        admin: KeycloakAdminClient | None = None,
        clock: Callable[[], datetime] | None = None,
        hooks: SagaHooks | None = None,
        secret_sink_factory: Callable[[str], ClientSecretSink] | None = None,
    ) -> None:
        if not isinstance(config, SagaConfig):
            raise SagaError("configuration_error", "saga configuration is required")
        self._config = config
        self._repository = SagaRepository(config.db)
        self._admin: Any = admin if admin is not None else KeycloakAdminClient()
        self._clock = clock or _utc_now
        self._hooks = hooks or SagaHooks()
        self._secret_sink_factory = secret_sink_factory
        self._scopes = tuple(config.scopes)

    def _scope_for_tenant(self, tenant_id: str) -> TenantScopeConfig:
        if not isinstance(tenant_id, str) or TENANT_ID.fullmatch(tenant_id) is None:
            raise SagaError("validation_error", "tenant_id is invalid")
        for scope in self._scopes:
            if scope.tenant_id == tenant_id:
                return scope
        raise SagaError("not_found", "tenant scope is not configured")

    def _fire(self, name: str, saga: SagaRecord, fencing: int) -> None:
        hook = self._hooks.checkpoint
        if hook is not None:
            hook(name, saga.saga_id, fencing)

    def _fire_reconcile(self, name: str, scope: TenantScopeConfig) -> None:
        hook = self._hooks.reconcile_checkpoint
        if hook is not None:
            hook(name, scope.tenant_id, scope.scope_key)

    def _sink_for(self, path: str) -> ClientSecretSink:
        if self._secret_sink_factory is not None:
            return self._secret_sink_factory(path)
        return ProtectedFileSecretSink(path)

    def _require_row(self, scope: TenantScopeConfig, saga: SagaRecord) -> dict[str, Any]:
        row = self._repository.get_saga_row(scope.tenant_id, saga.saga_id)
        if row is None:
            raise SagaError("state_conflict", "client saga disappeared")
        return row

    def _client_config_from_row(
        self,
        scope: TenantScopeConfig,
        saga: SagaRecord,
        row: Mapping[str, Any],
    ) -> KeycloakClientConfig:
        raw = row.get("desired_config_bytes")
        if not isinstance(raw, (bytes, bytearray)):
            raise SagaError("integrity_error", "stored client configuration is invalid")
        try:
            descriptor = parse_json(bytes(raw))
        except ContractError:
            raise SagaError("integrity_error", "stored client configuration is invalid") from None
        if (
            not isinstance(descriptor, dict)
            or descriptor.get("schema") != "foundation-core.keycloak-client-config.v1"
            or saga.mapping_id is None
        ):
            raise SagaError("integrity_error", "stored client configuration is invalid")
        audience = descriptor.get("audience")
        if not isinstance(audience, str):
            raise SagaError("integrity_error", "stored client configuration is invalid")
        try:
            config = KeycloakClientConfig(
                issuer=scope.issuer,
                realm=scope.realm,
                client_id=saga.client_id,
                audience=audience,
                tenant_id=scope.tenant_id,
                mapping_id=saga.mapping_id,
            )
            digest = config.digest()
        except SagaError:
            raise SagaError("integrity_error", "stored client configuration is invalid") from None
        if digest != saga.config_digest:
            raise SagaError("integrity_error", "stored client configuration digest differs")
        return config

    def submit(self, request: SagaRequest) -> SagaRecord:
        if not isinstance(request, SagaRequest):
            raise SagaError("validation_error", "saga request is required")
        scope = self._scope_for_tenant(request.tenant_id)
        kind = request.normalized_kind
        if kind in {SagaKind.CREATE, SagaKind.ROTATE}:
            if request.caller_id != scope.operator_caller_id:
                raise SagaError("validation_error", "caller_id must equal the scope operator caller")
            config = KeycloakClientConfig(
                issuer=scope.issuer,
                realm=scope.realm,
                client_id=request.client_id,
                audience=request.audience,
                tenant_id=scope.tenant_id,
                mapping_id=request.mapping_id,
            )
            desired_bytes = config.canonical_bytes()
            desired_digest = config.digest()
        else:
            desired_bytes, desired_digest = disable_config(scope.issuer, scope.realm, request.client_id)
        return self._repository.submit_saga(
            request,
            issuer=scope.issuer,
            realm=scope.realm,
            desired_config_bytes=desired_bytes,
            desired_config_digest=desired_digest,
            deadline_seconds=scope.deadline_seconds,
        )

    def show(self, *, tenant_id: str, saga_id: str) -> SagaRecord | None:
        if not isinstance(tenant_id, str) or TENANT_ID.fullmatch(tenant_id) is None:
            raise SagaError("validation_error", "tenant_id is invalid")
        if not isinstance(saga_id, str) or SAGA_ID.fullmatch(saga_id) is None:
            raise SagaError("validation_error", "saga_id is invalid")
        return self._repository.get_saga(tenant_id, saga_id)

    def run_once(self, *, worker_id: str, max_sagas: int = 100) -> RunReport:
        if not isinstance(worker_id, str) or WORKER_ID.fullmatch(worker_id) is None:
            raise SagaError("validation_error", "worker_id is invalid")
        if isinstance(max_sagas, bool) or not isinstance(max_sagas, int) or not 0 <= max_sagas <= 10_000:
            raise SagaError("validation_error", "max_sagas must be between 0 and 10000")
        outcomes: list[SagaOutcome] = []
        for scope in self._scopes:
            excluded: list[str] = []
            while len(outcomes) < max_sagas:
                claimed = self._repository.claim_saga(
                    scope.tenant_id,
                    owner=worker_id,
                    lease_ttl_seconds=scope.lease_ttl_seconds,
                    excluded=excluded,
                )
                if claimed is None:
                    break
                saga, handle = claimed
                excluded.append(saga.saga_id)
                outcomes.append(self._execute_claimed(scope, saga, handle))
        completed = sum(1 for item in outcomes if item.state is SagaState.COMPLETED)
        aborted = sum(1 for item in outcomes if item.state is SagaState.ABORTED)
        failed = sum(1 for item in outcomes if item.state is SagaState.FAILED)
        lease_lost = sum(1 for item in outcomes if item.outcome == "lease_lost")
        retried = sum(1 for item in outcomes if item.outcome == "retried")
        return RunReport(
            worker_id=worker_id,
            claimed=len(outcomes),
            completed=completed,
            aborted=aborted,
            failed=failed,
            retried=retried,
            lease_lost=lease_lost,
            outcomes=tuple(outcomes),
        )

    def _execute_claimed(
        self,
        scope: TenantScopeConfig,
        saga: SagaRecord,
        handle: LeaseHandle,
    ) -> SagaOutcome:
        self._fire("after_claim", saga, handle.fencing)
        current = saga
        try:
            while True:
                if current.state in {
                    SagaState.COMPLETED,
                    SagaState.ABORTED,
                    SagaState.FAILED,
                }:
                    return self._outcome(current, handle, current.state.value.lower())
                attempt = _AttemptState()
                try:
                    if current.state is SagaState.COMPENSATING:
                        current = self._compensate_step(scope, current, handle)
                        continue
                    if current.kind is SagaKind.CREATE:
                        if current.stage is SagaStage.REQUESTED:
                            current = self._create_client_step(scope, current, handle, attempt)
                        elif current.stage is SagaStage.CLIENT_APPLIED:
                            current = self._prepare_step(scope, current, handle)
                        elif current.stage is SagaStage.MAPPING_PREPARED:
                            current = self._activate_step(scope, current, handle)
                        else:
                            raise SagaError("state_conflict", "unsupported CREATE saga stage")
                    elif current.kind is SagaKind.ROTATE:
                        if current.stage is SagaStage.REQUESTED:
                            current = self._rotate_disable_step(scope, current, handle)
                        elif current.stage is SagaStage.MAPPING_DISABLED:
                            current = self._rotate_client_step(scope, current, handle, attempt)
                        elif current.stage is SagaStage.CLIENT_APPLIED:
                            current = self._activate_step(scope, current, handle)
                        else:
                            raise SagaError("state_conflict", "unsupported ROTATE saga stage")
                    else:
                        if current.stage is SagaStage.REQUESTED:
                            current = self._disable_mapping_step(scope, current, handle)
                        elif current.stage is SagaStage.MAPPING_DISABLED:
                            current = self._disable_client_step(scope, current, handle)
                        else:
                            raise SagaError("state_conflict", "unsupported DISABLE saga stage")
                except _LeaseLost:
                    return self._outcome(current, handle, "lease_lost")
                except SagaError as error:
                    if error.code == "lease_lost":
                        return self._outcome(current, handle, "lease_lost")
                    refreshed = self._repository.get_saga(scope.tenant_id, current.saga_id)
                    if refreshed is not None:
                        current = refreshed
                        if current.state in {
                            SagaState.COMPLETED,
                            SagaState.ABORTED,
                            SagaState.FAILED,
                        }:
                            return self._outcome(current, handle, current.state.value.lower())
                    current, outcome = self._handle_saga_error(scope, current, handle, error, attempt)
                    if outcome is not None:
                        return outcome
        finally:
            try:
                self._repository.expire_lease(handle)
            except SagaError:
                pass

    def _outcome(self, saga: SagaRecord, handle: LeaseHandle, label: str) -> SagaOutcome:
        return SagaOutcome(
            tenant_id=saga.tenant_id,
            saga_id=saga.saga_id,
            outcome=label,
            state=saga.state,
            stage=saga.stage,
            revision=saga.revision,
            lease_fencing=handle.fencing,
            last_error_code=saga.last_error_code,
        )

    def _submit_transition(
        self,
        saga: SagaRecord,
        handle: LeaseHandle,
        *,
        new_state: SagaState,
        new_stage: SagaStage,
        last_error_code: str | None,
        attempts: int,
        delay_seconds: float = 0.0,
    ) -> SagaRecord:
        return self._repository.transition_saga(
            handle,
            expected_revision=saga.revision,
            new_state=new_state,
            new_stage=new_stage,
            last_error_code=last_error_code,
            attempts=attempts,
            delay_seconds=delay_seconds,
        )

    def _retry_delay(self, scope: TenantScopeConfig, attempts: int) -> float:
        if scope.retry_base_seconds == 0:
            return 0.0
        delay = scope.retry_base_seconds * (2 ** max(0, attempts - 1))
        return float(min(scope.retry_max_seconds, delay))

    def _exhaustion_code(
        self,
        scope: TenantScopeConfig,
        saga: SagaRecord,
        next_attempts: int,
    ) -> str | None:
        deadline = self._repository.get_saga_deadline(scope.tenant_id, saga.saga_id)
        now = self._repository.database_now(scope.tenant_id)
        if deadline is not None and now >= deadline:
            return "saga_deadline_exceeded"
        if next_attempts >= scope.max_attempts:
            return "retry_limit_exceeded"
        return None

    def _should_compensate(self, saga: SagaRecord, code: str, attempt: _AttemptState) -> bool:
        if saga.kind not in {SagaKind.CREATE, SagaKind.ROTATE}:
            return False
        if saga.stage is not SagaStage.REQUESTED:
            return True
        if saga.kind is SagaKind.CREATE:
            if code in _NO_COMPENSATE_CODES:
                return False
            return code == "secret_delivery_conflict" or attempt.client_written
        return False

    def _handle_saga_error(
        self,
        scope: TenantScopeConfig,
        saga: SagaRecord,
        handle: LeaseHandle,
        error: SagaError,
        attempt: _AttemptState,
    ) -> tuple[SagaRecord, SagaOutcome | None]:
        code = error.code
        if code == "lease_lost":
            raise _LeaseLost()
        if saga.state is SagaState.COMPENSATING:
            return self._handle_compensation_error(scope, saga, handle, code)
        if is_retryable(code):
            attempts = saga.attempts + 1
            exhausted = self._exhaustion_code(scope, saga, attempts)
            if exhausted is not None:
                if saga.kind in {SagaKind.CREATE, SagaKind.ROTATE}:
                    record = self._submit_transition(
                        saga,
                        handle,
                        new_state=SagaState.COMPENSATING,
                        new_stage=saga.stage,
                        last_error_code=exhausted,
                        attempts=0,
                    )
                    return record, None
                record = self._submit_transition(
                    saga,
                    handle,
                    new_state=SagaState.FAILED,
                    new_stage=saga.stage,
                    last_error_code=exhausted,
                    attempts=attempts,
                )
                return record, self._outcome(record, handle, "failed")
            new_state = SagaState.RUNNING if saga.state is SagaState.PENDING else saga.state
            record = self._submit_transition(
                saga,
                handle,
                new_state=new_state,
                new_stage=saga.stage,
                last_error_code=code,
                attempts=attempts,
                delay_seconds=self._retry_delay(scope, attempts),
            )
            return record, self._outcome(record, handle, "retried")
        if self._should_compensate(saga, code, attempt):
            record = self._submit_transition(
                saga,
                handle,
                new_state=SagaState.COMPENSATING,
                new_stage=saga.stage,
                last_error_code=code,
                attempts=0,
            )
            return record, None
        record = self._submit_transition(
            saga,
            handle,
            new_state=SagaState.FAILED,
            new_stage=saga.stage,
            last_error_code=code,
            attempts=saga.attempts,
        )
        return record, self._outcome(record, handle, "failed")

    def _handle_compensation_error(
        self,
        scope: TenantScopeConfig,
        saga: SagaRecord,
        handle: LeaseHandle,
        code: str,
    ) -> tuple[SagaRecord, SagaOutcome | None]:
        if not is_retryable(code):
            record = self._submit_transition(
                saga,
                handle,
                new_state=SagaState.FAILED,
                new_stage=saga.stage,
                last_error_code=code,
                attempts=saga.attempts,
            )
            return record, self._outcome(record, handle, "failed")
        attempts = saga.attempts + 1
        exhausted = self._exhaustion_code(scope, saga, attempts)
        if exhausted is not None:
            record = self._submit_transition(
                saga,
                handle,
                new_state=SagaState.FAILED,
                new_stage=saga.stage,
                last_error_code=exhausted,
                attempts=attempts,
            )
            return record, self._outcome(record, handle, "failed")
        record = self._submit_transition(
            saga,
            handle,
            new_state=SagaState.COMPENSATING,
            new_stage=saga.stage,
            last_error_code=code,
            attempts=attempts,
            delay_seconds=self._retry_delay(scope, attempts),
        )
        return record, self._outcome(record, handle, "retried")

    def _create_client_step(
        self,
        scope: TenantScopeConfig,
        saga: SagaRecord,
        handle: LeaseHandle,
        attempt: _AttemptState,
    ) -> SagaRecord:
        row = self._require_row(scope, saga)
        config = self._client_config_from_row(scope, saga, row)
        path = row.get("secret_output_path")
        if not isinstance(path, str) or saga.mapping_id is None:
            raise SagaError("integrity_error", "client saga secret output path is invalid")
        self._fire("create_before_keycloak", saga, handle.fencing)
        existing = self._admin.lookup_client(scope, config.client_id)
        if existing is not None:
            if not existing.matches(config.digest()):
                raise SagaError(
                    "client_state_mismatch",
                    "existing Keycloak client does not match the desired configuration",
                )
            uuid = existing.client_uuid
            attempt.adopted_client = True
        else:
            attempt.client_written = True
            uuid = self._admin.create_client(scope, config)
        self._fire("create_after_client", saga, handle.fencing)
        self._fire("create_before_secret_delivery", saga, handle.fencing)
        secret = self._admin.get_client_secret(scope, uuid)
        sink = self._sink_for(path)
        sink.deliver(
            tenant_id=scope.tenant_id,
            mapping_id=saga.mapping_id,
            client_id=saga.client_id,
            secret=secret,
        )
        del secret
        self._fire("create_after_secret_delivery", saga, handle.fencing)
        readback = self._admin.readback_client(scope, config.client_id)
        if readback is None or not readback.matches(config.digest()):
            raise SagaError(
                "client_state_mismatch",
                "Keycloak client readback does not match the desired configuration",
            )
        self._fire("create_before_transition", saga, handle.fencing)
        return self._submit_transition(
            saga,
            handle,
            new_state=SagaState.RUNNING,
            new_stage=SagaStage.CLIENT_APPLIED,
            last_error_code=None,
            attempts=0,
        )

    def _prepare_step(
        self,
        scope: TenantScopeConfig,
        saga: SagaRecord,
        handle: LeaseHandle,
    ) -> SagaRecord:
        row = self._require_row(scope, saga)
        if saga.mapping_id is None or not isinstance(row.get("caller_id"), str):
            raise SagaError("integrity_error", "client saga mapping fields are invalid")
        not_before = row.get("not_before")
        valid_until = row.get("valid_until")
        if not isinstance(not_before, datetime) or not isinstance(valid_until, datetime):
            raise SagaError("integrity_error", "client saga window is invalid")
        now = _now(self._clock)
        context = CommandContext(
            tenant_id=scope.tenant_id,
            caller_id=scope.operator_caller_id,
            operation_id="CLIENT_MAPPING_PREPARE",
            idempotency_key=f"{saga.saga_id}:prepare",
            effective_now=now,
        )
        guard = SagaCommitGuard(
            self._repository,
            handle,
            GuardedSagaTransition(
                expected_revision=saga.revision,
                state=SagaState.RUNNING,
                stage=SagaStage.MAPPING_PREPARED,
            ),
        )
        identity = self._identity_service(scope, saga)
        self._fire("prepare_before_identity", saga, handle.fencing)
        try:
            identity.prepare_client_mapping(
                context,
                saga.mapping_id,
                client_id=saga.client_id,
                caller_id=str(row["caller_id"]),
                not_before=not_before,
                valid_until=valid_until,
                guard=guard,
            )
        except IdentityError as error:
            raise _identity_saga_error(error) from None
        self._fire("prepare_after_identity", saga, handle.fencing)
        return self._require_saga(scope, saga)

    def _activate_step(
        self,
        scope: TenantScopeConfig,
        saga: SagaRecord,
        handle: LeaseHandle,
    ) -> SagaRecord:
        row = self._require_row(scope, saga)
        config = self._client_config_from_row(scope, saga, row)
        if saga.mapping_id is None or saga.mapping_revision is None:
            raise SagaError("state_conflict", "client saga mapping revision is missing")
        if not isinstance(row.get("caller_id"), str):
            raise SagaError("integrity_error", "client saga caller is invalid")
        self._fire("activate_before_readback", saga, handle.fencing)
        readback = self._admin.readback_client(scope, config.client_id)
        if readback is None:
            raise SagaError("client_state_mismatch", "Keycloak client is missing before activation")
        if not readback.matches(config.digest()):
            raise SagaError("evidence_mismatch", "Keycloak readback does not match the desired configuration")
        self._fire("activate_after_readback", saga, handle.fencing)
        now = _now(self._clock)
        evidence = ClientVerificationEvidence(
            issuer=scope.issuer,
            client_id=saga.client_id,
            caller_id=str(row["caller_id"]),
            mapping_id=saga.mapping_id,
            config_digest=readback.config_digest or saga.config_digest,
            observed_at=now,
            observer=scope.evidence_observer,
        )
        context = CommandContext(
            tenant_id=scope.tenant_id,
            caller_id=scope.operator_caller_id,
            operation_id="CLIENT_MAPPING_ACTIVATE",
            idempotency_key=f"{saga.saga_id}:activate",
            effective_now=now,
        )
        guard = SagaCommitGuard(
            self._repository,
            handle,
            GuardedSagaTransition(
                expected_revision=saga.revision,
                state=SagaState.COMPLETED,
                stage=SagaStage.ACTIVATED,
            ),
        )
        identity = self._identity_service(scope, saga)
        self._fire("activate_before_identity", saga, handle.fencing)
        try:
            identity.activate_client_mapping(
                context,
                saga.mapping_id,
                evidence=evidence,
                expected_revision=saga.mapping_revision,
                guard=guard,
            )
        except IdentityError as error:
            raise _identity_saga_error(error) from None
        self._fire("activate_after_identity", saga, handle.fencing)
        return self._require_saga(scope, saga)

    def _rotate_disable_step(
        self,
        scope: TenantScopeConfig,
        saga: SagaRecord,
        handle: LeaseHandle,
    ) -> SagaRecord:
        row = self._require_row(scope, saga)
        if saga.mapping_id is None or not isinstance(row.get("caller_id"), str):
            raise SagaError("integrity_error", "ROTATE saga mapping fields are invalid")
        mapping = self._repository.get_mapping_by_mapping_id(scope.tenant_id, saga.mapping_id)
        if (
            mapping is None
            or str(mapping["client_id"]) != saga.client_id
            or str(mapping["caller_id"]) != str(row["caller_id"])
        ):
            raise SagaError("mapping_state_mismatch", "ROTATE requires a matching existing client mapping")
        state = str(mapping["state"])
        if state == "REVOKED":
            raise SagaError("mapping_state_mismatch", "REVOKED client mapping cannot be rotated")
        if state == "ACTIVE":
            now = _now(self._clock)
            context = CommandContext(
                tenant_id=scope.tenant_id,
                caller_id=scope.operator_caller_id,
                operation_id="CLIENT_MAPPING_DISABLE",
                idempotency_key=f"{saga.saga_id}:disable",
                effective_now=now,
            )
            guard = SagaCommitGuard(
                self._repository,
                handle,
                GuardedSagaTransition(
                    expected_revision=saga.revision,
                    state=SagaState.RUNNING,
                    stage=SagaStage.MAPPING_DISABLED,
                ),
            )
            identity = self._identity_service(scope, saga)
            self._fire("rotate_disable_before_identity", saga, handle.fencing)
            try:
                identity.disable_client_mapping(
                    context,
                    saga.mapping_id,
                    expected_revision=int(mapping["revision"]),
                    guard=guard,
                )
            except IdentityError as error:
                raise _identity_saga_error(error) from None
            self._fire("rotate_disable_after_identity", saga, handle.fencing)
            return self._require_saga(scope, saga)
        if state == "DISABLED":
            self._fire("rotate_disable_before_transition", saga, handle.fencing)
            return self._repository.transition_saga(
                handle,
                expected_revision=saga.revision,
                new_state=SagaState.RUNNING,
                new_stage=SagaStage.MAPPING_DISABLED,
                mapping_revision=int(mapping["revision"]),
                last_error_code=None,
                attempts=0,
            )
        raise SagaError("mapping_state_mismatch", "unsupported client mapping state for rotation")

    def _rotate_client_step(
        self,
        scope: TenantScopeConfig,
        saga: SagaRecord,
        handle: LeaseHandle,
        attempt: _AttemptState,
    ) -> SagaRecord:
        row = self._require_row(scope, saga)
        config = self._client_config_from_row(scope, saga, row)
        path = row.get("secret_output_path")
        if not isinstance(path, str) or saga.mapping_id is None:
            raise SagaError("integrity_error", "client saga secret output path is invalid")
        self._fire("rotate_before_keycloak", saga, handle.fencing)
        existing = self._admin.lookup_client(scope, config.client_id)
        if existing is None:
            raise SagaError("client_state_mismatch", "Keycloak client is missing for rotation")
        if not existing.managed:
            raise SagaError("client_state_mismatch", "Keycloak client is not managed by this tenant")
        attempt.client_written = True
        uuid = existing.client_uuid
        sink = self._sink_for(path)
        if existing.matches(config.digest()):
            if os.path.lexists(path):
                secret = self._admin.get_client_secret(scope, uuid)
                sink.deliver(
                    tenant_id=scope.tenant_id,
                    mapping_id=saga.mapping_id,
                    client_id=saga.client_id,
                    secret=secret,
                )
                del secret
            else:
                new_secret = self._admin.regenerate_client_secret(scope, uuid)
                self._fire("rotate_after_regenerate", saga, handle.fencing)
                sink.deliver(
                    tenant_id=scope.tenant_id,
                    mapping_id=saga.mapping_id,
                    client_id=saga.client_id,
                    secret=new_secret,
                )
                del new_secret
        else:
            self._admin.update_client(scope, uuid, config)
            self._fire("rotate_after_update", saga, handle.fencing)
            new_secret = self._admin.regenerate_client_secret(scope, uuid)
            self._fire("rotate_after_regenerate", saga, handle.fencing)
            sink.deliver(
                tenant_id=scope.tenant_id,
                mapping_id=saga.mapping_id,
                client_id=saga.client_id,
                secret=new_secret,
            )
            del new_secret
        self._fire("rotate_after_secret_delivery", saga, handle.fencing)
        readback = self._admin.readback_client(scope, config.client_id)
        if readback is None or not readback.matches(config.digest()):
            raise SagaError(
                "client_state_mismatch",
                "Keycloak client readback does not match the desired configuration",
            )
        self._fire("rotate_before_transition", saga, handle.fencing)
        return self._submit_transition(
            saga,
            handle,
            new_state=SagaState.RUNNING,
            new_stage=SagaStage.CLIENT_APPLIED,
            last_error_code=None,
            attempts=0,
        )

    def _disable_mapping_step(
        self,
        scope: TenantScopeConfig,
        saga: SagaRecord,
        handle: LeaseHandle,
    ) -> SagaRecord:
        mapping = self._repository.get_mapping_by_client_id(scope.tenant_id, saga.client_id)
        if mapping is not None and saga.mapping_id is not None:
            if str(mapping["mapping_id"]) != saga.mapping_id:
                raise SagaError("mapping_state_mismatch", "mapping_id does not match the client mapping")
        if mapping is not None and str(mapping["state"]) == "ACTIVE":
            now = _now(self._clock)
            context = CommandContext(
                tenant_id=scope.tenant_id,
                caller_id=scope.operator_caller_id,
                operation_id="CLIENT_MAPPING_DISABLE",
                idempotency_key=f"{saga.saga_id}:disable",
                effective_now=now,
            )
            guard = SagaCommitGuard(
                self._repository,
                handle,
                GuardedSagaTransition(
                    expected_revision=saga.revision,
                    state=SagaState.RUNNING,
                    stage=SagaStage.MAPPING_DISABLED,
                ),
            )
            identity = self._identity_service(scope, saga)
            self._fire("disable_before_identity", saga, handle.fencing)
            try:
                identity.disable_client_mapping(
                    context,
                    str(mapping["mapping_id"]),
                    expected_revision=int(mapping["revision"]),
                    guard=guard,
                )
            except IdentityError as error:
                mapped = _identity_saga_error(error)
                if mapped.code in {"invalid_transition", "revision_conflict"}:
                    refreshed = self._repository.get_mapping_by_client_id(scope.tenant_id, saga.client_id)
                    if refreshed is not None and str(refreshed["state"]) in {"DISABLED", "REVOKED"}:
                        return self._repository.transition_saga(
                            handle,
                            expected_revision=saga.revision,
                            new_state=SagaState.RUNNING,
                            new_stage=SagaStage.MAPPING_DISABLED,
                            mapping_revision=int(refreshed["revision"]),
                            last_error_code=None,
                            attempts=0,
                        )
                raise mapped from None
            self._fire("disable_after_identity", saga, handle.fencing)
            return self._require_saga(scope, saga)
        mapping_revision = None if mapping is None else int(mapping["revision"])
        self._fire("disable_before_transition", saga, handle.fencing)
        return self._repository.transition_saga(
            handle,
            expected_revision=saga.revision,
            new_state=SagaState.RUNNING,
            new_stage=SagaStage.MAPPING_DISABLED,
            mapping_revision=mapping_revision,
            last_error_code=None,
            attempts=0,
        )

    def _disable_client_step(
        self,
        scope: TenantScopeConfig,
        saga: SagaRecord,
        handle: LeaseHandle,
    ) -> SagaRecord:
        self._fire("disable_before_keycloak", saga, handle.fencing)
        readback = self._admin.lookup_client(scope, saga.client_id)
        if readback is None:
            self._fire("disable_after_keycloak", saga, handle.fencing)
            return self._submit_transition(
                saga,
                handle,
                new_state=SagaState.COMPLETED,
                new_stage=SagaStage.CLIENT_DISABLED,
                last_error_code=None,
                attempts=0,
            )
        mapping = self._repository.get_mapping_by_client_id(scope.tenant_id, saga.client_id)
        if not readback.managed and mapping is None:
            raise SagaError("client_state_mismatch", "refusing to disable an unmanaged Keycloak client")
        self._admin.disable_client(scope, readback.client_uuid)
        verified = self._admin.readback_client(scope, saga.client_id)
        if verified is not None and verified.enabled:
            raise SagaError("client_state_mismatch", "Keycloak client remained enabled after disable")
        self._fire("disable_after_keycloak", saga, handle.fencing)
        return self._submit_transition(
            saga,
            handle,
            new_state=SagaState.COMPLETED,
            new_stage=SagaStage.CLIENT_DISABLED,
            last_error_code=None,
            attempts=0,
        )

    def _compensate_step(
        self,
        scope: TenantScopeConfig,
        saga: SagaRecord,
        handle: LeaseHandle,
    ) -> SagaRecord:
        if saga.kind not in {SagaKind.CREATE, SagaKind.ROTATE}:
            raise SagaError("state_conflict", "only CREATE and ROTATE sagas compensate")
        self._fire("before_compensate", saga, handle.fencing)
        mapping = self._repository.get_mapping_by_client_id(scope.tenant_id, saga.client_id)
        if mapping is not None and str(mapping["state"]) == "ACTIVE":
            raise SagaError("state_conflict", "client mapping is active during compensation")
        readback = self._admin.lookup_client(scope, saga.client_id)
        if readback is not None and not readback.managed and mapping is None:
            raise SagaError("client_state_mismatch", "refusing to disable an unmanaged Keycloak client")
        if readback is not None:
            self._admin.disable_client(scope, readback.client_uuid)
            verified = self._admin.readback_client(scope, saga.client_id)
            if verified is not None and verified.enabled:
                raise SagaError("client_state_mismatch", "Keycloak client remained enabled after compensation")
        self._fire("after_compensate", saga, handle.fencing)
        return self._submit_transition(
            saga,
            handle,
            new_state=SagaState.ABORTED,
            new_stage=SagaStage.CLIENT_DISABLED,
            last_error_code=saga.last_error_code,
            attempts=0,
        )

    def _identity_service(self, scope: TenantScopeConfig, saga: SagaRecord) -> IdentityService:
        return IdentityService(
            self._config.db,
            expected_issuer=scope.issuer,
            expected_config_digest=saga.config_digest,
            trusted_evidence_observers=(scope.evidence_observer,),
            clock=self._clock,
        )

    def _require_saga(self, scope: TenantScopeConfig, saga: SagaRecord) -> SagaRecord:
        record = self._repository.get_saga(scope.tenant_id, saga.saga_id)
        if record is None:
            raise SagaError("state_conflict", "client saga disappeared")
        return record

    def reconcile_once(
        self,
        *,
        worker_id: str,
        tenant_id: str | None = None,
    ) -> ReconciliationReport:
        if not isinstance(worker_id, str) or WORKER_ID.fullmatch(worker_id) is None:
            raise SagaError("validation_error", "worker_id is invalid")
        if tenant_id is None:
            if len(self._scopes) != 1:
                raise SagaError(
                    "validation_error",
                    "tenant_id is required when multiple tenant scopes are configured",
                )
            scope = self._scopes[0]
        else:
            scope = self._scope_for_tenant(tenant_id)
        return self._reconcile_scope(scope, worker_id)

    def _reconcile_scope(self, scope: TenantScopeConfig, worker_id: str) -> ReconciliationReport:
        handle = self._repository.acquire_reconciliation_lease(
            scope.tenant_id,
            scope_key=scope.scope_key,
            owner=worker_id,
            lease_ttl_seconds=scope.lease_ttl_seconds,
        )
        if handle is None:
            return ReconciliationReport(
                worker_id=worker_id,
                tenant_id=scope.tenant_id,
                realm=scope.realm,
                skipped=True,
                run_id=None,
                state=None,
                scanned_mappings=0,
                scanned_clients=0,
                skipped_unmanaged=0,
                finding_count=0,
                new_finding_count=0,
                remediation_saga_ids=(),
                last_error_code=None,
            )
        started_at = self._repository.database_now(scope.tenant_id)
        scanned_mappings = 0
        scanned_clients = 0
        skipped = 0
        try:
            try:
                snapshot = self._repository.reconciliation_snapshot(scope.tenant_id)
                scanned_mappings = len(snapshot.mappings)
                scanned_clients, readbacks, pre_skipped = self._scan_keycloak_clients(scope)
                findings, skipped = self._build_findings(scope, snapshot, readbacks, pre_skipped)
                self._fire_reconcile("reconcile_after_scan", scope)
                self._fire_reconcile("reconcile_before_commit", scope)
                commit = self._repository.commit_reconciliation(
                    handle,
                    issuer=scope.issuer,
                    realm=scope.realm,
                    started_at=started_at,
                    scanned_mappings=scanned_mappings,
                    scanned_clients=scanned_clients,
                    skipped_unmanaged=skipped,
                    findings=findings,
                    deadline_seconds=scope.deadline_seconds,
                )
                return ReconciliationReport(
                    worker_id=worker_id,
                    tenant_id=scope.tenant_id,
                    realm=scope.realm,
                    skipped=False,
                    run_id=commit.run_id,
                    state="COMPLETED",
                    scanned_mappings=scanned_mappings,
                    scanned_clients=scanned_clients,
                    skipped_unmanaged=skipped,
                    finding_count=commit.finding_count,
                    new_finding_count=commit.new_finding_count,
                    remediation_saga_ids=commit.remediation_saga_ids,
                    last_error_code=None,
                )
            except SagaError as error:
                if error.code == "lease_lost":
                    return ReconciliationReport(
                        worker_id=worker_id,
                        tenant_id=scope.tenant_id,
                        realm=scope.realm,
                        skipped=True,
                        run_id=None,
                        state=None,
                        scanned_mappings=scanned_mappings,
                        scanned_clients=scanned_clients,
                        skipped_unmanaged=skipped,
                        finding_count=0,
                        new_finding_count=0,
                        remediation_saga_ids=(),
                        last_error_code="lease_lost",
                    )
                try:
                    run_id = self._repository.commit_reconciliation_failure(
                        handle,
                        issuer=scope.issuer,
                        realm=scope.realm,
                        started_at=started_at,
                        scanned_mappings=scanned_mappings,
                        scanned_clients=scanned_clients,
                        skipped_unmanaged=skipped,
                        last_error_code=error.code,
                    )
                except SagaError as commit_error:
                    if commit_error.code == "lease_lost":
                        return ReconciliationReport(
                            worker_id=worker_id,
                            tenant_id=scope.tenant_id,
                            realm=scope.realm,
                            skipped=True,
                            run_id=None,
                            state=None,
                            scanned_mappings=scanned_mappings,
                            scanned_clients=scanned_clients,
                            skipped_unmanaged=skipped,
                            finding_count=0,
                            new_finding_count=0,
                            remediation_saga_ids=(),
                            last_error_code="lease_lost",
                        )
                    raise
                return ReconciliationReport(
                    worker_id=worker_id,
                    tenant_id=scope.tenant_id,
                    realm=scope.realm,
                    skipped=False,
                    run_id=run_id,
                    state="FAILED",
                    scanned_mappings=scanned_mappings,
                    scanned_clients=scanned_clients,
                    skipped_unmanaged=skipped,
                    finding_count=0,
                    new_finding_count=0,
                    remediation_saga_ids=(),
                    last_error_code=error.code,
                )
        finally:
            try:
                self._repository.expire_lease(handle)
            except SagaError:
                pass

    def _scan_keycloak_clients(
        self,
        scope: TenantScopeConfig,
    ) -> tuple[int, list[Readback], int]:
        page_size = 100
        first = 0
        pages = 0
        entries: list[dict[str, Any]] = []
        while True:
            if pages >= scope.max_client_pages:
                raise SagaError("integrity_error", "Keycloak client pagination exceeded the page budget")
            page = self._admin.list_client_page(scope, first=first, max_results=page_size)
            pages += 1
            entries.extend(page)
            if len(entries) > scope.max_clients:
                raise SagaError("integrity_error", "Keycloak client count exceeds the reconciliation budget")
            if len(page) < page_size:
                break
            first += len(page)
        readbacks: list[Readback] = []
        skipped = 0
        for entry in entries:
            client_id = str(entry["client_id"])
            if ENTITY_ID.fullmatch(client_id) is None:
                skipped += 1
                continue
            readback = self._admin.readback_uuid(scope, str(entry["client_uuid"]), client_id)
            if readback is not None:
                readbacks.append(readback)
        return len(entries), readbacks, skipped

    def _build_findings(
        self,
        scope: TenantScopeConfig,
        snapshot: ReconciliationSnapshot,
        readbacks: Sequence[Readback],
        pre_skipped: int,
    ) -> tuple[list[FindingFact], int]:
        tenant_id = scope.tenant_id
        by_client = {readback.client_id: readback for readback in readbacks}
        mappings = sorted(snapshot.mappings, key=lambda item: str(item["mapping_id"]))
        mapped_clients = {str(item["client_id"]) for item in mappings}
        findings: list[FindingFact] = []
        skipped = pre_skipped
        for mapping in mappings:
            mapping_id = str(mapping["mapping_id"])
            client_id = str(mapping["client_id"])
            if mapping_id in snapshot.active_mappings or client_id in snapshot.active_clients:
                skipped += 1
                continue
            expected_digest = snapshot.latest_configs.get(mapping_id)
            if expected_digest is None:
                skipped += 1
                continue
            readback = by_client.get(client_id)
            state = str(mapping["state"])
            revision = int(mapping["revision"])
            if state == "ACTIVE":
                if readback is None:
                    findings.append(
                        FindingFact(
                            tenant_id=tenant_id,
                            kind="MAPPING_ACTIVE_CLIENT_MISSING",
                            client_id=client_id,
                            mapping_id=mapping_id,
                            mapping_revision=revision,
                            observed_config_digest=None,
                            observed_enabled=False,
                        )
                    )
                elif not readback.enabled:
                    findings.append(
                        FindingFact(
                            tenant_id=tenant_id,
                            kind="MAPPING_ACTIVE_CLIENT_DISABLED",
                            client_id=client_id,
                            mapping_id=mapping_id,
                            mapping_revision=revision,
                            observed_config_digest=readback.config_digest,
                            observed_enabled=False,
                        )
                    )
                elif not readback.matches(expected_digest):
                    findings.append(
                        FindingFact(
                            tenant_id=tenant_id,
                            kind="MAPPING_ACTIVE_CONFIG_DRIFT",
                            client_id=client_id,
                            mapping_id=mapping_id,
                            mapping_revision=revision,
                            observed_config_digest=readback.config_digest,
                            observed_enabled=True,
                        )
                    )
            else:
                if readback is not None and readback.enabled and readback.managed:
                    findings.append(
                        FindingFact(
                            tenant_id=tenant_id,
                            kind="MAPPING_INACTIVE_CLIENT_ENABLED",
                            client_id=client_id,
                            mapping_id=mapping_id,
                            mapping_revision=revision,
                            observed_config_digest=readback.config_digest,
                            observed_enabled=True,
                        )
                    )
        for readback in readbacks:
            if readback.client_id in mapped_clients:
                continue
            if readback.client_id in snapshot.active_clients:
                skipped += 1
                continue
            if readback.managed and readback.enabled:
                findings.append(
                    FindingFact(
                        tenant_id=tenant_id,
                        kind="MAPPING_INACTIVE_CLIENT_ENABLED",
                        client_id=readback.client_id,
                        mapping_id=None,
                        mapping_revision=None,
                        observed_config_digest=readback.config_digest,
                        observed_enabled=True,
                    )
                )
            elif not readback.managed:
                skipped += 1
        findings.sort(key=lambda item: (item.kind, item.client_id, item.mapping_id or ""))
        return findings, skipped
