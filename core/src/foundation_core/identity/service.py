from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping, Protocol, Sequence

import psycopg

from foundation_contract import ContractError
from foundation_contract.jsonio import canonicalize
from foundation_contract.snapshot import match_org_unit

from foundation_core.config import CoreConfig
from foundation_core.identity import models
from foundation_core.identity.models import (
    ActorKind,
    CLOCK_SKEW_SECONDS,
    EVIDENCE_MAX_AGE_SECONDS,
    UINT64_MAX,
    ClientVerificationEvidence,
    CommandContext,
    EntityKind,
    IdentityConflictError,
    IdentityNotFoundError,
    IdentityResolutionError,
    IdentityState,
    IdentityStateError,
    IdentityValidationError,
    MutationResult,
    ResolvedPrincipal,
    TrustedTenantScope,
    VerifiedOidcIdentity,
    canonical_digest,
    canonical_time,
    check_revision,
    client_mapping_record,
    caller_record,
    external_subject_digest,
    frozen_principal_digest,
    membership_record,
    org_unit_record,
    principal_context,
    user_record,
)
from foundation_core.identity.repository import IdentityRepository


_TENANT_ID = re.compile(r"^[a-z][a-z0-9-]{0,55}$")
_ENTITY_ID = re.compile(r"^[a-z][a-z0-9_-]{0,127}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _state(value: IdentityState | str) -> IdentityState:
    try:
        return value if isinstance(value, IdentityState) else IdentityState(value)
    except ValueError as error:
        raise IdentityValidationError("invalid_state", "identity state is invalid") from error


def _check_identifier(value: str, label: str, *, tenant: bool = False) -> str:
    pattern = _TENANT_ID if tenant else _ENTITY_ID
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise IdentityValidationError("invalid_request", f"{label} is invalid")
    return value


def _check_window(not_before: datetime, valid_until: datetime) -> tuple[datetime, datetime]:
    if not isinstance(not_before, datetime) or not isinstance(valid_until, datetime):
        raise IdentityValidationError("invalid_window", "identity window must contain datetimes")
    if not_before.tzinfo is None or valid_until.tzinfo is None:
        raise IdentityValidationError("invalid_window", "identity window must be timezone-aware")
    start = not_before.astimezone(timezone.utc)
    end = valid_until.astimezone(timezone.utc)
    start = start.replace(microsecond=(start.microsecond // 1000) * 1000)
    end = end.replace(microsecond=(end.microsecond // 1000) * 1000)
    if end <= start:
        raise IdentityValidationError("invalid_window", "identity window must be non-empty")
    return start, end


def _window_active(row: Mapping[str, Any], now: datetime) -> bool:
    return row["not_before"] <= now < row["valid_until"]


def _single_line(value: Any, label: str, *, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > maximum
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise IdentityValidationError("invalid_configuration", f"{label} is invalid")
    return value


def _transition(current: IdentityState, target: IdentityState) -> None:
    if current is IdentityState.REVOKED:
        raise IdentityStateError("revoked_terminal", "REVOKED identity records are terminal")
    if current is target:
        return
    allowed = {
        IdentityState.ACTIVE: {IdentityState.DISABLED, IdentityState.REVOKED},
        IdentityState.DISABLED: {IdentityState.ACTIVE, IdentityState.REVOKED},
    }
    if target not in allowed.get(current, set()):
        raise IdentityStateError("invalid_transition", "identity state transition is not allowed")


def _next_revision(current: Mapping[str, Any] | None) -> int:
    if current is None:
        return 1
    old = int(current["revision"])
    if old >= UINT64_MAX:
        raise IdentityConflictError("revision_overflow", "entity revision cannot exceed uint64")
    return old + 1


def _request_digest(
    context: CommandContext,
    kind: EntityKind,
    entity_id: str,
    expected_revision: int | None,
    payload: Mapping[str, Any],
) -> str:
    # effective_now is intentionally part of the digest: retries must reuse the
    # original CommandContext, otherwise the command is a new request.
    return canonical_digest(
        {
            "schema": "foundation-core.identity-command.v1",
            "operation": kind.value,
            "context": {
                "tenant_id": context.tenant_id,
                "caller_id": context.caller_id,
                "operation_id": context.operation_id,
                "idempotency_key": context.idempotency_key,
                "effective_now": canonical_time(context.effective_now),
            },
            "entity_id": entity_id,
            "expected_revision": expected_revision,
            "payload": dict(payload),
        }
    )


@dataclass(frozen=True)
class _Applied:
    revision: int
    state: IdentityState
    canonical_bytes: bytes
    epoch_bump: bool
    event_type: str


class TransactionGuard(Protocol):
    """Optional same-transaction hook around identity command execution."""

    def before(self, connection: Any, context: CommandContext) -> None: ...

    def after(self, connection: Any, context: CommandContext, result: MutationResult) -> None: ...


class IdentityService:
    def __init__(
        self,
        config: CoreConfig,
        *,
        expected_issuer: str | None = None,
        expected_config_digest: str | None = None,
        trusted_evidence_observers: Sequence[str] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if config.db_user != "foundation_core_app":
            raise IdentityStateError(
                "unsafe_database_role",
                "identity runtime requires foundation_core_app",
            )
        self._repository = IdentityRepository(config)
        self._expected_issuer = None
        if expected_issuer is not None:
            self._expected_issuer = _single_line(expected_issuer, "expected issuer", maximum=2048)
        if expected_config_digest is not None and (
            not isinstance(expected_config_digest, str)
            or _DIGEST.fullmatch(expected_config_digest) is None
        ):
            raise IdentityValidationError("invalid_configuration", "expected config digest is invalid")
        self._expected_config_digest = expected_config_digest
        self._trusted_evidence_observers: frozenset[str] | None = None
        if trusted_evidence_observers is not None:
            if isinstance(trusted_evidence_observers, (str, bytes)):
                raise IdentityValidationError(
                    "invalid_configuration",
                    "trusted evidence observers must be a sequence",
                )
            try:
                observer_values = tuple(trusted_evidence_observers)
            except TypeError as error:
                raise IdentityValidationError(
                    "invalid_configuration",
                    "trusted evidence observers must be a sequence",
                ) from error
            if not observer_values:
                raise IdentityValidationError(
                    "invalid_configuration",
                    "trusted evidence observers must be non-empty",
                )
            normalized = tuple(
                _single_line(observer, "trusted evidence observer", maximum=256)
                for observer in observer_values
            )
            if len(set(normalized)) != len(normalized):
                raise IdentityValidationError(
                    "invalid_configuration",
                    "trusted evidence observers must be unique",
                )
            self._trusted_evidence_observers = frozenset(normalized)
        self._clock = clock or _utc_now

    def _execute(
        self,
        context: CommandContext,
        kind: EntityKind,
        entity_id: str,
        expected_revision: int | None,
        payload: Mapping[str, Any],
        apply: Callable[[Any, dict[str, Any] | None, int], _Applied],
        *,
        update_only: bool = False,
        guard: TransactionGuard | None = None,
    ) -> MutationResult:
        try:
            return self._execute_impl(
                context,
                kind,
                entity_id,
                expected_revision,
                payload,
                apply,
                update_only=update_only,
                guard=guard,
            )
        except models.IdentityError:
            raise
        except psycopg.Error as error:
            sqlstate = getattr(error, "sqlstate", None)
            if sqlstate == "23505":
                raise IdentityConflictError("unique_conflict", "identity uniqueness constraint rejected the command") from None
            if sqlstate in {"23503", "23514"}:
                raise IdentityValidationError("storage_constraint", "identity constraint rejected the command") from None
            raise IdentityStateError("storage_failure", "identity storage rejected the command") from None

    def _execute_impl(
        self,
        context: CommandContext,
        kind: EntityKind,
        entity_id: str,
        expected_revision: int | None,
        payload: Mapping[str, Any],
        apply: Callable[[Any, dict[str, Any] | None, int], _Applied],
        *,
        update_only: bool = False,
        guard: TransactionGuard | None = None,
    ) -> MutationResult:
        if expected_revision is not None:
            check_revision(expected_revision, "expected_revision")
        request_digest = _request_digest(context, kind, entity_id, expected_revision, payload)
        with self._repository.write_transaction(context.tenant_id) as connection:
            head = self._repository.lock_head(connection, context.tenant_id)
            if guard is not None:
                guard.before(connection, context)
            receipt = self._repository.get_receipt(connection, context, request_digest)
            if receipt is not None:
                return MutationResult.from_persisted(receipt["result_body"])

            current = self._repository.get_current(connection, context.tenant_id, kind, entity_id)
            creating_tenant = (
                kind is EntityKind.TENANT
                and entity_id == context.tenant_id
                and current is None
                and head is None
            )
            if kind is EntityKind.TENANT:
                if entity_id != context.tenant_id:
                    raise IdentityValidationError("tenant_mismatch", "tenant entity must equal the trusted tenant scope")
                if not creating_tenant:
                    if head is None or current is None:
                        raise IdentityNotFoundError("tenant_not_found", "tenant does not exist")
            else:
                if head is None:
                    raise IdentityNotFoundError("tenant_not_found", "tenant does not exist")
                tenant = self._repository.get_current(
                    connection, context.tenant_id, EntityKind.TENANT, context.tenant_id
                )
                if tenant is None or tenant["state"] != IdentityState.ACTIVE.value:
                    raise IdentityStateError("tenant_inactive", "tenant is not active")

            if current is None:
                if update_only:
                    raise IdentityNotFoundError("mapping_not_found", "client mapping does not exist")
                if expected_revision is not None:
                    raise IdentityConflictError("revision_conflict", "create requires expected_revision=null")
            else:
                if expected_revision is None:
                    raise IdentityConflictError("expected_revision_required", "update requires expected_revision")
                if int(current["revision"]) != expected_revision:
                    raise IdentityConflictError("revision_conflict", "expected_revision does not match current revision")

            revision = _next_revision(current)
            applied = apply(connection, current, revision)

            if creating_tenant:
                identity_revision = 1
                identity_epoch = 0
                self._repository.insert_head(connection, context.tenant_id, identity_revision, identity_epoch)
            else:
                assert head is not None
                if head.identity_revision >= UINT64_MAX:
                    raise IdentityConflictError("revision_overflow", "tenant identity_revision cannot exceed uint64")
                identity_revision = head.identity_revision + 1
                identity_epoch = head.identity_epoch
                if applied.epoch_bump:
                    if identity_epoch >= UINT64_MAX:
                        raise IdentityConflictError("revision_overflow", "identity_epoch cannot exceed uint64")
                    identity_epoch += 1
                self._repository.update_head(
                    connection,
                    context.tenant_id,
                    identity_revision,
                    identity_epoch,
                )

            result = MutationResult(
                entity_kind=kind,
                entity_id=entity_id,
                revision=applied.revision,
                state=applied.state,
                identity_revision=identity_revision,
                identity_epoch=identity_epoch,
                canonical_digest=models.digest_bytes(applied.canonical_bytes),
            )
            self._repository.insert_receipt(
                connection, context, request_digest, result.as_dict()
            )
            self._repository.insert_history(
                connection,
                context,
                kind,
                entity_id,
                applied.revision,
                applied.state.value,
                applied.canonical_bytes,
            )
            event_seed = canonicalize(
                {
                    "tenant_id": context.tenant_id,
                    "kind": kind.value,
                    "entity_id": entity_id,
                    "revision": applied.revision,
                    "event_type": applied.event_type,
                }
            )
            event_id = "evt_" + hashlib.sha256(event_seed).hexdigest()
            outbox_payload = canonicalize(
                {
                    "tenant_id": context.tenant_id,
                    "aggregate_kind": kind.value,
                    "aggregate_id": entity_id,
                    "aggregate_revision": applied.revision,
                    "state": applied.state.value,
                }
            )
            self._repository.insert_outbox(
                connection,
                context.tenant_id,
                event_id,
                kind,
                entity_id,
                applied.revision,
                applied.event_type,
                models.digest_bytes(outbox_payload),
                outbox_payload,
            )
            if guard is not None:
                guard.after(connection, context, result)
            return result

    def put_tenant(
        self,
        context: CommandContext,
        *,
        state: IdentityState | str = IdentityState.ACTIVE,
        expected_revision: int | None = None,
    ) -> MutationResult:
        target = _state(state)

        def apply(connection: Any, current: dict[str, Any] | None, revision: int) -> _Applied:
            if current is None and target is IdentityState.REVOKED:
                raise IdentityStateError("invalid_transition", "a tenant cannot be created REVOKED")
            if current is not None:
                _transition(IdentityState(str(current["state"])), target)
            canonical_record = {
                "tenant_id": context.tenant_id,
                "state": target.value,
                "revision": revision,
            }
            canonical_bytes = canonicalize(canonical_record)
            values = {
                "tenant_id": context.tenant_id,
                "state": target.value,
                "revision": revision,
                "canonical_bytes": canonical_bytes,
            }
            self._repository.write_current(
                connection,
                context.tenant_id,
                EntityKind.TENANT,
                context.tenant_id,
                values,
                create=current is None,
            )
            if current is not None:
                connection.execute(
                    "UPDATE foundation_identity.tenants SET updated_at = clock_timestamp() "
                    "WHERE tenant_id = %s",
                    (context.tenant_id,),
                )
            event = "TENANT_CREATED" if current is None else f"TENANT_{target.value}"
            return _Applied(revision, target, canonical_bytes, False, event)

        return self._execute(
            context,
            EntityKind.TENANT,
            context.tenant_id,
            expected_revision,
            {"state": target.value},
            apply,
        )

    def put_org_unit(
        self,
        context: CommandContext,
        org_unit_id: str,
        *,
        state: IdentityState | str,
        not_before: datetime,
        valid_until: datetime,
        expected_revision: int | None = None,
    ) -> MutationResult:
        _check_identifier(org_unit_id, "org_unit_id")
        target = _state(state)
        start, end = _check_window(not_before, valid_until)

        def apply(connection: Any, current: dict[str, Any] | None, revision: int) -> _Applied:
            if current is None and target is IdentityState.REVOKED:
                raise IdentityStateError("invalid_transition", "an org unit cannot be created REVOKED")
            old_state = None
            if current is not None:
                old_state = IdentityState(str(current["state"]))
                _transition(old_state, target)
            record = org_unit_record(
                context.tenant_id,
                org_unit_id,
                state=target,
                revision=revision,
                not_before=start,
                valid_until=end,
            )
            canonical_bytes = canonicalize(record)
            values = {
                "tenant_id": context.tenant_id,
                "org_unit_id": org_unit_id,
                "state": target.value,
                "revision": revision,
                "not_before": start,
                "valid_until": end,
                "canonical_bytes": canonical_bytes,
            }
            self._repository.write_current(
                connection,
                context.tenant_id,
                EntityKind.ORG_UNIT,
                org_unit_id,
                values,
                create=current is None,
            )
            epoch_bump = current is not None and old_state is not target
            event = "ORG_UNIT_CREATED" if current is None else (
                f"ORG_UNIT_{target.value}" if epoch_bump else "ORG_UNIT_UPDATED"
            )
            return _Applied(revision, target, canonical_bytes, epoch_bump, event)

        return self._execute(
            context,
            EntityKind.ORG_UNIT,
            org_unit_id,
            expected_revision,
            {
                "state": target.value,
                "not_before": canonical_time(start),
                "valid_until": canonical_time(end),
            },
            apply,
        )

    def put_user_principal(
        self,
        context: CommandContext,
        user_id: str,
        *,
        state: IdentityState | str,
        not_before: datetime,
        valid_until: datetime,
        expected_revision: int | None = None,
    ) -> MutationResult:
        _check_identifier(user_id, "user_id")
        target = _state(state)
        start, end = _check_window(not_before, valid_until)

        def apply(connection: Any, current: dict[str, Any] | None, revision: int) -> _Applied:
            if current is None and target is IdentityState.REVOKED:
                raise IdentityStateError("invalid_transition", "a user cannot be created REVOKED")
            if current is not None:
                _transition(IdentityState(str(current["state"])), target)
            record = user_record(
                user_id,
                state=target,
                revision=revision,
                not_before=start,
                valid_until=end,
            )
            canonical_bytes = canonicalize(record)
            values = {
                "tenant_id": context.tenant_id,
                "user_id": user_id,
                "state": target.value,
                "revision": revision,
                "not_before": start,
                "valid_until": end,
                "canonical_bytes": canonical_bytes,
            }
            self._repository.write_current(
                connection,
                context.tenant_id,
                EntityKind.USER_PRINCIPAL,
                user_id,
                values,
                create=current is None,
            )
            event = "USER_CREATED" if current is None else f"USER_{target.value}"
            return _Applied(revision, target, canonical_bytes, False, event)

        return self._execute(
            context,
            EntityKind.USER_PRINCIPAL,
            user_id,
            expected_revision,
            {"state": target.value, "not_before": canonical_time(start), "valid_until": canonical_time(end)},
            apply,
        )

    def put_external_identity_mapping(
        self,
        context: CommandContext,
        mapping_id: str,
        *,
        user_id: str,
        issuer: str,
        subject: str,
        state: IdentityState | str,
        not_before: datetime,
        valid_until: datetime,
        expected_revision: int | None = None,
    ) -> MutationResult:
        _check_identifier(mapping_id, "mapping_id")
        _check_identifier(user_id, "user_id")
        target = _state(state)
        start, end = _check_window(not_before, valid_until)
        subject_digest = external_subject_digest(issuer, subject)

        def apply(connection: Any, current: dict[str, Any] | None, revision: int) -> _Applied:
            if current is None and target is IdentityState.REVOKED:
                raise IdentityStateError("invalid_transition", "a mapping cannot be created REVOKED")
            if current is not None:
                _transition(IdentityState(str(current["state"])), target)
            if self._repository.get_user(connection, context.tenant_id, user_id) is None:
                raise IdentityNotFoundError("user_not_found", "user principal does not exist")
            safe_record = {
                "tenant_id": context.tenant_id,
                "mapping_id": mapping_id,
                "user_id": user_id,
                "issuer": issuer,
                "subject_digest": subject_digest,
                "state": target.value,
                "revision": revision,
                "not_before": canonical_time(start),
                "valid_until": canonical_time(end),
            }
            canonical_bytes = canonicalize(safe_record)
            values = {
                "tenant_id": context.tenant_id,
                "mapping_id": mapping_id,
                "user_id": user_id,
                "issuer": issuer,
                "subject": subject,
                "state": target.value,
                "revision": revision,
                "not_before": start,
                "valid_until": end,
                "canonical_bytes": canonical_bytes,
            }
            self._repository.write_current(
                connection,
                context.tenant_id,
                EntityKind.EXTERNAL_IDENTITY_MAPPING,
                mapping_id,
                values,
                create=current is None,
            )
            event = "EXTERNAL_MAPPING_CREATED" if current is None else f"EXTERNAL_MAPPING_{target.value}"
            return _Applied(revision, target, canonical_bytes, False, event)

        return self._execute(
            context,
            EntityKind.EXTERNAL_IDENTITY_MAPPING,
            mapping_id,
            expected_revision,
            {
                "user_id": user_id,
                "issuer": issuer,
                "subject_digest": subject_digest,
                "state": target.value,
                "not_before": canonical_time(start),
                "valid_until": canonical_time(end),
            },
            apply,
        )

    def put_membership(
        self,
        context: CommandContext,
        membership_id: str,
        *,
        user_id: str,
        org_unit_ids: Sequence[str],
        state: IdentityState | str,
        not_before: datetime,
        valid_until: datetime,
        expected_revision: int | None = None,
    ) -> MutationResult:
        _check_identifier(membership_id, "membership_id")
        _check_identifier(user_id, "user_id")
        if not org_unit_ids:
            raise IdentityValidationError("invalid_request", "membership requires at least one org unit")
        normalized_org_ids: list[str] = []
        for org_unit_id in org_unit_ids:
            _check_identifier(org_unit_id, "org_unit_id")
            normalized_org_ids.append(org_unit_id)
        normalized_org_ids = sorted(set(normalized_org_ids))
        if len(normalized_org_ids) != len(org_unit_ids):
            raise IdentityValidationError("invalid_request", "membership org unit ids must be unique")
        target = _state(state)
        start, end = _check_window(not_before, valid_until)

        def apply(connection: Any, current: dict[str, Any] | None, revision: int) -> _Applied:
            if current is None and target is IdentityState.REVOKED:
                raise IdentityStateError("invalid_transition", "a membership cannot be created REVOKED")
            if current is not None and current["user_id"] != user_id:
                raise IdentityStateError(
                    "membership_holder_immutable",
                    "membership user binding is immutable; use a new membership_id",
                )
            if current is not None:
                _transition(IdentityState(str(current["state"])), target)
            if self._repository.get_user(connection, context.tenant_id, user_id) is None:
                raise IdentityNotFoundError("user_not_found", "user principal does not exist")
            for org_unit_id in normalized_org_ids:
                if self._repository.get_org_unit(connection, context.tenant_id, org_unit_id) is None:
                    raise IdentityNotFoundError("org_unit_not_found", "org unit does not exist in tenant")
            record = membership_record(
                membership_id,
                user_id,
                normalized_org_ids,
                state=target,
                revision=revision,
                not_before=start,
                valid_until=end,
            )
            canonical_bytes = canonicalize(record)
            values = {
                "tenant_id": context.tenant_id,
                "membership_id": membership_id,
                "user_id": user_id,
                "state": target.value,
                "revision": revision,
                "not_before": start,
                "valid_until": end,
                "canonical_bytes": canonical_bytes,
            }
            self._repository.write_current(
                connection,
                context.tenant_id,
                EntityKind.MEMBERSHIP,
                membership_id,
                values,
                create=current is None,
            )
            self._repository.replace_membership_org_units(
                connection,
                context.tenant_id,
                membership_id,
                normalized_org_ids,
                create=current is None,
            )
            event = "MEMBERSHIP_CREATED" if current is None else f"MEMBERSHIP_{target.value}"
            return _Applied(revision, target, canonical_bytes, False, event)

        return self._execute(
            context,
            EntityKind.MEMBERSHIP,
            membership_id,
            expected_revision,
            {
                "user_id": user_id,
                "org_unit_ids": normalized_org_ids,
                "state": target.value,
                "not_before": canonical_time(start),
                "valid_until": canonical_time(end),
            },
            apply,
        )

    def put_caller(
        self,
        context: CommandContext,
        caller_id: str,
        *,
        state: IdentityState | str,
        not_before: datetime,
        valid_until: datetime,
        expected_revision: int | None = None,
    ) -> MutationResult:
        _check_identifier(caller_id, "caller_id")
        target = _state(state)
        start, end = _check_window(not_before, valid_until)

        def apply(connection: Any, current: dict[str, Any] | None, revision: int) -> _Applied:
            if current is None and target is IdentityState.REVOKED:
                raise IdentityStateError("invalid_transition", "a caller cannot be created REVOKED")
            if current is not None:
                _transition(IdentityState(str(current["state"])), target)
            record = caller_record(
                caller_id,
                state=target,
                revision=revision,
                not_before=start,
                valid_until=end,
            )
            canonical_bytes = canonicalize(record)
            values = {
                "tenant_id": context.tenant_id,
                "caller_id": caller_id,
                "state": target.value,
                "revision": revision,
                "not_before": start,
                "valid_until": end,
                "canonical_bytes": canonical_bytes,
            }
            self._repository.write_current(
                connection,
                context.tenant_id,
                EntityKind.CALLER,
                caller_id,
                values,
                create=current is None,
            )
            event = "CALLER_CREATED" if current is None else f"CALLER_{target.value}"
            return _Applied(revision, target, canonical_bytes, False, event)

        return self._execute(
            context,
            EntityKind.CALLER,
            caller_id,
            expected_revision,
            {"state": target.value, "not_before": canonical_time(start), "valid_until": canonical_time(end)},
            apply,
        )

    def prepare_client_mapping(
        self,
        context: CommandContext,
        mapping_id: str,
        *,
        client_id: str,
        caller_id: str,
        not_before: datetime,
        valid_until: datetime,
        guard: TransactionGuard | None = None,
    ) -> MutationResult:
        _check_identifier(mapping_id, "mapping_id")
        _check_identifier(client_id, "client_id")
        _check_identifier(caller_id, "caller_id")
        start, end = _check_window(not_before, valid_until)

        def apply(connection: Any, current: dict[str, Any] | None, revision: int) -> _Applied:
            if current is not None:
                raise IdentityConflictError("mapping_exists", "prepare only creates a new client mapping")
            if self._repository.get_caller(connection, context.tenant_id, caller_id) is None:
                raise IdentityNotFoundError("caller_not_found", "caller does not exist")
            record = client_mapping_record(
                mapping_id,
                client_id,
                caller_id,
                state=IdentityState.DISABLED,
                revision=revision,
                not_before=start,
                valid_until=end,
            )
            canonical_bytes = canonicalize(record)
            values = {
                "tenant_id": context.tenant_id,
                "mapping_id": mapping_id,
                "client_id": client_id,
                "caller_id": caller_id,
                "state": IdentityState.DISABLED.value,
                "revision": revision,
                "not_before": start,
                "valid_until": end,
                "canonical_bytes": canonical_bytes,
            }
            self._repository.write_current(
                connection,
                context.tenant_id,
                EntityKind.CLIENT_MAPPING,
                mapping_id,
                values,
                create=True,
            )
            return _Applied(revision, IdentityState.DISABLED, canonical_bytes, False, "CLIENT_MAPPING_PREPARED")

        return self._execute(
            context,
            EntityKind.CLIENT_MAPPING,
            mapping_id,
            None,
            {
                "client_id": client_id,
                "caller_id": caller_id,
                "not_before": canonical_time(start),
                "valid_until": canonical_time(end),
                "prepared_state": IdentityState.DISABLED.value,
            },
            apply,
            guard=guard,
        )

    def activate_client_mapping(
        self,
        context: CommandContext,
        mapping_id: str,
        *,
        evidence: ClientVerificationEvidence,
        expected_revision: int,
        guard: TransactionGuard | None = None,
    ) -> MutationResult:
        _check_identifier(mapping_id, "mapping_id")
        if not isinstance(evidence, ClientVerificationEvidence):
            raise IdentityValidationError("invalid_evidence", "structured verification evidence is required")

        def apply(connection: Any, current: dict[str, Any] | None, revision: int) -> _Applied:
            assert current is not None
            if current["state"] != IdentityState.DISABLED.value:
                raise IdentityStateError("invalid_transition", "only a disabled client mapping can be activated")
            if self._expected_issuer is None or self._expected_config_digest is None:
                raise IdentityStateError("verification_not_configured", "trusted issuer and config digest are required")
            if self._trusted_evidence_observers is None:
                raise IdentityStateError(
                    "observer_allowlist_not_configured",
                    "trusted evidence observer allowlist is required",
                )
            if (
                evidence.issuer != self._expected_issuer
                or evidence.config_digest != self._expected_config_digest
                or evidence.mapping_id != mapping_id
                or evidence.client_id != str(current["client_id"])
                or evidence.caller_id != str(current["caller_id"])
            ):
                raise IdentityStateError("evidence_mismatch", "client verification evidence does not match")
            if evidence.observer not in self._trusted_evidence_observers:
                raise IdentityStateError("untrusted_observer", "verification evidence observer is not trusted")
            now = context.now
            observed = evidence.observed_at.astimezone(timezone.utc)
            if observed > now + timedelta(seconds=CLOCK_SKEW_SECONDS):
                raise IdentityStateError("evidence_not_yet_valid", "verification evidence is from the future")
            if now - observed > timedelta(seconds=EVIDENCE_MAX_AGE_SECONDS):
                raise IdentityStateError("evidence_expired", "verification evidence is stale")
            if not _window_active(current, now):
                raise IdentityStateError("mapping_outside_window", "client mapping is outside its validity window")
            caller = self._repository.get_caller(connection, context.tenant_id, str(current["caller_id"]))
            if caller is None or caller["state"] != IdentityState.ACTIVE.value or not _window_active(caller, now):
                raise IdentityStateError("caller_inactive", "caller is not active")
            record = client_mapping_record(
                mapping_id,
                str(current["client_id"]),
                str(current["caller_id"]),
                state=IdentityState.ACTIVE,
                revision=revision,
                not_before=current["not_before"],
                valid_until=current["valid_until"],
            )
            canonical_bytes = canonicalize(record)
            values = {
                "tenant_id": context.tenant_id,
                "mapping_id": mapping_id,
                "client_id": current["client_id"],
                "caller_id": current["caller_id"],
                "state": IdentityState.ACTIVE.value,
                "revision": revision,
                "not_before": current["not_before"],
                "valid_until": current["valid_until"],
                "canonical_bytes": canonical_bytes,
            }
            self._repository.write_current(
                connection,
                context.tenant_id,
                EntityKind.CLIENT_MAPPING,
                mapping_id,
                values,
                create=False,
            )
            return _Applied(revision, IdentityState.ACTIVE, canonical_bytes, False, "CLIENT_MAPPING_ACTIVATED")

        return self._execute(
            context,
            EntityKind.CLIENT_MAPPING,
            mapping_id,
            expected_revision,
            {"evidence": evidence.as_dict(), "target_state": IdentityState.ACTIVE.value},
            apply,
            update_only=True,
            guard=guard,
        )

    def disable_client_mapping(
        self,
        context: CommandContext,
        mapping_id: str,
        *,
        expected_revision: int,
        guard: TransactionGuard | None = None,
    ) -> MutationResult:
        _check_identifier(mapping_id, "mapping_id")

        def apply(connection: Any, current: dict[str, Any] | None, revision: int) -> _Applied:
            assert current is not None
            if current["state"] != IdentityState.ACTIVE.value:
                raise IdentityStateError("invalid_transition", "only an active client mapping can be disabled")
            record = client_mapping_record(
                mapping_id,
                str(current["client_id"]),
                str(current["caller_id"]),
                state=IdentityState.DISABLED,
                revision=revision,
                not_before=current["not_before"],
                valid_until=current["valid_until"],
            )
            canonical_bytes = canonicalize(record)
            values = {
                "tenant_id": context.tenant_id,
                "mapping_id": mapping_id,
                "client_id": current["client_id"],
                "caller_id": current["caller_id"],
                "state": IdentityState.DISABLED.value,
                "revision": revision,
                "not_before": current["not_before"],
                "valid_until": current["valid_until"],
                "canonical_bytes": canonical_bytes,
            }
            self._repository.write_current(
                connection,
                context.tenant_id,
                EntityKind.CLIENT_MAPPING,
                mapping_id,
                values,
                create=False,
            )
            return _Applied(revision, IdentityState.DISABLED, canonical_bytes, False, "CLIENT_MAPPING_DISABLED")

        return self._execute(
            context,
            EntityKind.CLIENT_MAPPING,
            mapping_id,
            expected_revision,
            {"target_state": IdentityState.DISABLED.value},
            apply,
            update_only=True,
            guard=guard,
        )

    def resolve_principal(
        self,
        *,
        tenant_scope: TrustedTenantScope,
        verified_identity: VerifiedOidcIdentity,
        expected_actor_kind: ActorKind,
        membership_id: str | None = None,
    ) -> ResolvedPrincipal:
        if not isinstance(tenant_scope, TrustedTenantScope) or not isinstance(verified_identity, VerifiedOidcIdentity):
            raise IdentityResolutionError("invalid_resolution_context", "trusted identity objects are required")
        if self._expected_issuer is None:
            raise IdentityResolutionError(
                "issuer_binding_not_configured",
                "trusted expected issuer is required for resolution",
            )
        if expected_actor_kind not in {"CALLER_ONLY", "END_USER"}:
            raise IdentityResolutionError("invalid_actor_kind", "expected actor kind is invalid")
        if not (
            tenant_scope.issuer == verified_identity.issuer == self._expected_issuer
        ):
            raise IdentityResolutionError("issuer_mismatch", "issuer does not match the configured tenant binding")
        now = self._clock().astimezone(timezone.utc)
        if not (verified_identity.not_before <= now < verified_identity.expires_at):
            raise IdentityResolutionError("identity_outside_window", "verified identity is outside its validity window")

        with self._repository.read_snapshot(tenant_scope.tenant_id) as connection:
            tenant = self._repository.get_current(
                connection, tenant_scope.tenant_id, EntityKind.TENANT, tenant_scope.tenant_id
            )
            if tenant is None or tenant["state"] != IdentityState.ACTIVE.value:
                raise IdentityResolutionError("tenant_inactive", "tenant is not active")
            head = self._repository.get_head(connection, tenant_scope.tenant_id)
            if head is None:
                raise IdentityResolutionError("identity_head_missing", "identity head is missing")
            client = self._repository.get_client_mapping_by_client(
                connection, tenant_scope.tenant_id, verified_identity.client_id
            )
            if client is None or client["state"] != IdentityState.ACTIVE.value or not _window_active(client, now):
                raise IdentityResolutionError("client_mapping_unavailable", "client mapping is not active")
            caller = self._repository.get_caller(connection, tenant_scope.tenant_id, str(client["caller_id"]))
            if caller is None or caller["state"] != IdentityState.ACTIVE.value or not _window_active(caller, now):
                raise IdentityResolutionError("caller_unavailable", "caller is not active")
            client_record = client_mapping_record(
                str(client["mapping_id"]),
                str(client["client_id"]),
                str(client["caller_id"]),
                state=IdentityState.ACTIVE,
                revision=int(client["revision"]),
                not_before=client["not_before"],
                valid_until=client["valid_until"],
            )
            caller_snapshot = caller_record(
                str(caller["caller_id"]),
                state=IdentityState.ACTIVE,
                revision=int(caller["revision"]),
                not_before=caller["not_before"],
                valid_until=caller["valid_until"],
            )
            identity_revision = head.identity_revision
            identity_epoch = head.identity_epoch

            if expected_actor_kind == "CALLER_ONLY":
                principal = principal_context(
                    tenant_id=tenant_scope.tenant_id,
                    caller_id=str(caller["caller_id"]),
                    actor_kind="CALLER_ONLY",
                    client_id=str(client["client_id"]),
                    mapping_id=str(client["mapping_id"]),
                )
                digest = frozen_principal_digest(principal)
                return ResolvedPrincipal(
                    principal=principal,
                    principal_digest=digest,
                    identity_revision=identity_revision,
                    identity_epoch=identity_epoch,
                    org_units=(),
                    external_subject_digest=None,
                )

            mapping = self._repository.get_external_mapping_by_subject(
                connection,
                tenant_scope.tenant_id,
                verified_identity.issuer,
                verified_identity.subject,
            )
            if mapping is None or mapping["state"] != IdentityState.ACTIVE.value or not _window_active(mapping, now):
                raise IdentityResolutionError("external_mapping_unavailable", "external identity mapping is not active")
            user = self._repository.get_user(connection, tenant_scope.tenant_id, str(mapping["user_id"]))
            if user is None or user["state"] != IdentityState.ACTIVE.value or not _window_active(user, now):
                raise IdentityResolutionError("user_unavailable", "mapped user is not active")

            memberships = self._repository.list_memberships_for_user(
                connection, tenant_scope.tenant_id, str(user["user_id"])
            )
            valid = [
                item
                for item in memberships
                if item["state"] == IdentityState.ACTIVE.value and _window_active(item, now)
            ]
            if membership_id is not None:
                valid = [item for item in valid if item["membership_id"] == membership_id]
            if not valid:
                raise IdentityResolutionError("membership_unavailable", "no active membership matches")
            if len(valid) != 1:
                raise IdentityResolutionError("membership_ambiguous", "multiple active memberships require trusted selection")
            membership = valid[0]
            org_ids = sorted(str(value) for value in membership["org_unit_ids"])
            if not org_ids:
                raise IdentityResolutionError("org_unit_unavailable", "membership has no org unit")
            org_rows: list[dict[str, Any]] = []
            org_snapshots: list[dict[str, Any]] = []
            for org_id in org_ids:
                org = self._repository.get_org_unit(connection, tenant_scope.tenant_id, org_id)
                if org is None or org["state"] != IdentityState.ACTIVE.value or not _window_active(org, now):
                    raise IdentityResolutionError("org_unit_unavailable", "membership org unit is not active")
                org_rows.append(org)
                org_snapshots.append(
                    org_unit_record(
                        tenant_scope.tenant_id,
                        org_id,
                        state=IdentityState.ACTIVE,
                        revision=int(org["revision"]),
                        not_before=org["not_before"],
                        valid_until=org["valid_until"],
                    )
                )

            user_snapshot = user_record(
                str(user["user_id"]),
                state=IdentityState.ACTIVE,
                revision=int(user["revision"]),
                not_before=user["not_before"],
                valid_until=user["valid_until"],
            )
            membership_snapshot = membership_record(
                str(membership["membership_id"]),
                str(user["user_id"]),
                org_ids,
                state=IdentityState.ACTIVE,
                revision=int(membership["revision"]),
                not_before=membership["not_before"],
                valid_until=membership["valid_until"],
            )
            selector_snapshot = {
                "schema": "omni.foundation.identity-snapshot.v1",
                "contract_version": "1.0",
                "scope": {
                    "scope_type": "TENANT",
                    "tenant_id": tenant_scope.tenant_id,
                    "caller_id": None,
                    "scope_key": "tenant:" + tenant_scope.tenant_id,
                },
                "identity_revision": str(identity_revision),
                "identity_epoch": str(identity_epoch),
                "issued_at": canonical_time(now),
                "not_before": canonical_time(now - timedelta(seconds=1)),
                "valid_until": canonical_time(now + timedelta(seconds=1)),
                "max_stale_ms": 300_000,
                "clients": [client_record],
                "callers": [caller_snapshot],
                "users": [user_snapshot],
                "memberships": [membership_snapshot],
                "org_units": org_snapshots,
                "sessions": [],
                "delegations": [],
                "content_digest": "sha256:" + "0" * 64,
                "content_signatures": ["a.b.c"],
            }
            try:
                match_org_unit(
                    selector_snapshot,
                    membership_id=str(membership["membership_id"]),
                    org_unit_ids=org_ids,
                    tenant_id=tenant_scope.tenant_id,
                    effective_now=now,
                )
            except ContractError as error:
                raise IdentityResolutionError(
                    "org_unit_selector_rejected", "frozen org unit selector rejected the identity"
                ) from error

            principal = principal_context(
                tenant_id=tenant_scope.tenant_id,
                caller_id=str(caller["caller_id"]),
                actor_kind="END_USER",
                client_id=str(client["client_id"]),
                mapping_id=str(client["mapping_id"]),
                user_id=str(user["user_id"]),
                membership_id=str(membership["membership_id"]),
                org_unit_ids=org_ids,
            )
            digest = frozen_principal_digest(principal)
            return ResolvedPrincipal(
                principal=principal,
                principal_digest=digest,
                identity_revision=identity_revision,
                identity_epoch=identity_epoch,
                org_units=tuple(org_snapshots),
                external_subject_digest=verified_identity.subject_digest,
            )
