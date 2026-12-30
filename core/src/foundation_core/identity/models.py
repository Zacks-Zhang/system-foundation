from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal, Mapping

from foundation_contract.identity_context import (
    external_subject_digest as contract_external_subject_digest,
    principal_context_digest as contract_principal_context_digest,
)
from foundation_contract.jsonio import canonicalize
from foundation_contract import ContractError


UINT64_MAX = 18_446_744_073_709_551_615
EVIDENCE_MAX_AGE_SECONDS = 300
CLOCK_SKEW_SECONDS = 30

_TENANT_ID = re.compile(r"^[a-z][a-z0-9-]{0,55}$")
_ENTITY_ID = re.compile(r"^[a-z][a-z0-9_-]{0,127}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


class IdentityError(RuntimeError):
    """Stable internal failure; messages never contain token or subject data."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class IdentityValidationError(IdentityError):
    pass


class IdentityNotFoundError(IdentityError):
    pass


class IdentityConflictError(IdentityError):
    pass


class IdentityResolutionError(IdentityError):
    pass


class IdempotencyConflictError(IdentityConflictError):
    pass


class IdentityStateError(IdentityError):
    pass


class IdentityState(StrEnum):
    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"
    REVOKED = "REVOKED"


class EntityKind(StrEnum):
    TENANT = "TENANT"
    ORG_UNIT = "ORG_UNIT"
    USER_PRINCIPAL = "USER_PRINCIPAL"
    EXTERNAL_IDENTITY_MAPPING = "EXTERNAL_IDENTITY_MAPPING"
    MEMBERSHIP = "MEMBERSHIP"
    CALLER = "CALLER"
    CLIENT_MAPPING = "CLIENT_MAPPING"


ActorKind = Literal["CALLER_ONLY", "END_USER"]


def _require_text(value: Any, label: str, *, maximum: int = 2048) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise IdentityValidationError("invalid_request", f"{label} is invalid")
    return value


def _require_identifier(value: Any, label: str, *, tenant: bool = False) -> str:
    pattern = _TENANT_ID if tenant else _ENTITY_ID
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise IdentityValidationError("invalid_request", f"{label} is invalid")
    return value


def _require_aware(value: Any, label: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise IdentityValidationError("invalid_request", f"{label} must be timezone-aware")
    return value.astimezone(timezone.utc)


def canonical_time(value: datetime) -> str:
    return _require_aware(value, "timestamp").isoformat(timespec="milliseconds").replace("+00:00", "Z")


def digest_bytes(value: bytes) -> str:
    import hashlib

    return "sha256:" + hashlib.sha256(value).hexdigest()


def canonical_digest(value: Any) -> str:
    return digest_bytes(canonicalize(value))


def check_revision(value: int, label: str = "revision") -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= UINT64_MAX:
        raise IdentityValidationError("invalid_revision", f"{label} is outside uint64")
    return value


@dataclass(frozen=True)
class CommandContext:
    tenant_id: str
    caller_id: str
    operation_id: str
    idempotency_key: str
    effective_now: datetime

    def __post_init__(self) -> None:
        _require_identifier(self.tenant_id, "tenant_id", tenant=True)
        _require_identifier(self.caller_id, "caller_id")
        _require_text(self.operation_id, "operation_id", maximum=256)
        _require_text(self.idempotency_key, "idempotency_key", maximum=256)
        _require_aware(self.effective_now, "effective_now")

    @property
    def now(self) -> datetime:
        return self.effective_now.astimezone(timezone.utc)


@dataclass(frozen=True)
class TrustedTenantScope:
    tenant_id: str
    issuer: str

    def __post_init__(self) -> None:
        _require_identifier(self.tenant_id, "tenant_id", tenant=True)
        _require_text(self.issuer, "issuer")


@dataclass(frozen=True)
class VerifiedOidcIdentity:
    issuer: str
    subject: str = field(repr=False)
    client_id: str
    audiences: tuple[str, ...]
    issued_at: datetime
    not_before: datetime
    expires_at: datetime
    token_type: str

    def __post_init__(self) -> None:
        _require_text(self.issuer, "issuer")
        _require_text(self.subject, "subject", maximum=512)
        _require_identifier(self.client_id, "client_id")
        if not isinstance(self.audiences, tuple) or not self.audiences:
            raise IdentityValidationError("invalid_identity", "audiences is invalid")
        for audience in self.audiences:
            _require_text(audience, "audience")
        _require_aware(self.issued_at, "issued_at")
        _require_aware(self.not_before, "not_before")
        _require_aware(self.expires_at, "expires_at")
        if self.expires_at <= self.not_before:
            raise IdentityValidationError("invalid_identity", "identity time window is empty")
        if self.token_type != "Bearer":
            raise IdentityValidationError("invalid_identity", "identity is not a Bearer access token")

    @property
    def subject_digest(self) -> str:
        try:
            return contract_external_subject_digest(
                {"issuer": self.issuer, "subject": self.subject}
            )
        except ContractError as error:
            raise IdentityValidationError("invalid_identity", "external subject is invalid") from error


@dataclass(frozen=True)
class ClientVerificationEvidence:
    issuer: str
    client_id: str
    caller_id: str
    mapping_id: str
    config_digest: str
    observed_at: datetime
    observer: str

    def __post_init__(self) -> None:
        _require_text(self.issuer, "evidence issuer")
        _require_identifier(self.client_id, "evidence client_id")
        _require_identifier(self.caller_id, "evidence caller_id")
        _require_identifier(self.mapping_id, "evidence mapping_id")
        if not isinstance(self.config_digest, str) or _DIGEST.fullmatch(self.config_digest) is None:
            raise IdentityValidationError("invalid_evidence", "evidence config_digest is invalid")
        _require_aware(self.observed_at, "evidence observed_at")
        _require_text(self.observer, "evidence observer", maximum=256)

    def as_dict(self) -> dict[str, str]:
        return {
            "issuer": self.issuer,
            "client_id": self.client_id,
            "caller_id": self.caller_id,
            "mapping_id": self.mapping_id,
            "config_digest": self.config_digest,
            "observed_at": canonical_time(self.observed_at),
            "observer": self.observer,
        }


@dataclass(frozen=True)
class MutationResult:
    entity_kind: EntityKind
    entity_id: str
    revision: int
    state: IdentityState
    identity_revision: int
    identity_epoch: int
    canonical_digest: str
    replayed: bool = False

    def as_dict(self, *, include_replayed: bool = False) -> dict[str, Any]:
        body: dict[str, Any] = {
            "entity_kind": self.entity_kind.value,
            "entity_id": self.entity_id,
            "revision": self.revision,
            "state": self.state.value,
            "identity_revision": self.identity_revision,
            "identity_epoch": self.identity_epoch,
            "canonical_digest": self.canonical_digest,
        }
        if include_replayed:
            body["replayed"] = self.replayed
        return body

    @classmethod
    def from_persisted(cls, body: Mapping[str, Any]) -> "MutationResult":
        try:
            return cls(
                entity_kind=EntityKind(str(body["entity_kind"])),
                entity_id=str(body["entity_id"]),
                revision=check_revision(body["revision"]),
                state=IdentityState(str(body["state"])),
                identity_revision=check_revision(body["identity_revision"], "identity_revision"),
                identity_epoch=check_revision(body["identity_epoch"], "identity_epoch"),
                canonical_digest=str(body["canonical_digest"]),
                replayed=True,
            )
        except (KeyError, TypeError, ValueError, IdentityValidationError) as error:
            raise IdentityConflictError("receipt_corrupt", "stored command receipt is invalid") from error


@dataclass(frozen=True)
class ResolvedPrincipal:
    principal: Mapping[str, Any]
    principal_digest: str
    identity_revision: int
    identity_epoch: int
    org_units: tuple[Mapping[str, Any], ...]
    external_subject_digest: str | None = None

    @property
    def principal_context(self) -> Mapping[str, Any]:
        return self.principal


def org_unit_record(
    tenant_id: str,
    org_unit_id: str,
    *,
    state: IdentityState,
    revision: int,
    not_before: datetime,
    valid_until: datetime,
) -> dict[str, Any]:
    return {
        "tenant_id": tenant_id,
        "org_unit_id": org_unit_id,
        "state": state.value,
        "revision": str(check_revision(revision)),
        "not_before": canonical_time(not_before),
        "valid_until": canonical_time(valid_until),
    }


def user_record(
    user_id: str,
    *,
    state: IdentityState,
    revision: int,
    not_before: datetime,
    valid_until: datetime,
) -> dict[str, Any]:
    return {
        "user_id": user_id,
        "state": state.value,
        "revision": str(check_revision(revision)),
        "not_before": canonical_time(not_before),
        "valid_until": canonical_time(valid_until),
    }


def caller_record(
    caller_id: str,
    *,
    state: IdentityState,
    revision: int,
    not_before: datetime,
    valid_until: datetime,
) -> dict[str, Any]:
    return {
        "caller_id": caller_id,
        "state": state.value,
        "revision": str(check_revision(revision)),
        "not_before": canonical_time(not_before),
        "valid_until": canonical_time(valid_until),
    }


def client_mapping_record(
    mapping_id: str,
    client_id: str,
    caller_id: str,
    *,
    state: IdentityState,
    revision: int,
    not_before: datetime,
    valid_until: datetime,
) -> dict[str, Any]:
    return {
        "mapping_id": mapping_id,
        "client_id": client_id,
        "caller_id": caller_id,
        "state": state.value,
        "revision": str(check_revision(revision)),
        "not_before": canonical_time(not_before),
        "valid_until": canonical_time(valid_until),
    }


def membership_record(
    membership_id: str,
    user_id: str,
    org_unit_ids: list[str] | tuple[str, ...],
    *,
    state: IdentityState,
    revision: int,
    not_before: datetime,
    valid_until: datetime,
) -> dict[str, Any]:
    return {
        "membership_id": membership_id,
        "user_id": user_id,
        "org_unit_ids": sorted(set(org_unit_ids)),
        "state": state.value,
        "revision": str(check_revision(revision)),
        "not_before": canonical_time(not_before),
        "valid_until": canonical_time(valid_until),
    }


def principal_context(
    *,
    tenant_id: str,
    caller_id: str,
    actor_kind: ActorKind,
    client_id: str,
    mapping_id: str,
    user_id: str | None = None,
    membership_id: str | None = None,
    org_unit_ids: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    if actor_kind == "CALLER_ONLY":
        end_user = None
    elif actor_kind == "END_USER":
        if user_id is None or membership_id is None or not org_unit_ids:
            raise IdentityValidationError("invalid_request", "END_USER principal requires membership")
        end_user = {
            "user_id": user_id,
            "membership_id": membership_id,
            "org_unit_ids": sorted(set(org_unit_ids)),
        }
    else:
        raise IdentityValidationError("invalid_request", "actor_kind is invalid")
    return {
        "schema": "omni.foundation.principal-context.v1",
        "contract_version": "1.0",
        "tenant_id": tenant_id,
        "caller_id": caller_id,
        "actor_kind": actor_kind,
        "client": {"client_id": client_id, "mapping_id": mapping_id},
        "end_user": end_user,
        "extensions": {},
    }


def frozen_principal_digest(value: Mapping[str, Any]) -> str:
    try:
        return contract_principal_context_digest(dict(value))
    except ContractError as error:
        raise IdentityValidationError("invalid_principal", "principal context violates the frozen contract") from error


def external_subject_digest(issuer: str, subject: str) -> str:
    try:
        return contract_external_subject_digest({"issuer": issuer, "subject": subject})
    except ContractError as error:
        raise IdentityValidationError("invalid_identity", "external subject is invalid") from error
