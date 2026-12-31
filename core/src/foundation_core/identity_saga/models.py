from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any
from urllib.parse import urlsplit

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize


UINT64_MAX = 18_446_744_073_709_551_615
TENANT_ID = re.compile(r"^[a-z][a-z0-9-]{0,55}$")
ENTITY_ID = re.compile(r"^[a-z][a-z0-9_-]{0,127}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
REALM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
WORKER_ID = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$")
ERROR_CODE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
SAGA_ID = re.compile(r"^saga_[0-9a-f]{32}$")
FINDING_ID = re.compile(r"^find_[0-9a-f]{64}$")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
PLACEHOLDER = re.compile(r"(?i)(?:change[_-]?me|replace[_-]?me|placeholder|^<.*>$)")

STABLE_ERROR_CODES = frozenset(
    {
        "configuration_error",
        "validation_error",
        "not_found",
        "idempotency_conflict",
        "state_conflict",
        "lease_lost",
        "keycloak_unavailable",
        "keycloak_auth_failed",
        "keycloak_conflict",
        "keycloak_protocol_error",
        "client_state_mismatch",
        "client_not_found",
        "mapping_state_mismatch",
        "evidence_mismatch",
        "evidence_expired",
        "evidence_not_yet_valid",
        "untrusted_observer",
        "caller_inactive",
        "mapping_outside_window",
        "invalid_transition",
        "revision_conflict",
        "secret_delivery_failed",
        "secret_delivery_conflict",
        "retry_limit_exceeded",
        "saga_deadline_exceeded",
        "integrity_error",
        "database_error",
        "identity_error",
    }
)
RETRYABLE_ERROR_CODES = frozenset(
    {
        "keycloak_unavailable",
        "database_error",
        "secret_delivery_failed",
    }
)
TERMINAL_STATES = frozenset({"COMPLETED", "ABORTED", "FAILED"})
ACTIVE_STATES = frozenset({"PENDING", "RUNNING", "COMPENSATING"})

MANAGED_BY_ATTRIBUTE = "foundation.managed_by"
MAPPING_ID_ATTRIBUTE = "foundation.mapping_id"
TENANT_ID_ATTRIBUTE = "foundation.tenant_id"
MANAGED_BY_VALUE = "foundation-saga"
AUDIENCE_MAPPER_NAME = "foundation-audience"
MANAGED_MAPPER_PREFIX = "foundation-"


class SagaError(RuntimeError):
    """Stable internal failure; messages never contain secrets or tokens."""

    def __init__(self, code: str, message: str) -> None:
        if code not in STABLE_ERROR_CODES:
            raise ValueError(f"unknown saga error code: {code}")
        super().__init__(message)
        self.code = code


class SagaKind(StrEnum):
    CREATE = "CREATE"
    ROTATE = "ROTATE"
    DISABLE = "DISABLE"


class SagaState(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPENSATING = "COMPENSATING"
    COMPLETED = "COMPLETED"
    ABORTED = "ABORTED"
    FAILED = "FAILED"


class SagaStage(StrEnum):
    REQUESTED = "REQUESTED"
    CLIENT_APPLIED = "CLIENT_APPLIED"
    MAPPING_PREPARED = "MAPPING_PREPARED"
    MAPPING_DISABLED = "MAPPING_DISABLED"
    ACTIVATED = "ACTIVATED"
    CLIENT_DISABLED = "CLIENT_DISABLED"


def canonical_time(value: datetime) -> str:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise SagaError("validation_error", "timestamp must be timezone-aware")
    utc = value.astimezone(timezone.utc)
    return utc.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical_digest(value: Any) -> str:
    try:
        raw = canonicalize(value)
    except ContractError:
        raise SagaError("validation_error", "value cannot be canonicalized") from None
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _require_text(value: Any, label: str, *, minimum: int = 1, maximum: int = 512) -> str:
    if (
        not isinstance(value, str)
        or not minimum <= len(value) <= maximum
        or CONTROL.search(value)
        or PLACEHOLDER.search(value)
    ):
        raise SagaError("validation_error", f"{label} is invalid")
    return value


def _require_identifier(value: Any, label: str, *, tenant: bool = False) -> str:
    pattern = TENANT_ID if tenant else ENTITY_ID
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise SagaError("validation_error", f"{label} is invalid")
    return value


def _require_canonical_time(value: Any, label: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise SagaError("validation_error", f"{label} must be timezone-aware")
    if value.utcoffset() != timedelta(0):
        raise SagaError("validation_error", f"{label} must be UTC")
    if value.microsecond % 1000 != 0:
        raise SagaError("validation_error", f"{label} must use millisecond precision")
    return value.astimezone(timezone.utc)


def _require_audience(value: Any) -> str:
    text = _require_text(value, "audience", maximum=512)
    if any(char.isspace() for char in text):
        raise SagaError("validation_error", "audience must not contain whitespace")
    return text


def _require_issuer(value: Any) -> str:
    text = _require_text(value, "issuer", maximum=2048)
    if any(char.isspace() for char in text) or "\\" in text:
        raise SagaError("validation_error", "issuer is invalid")
    try:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        parts.port
        username = parts.username
        password = parts.password
    except (ValueError, UnicodeError):
        raise SagaError("validation_error", "issuer is invalid") from None
    if scheme not in {"http", "https"} or not host:
        raise SagaError("validation_error", "issuer is invalid")
    if scheme == "http" and host not in {"127.0.0.1", "::1", "localhost"}:
        raise SagaError("validation_error", "issuer requires HTTPS outside loopback")
    if (
        username is not None
        or password is not None
        or parts.query
        or parts.fragment
        or text.endswith("/")
        or text.endswith("?")
        or text.endswith("#")
        or not parts.path.startswith("/")
        or "//" in parts.path
    ):
        raise SagaError("validation_error", "issuer is invalid")
    return text


@dataclass(frozen=True)
class KeycloakClientConfig:
    issuer: str
    realm: str
    client_id: str
    audience: str
    tenant_id: str
    mapping_id: str

    def __post_init__(self) -> None:
        issuer = _require_issuer(self.issuer)
        if not isinstance(self.realm, str) or REALM.fullmatch(self.realm) is None:
            raise SagaError("validation_error", "realm is invalid")
        _require_identifier(self.client_id, "client_id")
        _require_audience(self.audience)
        _require_identifier(self.tenant_id, "tenant_id", tenant=True)
        _require_identifier(self.mapping_id, "mapping_id")
        if not issuer.endswith(f"/realms/{self.realm}"):
            raise SagaError("validation_error", "issuer must end with the configured realm path")

    @property
    def managed_attributes(self) -> dict[str, str]:
        return {
            MANAGED_BY_ATTRIBUTE: MANAGED_BY_VALUE,
            MAPPING_ID_ATTRIBUTE: self.mapping_id,
            TENANT_ID_ATTRIBUTE: self.tenant_id,
        }

    def descriptor(self) -> dict[str, Any]:
        return {
            "schema": "foundation-core.keycloak-client-config.v1",
            "issuer": self.issuer,
            "realm": self.realm,
            "client_id": self.client_id,
            "enabled": True,
            "protocol": "openid-connect",
            "public_client": False,
            "standard_flow_enabled": False,
            "implicit_flow_enabled": False,
            "direct_access_grants_enabled": False,
            "service_accounts_enabled": True,
            "full_scope_allowed": False,
            "audience": self.audience,
            "attributes": self.managed_attributes,
            "audience_mapper": {
                "name": AUDIENCE_MAPPER_NAME,
                "protocol": "openid-connect",
                "protocol_mapper": "oidc-audience-mapper",
                "consent_required": False,
                "config": {
                    "included.client.audience": self.audience,
                    "id.token.claim": "false",
                    "access.token.claim": "true",
                    "introspection.token.claim": "true",
                },
            },
        }

    def canonical_bytes(self) -> bytes:
        try:
            return canonicalize(self.descriptor())
        except ContractError:
            raise SagaError("validation_error", "client configuration cannot be canonicalized") from None

    def digest(self) -> str:
        return "sha256:" + hashlib.sha256(self.canonical_bytes()).hexdigest()


def disable_config(issuer: str, realm: str, client_id: str) -> tuple[bytes, str]:
    issuer = _require_issuer(issuer)
    if not isinstance(realm, str) or REALM.fullmatch(realm) is None:
        raise SagaError("validation_error", "realm is invalid")
    _require_identifier(client_id, "client_id")
    descriptor = {
        "schema": "foundation-core.keycloak-client-disable.v1",
        "issuer": issuer,
        "realm": realm,
        "client_id": client_id,
        "enabled": False,
    }
    try:
        raw = canonicalize(descriptor)
    except ContractError:
        raise SagaError("validation_error", "disable configuration cannot be canonicalized") from None
    return raw, "sha256:" + hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class Readback:
    client_id: str
    client_uuid: str
    managed: bool
    enabled: bool
    config_digest: str | None
    projection_valid: bool

    def matches(self, expected_digest: str) -> bool:
        return self.managed and self.enabled and self.projection_valid and self.config_digest == expected_digest

    def as_dict(self) -> dict[str, Any]:
        return {
            "client_id": self.client_id,
            "enabled": self.enabled,
            "managed": self.managed,
            "projection_valid": self.projection_valid,
            "config_digest": self.config_digest,
        }


@dataclass(frozen=True)
class SagaRequest:
    kind: SagaKind | str
    tenant_id: str
    idempotency_key: str
    mapping_id: str | None = None
    client_id: str | None = None
    caller_id: str | None = None
    not_before: datetime | None = None
    valid_until: datetime | None = None
    audience: str | None = None
    secret_output_path: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.kind, (SagaKind, str)):
            raise SagaError("validation_error", "kind is invalid")
        try:
            kind = self.kind if isinstance(self.kind, SagaKind) else SagaKind(self.kind)
        except ValueError:
            raise SagaError("validation_error", "kind is invalid") from None
        object.__setattr__(self, "kind", kind)
        _require_identifier(self.tenant_id, "tenant_id", tenant=True)
        if (
            not isinstance(self.idempotency_key, str)
            or IDEMPOTENCY_KEY.fullmatch(self.idempotency_key) is None
            or PLACEHOLDER.search(self.idempotency_key)
        ):
            raise SagaError("validation_error", "idempotency_key is invalid")
        _require_identifier(self.client_id, "client_id")
        if self.mapping_id is not None:
            _require_identifier(self.mapping_id, "mapping_id")
        if kind is SagaKind.DISABLE:
            if (
                self.caller_id is not None
                or self.not_before is not None
                or self.valid_until is not None
                or self.audience is not None
                or self.secret_output_path is not None
            ):
                raise SagaError("validation_error", "DISABLE requests only accept client_id and optional mapping_id")
            return
        if self.mapping_id is None or self.caller_id is None:
            raise SagaError("validation_error", "CREATE and ROTATE require mapping_id and caller_id")
        _require_identifier(self.caller_id, "caller_id")
        start = _require_canonical_time(self.not_before, "not_before")
        end = _require_canonical_time(self.valid_until, "valid_until")
        if end <= start:
            raise SagaError("validation_error", "valid_until must follow not_before")
        _require_audience(self.audience)
        path = _require_text(self.secret_output_path, "secret_output_path", maximum=4096)
        if not path.startswith("/") or "\x00" in path:
            raise SagaError("validation_error", "secret_output_path must be an absolute path")

    @property
    def normalized_kind(self) -> SagaKind:
        return self.kind if isinstance(self.kind, SagaKind) else SagaKind(self.kind)

    def fact(self) -> dict[str, Any]:
        kind = self.normalized_kind
        return {
            "schema": "foundation-core.client-saga-request.v1",
            "kind": kind.value,
            "tenant_id": self.tenant_id,
            "idempotency_key": self.idempotency_key,
            "mapping_id": self.mapping_id,
            "client_id": self.client_id,
            "caller_id": self.caller_id,
            "not_before": None if self.not_before is None else canonical_time(self.not_before),
            "valid_until": None if self.valid_until is None else canonical_time(self.valid_until),
            "audience": self.audience,
            "secret_output_path": self.secret_output_path,
        }

    def digest(self) -> str:
        return canonical_digest(self.fact())

    def saga_id(self) -> str:
        return derive_saga_id(self.tenant_id, self.normalized_kind, self.idempotency_key)


@dataclass(frozen=True)
class LeaseHandle:
    tenant_id: str
    work_kind: str
    work_id: str
    owner: str
    fencing: int


@dataclass(frozen=True)
class SagaRecord:
    tenant_id: str
    saga_id: str
    kind: SagaKind
    state: SagaState
    stage: SagaStage
    revision: int
    request_digest: str
    config_digest: str
    mapping_id: str | None
    client_id: str
    caller_id: str | None
    mapping_revision: int | None
    attempts: int
    last_error_code: str | None
    lease_fencing: int | None
    replayed: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "saga_id": self.saga_id,
            "kind": self.kind.value,
            "state": self.state.value,
            "stage": self.stage.value,
            "revision": self.revision,
            "request_digest": self.request_digest,
            "config_digest": self.config_digest,
            "mapping_id": self.mapping_id,
            "client_id": self.client_id,
            "caller_id": self.caller_id,
            "mapping_revision": self.mapping_revision,
            "attempts": self.attempts,
            "last_error_code": self.last_error_code,
            "lease_fencing": self.lease_fencing,
            "replayed": self.replayed,
        }


@dataclass(frozen=True)
class SagaOutcome:
    tenant_id: str
    saga_id: str
    outcome: str
    state: SagaState
    stage: SagaStage
    revision: int
    lease_fencing: int
    last_error_code: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "saga_id": self.saga_id,
            "outcome": self.outcome,
            "state": self.state.value,
            "stage": self.stage.value,
            "revision": self.revision,
            "lease_fencing": self.lease_fencing,
            "last_error_code": self.last_error_code,
        }


@dataclass(frozen=True)
class RunReport:
    worker_id: str
    claimed: int
    completed: int
    aborted: int
    failed: int
    retried: int
    lease_lost: int
    outcomes: tuple[SagaOutcome, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "claimed": self.claimed,
            "completed": self.completed,
            "aborted": self.aborted,
            "failed": self.failed,
            "retried": self.retried,
            "lease_lost": self.lease_lost,
            "outcomes": [outcome.as_dict() for outcome in self.outcomes],
        }


@dataclass(frozen=True)
class ReconciliationReport:
    worker_id: str
    tenant_id: str
    realm: str
    skipped: bool
    run_id: str | None
    state: str | None
    scanned_mappings: int
    scanned_clients: int
    skipped_unmanaged: int
    finding_count: int
    new_finding_count: int
    remediation_saga_ids: tuple[str, ...]
    last_error_code: str | None

    def as_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "tenant_id": self.tenant_id,
            "realm": self.realm,
            "skipped": self.skipped,
            "run_id": self.run_id,
            "state": self.state,
            "scanned_mappings": self.scanned_mappings,
            "scanned_clients": self.scanned_clients,
            "skipped_unmanaged": self.skipped_unmanaged,
            "finding_count": self.finding_count,
            "new_finding_count": self.new_finding_count,
            "remediation_saga_ids": list(self.remediation_saga_ids),
            "last_error_code": self.last_error_code,
        }


@dataclass(frozen=True)
class ReconciliationRunReport:
    reports: tuple[ReconciliationReport, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"reports": [report.as_dict() for report in self.reports]}


@dataclass(frozen=True)
class FindingFact:
    tenant_id: str
    kind: str
    client_id: str
    mapping_id: str | None
    mapping_revision: int | None
    observed_config_digest: str | None
    observed_enabled: bool

    def fact(self) -> dict[str, Any]:
        return {
            "schema": "foundation-core.reconciliation-finding.v1",
            "tenant_id": self.tenant_id,
            "kind": self.kind,
            "client_id": self.client_id,
            "mapping_id": self.mapping_id,
            "mapping_revision": self.mapping_revision,
            "observed_config_digest": self.observed_config_digest,
            "observed_enabled": self.observed_enabled,
        }

    def finding_id(self) -> str:
        seed = canonicalize(self.fact())
        return "find_" + hashlib.sha256(seed).hexdigest()

    def remediation_request_digest(self) -> str:
        return canonical_digest(
            {
                "schema": "foundation-core.reconciliation-remediation.v1",
                "finding": self.fact(),
            }
        )


def is_retryable(code: str) -> bool:
    return code in RETRYABLE_ERROR_CODES


def derive_saga_id(tenant_id: str, kind: SagaKind | str, idempotency_key: str) -> str:
    kind_value = kind.value if isinstance(kind, SagaKind) else str(kind)
    seed = canonicalize(
        {
            "schema": "foundation-core.client-saga-id.v1",
            "tenant_id": tenant_id,
            "kind": kind_value,
            "idempotency_key": idempotency_key,
        }
    )
    return "saga_" + hashlib.sha256(seed).hexdigest()[:32]
