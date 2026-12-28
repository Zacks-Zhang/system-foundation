from __future__ import annotations

import asyncio
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any, Awaitable, Callable, ClassVar, Mapping, Protocol, Sequence, TypeVar, runtime_checkable

from foundation_sdk.contract import ContractError


_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
_CAPABILITY = re.compile(r"urn:omni:capability:(?:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*|tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*):[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*", re.ASCII)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
MAX_REVISION = (1 << 64) - 1
T = TypeVar("T")


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _revision(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_REVISION:
        raise _invalid(f"{label} must be an unsigned 64-bit integer")
    return value


def _positive_int(value: object, label: str, *, allow_zero: bool = False) -> int:
    minimum = 0 if allow_zero else 1
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise _invalid(f"{label} must be an integer >= {minimum}")
    return value


def _aware_time(value: object, label: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise _invalid(f"{label} must be a timezone-aware datetime")
    return value.astimezone(timezone.utc)


class KeyPurpose(str, Enum):
    CONTEXT_ENVELOPE = "context_envelope"
    ASYNC_CONTEXT_RECORD = "async_context_record"
    DELEGATION_GRANT = "delegation_grant"
    AUDIT_RECORD = "audit_record"
    USAGE_RECORD = "usage_record"
    CLOUD_EVENT = "cloud_event"


class EndpointPurpose(str, Enum):
    BOOTSTRAP = "bootstrap"
    ATTESTATION = "attestation"
    SNAPSHOT = "snapshot"


class ReplayDisposition(str, Enum):
    NEW = "new"
    REPLAY = "replay"
    CONFLICT = "conflict"


class OutboxLeaseResult(str, Enum):
    APPLIED = "applied"
    LEASE_LOST = "lease_lost"


class DeliveryResult(str, Enum):
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    RETRYABLE = "retryable"
    UNKNOWN = "unknown"


class TransactionContext(Protocol):
    """Opaque business unit-of-work handle copied by reference to an outbox."""


@dataclass(frozen=True, slots=True)
class OutboxLease:
    lease_id: str
    owner_id: str
    fence: int
    expires_at: datetime

    def __post_init__(self) -> None:
        for label in ("lease_id", "owner_id"):
            value = getattr(self, label)
            if not isinstance(value, str) or not _ID.fullmatch(value):
                raise _invalid(f"{label} must be a canonical id")
        if isinstance(self.fence, bool) or not isinstance(self.fence, int) or not 0 <= self.fence <= MAX_REVISION:
            raise _invalid("outbox lease fence must be an unsigned 64-bit integer")
        expires_at = _aware_time(self.expires_at, "expires_at")
        object.__setattr__(self, "expires_at", expires_at)


def _freeze_outbox_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze_outbox_value(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_outbox_value(item) for item in value)
    return value


class _OutboxBatch:
    lease: OutboxLease
    events: Sequence[Mapping[str, Any]]

    def __post_init__(self) -> None:
        if not isinstance(self.lease, OutboxLease):
            raise _invalid("outbox batch lease must be OutboxLease")
        if isinstance(self.events, (str, bytes, bytearray)) or not isinstance(self.events, Sequence):
            raise _invalid("outbox batch events must be a sequence of mappings")
        if any(not isinstance(event, Mapping) for event in self.events):
            raise _invalid("outbox batch events must be mappings")
        object.__setattr__(self, "events", tuple(_freeze_outbox_value(event) for event in self.events))


@dataclass(frozen=True, slots=True)
class AuditOutboxBatch(_OutboxBatch):
    lease: OutboxLease
    events: Sequence[Mapping[str, Any]]


@dataclass(frozen=True, slots=True)
class UsageOutboxBatch(_OutboxBatch):
    lease: OutboxLease
    events: Sequence[Mapping[str, Any]]


@dataclass(frozen=True, slots=True)
class PortBinding:
    trust_domain: str
    service_id: str
    workload_id: str

    def __post_init__(self) -> None:
        for label in ("trust_domain", "service_id", "workload_id"):
            value = getattr(self, label)
            if not isinstance(value, str) or not _ID.fullmatch(value):
                raise _invalid(f"{label} must be a canonical id")


class Cancellation:
    """Cooperative cancellation passed explicitly to every asynchronous port."""

    __slots__ = ("_event", "_reason")

    def __init__(self) -> None:
        self._event = asyncio.Event()
        self._reason = "cancelled"

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    @property
    def reason(self) -> str:
        return self._reason

    def cancel(self, reason: str = "cancelled") -> None:
        if self._event.is_set():
            return
        if not isinstance(reason, str) or not reason or len(reason) > 256:
            raise _invalid("cancellation reason must be a non-empty bounded string")
        self._reason = reason
        self._event.set()

    def raise_if_cancelled(self) -> None:
        if self.cancelled:
            raise _invalid(f"operation cancelled: {self.reason}", "cancelled")

    async def wait(self) -> None:
        await self._event.wait()


@dataclass(frozen=True, slots=True)
class Deadline:
    """Absolute deadline in the clock's monotonic nanosecond domain."""

    monotonic_deadline_ns: int

    def __post_init__(self) -> None:
        if isinstance(self.monotonic_deadline_ns, bool) or not isinstance(self.monotonic_deadline_ns, int):
            raise _invalid("monotonic deadline must be an integer")
        if self.monotonic_deadline_ns < 0:
            raise _invalid("monotonic deadline must be non-negative")

    @classmethod
    def from_timeout_ms(cls, timeout_ms: int, *, monotonic_now_ns: int) -> "Deadline":
        timeout_ns = _positive_int(timeout_ms, "timeout_ms") * 1_000_000
        if isinstance(monotonic_now_ns, bool) or not isinstance(monotonic_now_ns, int) or monotonic_now_ns < 0:
            raise _invalid("monotonic_now_ns must be a non-negative integer")
        return cls(monotonic_now_ns + timeout_ns)

    def remaining_ns(self, monotonic_now_ns: int) -> int:
        if isinstance(monotonic_now_ns, bool) or not isinstance(monotonic_now_ns, int):
            raise _invalid("monotonic_now_ns must be an integer")
        return self.monotonic_deadline_ns - monotonic_now_ns

    def ensure_open(self, monotonic_now_ns: int, cancellation: Cancellation) -> None:
        cancellation.raise_if_cancelled()
        if self.remaining_ns(monotonic_now_ns) <= 0:
            raise _invalid("operation deadline exceeded", "timeout")


@dataclass(frozen=True, slots=True)
class Signature:
    key_ref: str
    purpose: KeyPurpose
    algorithm: str
    value: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.key_ref, str) or not self.key_ref or len(self.key_ref) > 512:
            raise _invalid("key_ref must be a non-empty bounded string")
        if not isinstance(self.purpose, KeyPurpose):
            raise _invalid("signature purpose must be a restricted KeyPurpose")
        if self.algorithm != "EdDSA":
            raise _invalid("KeyProvider may only return EdDSA signatures")
        if not isinstance(self.value, bytes) or len(self.value) != 64:
            raise _invalid("Ed25519 signature bytes must be exactly 64 bytes", "integrity_error")


@dataclass(frozen=True, slots=True)
class KeyMetadata:
    key_ref: str
    public_jwk: Mapping[str, str]
    thumbprint: str
    purposes: frozenset[KeyPurpose]

    def __post_init__(self) -> None:
        if not isinstance(self.key_ref, str) or not self.key_ref or len(self.key_ref) > 512:
            raise _invalid("key_ref must be a non-empty bounded string")
        if not isinstance(self.public_jwk, Mapping) or not self.public_jwk:
            raise _invalid("public_jwk must be a non-empty mapping")
        jwk = dict(self.public_jwk)
        if set(jwk) != {"kty", "crv", "x"} or any(not isinstance(value, str) for value in jwk.values()):
            raise _invalid("public_jwk must be a closed Ed25519 JWK")
        if not isinstance(self.thumbprint, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{43}", self.thumbprint, re.ASCII
        ):
            raise _invalid("thumbprint must be a canonical RFC 7638 thumbprint")
        from foundation_sdk.trust import public_key_thumbprint

        if public_key_thumbprint(jwk) != self.thumbprint:
            raise _invalid("thumbprint does not match public_jwk", "integrity_error")
        if not isinstance(self.purposes, frozenset) or not self.purposes or not all(
            isinstance(item, KeyPurpose) for item in self.purposes
        ):
            raise _invalid("KeyMetadata purposes must be a non-empty restricted set")
        object.__setattr__(self, "public_jwk", MappingProxyType(jwk))


@dataclass(frozen=True, slots=True)
class SnapshotWatermark:
    policy_revision: int
    policy_head_revision: int
    identity_revision: int
    identity_epoch: int
    trust_revision: int
    trust_epoch: int
    registration_revision: int
    revocation_ordinal: int
    digest: str

    def __post_init__(self) -> None:
        for label in (
            "policy_revision",
            "policy_head_revision",
            "identity_revision",
            "identity_epoch",
            "trust_revision",
            "trust_epoch",
            "registration_revision",
            "revocation_ordinal",
        ):
            _revision(getattr(self, label), label)
        if not isinstance(self.digest, str) or not _DIGEST.fullmatch(self.digest):
            raise _invalid("watermark digest must be a canonical sha256 digest")

    def ordered_values(self) -> tuple[int, ...]:
        return (
            self.policy_revision,
            self.policy_head_revision,
            self.identity_revision,
            self.identity_epoch,
            self.trust_revision,
            self.trust_epoch,
            self.registration_revision,
            self.revocation_ordinal,
        )


def ensure_watermark_not_lower(previous: SnapshotWatermark | None, candidate: SnapshotWatermark) -> None:
    if not isinstance(candidate, SnapshotWatermark):
        raise _invalid("candidate watermark must be SnapshotWatermark")
    if previous is None:
        return
    if not isinstance(previous, SnapshotWatermark):
        raise _invalid("previous watermark must be SnapshotWatermark")
    old = previous.ordered_values()
    new = candidate.ordered_values()
    if any(left > right for left, right in zip(old, new, strict=True)):
        raise _invalid("snapshot watermark regressed", "revision_conflict")
    if old == new and previous.digest != candidate.digest:
        raise _invalid("same snapshot watermark cannot change digest", "integrity_error")


@dataclass(frozen=True, slots=True)
class VerifiedMaterialBundle:
    """Material constructed by Runtime only after the injected authority verified it."""

    snapshot_bytes: bytes
    snapshot_digest: str
    watermark: SnapshotWatermark
    trust_domain: str
    service_id: str
    workload_id: str
    attestation_id: str
    issued_at: datetime
    valid_until: datetime
    max_stale_ms: int
    capabilities: frozenset[str]

    def __post_init__(self) -> None:
        if not isinstance(self.snapshot_bytes, bytes) or not self.snapshot_bytes:
            raise _invalid("snapshot_bytes must be non-empty bytes")
        if not isinstance(self.snapshot_digest, str) or not _DIGEST.fullmatch(self.snapshot_digest):
            raise _invalid("snapshot_digest must be a canonical sha256 digest")
        if "sha256:" + hashlib.sha256(self.snapshot_bytes).hexdigest() != self.snapshot_digest:
            raise _invalid("snapshot_digest does not match snapshot_bytes", "integrity_error")
        if not isinstance(self.watermark, SnapshotWatermark):
            raise _invalid("watermark must be SnapshotWatermark")
        if self.snapshot_digest != self.watermark.digest:
            raise _invalid("snapshot digest differs from watermark digest", "integrity_error")
        PortBinding(self.trust_domain, self.service_id, self.workload_id)
        if not isinstance(self.attestation_id, str) or not self.attestation_id or len(self.attestation_id) > 128:
            raise _invalid("attestation_id must be a bounded non-empty string")
        issued = _aware_time(self.issued_at, "issued_at")
        valid = _aware_time(self.valid_until, "valid_until")
        if issued >= valid:
            raise _invalid("material validity window is empty", "integrity_error")
        object.__setattr__(self, "issued_at", issued)
        object.__setattr__(self, "valid_until", valid)
        _positive_int(self.max_stale_ms, "max_stale_ms", allow_zero=True)
        if not isinstance(self.capabilities, frozenset) or any(
            not isinstance(item, str)
            or len(item) > 512
            or not _CAPABILITY.fullmatch(item)
            for item in self.capabilities
        ):
            raise _invalid("capabilities must be a frozenset of canonical capability ids")


@dataclass(frozen=True, slots=True)
class CoreEndpoint:
    purpose: EndpointPurpose
    uri: str

    def __post_init__(self) -> None:
        if not isinstance(self.purpose, EndpointPurpose):
            raise _invalid("endpoint purpose must be EndpointPurpose")
        if not isinstance(self.uri, str) or not self.uri or len(self.uri) > 2048:
            raise _invalid("endpoint uri must be a bounded non-empty string")


@dataclass(frozen=True, slots=True)
class HttpRequest:
    purpose: EndpointPurpose
    method: str
    uri: str
    headers: tuple[tuple[str, str], ...]
    body: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.purpose, EndpointPurpose):
            raise _invalid("request purpose must be EndpointPurpose")
        if self.method not in {"GET", "POST"}:
            raise _invalid("HttpTransport supports only GET and POST")
        if not isinstance(self.uri, str) or not self.uri or len(self.uri) > 2048:
            raise _invalid("request uri must be a bounded non-empty string")
        if not isinstance(self.headers, tuple) or any(
            not isinstance(item, tuple)
            or len(item) != 2
            or not all(isinstance(part, str) and part and "\r" not in part and "\n" not in part for part in item)
            for item in self.headers
        ):
            raise _invalid("headers must be safe string pairs")
        if not isinstance(self.body, bytes):
            raise _invalid("request body must be bytes")


@dataclass(frozen=True, slots=True)
class HttpLimits:
    pool_ms: int
    connect_ms: int
    write_ms: int
    read_ms: int
    total_ms: int
    max_request_bytes: int
    max_response_bytes: int

    def __post_init__(self) -> None:
        stages = (self.pool_ms, self.connect_ms, self.write_ms, self.read_ms, self.total_ms)
        if any(isinstance(value, bool) or not isinstance(value, int) or value <= 0 for value in stages):
            raise _invalid("HTTP stage budgets must be finite positive integer milliseconds")
        for label in ("pool_ms", "connect_ms", "write_ms", "read_ms"):
            if getattr(self, label) > self.total_ms:
                raise _invalid(f"{label} exceeds total_ms")
        _positive_int(self.max_request_bytes, "max_request_bytes")
        _positive_int(self.max_response_bytes, "max_response_bytes")


@dataclass(frozen=True, slots=True)
class HttpStageTimings:
    pool_ms: int
    connect_ms: int
    write_ms: int
    read_ms: int
    total_ms: int

    def __post_init__(self) -> None:
        for label in ("pool_ms", "connect_ms", "write_ms", "read_ms", "total_ms"):
            value = getattr(self, label)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise _invalid(f"HTTP {label} timing must be a non-negative integer")


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    timings: HttpStageTimings

    def __post_init__(self) -> None:
        if isinstance(self.status, bool) or not isinstance(self.status, int) or not 100 <= self.status <= 599:
            raise _invalid("HTTP status must be in 100..599")
        if not isinstance(self.headers, tuple) or any(
            not isinstance(item, tuple)
            or len(item) != 2
            or not all(isinstance(part, str) and part and "\r" not in part and "\n" not in part for part in item)
            for item in self.headers
        ):
            raise _invalid("response headers must be safe string pairs")
        if not isinstance(self.body, bytes):
            raise _invalid("response body must be bytes")
        if not isinstance(self.timings, HttpStageTimings):
            raise _invalid("response timings must be HttpStageTimings")


@runtime_checkable
class Clock(Protocol):
    def wall_time(self) -> datetime: ...

    def monotonic(self) -> int: ...


@runtime_checkable
class KeyProvider(Protocol):
    binding: PortBinding
    purposes: frozenset[KeyPurpose]
    production_backed: bool

    async def sign(
        self,
        key_ref: str,
        payload: bytes,
        purpose: KeyPurpose,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> Signature: ...

    async def public_metadata(
        self,
        key_ref: str,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> KeyMetadata: ...


@runtime_checkable
class SnapshotStore(Protocol):
    binding: PortBinding
    production_backed: bool
    persistent: bool
    atomic_compare_and_save: bool

    async def load(
        self,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> VerifiedMaterialBundle | None: ...

    async def compare_and_save(
        self,
        expected_watermark: SnapshotWatermark | None,
        bundle: VerifiedMaterialBundle,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> SnapshotWatermark: ...


@runtime_checkable
class ReplayStore(Protocol):
    binding: PortBinding
    production_backed: bool
    persistent_cross_instance: bool
    atomic: bool

    async def consume(
        self,
        namespace: str,
        key: str,
        binding_digest: str,
        ttl: timedelta,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> ReplayDisposition: ...


@runtime_checkable
class HttpTransport(Protocol):
    binding: PortBinding
    purposes: frozenset[EndpointPurpose]
    production_backed: bool

    async def send(
        self,
        request: HttpRequest,
        limits: HttpLimits,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> HttpResponse: ...


@runtime_checkable
class AuditOutboxPort(Protocol):
    kind: ClassVar[str] = "audit"

    async def append(
        self,
        tx: TransactionContext,
        event: Mapping[str, Any],
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> None: ...

    async def lease_batch(
        self,
        owner_id: str,
        limit: int,
        lease_ttl: timedelta,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> AuditOutboxBatch | None: ...

    async def ack(
        self,
        lease: OutboxLease,
        event_ids: Sequence[str],
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> OutboxLeaseResult: ...

    async def nack(
        self,
        lease: OutboxLease,
        event_ids: Sequence[str],
        *,
        reason_code: str,
        retryable: bool,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> OutboxLeaseResult: ...


@runtime_checkable
class UsageOutboxPort(Protocol):
    kind: ClassVar[str] = "usage"

    async def append(
        self,
        tx: TransactionContext,
        event: Mapping[str, Any],
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> None: ...

    async def lease_batch(
        self,
        owner_id: str,
        limit: int,
        lease_ttl: timedelta,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> UsageOutboxBatch | None: ...

    async def ack(
        self,
        lease: OutboxLease,
        event_ids: Sequence[str],
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> OutboxLeaseResult: ...

    async def nack(
        self,
        lease: OutboxLease,
        event_ids: Sequence[str],
        *,
        reason_code: str,
        retryable: bool,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> OutboxLeaseResult: ...


@runtime_checkable
class OutboxSender(Protocol):
    async def send(
        self,
        event: Mapping[str, Any],
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> DeliveryResult: ...


def _digest_bytes(value: bytes) -> str:
    import hashlib

    return "sha256:" + hashlib.sha256(value).hexdigest()


def _monotonic_sample(clock: Clock, label: str) -> int:
    try:
        value = clock.monotonic()
    except ContractError:
        raise
    except TimeoutError:
        raise _invalid(
            f"{label} monotonic clock raised TimeoutError", "timeout"
        ) from None
    except Exception as error:
        raise _invalid(
            f"{label} monotonic clock raised {type(error).__name__}",
            "unavailable",
        ) from None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise _invalid(
            f"{label} monotonic clock must return a non-negative integer nanosecond value",
            "clock_regression",
        )
    return value


def _ensure_monotonic_progress(started: int, finished: int, label: str) -> None:
    for value in (started, finished):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise _invalid(f"{label} monotonic samples must be non-negative integers")
    if finished < started:
        raise _invalid(f"{label} monotonic clock moved backwards", "clock_regression")


async def _await_port(
    port_name: str,
    operation: Callable[[], Awaitable[T]],
    *,
    clock: Clock,
    deadline: Deadline,
    cancellation: Cancellation,
) -> tuple[T, int, int]:
    started = _monotonic_sample(clock, port_name)
    deadline.ensure_open(started, cancellation)
    try:
        result = await operation()
    except ContractError:
        finished = _monotonic_sample(clock, port_name)
        _ensure_monotonic_progress(started, finished, port_name)
        cancellation.raise_if_cancelled()
        deadline.ensure_open(finished, cancellation)
        raise
    except asyncio.CancelledError:
        raise
    except Exception as error:
        finished = _monotonic_sample(clock, port_name)
        _ensure_monotonic_progress(started, finished, port_name)
        cancellation.raise_if_cancelled()
        deadline.ensure_open(finished, cancellation)
        code = "timeout" if isinstance(error, TimeoutError) else "unavailable"
        raise ContractError(
            code, f"{port_name} port raised {type(error).__name__}"
        ) from error
    finished = _monotonic_sample(clock, port_name)
    _ensure_monotonic_progress(started, finished, port_name)
    cancellation.raise_if_cancelled()
    deadline.ensure_open(finished, cancellation)
    return result, started, finished


def validate_replay_arguments(
    namespace: str,
    key: str,
    binding_digest: str,
    ttl: timedelta,
) -> None:
    if not isinstance(namespace, str) or not _ID.fullmatch(namespace):
        raise _invalid("replay namespace must be a canonical id")
    if not isinstance(key, str) or not 1 <= len(key) <= 512 or "\x00" in key:
        raise _invalid("replay key must be a bounded non-empty string")
    if not isinstance(binding_digest, str) or not _DIGEST.fullmatch(binding_digest):
        raise _invalid("binding_digest must be a canonical sha256 digest")
    if not isinstance(ttl, timedelta) or ttl <= timedelta(0) or ttl > timedelta(days=1):
        raise _invalid("replay ttl must be positive and at most one day")


async def consume_replay_once(
    store: ReplayStore,
    *,
    expected_binding: PortBinding,
    namespace: str,
    key: str,
    binding_digest: str,
    ttl: timedelta,
    clock: Clock,
    deadline: Deadline,
    cancellation: Cancellation,
) -> ReplayDisposition:
    """Admit only NEW; unavailable, REPLAY, CONFLICT and unknown results fail closed."""

    validate_replay_arguments(namespace, key, binding_digest, ttl)
    if store.binding != expected_binding:
        raise _invalid("ReplayStore binding differs from the configured resource binding")
    disposition, _, _ = await _await_port(
        "ReplayStore",
        lambda: store.consume(
            namespace,
            key,
            binding_digest,
            ttl,
            deadline=deadline,
            cancellation=cancellation,
        ),
        clock=clock,
        deadline=deadline,
        cancellation=cancellation,
    )
    if disposition is ReplayDisposition.NEW:
        return disposition
    if disposition is ReplayDisposition.REPLAY:
        raise _invalid("replay was already consumed", "replay_detected")
    if disposition is ReplayDisposition.CONFLICT:
        raise _invalid("replay binding conflicts with an existing consumption", "replay_conflict")
    raise _invalid("ReplayStore returned an unknown disposition", "integrity_error")


def validate_http_exchange(
    request: HttpRequest,
    limits: HttpLimits,
    response: HttpResponse,
    *,
    started_monotonic_ns: int,
    finished_monotonic_ns: int,
) -> None:
    if not isinstance(request, HttpRequest):
        raise _invalid("request must be HttpRequest")
    if not isinstance(limits, HttpLimits):
        raise _invalid("limits must be HttpLimits")
    if not isinstance(response, HttpResponse):
        raise _invalid("HttpTransport must return HttpResponse", "integrity_error")
    _ensure_monotonic_progress(started_monotonic_ns, finished_monotonic_ns, "HTTP")
    if len(request.body) > limits.max_request_bytes:
        raise _invalid("request body exceeds configured limit", "limit_exceeded")
    if len(response.body) > limits.max_response_bytes:
        raise _invalid("response body exceeds configured limit", "limit_exceeded")
    timings = response.timings
    for label in ("pool_ms", "connect_ms", "write_ms", "read_ms", "total_ms"):
        if getattr(timings, label) > getattr(limits, label):
            raise _invalid(f"HTTP {label} budget exceeded", "timeout")
    if timings.total_ms < max(
        timings.pool_ms + timings.connect_ms + timings.write_ms + timings.read_ms,
        timings.pool_ms,
        timings.connect_ms,
        timings.write_ms,
        timings.read_ms,
    ):
        raise _invalid("HTTP total timing is inconsistent with stage timings", "integrity_error")
    elapsed_ns = finished_monotonic_ns - started_monotonic_ns
    if elapsed_ns > limits.total_ms * 1_000_000:
        raise _invalid("HTTP call exceeded total deadline", "timeout")


async def call_http_transport(
    transport: HttpTransport,
    request: HttpRequest,
    limits: HttpLimits,
    *,
    clock: Clock,
    deadline: Deadline,
    cancellation: Cancellation,
) -> HttpResponse:
    if not isinstance(request, HttpRequest) or not isinstance(limits, HttpLimits):
        raise _invalid("HttpTransport call requires HttpRequest and HttpLimits")
    if request.purpose not in transport.purposes:
        raise _invalid("HTTP transport purpose is not allowed")
    response, started, finished = await _await_port(
        "HttpTransport",
        lambda: transport.send(request, limits, deadline=deadline, cancellation=cancellation),
        clock=clock,
        deadline=deadline,
        cancellation=cancellation,
    )
    validate_http_exchange(
        request,
        limits,
        response,
        started_monotonic_ns=started,
        finished_monotonic_ns=finished,
    )
    return response


async def sign_with_key_provider(
    provider: KeyProvider,
    key_ref: str,
    payload: bytes,
    purpose: KeyPurpose,
    *,
    clock: Clock,
    deadline: Deadline,
    cancellation: Cancellation,
) -> Signature:
    if not isinstance(key_ref, str) or not key_ref or len(key_ref) > 512:
        raise _invalid("key_ref must be a non-empty bounded string")
    if not isinstance(payload, bytes) or not payload or len(payload) > 16 * 1024 * 1024:
        raise _invalid("payload must be non-empty bounded bytes")
    if not isinstance(purpose, KeyPurpose) or purpose not in provider.purposes:
        raise _invalid("key purpose is not authorized for this provider", "forbidden")
    signature, _, _ = await _await_port(
        "KeyProvider",
        lambda: provider.sign(
            key_ref, payload, purpose, deadline=deadline, cancellation=cancellation
        ),
        clock=clock,
        deadline=deadline,
        cancellation=cancellation,
    )
    if not isinstance(signature, Signature) or signature.key_ref != key_ref or signature.purpose is not purpose:
        raise _invalid("KeyProvider result does not match the request", "integrity_error")
    return signature
