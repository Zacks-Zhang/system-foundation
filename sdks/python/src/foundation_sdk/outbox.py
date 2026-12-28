"""Transactional audit/usage outbox signing and bounded delivery.

This module owns no business transaction, durable outbox, signing key or network
client.  Those capabilities are supplied through the narrow injected ports in
``foundation_sdk.ports``.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Mapping, Sequence, cast

from .contract import ContractError, canonicalize, parse_json
from .http_events import (
    AUDIT_RECORD_DOMAIN,
    CLOUD_EVENT_DOMAIN,
    USAGE_RECORD_DOMAIN,
    validate_audit_record,
    validate_cloud_event,
    validate_usage_record,
)
from .ports.contracts import (
    AuditOutboxBatch,
    AuditOutboxPort,
    Cancellation,
    Clock,
    Deadline,
    DeliveryResult,
    KeyProvider,
    KeyPurpose,
    OutboxLease,
    OutboxLeaseResult,
    OutboxSender,
    UsageOutboxBatch,
    UsageOutboxPort,
    _await_port,
    sign_with_key_provider,
)


_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+", re.ASCII)
_AUDIT_RECORD_TYP = "omni-audit-record+jws"
_USAGE_RECORD_TYP = "omni-usage-record+jws"
_CLOUD_EVENT_TYP = "omni-cloud-event+jws"
_MAX_BATCH = 1_000
_MAX_LEASE_TTL = timedelta(days=1)
_UNSIGNED_PLACEHOLDER = "AA.AA.AA"


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


@dataclass(frozen=True, slots=True)
class DispatchRequest:
    owner_id: str
    limit: int
    lease_ttl: timedelta

    def __post_init__(self) -> None:
        if not isinstance(self.owner_id, str) or not _ID.fullmatch(self.owner_id):
            raise _invalid("owner_id must be a canonical id")
        if isinstance(self.limit, bool) or not isinstance(self.limit, int) or not 1 <= self.limit <= _MAX_BATCH:
            raise _invalid(f"limit must be between 1 and {_MAX_BATCH}")
        if not isinstance(self.lease_ttl, timedelta) or not timedelta(0) < self.lease_ttl <= _MAX_LEASE_TTL:
            raise _invalid("lease_ttl must be positive and at most one day")


@dataclass(frozen=True, slots=True)
class DispatchReport:
    leased: int
    sent: int
    acked: int
    nacked_retryable: int
    nacked_terminal: int
    lease_lost: int
    deferred: int

    def __post_init__(self) -> None:
        for label in (
            "leased",
            "sent",
            "acked",
            "nacked_retryable",
            "nacked_terminal",
            "lease_lost",
            "deferred",
        ):
            value = getattr(self, label)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise _invalid(f"{label} must be a non-negative integer")
        total = self.acked + self.nacked_retryable + self.nacked_terminal + self.lease_lost + self.deferred
        if total != self.leased:
            raise _invalid("dispatch report dispositions must sum to leased")
        if self.sent > self.leased:
            raise _invalid("dispatch report sent count cannot exceed leased")
        if self.sent < self.acked:
            raise _invalid("dispatch report sent count cannot be less than acked")


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return value


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode(segment: str, label: str) -> bytes:
    if not isinstance(segment, str) or _BASE64URL.fullmatch(segment) is None:
        raise _invalid(f"JWS {label} must be unpadded base64url", "integrity_error")
    try:
        decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except ValueError as error:
        raise _invalid(f"JWS {label} is not valid base64url", "integrity_error") from error
    if _encode(decoded) != segment:
        raise _invalid(f"JWS {label} is not canonical base64url", "integrity_error")
    return decoded


def _segments(value: Any) -> tuple[str, str, str]:
    if not isinstance(value, str) or len(value) > 16_384:
        raise _invalid("signature must be a bounded Compact JWS", "integrity_error")
    parts = value.split(".")
    if len(parts) != 3 or any(_BASE64URL.fullmatch(part) is None for part in parts):
        raise _invalid("signature must be a three-segment Compact JWS", "integrity_error")
    return parts[0], parts[1], parts[2]


def _without(value: Mapping[str, Any], field: str) -> dict[str, Any]:
    return {key: _plain(item) for key, item in value.items() if key != field}


def _protected_header(key_ref: str, typ: str, domain: str) -> dict[str, str]:
    if not isinstance(key_ref, str) or not _ID.fullmatch(key_ref):
        raise _invalid("key_ref must be a canonical JWS kid")
    return {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": domain,
        "kid": key_ref,
        "typ": typ,
    }


async def _sign_compact(
    body: Mapping[str, Any],
    *,
    domain: str,
    typ: str,
    purpose: KeyPurpose,
    key_provider: KeyProvider,
    key_ref: str,
    clock: Clock,
    deadline: Deadline,
    cancellation: Cancellation,
) -> str:
    header = _protected_header(key_ref, typ, domain)
    protected = _encode(canonicalize(header))
    encoded_payload = _encode(canonicalize(body))
    signature = await sign_with_key_provider(
        key_provider,
        key_ref,
        f"{protected}.{encoded_payload}".encode("ascii"),
        purpose,
        clock=clock,
        deadline=deadline,
        cancellation=cancellation,
    )
    return f"{protected}.{encoded_payload}.{_encode(signature.value)}"


def _validate_signature_set(
    value: Mapping[str, Any],
    *,
    domain: str,
    typ: str,
    signature_field: str,
) -> None:
    raw_signatures = value.get(signature_field)
    if signature_field == "omnisignature":
        if not isinstance(raw_signatures, str):
            raise _invalid("omnisignature must be a Compact JWS", "unauthenticated")
        signatures = [raw_signatures]
    else:
        if not isinstance(raw_signatures, list) or not 1 <= len(raw_signatures) <= 8:
            raise _invalid(f"{signature_field} must contain between one and eight signatures", "unauthenticated")
        signatures = raw_signatures
    payload_body = (
        _without(_without(value, signature_field), "record_digest")
        if signature_field == "signatures"
        else _without(value, signature_field)
    )
    payload = canonicalize(payload_body)
    keys: set[str] = set()
    for compact in signatures:
        protected, encoded_payload, encoded_signature = _segments(compact)
        try:
            header = parse_json(_decode(protected, "protected header"))
        except ContractError:
            raise
        if not isinstance(header, dict):
            raise _invalid("JWS protected header must be an object", "integrity_error")
        required_keys = {"alg", "contract_version", "digest_domain", "kid", "typ"}
        if not required_keys.issubset(header) or set(header) - (required_keys | {"b64", "crit"}):
            raise _invalid("JWS protected header is not the closed Ed25519 envelope", "integrity_error")
        if "b64" in header or "crit" in header:
            if header.get("crit") != ["b64"] or header.get("b64") is not True:
                raise _invalid("only registered crit=[b64] with b64=true is supported", "integrity_error")
        if (
            header["alg"] != "EdDSA"
            or header["contract_version"] != "1.0"
            or header["digest_domain"] != domain
            or header["typ"] != typ
            or not isinstance(header["kid"], str)
            or not _ID.fullmatch(header["kid"])
        ):
            raise _invalid("JWS protected header does not bind this contract object", "integrity_error")
        if header["kid"] in keys:
            raise _invalid("JWS signature set repeats a kid", "integrity_error")
        keys.add(header["kid"])
        if _decode(encoded_payload, "payload") != payload:
            raise _invalid("JWS payload is not the canonical signed object", "integrity_error")
        if len(_decode(encoded_signature, "signature")) != 64:
            raise _invalid("Ed25519 signature must contain 64 bytes", "integrity_error")


def _audit_attribute_allowlist(value: Any) -> list[str]:
    if not isinstance(value, dict) or value.get("schema") != "omni.foundation.audit-record.v1":
        return []
    attributes = value.get("attributes")
    return list(attributes) if isinstance(attributes, dict) else []


def _event_attribute_allowlist(value: Any) -> list[str]:
    if not isinstance(value, dict):
        return []
    return _audit_attribute_allowlist(value.get("data"))


async def sign_audit_record(
    value: Any,
    *,
    key_provider: KeyProvider,
    key_ref: str,
    clock: Clock,
    deadline: Deadline,
    cancellation: Cancellation,
) -> dict[str, Any]:
    """Return a signed AuditRecord copy without mutating ``value``."""

    candidate = _plain(value)
    if not isinstance(candidate, dict) or candidate.get("signatures") != []:
        raise _invalid("AuditRecord signing input must have an empty signatures array")
    parsed = validate_audit_record(
        candidate,
        allowed_attributes=_audit_attribute_allowlist(candidate),
        require_signatures=False,
    )
    if int(parsed["sequence"]) < 1:
        raise _invalid("AuditRecord sequence must be at least one", "integrity_error")
    compact = await _sign_compact(
        _without(_without(parsed, "signatures"), "record_digest"),
        domain=AUDIT_RECORD_DOMAIN,
        typ=_AUDIT_RECORD_TYP,
        purpose=KeyPurpose.AUDIT_RECORD,
        key_provider=key_provider,
        key_ref=key_ref,
        clock=clock,
        deadline=deadline,
        cancellation=cancellation,
    )
    signed = {**parsed, "signatures": [compact]}
    checked = validate_audit_record(signed, allowed_attributes=_audit_attribute_allowlist(signed))
    _validate_signature_set(
        checked,
        domain=AUDIT_RECORD_DOMAIN,
        typ=_AUDIT_RECORD_TYP,
        signature_field="signatures",
    )
    return checked


async def sign_usage_record(
    value: Any,
    *,
    key_provider: KeyProvider,
    key_ref: str,
    clock: Clock,
    deadline: Deadline,
    cancellation: Cancellation,
) -> dict[str, Any]:
    """Return a signed UsageRecord copy without mutating ``value``.

    Corrections require the original append-only ledger context.  Because this
    signature entry point has no trusted ledger input, it rejects corrections
    rather than accepting an unverifiable reference.
    """

    candidate = _plain(value)
    if not isinstance(candidate, dict) or candidate.get("signatures") != []:
        raise _invalid("UsageRecord signing input must have an empty signatures array")
    parsed = validate_usage_record(candidate, require_signatures=False)
    if int(parsed["sequence"]) < 1:
        raise _invalid("UsageRecord sequence must be at least one", "integrity_error")
    compact = await _sign_compact(
        _without(_without(parsed, "signatures"), "record_digest"),
        domain=USAGE_RECORD_DOMAIN,
        typ=_USAGE_RECORD_TYP,
        purpose=KeyPurpose.USAGE_RECORD,
        key_provider=key_provider,
        key_ref=key_ref,
        clock=clock,
        deadline=deadline,
        cancellation=cancellation,
    )
    signed = {**parsed, "signatures": [compact]}
    checked = validate_usage_record(signed)
    _validate_signature_set(
        checked,
        domain=USAGE_RECORD_DOMAIN,
        typ=_USAGE_RECORD_TYP,
        signature_field="signatures",
    )
    return checked


async def sign_cloud_event(
    event: Any,
    *,
    key_provider: KeyProvider,
    key_ref: str,
    clock: Clock,
    deadline: Deadline,
    cancellation: Cancellation,
) -> dict[str, Any]:
    """Sign a CloudEvent copy whose nested Audit/Usage record is already signed."""

    candidate = _plain(event)
    if not isinstance(candidate, dict) or "omnisignature" in candidate:
        raise _invalid("CloudEvent signing input must not carry omnisignature")
    parsed = validate_cloud_event(
        {**candidate, "omnisignature": _UNSIGNED_PLACEHOLDER},
        audit_attribute_allowlist=_event_attribute_allowlist(candidate),
    )
    data = parsed["data"]
    if data["schema"] == "omni.foundation.audit-record.v1":
        _validate_signature_set(
            data,
            domain=AUDIT_RECORD_DOMAIN,
            typ=_AUDIT_RECORD_TYP,
            signature_field="signatures",
        )
    else:
        _validate_signature_set(
            data,
            domain=USAGE_RECORD_DOMAIN,
            typ=_USAGE_RECORD_TYP,
            signature_field="signatures",
        )
    compact = await _sign_compact(
        _without(parsed, "omnisignature"),
        domain=CLOUD_EVENT_DOMAIN,
        typ=_CLOUD_EVENT_TYP,
        purpose=KeyPurpose.CLOUD_EVENT,
        key_provider=key_provider,
        key_ref=key_ref,
        clock=clock,
        deadline=deadline,
        cancellation=cancellation,
    )
    signed = {**_without(parsed, "omnisignature"), "omnisignature": compact}
    checked = validate_cloud_event(
        signed,
        audit_attribute_allowlist=_event_attribute_allowlist(signed),
    )
    _validate_signature_set(
        checked,
        domain=CLOUD_EVENT_DOMAIN,
        typ=_CLOUD_EVENT_TYP,
        signature_field="omnisignature",
    )
    return checked


class _DispatchClock:
    """Per-dispatch clock view that keeps wall and monotonic high-water marks."""

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._monotonic_high_water: int | None = None
        self._wall_high_water: datetime | None = None

    def monotonic(self) -> int:
        value = self._clock.monotonic()
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise _invalid("monotonic clock returned an invalid value", "clock_regression")
        if self._monotonic_high_water is not None and value < self._monotonic_high_water:
            raise _invalid("monotonic clock moved backwards during dispatch", "clock_regression")
        self._monotonic_high_water = value
        return value

    def wall_time(self) -> datetime:
        value = self._clock.wall_time()
        if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
            raise _invalid("wall clock must return a timezone-aware datetime", "clock_regression")
        if self._wall_high_water is not None and value < self._wall_high_water:
            raise _invalid("wall clock moved backwards during dispatch", "clock_regression")
        self._wall_high_water = value
        return value


class _OutboxDispatcher:
    _kind = ""
    _batch_type: type[Any] = object
    _record_schema = ""
    _record_domain = ""
    _sign_record: Any

    def __init__(
        self,
        *,
        outbox: AuditOutboxPort | UsageOutboxPort,
        sender: OutboxSender,
        key_provider: KeyProvider,
        key_ref: str,
        clock: Clock,
    ) -> None:
        if getattr(outbox, "kind", None) != self._kind:
            raise _invalid(f"{type(self).__name__} requires a {self._kind} outbox")
        if not isinstance(key_ref, str) or not _ID.fullmatch(key_ref):
            raise _invalid("key_ref must be a canonical JWS kid")
        if not callable(getattr(sender, "send", None)):
            raise _invalid("sender must provide an async send method")
        self._outbox = outbox
        self._sender = sender
        self._key_provider = key_provider
        self._key_ref = key_ref
        self._clock = clock
        self._highest_fence = 0

    def _validate_unsigned_event(self, event: Mapping[str, Any]) -> str:
        candidate = cast(dict[str, Any], _plain(event))
        data = candidate.get("data")
        if not isinstance(data, dict) or data.get("schema") != self._record_schema:
            raise _invalid(f"{self._kind} outbox event has the wrong record schema")
        if data.get("signatures") != [] or "omnisignature" in candidate:
            raise _invalid(f"{self._kind} outbox event is not unsigned")
        placeholder = {
            **candidate,
            "data": {**data, "signatures": [_UNSIGNED_PLACEHOLDER]},
            "omnisignature": _UNSIGNED_PLACEHOLDER,
        }
        validate_cloud_event(
            placeholder,
            audit_attribute_allowlist=_event_attribute_allowlist(placeholder),
        )
        event_id = candidate.get("id")
        if not isinstance(event_id, str) or not _ID.fullmatch(event_id):
            raise _invalid("leased event id must be a canonical id")
        return event_id

    async def _validate_and_sign(
        self,
        event: Mapping[str, Any],
        *,
        deadline: Deadline,
        cancellation: Cancellation,
        clock: Clock,
    ) -> dict[str, Any]:
        record = await self._sign_record(
            _plain(event)["data"],
            key_provider=self._key_provider,
            key_ref=self._key_ref,
            clock=clock,
            deadline=deadline,
            cancellation=cancellation,
        )
        return await sign_cloud_event(
            {**_plain(event), "data": record},
            key_provider=self._key_provider,
            key_ref=self._key_ref,
            clock=clock,
            deadline=deadline,
            cancellation=cancellation,
        )

    async def _port_call(
        self,
        port_name: str,
        operation: Any,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
        clock: Clock,
    ) -> Any:
        self._wall_time(clock)
        result, _, _ = await _await_port(
            port_name,
            operation,
            clock=clock,
            deadline=deadline,
            cancellation=cancellation,
        )
        self._wall_time(clock)
        return result

    async def _confirm(
        self,
        method: str,
        lease: OutboxLease,
        event_id: str,
        *,
        reason_code: str | None = None,
        retryable: bool | None = None,
        deadline: Deadline,
        cancellation: Cancellation,
        clock: Clock,
    ) -> OutboxLeaseResult:
        if method == "ack":
            operation = lambda: self._outbox.ack(
                lease,
                (event_id,),
                deadline=deadline,
                cancellation=cancellation,
            )
        else:
            assert reason_code is not None and retryable is not None
            operation = lambda: self._outbox.nack(
                lease,
                (event_id,),
                reason_code=reason_code,
                retryable=retryable,
                deadline=deadline,
                cancellation=cancellation,
            )
        result = await self._port_call(
            f"{type(self._outbox).__name__}.{method}",
            operation,
            deadline=deadline,
            cancellation=cancellation,
            clock=clock,
        )
        if not isinstance(result, OutboxLeaseResult):
            raise _invalid(f"{method} returned an unknown lease result", "integrity_error")
        return result

    def _context_closed(self, deadline: Deadline, cancellation: Cancellation, clock: Clock) -> bool:
        if cancellation.cancelled:
            return True
        try:
            now = clock.monotonic()
        except ContractError:
            raise
        except Exception as error:
            raise _invalid("clock became unavailable during dispatch", "unavailable") from error
        if isinstance(now, bool) or not isinstance(now, int) or now < 0:
            raise _invalid("monotonic clock returned an invalid value", "clock_regression")
        return now >= deadline.monotonic_deadline_ns

    def _wall_time(self, clock: Clock) -> datetime:
        try:
            value = clock.wall_time()
        except ContractError:
            raise
        except Exception as error:
            raise _invalid("wall clock unavailable during dispatch", "unavailable") from error
        if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
            raise _invalid("wall clock must return a timezone-aware datetime", "clock_regression")
        return value

    @staticmethod
    def _report(leased: int, counts: dict[str, int], *, sent: int = 0) -> DispatchReport:
        return DispatchReport(
            leased=leased,
            sent=sent,
            acked=counts["acked"],
            nacked_retryable=counts["nacked_retryable"],
            nacked_terminal=counts["nacked_terminal"],
            lease_lost=counts["lease_lost"],
            deferred=counts["deferred"],
        )

    async def dispatch_batch(
        self,
        request: DispatchRequest,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> DispatchReport:
        """Lease and deliver at most one request-bound batch."""

        if not isinstance(request, DispatchRequest):
            raise _invalid("dispatch_batch requires DispatchRequest")
        if not isinstance(deadline, Deadline) or not isinstance(cancellation, Cancellation):
            raise _invalid("dispatch_batch requires Deadline and Cancellation")
        dispatch_clock = _DispatchClock(self._clock)
        operation = lambda: self._outbox.lease_batch(
            request.owner_id,
            request.limit,
            request.lease_ttl,
            deadline=deadline,
            cancellation=cancellation,
        )
        batch = await self._port_call(
            f"{type(self._outbox).__name__}.lease_batch",
            operation,
            deadline=deadline,
            cancellation=cancellation,
            clock=dispatch_clock,
        )
        counts = {
            "acked": 0,
            "nacked_retryable": 0,
            "nacked_terminal": 0,
            "lease_lost": 0,
            "deferred": 0,
        }
        if batch is None:
            return self._report(0, counts)
        if not isinstance(batch, self._batch_type):
            raise _invalid("outbox returned a batch of the wrong audit/usage type", "integrity_error")
        if batch.lease.owner_id != request.owner_id:
            raise _invalid("outbox returned a lease for another owner", "integrity_error")
        if batch.lease.fence < self._highest_fence:
            raise _invalid("outbox lease fence regressed", "revision_conflict")
        self._highest_fence = batch.lease.fence
        leased = len(batch.events)
        if leased == 0 or leased > request.limit:
            raise _invalid("outbox returned an empty or oversized lease batch", "integrity_error")
        now = self._wall_time(dispatch_clock)
        if batch.lease.expires_at > now + request.lease_ttl:
            raise _invalid("outbox returned a lease beyond the requested ttl", "integrity_error")

        sent = 0
        index = 0
        while index < leased:
            remaining = leased - index
            if self._context_closed(deadline, cancellation, dispatch_clock):
                counts["deferred"] += remaining
                break
            now = self._wall_time(dispatch_clock)
            if now >= batch.lease.expires_at:
                counts["lease_lost"] += 1
                counts["deferred"] += remaining - 1
                break

            event = batch.events[index]
            try:
                event_id = self._validate_unsigned_event(event)
            except ContractError as error:
                if error.error_code in {"forbidden", "unavailable", "timeout"}:
                    raise
                raw_id = _plain(event).get("id") if isinstance(event, Mapping) else None
                if not isinstance(raw_id, str) or not _ID.fullmatch(raw_id):
                    raise _invalid("invalid leased event has no confirmable id", "integrity_error") from error
                try:
                    result = await self._confirm(
                        "nack",
                        batch.lease,
                        raw_id,
                        reason_code="event_invalid",
                        retryable=False,
                        deadline=deadline,
                        cancellation=cancellation,
                        clock=dispatch_clock,
                    )
                except ContractError as confirm_error:
                    if confirm_error.error_code == "cancelled":
                        counts["deferred"] += remaining
                        break
                    raise
                if result is OutboxLeaseResult.LEASE_LOST:
                    counts["lease_lost"] += 1
                    counts["deferred"] += remaining - 1
                    break
                counts["nacked_terminal"] += 1
                index += 1
                continue

            try:
                signed = await self._validate_and_sign(
                    event,
                    deadline=deadline,
                    cancellation=cancellation,
                    clock=dispatch_clock,
                )
            except ContractError as error:
                if self._context_closed(deadline, cancellation, dispatch_clock):
                    counts["deferred"] += remaining
                    break
                if error.error_code not in {"unavailable", "timeout"}:
                    raise
                try:
                    result = await self._confirm(
                        "nack",
                        batch.lease,
                        event_id,
                        reason_code="signing_unavailable",
                        retryable=True,
                        deadline=deadline,
                        cancellation=cancellation,
                        clock=dispatch_clock,
                    )
                except ContractError as confirm_error:
                    if confirm_error.error_code == "cancelled":
                        counts["deferred"] += remaining
                        break
                    raise
                if result is OutboxLeaseResult.LEASE_LOST:
                    counts["lease_lost"] += 1
                    counts["deferred"] += remaining - 1
                    break
                counts["nacked_retryable"] += 1
                index += 1
                continue

            sender_operation = lambda: self._sender.send(
                signed,
                deadline=deadline,
                cancellation=cancellation,
            )
            delivery: DeliveryResult | None = None
            sender_reason = "sender_retryable"
            try:
                delivery = await self._port_call(
                    "OutboxSender.send",
                    sender_operation,
                    deadline=deadline,
                    cancellation=cancellation,
                    clock=dispatch_clock,
                )
                if not isinstance(delivery, DeliveryResult):
                    raise _invalid("sender returned an unknown DeliveryResult", "integrity_error")
            except ContractError as error:
                if self._context_closed(deadline, cancellation, dispatch_clock):
                    counts["deferred"] += remaining
                    break
                if error.error_code not in {"unavailable", "timeout"}:
                    raise
                sender_reason = "sender_error" if error.error_code == "unavailable" else "sender_timeout"

            if delivery is DeliveryResult.ACCEPTED:
                sent += 1
                try:
                    result = await self._confirm(
                        "ack",
                        batch.lease,
                        event_id,
                        deadline=deadline,
                        cancellation=cancellation,
                        clock=dispatch_clock,
                    )
                except ContractError as error:
                    if error.error_code == "cancelled":
                        counts["deferred"] += remaining
                        break
                    raise
                if result is OutboxLeaseResult.LEASE_LOST:
                    counts["lease_lost"] += 1
                    counts["deferred"] += remaining - 1
                    break
                counts["acked"] += 1
                index += 1
                continue

            if delivery is DeliveryResult.REJECTED:
                reason, retryable = "sender_rejected", False
            elif delivery is DeliveryResult.RETRYABLE or delivery is None:
                reason, retryable = sender_reason, True
            elif delivery is DeliveryResult.UNKNOWN:
                reason, retryable = "sender_unknown", True
            else:
                raise _invalid("sender returned an unknown DeliveryResult", "integrity_error")
            try:
                result = await self._confirm(
                    "nack",
                    batch.lease,
                    event_id,
                    reason_code=reason,
                    retryable=retryable,
                    deadline=deadline,
                    cancellation=cancellation,
                    clock=dispatch_clock,
                )
            except ContractError as error:
                if error.error_code == "cancelled":
                    counts["deferred"] += remaining
                    break
                raise
            if result is OutboxLeaseResult.LEASE_LOST:
                counts["lease_lost"] += 1
                counts["deferred"] += remaining - 1
                break
            if retryable:
                counts["nacked_retryable"] += 1
            else:
                counts["nacked_terminal"] += 1
            index += 1

        return self._report(leased, counts, sent=sent)


class AuditDispatcher(_OutboxDispatcher):
    _kind = "audit"
    _batch_type = AuditOutboxBatch
    _record_schema = "omni.foundation.audit-record.v1"
    _record_domain = AUDIT_RECORD_DOMAIN
    _sign_record = staticmethod(sign_audit_record)

    def __init__(
        self,
        *,
        outbox: AuditOutboxPort,
        sender: OutboxSender,
        key_provider: KeyProvider,
        key_ref: str,
        clock: Clock,
    ) -> None:
        super().__init__(
            outbox=outbox,
            sender=sender,
            key_provider=key_provider,
            key_ref=key_ref,
            clock=clock,
        )


class UsageDispatcher(_OutboxDispatcher):
    _kind = "usage"
    _batch_type = UsageOutboxBatch
    _record_schema = "omni.foundation.usage-record.v1"
    _record_domain = USAGE_RECORD_DOMAIN
    _sign_record = staticmethod(sign_usage_record)

    def __init__(
        self,
        *,
        outbox: UsageOutboxPort,
        sender: OutboxSender,
        key_provider: KeyProvider,
        key_ref: str,
        clock: Clock,
    ) -> None:
        super().__init__(
            outbox=outbox,
            sender=sender,
            key_provider=key_provider,
            key_ref=key_ref,
            clock=clock,
        )


__all__ = [
    "AuditDispatcher",
    "DispatchReport",
    "DispatchRequest",
    "UsageDispatcher",
    "sign_audit_record",
    "sign_cloud_event",
    "sign_usage_record",
]
