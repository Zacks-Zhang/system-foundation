from __future__ import annotations

import asyncio
import base64
import copy
import functools
import hashlib
import json
import sys
from collections import deque
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from foundation_sdk import (
    AuditDispatcher,
    AuditOutboxBatch,
    Cancellation,
    ContractError,
    Deadline,
    DeliveryResult,
    DispatchReport,
    DispatchRequest,
    KeyPurpose,
    OutboxLease,
    OutboxLeaseResult,
    Signature,
    UsageDispatcher,
    UsageOutboxBatch,
    canonicalize,
    sign_audit_record,
    sign_cloud_event,
    sign_usage_record,
    validate_audit_record,
    validate_cloud_event,
    validate_usage_record,
)
from foundation_sdk.http_events import USAGE_RECORD_DOMAIN, audit_record_digest, usage_record_digest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from runtime.support import ManualClock


def async_test(function):
    @functools.wraps(function)
    def run(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return run


def _audit_record(identifier: str = "audit-1") -> dict[str, Any]:
    value: dict[str, Any] = {
        "action": None,
        "aggregate_id": "req-1",
        "aggregate_type": "REQUEST",
        "approval_grant_digest": None,
        "attributes": {"duration_ms": 12},
        "audit_id": identifier,
        "caller_id": "portal",
        "contract_version": "1.0",
        "effect": None,
        "execution_context_digest": None,
        "execution_permit_digest": None,
        "fence_epoch": None,
        "identity_revision": None,
        "occurred_at": "2026-12-21T00:00:00.000Z",
        "policy_revision": None,
        "principal_digest": None,
        "reason_code": "accepted",
        "record_digest": "sha256:" + "0" * 64,
        "recorded_at": "2026-12-21T00:00:01.000Z",
        "redaction_profile": "default-v1",
        "request_id": "request-1",
        "resource_instance_digest": None,
        "resource_type": None,
        "result": "SUCCESS",
        "schema": "omni.foundation.audit-record.v1",
        "sequence": "1",
        "signatures": [],
        "source_id": "foundation",
        "source_position": "1",
        "tenant_id": "acme",
        "trace_id": None,
        "trust_revision": None,
    }
    value["record_digest"] = audit_record_digest(value)
    return value


def _usage_record(identifier: str = "usage-1") -> dict[str, Any]:
    value: dict[str, Any] = {
        "aggregate_id": "agg-usage",
        "aggregate_type": "USAGE",
        "caller_id": "portal",
        "contract_version": "1.0",
        "correction_reason_code": None,
        "correction_scope": None,
        "corrects_usage_id": None,
        "dimensions": {"model": "gpt"},
        "idempotency_key": "usage-key-usage-charge-1234567890",
        "meter": "urn:omni:meter:billing:tokens",
        "occurred_at": "2026-12-21T00:00:00.000Z",
        "principal_digest": None,
        "record_digest": "sha256:" + "0" * 64,
        "record_kind": "CHARGE",
        "recorded_at": "2026-12-21T00:00:01.000Z",
        "schema": "omni.foundation.usage-record.v1",
        "sequence": "1",
        "signatures": [],
        "source_id": "billing",
        "source_position": "1",
        "tenant_id": "acme",
        "unit": "token",
        "usage_id": identifier,
        "value": "12",
        "value_type": "INTEGER",
    }
    value["record_digest"] = usage_record_digest(value)
    return value


def _event(record: dict[str, Any], identifier: str) -> dict[str, Any]:
    audit = record["schema"] == "omni.foundation.audit-record.v1"
    record_kind = "audit" if audit else "usage"
    supplier = "foundation" if audit else "billing"
    aggregate = "req-1" if audit else "agg-usage"
    return {
        "data": copy.deepcopy(record),
        "datacontenttype": "application/json",
        "dataschema": (
            "https://omni.foundation/schemas/audit-record-v1.json"
            if audit
            else "https://omni.foundation/schemas/usage-record-v1.json"
        ),
        "id": identifier,
        "omniaggregateid": aggregate,
        "omnicaller": "portal",
        "omniproducer": supplier,
        "omnisequence": "1",
        "omnisourceposition": "1",
        "omnitenant": "acme",
        "source": f"https://{supplier}.example/events",
        "specversion": "1.0",
        "subject": identifier,
        "time": "2026-12-21T00:00:01.000Z",
        "type": f"com.omniagent.foundation.{record_kind}.recorded.v1",
    }


class RecordingProvider:
    def __init__(self, *purposes: KeyPurpose) -> None:
        self.purposes = frozenset(purposes)
        self.calls: list[tuple[str, KeyPurpose, bytes]] = []

    async def sign(self, key_ref, payload, purpose, *, deadline, cancellation):
        self.calls.append((key_ref, purpose, payload))
        return Signature(key_ref, purpose, "EdDSA", b"\x01" * 64)

    async def public_metadata(self, key_ref, *, deadline, cancellation):
        raise AssertionError("signing must not fetch unrelated metadata")


class FakeSender:
    def __init__(self, *outcomes: DeliveryResult | Exception, on_send: Any = None) -> None:
        self.outcomes = deque(outcomes)
        self.events: list[dict[str, Any]] = []
        self.contexts: list[tuple[Deadline, Cancellation]] = []
        self.on_send = on_send

    async def send(self, event, *, deadline, cancellation):
        self.events.append(copy.deepcopy(dict(event)))
        self.contexts.append((deadline, cancellation))
        if self.on_send is not None:
            self.on_send()
        outcome = self.outcomes.popleft()
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class _ScriptedMonotonicClock(ManualClock):
    def __init__(self, values: list[int]) -> None:
        super().__init__()
        self._values = iter(values)
        self._last = values[-1]

    def monotonic(self) -> int:
        self._last = next(self._values, self._last)
        return self._last


class FakeOutbox:
    def __init__(
        self,
        kind: str,
        batch_type: type[Any],
        *batches: Any,
        ack_results: tuple[OutboxLeaseResult, ...] = (),
        nack_results: tuple[OutboxLeaseResult, ...] = (),
        ack_error: ContractError | None = None,
        ack_callback: Any = None,
    ) -> None:
        self.kind = kind
        self.batch_type = batch_type
        self.batches = deque(batches)
        self.ack_results = deque(ack_results)
        self.nack_results = deque(nack_results)
        self.ack_error = ack_error
        self.ack_callback = ack_callback
        self.lease_calls: list[tuple[str, int, timedelta, Deadline, Cancellation]] = []
        self.acked: list[tuple[OutboxLease, tuple[str, ...]]] = []
        self.nacked: list[tuple[OutboxLease, tuple[str, ...], str, bool]] = []

    async def append(self, tx, event, *, deadline, cancellation):
        return None

    async def lease_batch(self, owner_id, limit, lease_ttl, *, deadline, cancellation):
        self.lease_calls.append((owner_id, limit, lease_ttl, deadline, cancellation))
        value = self.batches.popleft()
        return value(lease_ttl) if callable(value) else value

    async def ack(self, lease, event_ids, *, deadline, cancellation):
        self.acked.append((lease, tuple(event_ids)))
        if self.ack_callback is not None:
            self.ack_callback()
        if self.ack_error is not None:
            raise self.ack_error
        return self.ack_results.popleft() if self.ack_results else OutboxLeaseResult.APPLIED

    async def nack(self, lease, event_ids, *, reason_code, retryable, deadline, cancellation):
        self.nacked.append((lease, tuple(event_ids), reason_code, retryable))
        return self.nack_results.popleft() if self.nack_results else OutboxLeaseResult.APPLIED


def _context(clock: ManualClock) -> tuple[Deadline, Cancellation]:
    return Deadline.from_timeout_ms(10_000, monotonic_now_ns=clock.monotonic()), Cancellation()


def _batch_factory(
    clock: ManualClock,
    events: list[dict[str, Any]],
    *,
    fence: int = 1,
    owner: str = "worker-1",
    batch_type: type[Any] = AuditOutboxBatch,
    offset_ms: int = 0,
):
    def build(ttl: timedelta):
        lease = OutboxLease(
            "lease-1",
            owner,
            fence,
            clock.wall_time() + ttl + timedelta(milliseconds=offset_ms),
        )
        return batch_type(lease, events)

    return build


def _decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _usage_digest_unchecked(record: dict[str, Any]) -> str:
    body = {key: value for key, value in record.items() if key not in {"record_digest", "signatures"}}
    raw = USAGE_RECORD_DOMAIN.encode("ascii") + b"\x00" + canonicalize(body)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


@async_test
async def test_record_and_cloud_event_signing_bind_headers_payload_and_purpose_without_mutation() -> None:
    clock = ManualClock()
    deadline, cancellation = _context(clock)
    record = _audit_record()
    original = copy.deepcopy(record)
    audit_provider = RecordingProvider(KeyPurpose.AUDIT_RECORD)
    signed = await sign_audit_record(
        record,
        key_provider=audit_provider,
        key_ref="audit-key",
        clock=clock,
        deadline=deadline,
        cancellation=cancellation,
    )
    assert record == original
    assert audit_provider.calls[0][1] is KeyPurpose.AUDIT_RECORD
    protected, payload, signature = signed["signatures"][0].split(".")
    assert json.loads(_decode(protected)) == {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": "omni.foundation.audit-record.v1",
        "kid": "audit-key",
        "typ": "omni-audit-record+jws",
    }
    body = {key: value for key, value in signed.items() if key not in {"record_digest", "signatures"}}
    assert _decode(payload) == canonicalize(body)
    assert len(_decode(signature)) == 64
    assert validate_audit_record(signed, allowed_attributes=("duration_ms",)) == signed

    event = _event(signed, "audit-1")
    original_event = copy.deepcopy(event)
    cloud_provider = RecordingProvider(KeyPurpose.CLOUD_EVENT)
    signed_event = await sign_cloud_event(
        event,
        key_provider=cloud_provider,
        key_ref="event-key",
        clock=clock,
        deadline=deadline,
        cancellation=cancellation,
    )
    assert event == original_event
    assert [call[1] for call in cloud_provider.calls] == [KeyPurpose.CLOUD_EVENT]
    assert validate_cloud_event(signed_event, audit_attribute_allowlist=("duration_ms",)) == signed_event

    usage_provider = RecordingProvider(KeyPurpose.USAGE_RECORD)
    usage = _usage_record()
    signed_usage = await sign_usage_record(
        usage,
        key_provider=usage_provider,
        key_ref="usage-key",
        clock=clock,
        deadline=deadline,
        cancellation=cancellation,
    )
    assert [call[1] for call in usage_provider.calls] == [KeyPurpose.USAGE_RECORD]
    assert validate_usage_record(signed_usage) == signed_usage


@async_test
async def test_signing_rejects_purpose_mismatch_invalid_values_and_tampered_nested_header() -> None:
    clock = ManualClock()
    deadline, cancellation = _context(clock)
    with pytest.raises(ContractError) as purpose:
        await sign_audit_record(
            _audit_record(),
            key_provider=RecordingProvider(KeyPurpose.CLOUD_EVENT),
            key_ref="audit-key",
            clock=clock,
            deadline=deadline,
            cancellation=cancellation,
        )
    assert purpose.value.error_code == "forbidden"

    record = _audit_record()
    record["sequence"] = "0"
    record["record_digest"] = audit_record_digest(record)
    with pytest.raises(ContractError):
        await sign_audit_record(
            record,
            key_provider=RecordingProvider(KeyPurpose.AUDIT_RECORD),
            key_ref="audit-key",
            clock=clock,
            deadline=deadline,
            cancellation=cancellation,
        )

    signed = await sign_audit_record(
        _audit_record(),
        key_provider=RecordingProvider(KeyPurpose.AUDIT_RECORD),
        key_ref="audit-key",
        clock=clock,
        deadline=deadline,
        cancellation=cancellation,
    )
    protected, payload, signature = signed["signatures"][0].split(".")
    header = json.loads(_decode(protected))
    header["typ"] = "wrong"
    signed["signatures"] = [".".join((base64.urlsafe_b64encode(canonicalize(header)).rstrip(b"=").decode(), payload, signature))]
    with pytest.raises(ContractError) as nested:
        await sign_cloud_event(
            _event(signed, "audit-1"),
            key_provider=RecordingProvider(KeyPurpose.CLOUD_EVENT),
            key_ref="event-key",
            clock=clock,
            deadline=deadline,
            cancellation=cancellation,
        )
    assert nested.value.error_code == "integrity_error"


@async_test
async def test_usage_signer_rejects_invalid_signs_and_unverifiable_corrections() -> None:
    clock = ManualClock()
    deadline, cancellation = _context(clock)
    provider = RecordingProvider(KeyPurpose.USAGE_RECORD)
    for kind, value in (("CHARGE", "-1"), ("REVERSAL", "0"), ("ADJUSTMENT", "0")):
        record = _usage_record()
        record["record_kind"] = kind
        record["value"] = value
        if kind != "CHARGE":
            record["corrects_usage_id"] = "usage-original"
            record["correction_reason_code"] = "fix"
        record["record_digest"] = _usage_digest_unchecked(record)
        with pytest.raises(ContractError):
            await sign_usage_record(
                record,
                key_provider=provider,
                key_ref="usage-key",
                clock=clock,
                deadline=deadline,
                cancellation=cancellation,
            )
    assert provider.calls == []


@async_test
async def test_dispatcher_acknowledges_only_acceptance_and_nacks_each_failure_class() -> None:
    clock = ManualClock()
    deadline, cancellation = _context(clock)
    events = [_event(_audit_record(f"audit-{number}"), f"audit-{number}") for number in range(1, 6)]
    outbox = FakeOutbox("audit", AuditOutboxBatch, _batch_factory(clock, events))
    sender = FakeSender(
        DeliveryResult.ACCEPTED,
        DeliveryResult.REJECTED,
        DeliveryResult.RETRYABLE,
        DeliveryResult.UNKNOWN,
        RuntimeError("transport failed"),
    )
    provider = RecordingProvider(KeyPurpose.AUDIT_RECORD, KeyPurpose.CLOUD_EVENT)
    report = await AuditDispatcher(
        outbox=outbox,
        sender=sender,
        key_provider=provider,
        key_ref="audit-key",
        clock=clock,
    ).dispatch_batch(DispatchRequest("worker-1", 5, timedelta(seconds=30)), deadline=deadline, cancellation=cancellation)
    assert report == DispatchReport(5, 1, 1, 3, 1, 0, 0)
    assert [item[1] for item in outbox.acked] == [("audit-1",)]
    assert [(item[1], item[3]) for item in outbox.nacked] == [
        (("audit-2",), False),
        (("audit-3",), True),
        (("audit-4",), True),
        (("audit-5",), True),
    ]
    assert [call[1] for call in provider.calls] == [
        KeyPurpose.AUDIT_RECORD,
        KeyPurpose.CLOUD_EVENT,
    ] * 5
    assert all(call is deadline for call in [entry[0] for entry in sender.contexts])
    assert all(item[1] is cancellation for item in sender.contexts)


@async_test
async def test_dispatcher_isolates_invalid_events_without_sending_and_preserves_partial_progress() -> None:
    clock = ManualClock()
    deadline, cancellation = _context(clock)
    invalid = _event(_audit_record("audit-1"), "audit-1")
    invalid["data"]["reason_code"] = "tampered"
    valid = _event(_audit_record("audit-2"), "audit-2")
    outbox = FakeOutbox("audit", AuditOutboxBatch, _batch_factory(clock, [invalid, valid]))
    sender = FakeSender(DeliveryResult.ACCEPTED)
    report = await AuditDispatcher(
        outbox=outbox,
        sender=sender,
        key_provider=RecordingProvider(KeyPurpose.AUDIT_RECORD, KeyPurpose.CLOUD_EVENT),
        key_ref="audit-key",
        clock=clock,
    ).dispatch_batch(DispatchRequest("worker-1", 2, timedelta(seconds=30)), deadline=deadline, cancellation=cancellation)
    assert report == DispatchReport(2, 1, 1, 0, 1, 0, 0)
    assert [item["id"] for item in sender.events] == ["audit-2"]
    assert outbox.nacked[0][1:4] == (("audit-1",), "event_invalid", False)


@async_test
async def test_lease_loss_stops_immediately_and_does_not_overclaim_acked_or_deferred() -> None:
    clock = ManualClock()
    deadline, cancellation = _context(clock)
    events = [_event(_audit_record(f"audit-{number}"), f"audit-{number}") for number in range(1, 3)]
    outbox = FakeOutbox(
        "audit",
        AuditOutboxBatch,
        _batch_factory(clock, events),
        ack_results=(OutboxLeaseResult.LEASE_LOST,),
    )
    sender = FakeSender(DeliveryResult.ACCEPTED, DeliveryResult.ACCEPTED)
    report = await AuditDispatcher(
        outbox=outbox,
        sender=sender,
        key_provider=RecordingProvider(KeyPurpose.AUDIT_RECORD, KeyPurpose.CLOUD_EVENT),
        key_ref="audit-key",
        clock=clock,
    ).dispatch_batch(DispatchRequest("worker-1", 2, timedelta(seconds=30)), deadline=deadline, cancellation=cancellation)
    assert report == DispatchReport(2, 1, 0, 0, 0, 1, 1)
    assert len(sender.events) == 1


@async_test
async def test_confirmation_infrastructure_failure_propagates_and_cancellation_defers_unconfirmed_events() -> None:
    clock = ManualClock()
    deadline, cancellation = _context(clock)
    event = _event(_audit_record(), "audit-1")
    failing_outbox = FakeOutbox(
        "audit",
        AuditOutboxBatch,
        _batch_factory(clock, [event]),
        ack_error=ContractError("unavailable", "outbox unavailable"),
    )
    dispatcher = AuditDispatcher(
        outbox=failing_outbox,
        sender=FakeSender(DeliveryResult.ACCEPTED),
        key_provider=RecordingProvider(KeyPurpose.AUDIT_RECORD, KeyPurpose.CLOUD_EVENT),
        key_ref="audit-key",
        clock=clock,
    )
    with pytest.raises(ContractError) as unavailable:
        await dispatcher.dispatch_batch(
            DispatchRequest("worker-1", 1, timedelta(seconds=30)),
            deadline=deadline,
            cancellation=cancellation,
        )
    assert unavailable.value.error_code == "unavailable"

    second_deadline, second_cancellation = _context(clock)
    second_event = _event(_audit_record("audit-2"), "audit-2")
    cancelling_outbox = FakeOutbox(
        "audit",
        AuditOutboxBatch,
        _batch_factory(clock, [second_event]),
        ack_callback=lambda: second_cancellation.cancel("shutdown"),
    )
    report = await AuditDispatcher(
        outbox=cancelling_outbox,
        sender=FakeSender(DeliveryResult.ACCEPTED),
        key_provider=RecordingProvider(KeyPurpose.AUDIT_RECORD, KeyPurpose.CLOUD_EVENT),
        key_ref="audit-key",
        clock=clock,
    ).dispatch_batch(
        DispatchRequest("worker-1", 1, timedelta(seconds=30)),
        deadline=second_deadline,
        cancellation=second_cancellation,
    )
    assert report == DispatchReport(1, 1, 0, 0, 0, 0, 1)


@async_test
async def test_batch_owner_schema_fence_ttl_and_type_checks_fail_closed() -> None:
    clock = ManualClock()
    event = _event(_audit_record(), "audit-1")
    provider = RecordingProvider(
        KeyPurpose.AUDIT_RECORD,
        KeyPurpose.USAGE_RECORD,
        KeyPurpose.CLOUD_EVENT,
    )
    with pytest.raises(ContractError):
        AuditDispatcher(
            outbox=FakeOutbox("usage", UsageOutboxBatch),
            sender=FakeSender(),
            key_provider=provider,
            key_ref="audit-key",
            clock=clock,
        )

    for factory, code in (
        (_batch_factory(clock, [event], batch_type=UsageOutboxBatch), "integrity_error"),
        (_batch_factory(clock, [event], owner="someone-else"), "integrity_error"),
        (_batch_factory(clock, [event], offset_ms=1), "integrity_error"),
        (_batch_factory(clock, [event], offset_ms=-30_000), "lease_lost"),
    ):
        deadline, cancellation = _context(clock)
        outbox = FakeOutbox("audit", AuditOutboxBatch, factory)
        dispatcher = AuditDispatcher(
            outbox=outbox,
            sender=FakeSender(DeliveryResult.ACCEPTED),
            key_provider=provider,
            key_ref="audit-key",
            clock=clock,
        )
        if code == "lease_lost":
            report = await dispatcher.dispatch_batch(
                DispatchRequest("worker-1", 1, timedelta(seconds=30)),
                deadline=deadline,
                cancellation=cancellation,
            )
            assert report.lease_lost == 1 and report.deferred == 0
        else:
            with pytest.raises(ContractError) as rejected:
                await dispatcher.dispatch_batch(
                    DispatchRequest("worker-1", 1, timedelta(seconds=30)),
                    deadline=deadline,
                    cancellation=cancellation,
                )
            assert rejected.value.error_code == code

    first_deadline, first_cancellation = _context(clock)
    second_deadline, second_cancellation = _context(clock)
    outbox = FakeOutbox(
        "audit",
        AuditOutboxBatch,
        _batch_factory(clock, [event], fence=2),
        _batch_factory(clock, [event], fence=1),
    )
    dispatcher = AuditDispatcher(
        outbox=outbox,
        sender=FakeSender(DeliveryResult.ACCEPTED, DeliveryResult.ACCEPTED),
        key_provider=provider,
        key_ref="audit-key",
        clock=clock,
    )
    await dispatcher.dispatch_batch(
        DispatchRequest("worker-1", 1, timedelta(seconds=30)),
        deadline=first_deadline,
        cancellation=first_cancellation,
    )
    with pytest.raises(ContractError) as regression:
        await dispatcher.dispatch_batch(
            DispatchRequest("worker-1", 1, timedelta(seconds=30)),
            deadline=second_deadline,
            cancellation=second_cancellation,
        )
    assert regression.value.error_code == "revision_conflict"


@async_test
async def test_dispatch_batch_rejects_cross_port_wall_clock_rollback_before_ack() -> None:
    clock = ManualClock()
    deadline = Deadline.from_timeout_ms(600_000, monotonic_now_ns=clock.monotonic())
    events = [_event(_audit_record(f"audit-{number}"), f"audit-{number}") for number in range(1, 3)]

    def rollback() -> None:
        clock.mono += 31_000_000_000
        clock.wall -= timedelta(seconds=60)

    sender = FakeSender(DeliveryResult.ACCEPTED, on_send=rollback)
    outbox = FakeOutbox("audit", AuditOutboxBatch, _batch_factory(clock, events))
    with pytest.raises(ContractError) as regression:
        await AuditDispatcher(
            outbox=outbox,
            sender=sender,
            key_provider=RecordingProvider(KeyPurpose.AUDIT_RECORD, KeyPurpose.CLOUD_EVENT),
            key_ref="audit-key",
            clock=clock,
        ).dispatch_batch(
            DispatchRequest("worker-1", 2, timedelta(seconds=30)),
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert regression.value.error_code == "clock_regression"
    assert [event["id"] for event in sender.events] == ["audit-1"]
    assert outbox.acked == []
    assert outbox.nacked == []


@async_test
async def test_dispatch_batch_rejects_cross_port_monotonic_rollback_before_send() -> None:
    clock = _ScriptedMonotonicClock([100, 100, 90])
    deadline = Deadline.from_timeout_ms(600_000, monotonic_now_ns=100)
    event = _event(_audit_record(), "audit-1")
    sender = FakeSender(DeliveryResult.ACCEPTED)
    outbox = FakeOutbox("audit", AuditOutboxBatch, _batch_factory(clock, [event]))
    with pytest.raises(ContractError) as regression:
        await AuditDispatcher(
            outbox=outbox,
            sender=sender,
            key_provider=RecordingProvider(KeyPurpose.AUDIT_RECORD, KeyPurpose.CLOUD_EVENT),
            key_ref="audit-key",
            clock=clock,
        ).dispatch_batch(
            DispatchRequest("worker-1", 1, timedelta(seconds=30)),
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert regression.value.error_code == "clock_regression"
    assert sender.events == []
    assert outbox.acked == []
    assert outbox.nacked == []


@async_test
async def test_dispatch_batch_rejects_monotonic_rollback_before_deadline_boundary() -> None:
    clock = _ScriptedMonotonicClock([100, 100, 109, 90])
    deadline = Deadline(110)
    event = _event(_audit_record(), "audit-1")
    sender = FakeSender(DeliveryResult.ACCEPTED)
    outbox = FakeOutbox("audit", AuditOutboxBatch, _batch_factory(clock, [event]))
    with pytest.raises(ContractError) as regression:
        await AuditDispatcher(
            outbox=outbox,
            sender=sender,
            key_provider=RecordingProvider(KeyPurpose.AUDIT_RECORD, KeyPurpose.CLOUD_EVENT),
            key_ref="audit-key",
            clock=clock,
        ).dispatch_batch(
            DispatchRequest("worker-1", 1, timedelta(seconds=30)),
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert regression.value.error_code == "clock_regression"
    assert sender.events == []
    assert outbox.acked == []


@async_test
async def test_dispatch_batch_lease_ttl_boundary_counts_lease_lost_without_rollback() -> None:
    clock = ManualClock()
    deadline = Deadline.from_timeout_ms(600_000, monotonic_now_ns=clock.monotonic())
    events = [_event(_audit_record(f"audit-{number}"), f"audit-{number}") for number in range(1, 3)]
    sender = FakeSender(DeliveryResult.ACCEPTED, on_send=lambda: clock.advance(31_000))
    outbox = FakeOutbox("audit", AuditOutboxBatch, _batch_factory(clock, events))
    report = await AuditDispatcher(
        outbox=outbox,
        sender=sender,
        key_provider=RecordingProvider(KeyPurpose.AUDIT_RECORD, KeyPurpose.CLOUD_EVENT),
        key_ref="audit-key",
        clock=clock,
    ).dispatch_batch(
        DispatchRequest("worker-1", 2, timedelta(seconds=30)),
        deadline=deadline,
        cancellation=Cancellation(),
    )
    assert report == DispatchReport(2, 1, 1, 0, 0, 1, 0)
    assert [event["id"] for event in sender.events] == ["audit-1"]


@async_test
async def test_usage_dispatcher_uses_usage_and_cloud_event_purposes_only() -> None:
    clock = ManualClock()
    deadline, cancellation = _context(clock)
    event = _event(_usage_record(), "usage-1")
    outbox = FakeOutbox("usage", UsageOutboxBatch, _batch_factory(clock, [event], batch_type=UsageOutboxBatch))
    sender = FakeSender(DeliveryResult.ACCEPTED)
    provider = RecordingProvider(KeyPurpose.USAGE_RECORD, KeyPurpose.CLOUD_EVENT)
    report = await UsageDispatcher(
        outbox=outbox,
        sender=sender,
        key_provider=provider,
        key_ref="usage-key",
        clock=clock,
    ).dispatch_batch(DispatchRequest("worker-1", 1, timedelta(seconds=30)), deadline=deadline, cancellation=cancellation)
    assert report == DispatchReport(1, 1, 1, 0, 0, 0, 0)
    assert [call[1] for call in provider.calls] == [KeyPurpose.USAGE_RECORD, KeyPurpose.CLOUD_EVENT]
    assert sender.events[0]["data"]["schema"] == "omni.foundation.usage-record.v1"


def test_dispatch_request_and_report_enforce_bounds_and_partition_invariant() -> None:
    for args in (("Worker", 1, timedelta(seconds=1)), ("worker-1", 0, timedelta(seconds=1)), ("worker-1", 1001, timedelta(seconds=1)), ("worker-1", 1, timedelta(0)), ("worker-1", 1, timedelta(days=2))):
        with pytest.raises(ContractError):
            DispatchRequest(*args)
    assert DispatchRequest("worker-1", 1, timedelta(seconds=1))
    assert DispatchReport(3, 2, 1, 0, 1, 0, 1)
    with pytest.raises(ContractError):
        DispatchReport(3, 2, 1, 0, 0, 0, 1)
    with pytest.raises(ContractError):
        DispatchReport(1, 2, 1, 0, 0, 0, 0)


def test_dispatch_report_rejects_sent_below_acked_and_keeps_legal_overlap() -> None:
    for args in (
        (1, 0, 1, 0, 0, 0, 0),
        (2, 1, 2, 0, 0, 0, 0),
        (3, 2, 3, 0, 0, 0, 0),
        (3, 0, 1, 0, 0, 1, 1),
        (4, 1, 2, 0, 0, 1, 1),
        (5, 0, 1, 1, 1, 1, 1),
    ):
        with pytest.raises(ContractError):
            DispatchReport(*args)
    assert DispatchReport(3, 3, 1, 0, 0, 1, 1)
    assert DispatchReport(2, 2, 1, 0, 0, 0, 1)
    assert DispatchReport(2, 2, 1, 0, 0, 1, 0)
    assert DispatchReport(1, 0, 0, 0, 0, 0, 1)
