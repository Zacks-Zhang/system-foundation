from __future__ import annotations

import asyncio
import functools
import sys
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from pathlib import Path
from types import SimpleNamespace

import pytest

from foundation_sdk import (
    AuditOutboxBatch,
    AuditOutboxPort,
    Cancellation,
    ContractError,
    Deadline,
    DeliveryResult,
    EndpointPurpose,
    HttpLimits,
    HttpRequest,
    HttpResponse,
    HttpStageTimings,
    KeyMetadata,
    KeyPurpose,
    OutboxLease,
    OutboxLeaseResult,
    PortBinding,
    ReplayDisposition,
    Signature,
    SnapshotWatermark,
    TransactionContext,
    UsageOutboxBatch,
    UsageOutboxPort,
    call_http_transport,
    consume_replay_once,
    ensure_watermark_not_lower,
    sign_with_key_provider,
    validate_replay_arguments,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from runtime.support import (
    FakeHttpTransport,
    FakeKeyProvider,
    FakeReplayStore,
    FaultingClock,
    ManualClock,
    ROOT_PIN,
)


def async_test(function):
    @functools.wraps(function)
    def run(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return run


BINDING = PortBinding("trust_prod", "docs", "wl_docs")


def _watermark(number: int, digest: str = "1") -> SnapshotWatermark:
    return SnapshotWatermark(
        policy_revision=number,
        policy_head_revision=number,
        identity_revision=number,
        identity_epoch=1,
        trust_revision=number,
        trust_epoch=1,
        registration_revision=number,
        revocation_ordinal=number,
        digest="sha256:" + digest * 64,
    )


def test_snapshot_watermark_regression_and_same_position_conflict_fail_closed() -> None:
    current = _watermark(2)
    ensure_watermark_not_lower(current, _watermark(2))
    ensure_watermark_not_lower(current, _watermark(3))
    with pytest.raises(ContractError) as lower:
        ensure_watermark_not_lower(current, _watermark(1))
    assert lower.value.error_code == "revision_conflict"
    with pytest.raises(ContractError) as swapped:
        ensure_watermark_not_lower(current, _watermark(2, "2"))
    assert swapped.value.error_code == "integrity_error"


def test_outbox_contract_types_are_bounded_frozen_and_purpose_isolated() -> None:
    assert {item.value for item in KeyPurpose} >= {
        "audit_record",
        "usage_record",
        "cloud_event",
    }
    assert {item.value for item in OutboxLeaseResult} == {"applied", "lease_lost"}
    assert {item.value for item in DeliveryResult} == {"accepted", "rejected", "retryable", "unknown"}
    assert AuditOutboxPort.kind == "audit"
    assert UsageOutboxPort.kind == "usage"
    lease = OutboxLease("lease-1", "worker-1", 2, datetime(2026, 12, 28, tzinfo=timezone.utc))
    source = {"nested": {"values": [1]}}
    batch = AuditOutboxBatch(lease, (source,))
    source["nested"]["values"].append(2)
    assert batch.events[0]["nested"]["values"] == (1,)
    assert isinstance(batch.events[0], MappingProxyType)
    with pytest.raises(TypeError):
        batch.events[0]["nested"]["values"][0] = 9  # type: ignore[index]
    assert isinstance(UsageOutboxBatch(lease, ()), UsageOutboxBatch)
    for args in (
        ("lease-1", "Worker", 2, datetime(2026, 12, 28, tzinfo=timezone.utc)),
        ("lease-1", "worker-1", -1, datetime(2026, 12, 28, tzinfo=timezone.utc)),
        ("lease-1", "worker-1", 2, datetime(2026, 12, 28)),
    ):
        with pytest.raises(ContractError):
            OutboxLease(*args)
    with pytest.raises(TypeError):
        TransactionContext()  # type: ignore[abstract]


def test_replay_contract_requires_bounded_ttl_and_binding_digest() -> None:
    digest = "sha256:" + "a" * 64
    validate_replay_arguments("business_jti", "key", digest, timedelta(seconds=30))
    for ttl in (timedelta(0), timedelta(days=2)):
        with pytest.raises(ContractError):
            validate_replay_arguments("business_jti", "key", digest, ttl)
    with pytest.raises(ContractError):
        validate_replay_arguments("Invalid Namespace", "key", digest, timedelta(seconds=30))
    with pytest.raises(ContractError):
        validate_replay_arguments("business_jti", "key", "sha256:bad", timedelta(seconds=30))
    assert {item.value for item in ReplayDisposition} == {"new", "replay", "conflict"}


@async_test
async def test_replay_results_are_fail_closed_and_binding_checked() -> None:
    clock = ManualClock()
    deadline = Deadline.from_timeout_ms(1_000, monotonic_now_ns=clock.monotonic())
    digest = "sha256:" + "b" * 64
    store = FakeReplayStore(BINDING)
    result = await consume_replay_once(
        store,
        expected_binding=BINDING,
        namespace="business_jti",
        key="owner",
        binding_digest=digest,
        ttl=timedelta(seconds=30),
        clock=clock,
        deadline=deadline,
        cancellation=Cancellation(),
    )
    assert result is ReplayDisposition.NEW

    for disposition, code in (
        (ReplayDisposition.REPLAY, "replay_detected"),
        (ReplayDisposition.CONFLICT, "replay_conflict"),
    ):
        store.disposition = disposition
        with pytest.raises(ContractError) as caught:
            await consume_replay_once(
                store,
                expected_binding=BINDING,
                namespace="business_jti",
                key="owner",
                binding_digest=digest,
                ttl=timedelta(seconds=30),
                clock=clock,
                deadline=deadline,
                cancellation=Cancellation(),
            )
        assert caught.value.error_code == code

    wrong_binding_store = FakeReplayStore(PortBinding("other_trust", "docs", "wl_docs"))
    with pytest.raises(ContractError):
        await consume_replay_once(
            wrong_binding_store,
            expected_binding=BINDING,
            namespace="business_jti",
            key="owner",
            binding_digest=digest,
            ttl=timedelta(seconds=30),
            clock=clock,
            deadline=deadline,
            cancellation=Cancellation(),
        )

    class UnavailableStore:
        binding = BINDING

        async def consume(self, namespace, key, binding_digest, ttl, *, deadline, cancellation):
            raise ContractError("unavailable", "store unreachable")

    with pytest.raises(ContractError) as unavailable:
        await consume_replay_once(
            UnavailableStore(),
            expected_binding=BINDING,
            namespace="business_jti",
            key="owner",
            binding_digest=digest,
            ttl=timedelta(seconds=30),
            clock=clock,
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert unavailable.value.error_code == "unavailable"


@async_test
async def test_http_transport_receives_deadline_and_cancel_and_validates_bounded_response() -> None:
    clock = ManualClock()
    transport = FakeHttpTransport(BINDING)
    deadline = Deadline.from_timeout_ms(1_000, monotonic_now_ns=clock.monotonic())
    request = HttpRequest(EndpointPurpose.SNAPSHOT, "GET", "https://core.example.test/snapshot", (), b"")
    limits = HttpLimits(50, 100, 100, 100, 300, 100, 2)
    response = await call_http_transport(
        transport,
        request,
        limits,
        clock=clock,
        deadline=deadline,
        cancellation=Cancellation(),
    )
    assert response.body == b"{}"

    oversized = limits
    oversized = HttpLimits(50, 100, 100, 100, 300, 100, 1)
    with pytest.raises(ContractError) as bounded:
        await call_http_transport(
            transport,
            request,
            oversized,
            clock=clock,
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert bounded.value.error_code == "limit_exceeded"


@async_test
async def test_http_stage_budget_deadline_and_cancellation_have_no_retry() -> None:
    clock = ManualClock()

    class Transport:
        binding = BINDING
        purposes = frozenset(EndpointPurpose)
        production_backed = False

        def __init__(self, response: HttpResponse | None = None, error: Exception | None = None) -> None:
            self.calls = 0
            self.response = response
            self.error = error

        async def send(self, request, limits, *, deadline, cancellation):
            self.calls += 1
            if self.error is not None:
                raise self.error
            assert self.response is not None
            return self.response

    request = HttpRequest(EndpointPurpose.SNAPSHOT, "GET", "https://core.example.test/snapshot", (), b"")
    limits = HttpLimits(50, 100, 100, 100, 300, 100, 100)
    deadline = Deadline.from_timeout_ms(1_000, monotonic_now_ns=clock.monotonic())
    over_stage = Transport(
        HttpResponse(200, (), b"{}", HttpStageTimings(0, 101, 1, 1, 103))
    )
    with pytest.raises(ContractError) as stage:
        await call_http_transport(
            over_stage,
            request,
            limits,
            clock=clock,
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert stage.value.error_code == "timeout"
    assert over_stage.calls == 1

    failing = Transport(error=ContractError("unavailable", "network down"))
    with pytest.raises(ContractError):
        await call_http_transport(
            failing,
            request,
            limits,
            clock=clock,
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert failing.calls == 1

    cancelled = Cancellation()
    cancelled.cancel("stop")
    unused = Transport(HttpResponse(200, (), b"{}", HttpStageTimings(0, 0, 0, 0, 0)))
    with pytest.raises(ContractError) as stopped:
        await call_http_transport(
            unused,
            request,
            limits,
            clock=clock,
            deadline=deadline,
            cancellation=cancelled,
        )
    assert stopped.value.error_code == "cancelled"
    assert unused.calls == 0

    clock.advance(2_000)
    expired = Transport(HttpResponse(200, (), b"{}", HttpStageTimings(0, 0, 0, 0, 0)))
    with pytest.raises(ContractError) as deadline_error:
        await call_http_transport(
            expired,
            request,
            limits,
            clock=clock,
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert deadline_error.value.error_code == "timeout"
    assert expired.calls == 0


@async_test
async def test_http_deadline_uses_raw_nanoseconds_and_rejects_monotonic_rollback() -> None:
    request = HttpRequest(EndpointPurpose.SNAPSHOT, "GET", "https://core.example.test/snapshot", (), b"")
    limits = HttpLimits(1, 1, 1, 1, 300, 100, 100)
    response = HttpResponse(200, (), b"{}", HttpStageTimings(0, 0, 0, 0, 0))

    class Transport:
        purposes = frozenset(EndpointPurpose)
        production_backed = False

        def __init__(self, clock: ManualClock, delta_ns: int) -> None:
            self.clock = clock
            self.delta_ns = delta_ns

        async def send(self, request, limits, *, deadline, cancellation):
            self.clock.mono += self.delta_ns
            return response

    slow_clock = ManualClock()
    slow_deadline = Deadline.from_timeout_ms(1_000, monotonic_now_ns=slow_clock.monotonic())
    with pytest.raises(ContractError) as submillisecond:
        await call_http_transport(
            Transport(slow_clock, 300_999_000),
            request,
            limits,
            clock=slow_clock,
            deadline=slow_deadline,
            cancellation=Cancellation(),
        )
    assert submillisecond.value.error_code == "timeout"

    exact_clock = ManualClock()
    exact_deadline = Deadline.from_timeout_ms(1_000, monotonic_now_ns=exact_clock.monotonic())
    assert (
        await call_http_transport(
            Transport(exact_clock, 300_000_000),
            request,
            limits,
            clock=exact_clock,
            deadline=exact_deadline,
            cancellation=Cancellation(),
        )
        is response
    )

    regressing_clock = ManualClock()
    regressing_deadline = Deadline.from_timeout_ms(
        1_000, monotonic_now_ns=regressing_clock.monotonic()
    )
    with pytest.raises(ContractError) as regression:
        await call_http_transport(
            Transport(regressing_clock, -1_000_000_000),
            request,
            limits,
            clock=regressing_clock,
            deadline=regressing_deadline,
            cancellation=Cancellation(),
        )
    assert regression.value.error_code == "clock_regression"


@async_test
async def test_replay_and_key_provider_reject_raw_monotonic_rollback() -> None:
    clock = ManualClock()
    deadline = Deadline.from_timeout_ms(1_000, monotonic_now_ns=clock.monotonic())

    class ReplayStore:
        binding = BINDING

        async def consume(self, namespace, key, binding_digest, ttl, *, deadline, cancellation):
            clock.monotonic_back(1)
            return ReplayDisposition.NEW

    with pytest.raises(ContractError) as replay:
        await consume_replay_once(
            ReplayStore(),
            expected_binding=BINDING,
            namespace="business_jti",
            key="owner",
            binding_digest="sha256:" + "c" * 64,
            ttl=timedelta(seconds=30),
            clock=clock,
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert replay.value.error_code == "clock_regression"

    key_clock = ManualClock()
    key_deadline = Deadline.from_timeout_ms(1_000, monotonic_now_ns=key_clock.monotonic())

    class KeyProvider:
        purposes = frozenset({KeyPurpose.CONTEXT_ENVELOPE})

        async def sign(self, key_ref, payload, purpose, *, deadline, cancellation):
            key_clock.monotonic_back(1)
            return Signature(key_ref, purpose, "EdDSA", b"x" * 64)

    with pytest.raises(ContractError) as signing:
        await sign_with_key_provider(
            KeyProvider(),
            "workload-key",
            b"payload",
            KeyPurpose.CONTEXT_ENVELOPE,
            clock=key_clock,
            deadline=key_deadline,
            cancellation=Cancellation(),
        )
    assert signing.value.error_code == "clock_regression"


@async_test
async def test_port_wrappers_normalize_ordinary_adapter_exceptions() -> None:
    clock = ManualClock()
    deadline = Deadline.from_timeout_ms(1_000, monotonic_now_ns=clock.monotonic())
    request = HttpRequest(EndpointPurpose.SNAPSHOT, "GET", "https://core.example.test/snapshot", (), b"")
    limits = HttpLimits(1, 1, 1, 1, 300, 100, 100)

    class FailingTransport:
        purposes = frozenset(EndpointPurpose)

        async def send(self, request, limits, *, deadline, cancellation):
            raise OSError("socket unavailable")

    with pytest.raises(ContractError) as http_error:
        await call_http_transport(
            FailingTransport(),
            request,
            limits,
            clock=clock,
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert http_error.value.error_code == "unavailable"

    class FailingReplayStore:
        binding = BINDING

        async def consume(self, namespace, key, binding_digest, ttl, *, deadline, cancellation):
            raise RuntimeError("adapter failed")

    with pytest.raises(ContractError) as replay_error:
        await consume_replay_once(
            FailingReplayStore(),
            expected_binding=BINDING,
            namespace="business_jti",
            key="owner",
            binding_digest="sha256:" + "d" * 64,
            ttl=timedelta(seconds=30),
            clock=clock,
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert replay_error.value.error_code == "unavailable"

    class FailingKeyProvider:
        purposes = frozenset({KeyPurpose.CONTEXT_ENVELOPE})

        async def sign(self, key_ref, payload, purpose, *, deadline, cancellation):
            raise OSError("KMS unavailable")

    with pytest.raises(ContractError) as key_error:
        await sign_with_key_provider(
            FailingKeyProvider(),
            "workload-key",
            b"payload",
            KeyPurpose.CONTEXT_ENVELOPE,
            clock=clock,
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert key_error.value.error_code == "unavailable"


@async_test
async def test_key_and_http_port_results_have_closed_strict_shapes() -> None:
    with pytest.raises(ContractError):
        KeyMetadata(
            key_ref="workload-key",
            public_jwk={"kty": "RSA"},
            thumbprint="A" * 43,
            purposes=frozenset({KeyPurpose.CONTEXT_ENVELOPE}),
        )
    with pytest.raises(ContractError) as mismatch:
        KeyMetadata(
            key_ref="workload-key",
            public_jwk=dict(ROOT_PIN.public_key_jwk),
            thumbprint="A" * 43,
            purposes=frozenset({KeyPurpose.CONTEXT_ENVELOPE}),
        )
    assert mismatch.value.error_code == "integrity_error"
    metadata = KeyMetadata(
        key_ref="workload-key",
        public_jwk=dict(ROOT_PIN.public_key_jwk),
        thumbprint=ROOT_PIN.public_key_thumbprint,
        purposes=frozenset({KeyPurpose.CONTEXT_ENVELOPE}),
    )
    assert metadata.thumbprint == ROOT_PIN.public_key_thumbprint
    for bad_length in (b"x" * 63, b"x" * 65):
        with pytest.raises(ContractError) as signature_error:
            Signature("workload-key", KeyPurpose.CONTEXT_ENVELOPE, "EdDSA", bad_length)
        assert signature_error.value.error_code == "integrity_error"
    Signature("workload-key", KeyPurpose.CONTEXT_ENVELOPE, "EdDSA", b"x" * 64)

    clock = ManualClock()
    deadline = Deadline.from_timeout_ms(1_000, monotonic_now_ns=clock.monotonic())
    request = HttpRequest(EndpointPurpose.SNAPSHOT, "GET", "https://core.example.test/snapshot", (), b"")
    limits = HttpLimits(1, 1, 1, 1, 300, 100, 100)

    class MalformedTransport:
        purposes = frozenset(EndpointPurpose)

        async def send(self, request, limits, *, deadline, cancellation):
            return SimpleNamespace(
                status=200,
                headers=(),
                body=b"{}",
                timings=HttpStageTimings(0, 0, 0, 0, 0),
            )

    with pytest.raises(ContractError) as malformed:
        await call_http_transport(
            MalformedTransport(),
            request,
            limits,
            clock=clock,
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert malformed.value.error_code == "integrity_error"


@async_test
async def test_key_provider_is_limited_to_configured_signing_purposes() -> None:
    clock = ManualClock()
    provider = FakeKeyProvider(BINDING)
    deadline = Deadline.from_timeout_ms(1_000, monotonic_now_ns=clock.monotonic())
    signature = await sign_with_key_provider(
        provider,
        "workload-key",
        b"payload",
        KeyPurpose.CONTEXT_ENVELOPE,
        clock=clock,
        deadline=deadline,
        cancellation=Cancellation(),
    )
    assert isinstance(signature, Signature)
    assert provider.calls == 1
    with pytest.raises(ContractError) as forbidden:
        await sign_with_key_provider(
            provider,
            "workload-key",
            b"payload",
            KeyPurpose.ASYNC_CONTEXT_RECORD,
            clock=clock,
            deadline=deadline,
            cancellation=Cancellation(),
        )
    assert forbidden.value.error_code == "forbidden"
    assert provider.calls == 1


@pytest.mark.parametrize("wrapper", ("replay", "http", "key"))
@pytest.mark.parametrize(
    ("error_type", "expected_code"),
    (
        (OSError, "unavailable"),
        (RuntimeError, "unavailable"),
        (TimeoutError, "timeout"),
    ),
)
@async_test
async def test_public_port_wrappers_normalize_clock_read_failures(
    wrapper: str,
    error_type: type[Exception],
    expected_code: str,
) -> None:
    base = ManualClock()
    clock = FaultingClock(base)
    deadline = Deadline.from_timeout_ms(1_000, monotonic_now_ns=base.monotonic())
    cancellation = Cancellation()
    clock.fail("monotonic", error_type("clock adapter secret must not leak"))

    with pytest.raises(ContractError) as failure:
        if wrapper == "replay":
            await consume_replay_once(
                FakeReplayStore(BINDING),
                expected_binding=BINDING,
                namespace="business_jti",
                key="owner",
                binding_digest="sha256:" + "a" * 64,
                ttl=timedelta(seconds=1),
                clock=clock,
                deadline=deadline,
                cancellation=cancellation,
            )
        elif wrapper == "http":
            request = HttpRequest(
                EndpointPurpose.SNAPSHOT,
                "GET",
                "https://core.example.test/snapshot",
                (),
                b"",
            )
            limits = HttpLimits(1, 1, 1, 1, 300, 100, 100)
            await call_http_transport(
                FakeHttpTransport(BINDING),
                request,
                limits,
                clock=clock,
                deadline=deadline,
                cancellation=cancellation,
            )
        else:
            await sign_with_key_provider(
                FakeKeyProvider(BINDING),
                "workload-key",
                b"payload",
                KeyPurpose.CONTEXT_ENVELOPE,
                clock=clock,
                deadline=deadline,
                cancellation=cancellation,
            )

    assert failure.value.error_code == expected_code
    assert "clock adapter secret" not in str(failure.value)
