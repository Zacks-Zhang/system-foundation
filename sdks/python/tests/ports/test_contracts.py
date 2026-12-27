from __future__ import annotations

import asyncio
import functools
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from foundation_sdk import (
    Cancellation,
    ContractError,
    Deadline,
    EndpointPurpose,
    HttpLimits,
    HttpRequest,
    HttpResponse,
    HttpStageTimings,
    KeyPurpose,
    PortBinding,
    ReplayDisposition,
    Signature,
    SnapshotWatermark,
    call_http_transport,
    consume_replay_once,
    ensure_watermark_not_lower,
    sign_with_key_provider,
    validate_replay_arguments,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from runtime.support import FakeHttpTransport, FakeKeyProvider, FakeReplayStore, ManualClock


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
