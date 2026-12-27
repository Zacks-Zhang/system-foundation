from __future__ import annotations

import asyncio
import functools
import time
from dataclasses import replace

import pytest

from foundation_sdk import ContractError, FoundationSdk, Runtime, RuntimeState

from .support import STALE_MS, make_harness


def async_test(function):
    @functools.wraps(function)
    def run(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return run


def _task_names() -> set[str]:
    return {
        task.get_name()
        for task in asyncio.all_tasks()
        if task is not asyncio.current_task() and task.get_name().startswith("foundation-sdk-")
    }


@async_test
async def test_six_states_are_observable_and_illegal_transitions_fail() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    runtime = Runtime(harness.config)
    assert runtime.health().state is RuntimeState.EMPTY
    with pytest.raises(ContractError) as invalid_refresh:
        await runtime.refresh_now()
    assert invalid_refresh.value.error_code == "invalid_transition"

    harness.authority.bootstrap_gate = asyncio.Event()
    bootstrap = asyncio.create_task(runtime.bootstrap())
    await harness.authority.bootstrap_started.wait()
    assert runtime.health().state is RuntimeState.BOOTSTRAPPING
    assert not runtime.health().readiness
    harness.authority.bootstrap_gate.set()
    await bootstrap
    ready = runtime.health()
    assert ready.state is RuntimeState.READY
    assert ready.readiness and ready.liveness
    assert runtime.capabilities().values == harness.config.required_capabilities

    harness.clock.advance(100)
    harness.authority.refresh_outcomes.append(ContractError("unavailable", "Core refresh unavailable"))
    with pytest.raises(ContractError) as degraded_error:
        await runtime.refresh_now()
    assert degraded_error.value.error_code == "unavailable"
    degraded = runtime.health()
    assert degraded.state is RuntimeState.DEGRADED
    assert not degraded.readiness

    harness.clock.advance(100)
    await runtime.refresh_now()
    assert runtime.health().state is RuntimeState.READY

    harness.clock.advance(STALE_MS)
    assert runtime.health().state is RuntimeState.STALE
    assert runtime.capabilities().values == frozenset()
    await runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY

    harness.clock.monotonic_back(1)
    assert runtime.health().state is RuntimeState.BLOCKED
    harness.clock.advance(1_000)
    await runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY

    await runtime.close(100)
    assert runtime.health().state is RuntimeState.EMPTY
    assert runtime.capabilities().values == frozenset()
    await runtime.close(100)
    with pytest.raises(ContractError) as closed:
        await runtime.bootstrap()
    assert closed.value.error_code == "runtime_closed"
    await asyncio.sleep(0)
    assert _task_names() == set()


@async_test
async def test_bootstrap_failures_return_no_ready_instance() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    harness.authority.bootstrap_outcomes.append(ContractError("unavailable", "Core is unreachable"))
    with pytest.raises(Exception) as stale:
        await FoundationSdk.bootstrap(harness.config)
    assert getattr(stale.value, "error_code", None) == "unavailable"
    assert stale.value.health.state is RuntimeState.STALE
    assert not stale.value.health.readiness

    harness = make_harness(max_bootstrap_attempts=1)

    def response_chose_another_root():
        request = harness.authority.bootstrap_calls[-1]
        return replace(harness.authority.make_verified(request), pinned_root_id="other_root")

    harness.authority.bootstrap_outcomes.append(response_chose_another_root)
    with pytest.raises(Exception) as blocked:
        await FoundationSdk.bootstrap(harness.config)
    assert getattr(blocked.value, "error_code", None) == "unauthenticated"
    assert blocked.value.health.state is RuntimeState.BLOCKED
    assert blocked.value.health.capabilities.values == frozenset()
    assert _task_names() == set()


@async_test
async def test_bootstrap_retries_are_bounded_and_bound_to_fresh_requests() -> None:
    harness = make_harness(max_bootstrap_attempts=2)
    harness.authority.bootstrap_outcomes.append(ContractError("unavailable", "first attempt"))
    runtime = await FoundationSdk.bootstrap(harness.config)
    assert runtime.health().state is RuntimeState.READY
    assert len(harness.authority.bootstrap_calls) == 2
    first, second = harness.authority.bootstrap_calls
    assert first.request_id != second.request_id
    assert first.nonce != second.nonce
    assert first.root_pin is harness.config.root_pin
    assert second.root_pin is harness.config.root_pin
    await runtime.close(0)


@async_test
async def test_runtime_enforces_port_deadline_even_if_adapter_waits_forever() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    harness.config = replace(
        harness.config,
        limits=replace(harness.config.limits, bootstrap_timeout_ms=20),
    )

    async def never_returns(*args, **kwargs):
        await asyncio.Event().wait()

    harness.authority.bootstrap = never_returns
    started = time.monotonic()
    with pytest.raises(Exception) as timeout:
        await FoundationSdk.bootstrap(harness.config)
    assert getattr(timeout.value, "error_code", None) == "timeout"
    assert timeout.value.health.state is RuntimeState.STALE
    assert time.monotonic() - started < 0.5
    assert _task_names() == set()


@async_test
async def test_restart_with_persisted_material_still_requires_online_bootstrap() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    first = await FoundationSdk.bootstrap(harness.config)
    await first.close(0)
    assert harness.snapshot_store.bundle is not None

    harness.authority.bootstrap_outcomes.append(ContractError("unavailable", "Core is offline"))
    with pytest.raises(Exception) as offline:
        await FoundationSdk.bootstrap(harness.config)
    assert getattr(offline.value, "error_code", None) == "unavailable"
    assert offline.value.health.state is RuntimeState.STALE
    assert offline.value.health.capabilities.values == frozenset()


@async_test
async def test_restart_requires_a_new_attestation_timestamp_not_only_persisted_material() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    first = await FoundationSdk.bootstrap(harness.config)
    persisted = harness.snapshot_store.bundle
    assert persisted is not None
    await first.close(0)
    harness.clock.advance(100)

    def reused_persisted_attestation():
        request = harness.authority.bootstrap_calls[-1]
        return replace(
            harness.authority.make_verified(request),
            attestation_id=persisted.attestation_id,
            issued_at=persisted.issued_at,
        )

    harness.authority.bootstrap_outcomes.append(reused_persisted_attestation)
    with pytest.raises(Exception) as reused:
        await FoundationSdk.bootstrap(harness.config)
    assert getattr(reused.value, "error_code", None) == "integrity_error"
    assert reused.value.health.state is RuntimeState.BLOCKED


@async_test
async def test_old_refresh_generation_cannot_overwrite_newer_stale_state() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    runtime = await FoundationSdk.bootstrap(harness.config)
    harness.authority.refresh_gate = asyncio.Event()
    harness.authority.refresh_started.clear()
    refresh = asyncio.create_task(runtime.refresh_now())
    await harness.authority.refresh_started.wait()
    harness.clock.advance(STALE_MS + 1)
    assert runtime.health().state is RuntimeState.STALE
    harness.authority.refresh_gate.set()
    with pytest.raises(ContractError) as superseded:
        await refresh
    assert superseded.value.error_code == "superseded_refresh"
    assert runtime.health().state is RuntimeState.STALE
    await runtime.close(0)


@async_test
async def test_inflight_refresh_monotonic_regression_blocks_publication() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    runtime = await FoundationSdk.bootstrap(harness.config)
    harness.authority.refresh_gate = asyncio.Event()
    harness.authority.refresh_started.clear()
    refresh = asyncio.create_task(runtime.refresh_now())
    await harness.authority.refresh_started.wait()
    harness.clock.monotonic_back(1)
    harness.authority.refresh_gate.set()
    with pytest.raises(ContractError) as regression:
        await refresh
    assert regression.value.error_code == "clock_regression"
    assert runtime.health().state is RuntimeState.BLOCKED
    assert runtime.capabilities().values == frozenset()
    await runtime.close(0)


@async_test
async def test_store_watermark_regression_during_refresh_blocks_the_runtime() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    runtime = await FoundationSdk.bootstrap(harness.config)
    current = harness.snapshot_store.bundle
    assert current is not None
    harness.snapshot_store.return_watermark = replace(
        current.watermark,
        policy_revision=max(0, current.watermark.policy_revision - 1),
    )
    harness.clock.advance(100)
    with pytest.raises(ContractError) as conflict:
        await runtime.refresh_now()
    assert conflict.value.error_code == "persistent_state_conflict"
    assert runtime.health().state is RuntimeState.BLOCKED
    assert runtime.capabilities().values == frozenset()
    assert len(runtime._anchored_clock._anchors) == 0
    await runtime.close(0)


@async_test
async def test_background_refresh_is_bounded_and_removed_by_close() -> None:
    harness = make_harness(max_bootstrap_attempts=1, refresh_interval_ms=20)
    runtime = await FoundationSdk.bootstrap(harness.config)
    for _ in range(100):
        if harness.authority.refresh_calls and len(runtime._anchored_clock._anchors) == 1:
            break
        await asyncio.sleep(0.01)
    assert len(harness.authority.refresh_calls) >= 1
    assert runtime.health().state is RuntimeState.READY
    assert len(runtime._anchored_clock._anchors) == 1
    await runtime.close(100)
    assert _task_names() == set()
    refresh_count = len(harness.authority.refresh_calls)
    await asyncio.sleep(0.05)
    assert len(harness.authority.refresh_calls) == refresh_count


@async_test
async def test_close_cancels_inflight_bootstrap_and_is_idempotent() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    runtime = Runtime(harness.config)
    harness.authority.bootstrap_gate = asyncio.Event()
    bootstrap = asyncio.create_task(runtime.bootstrap())
    await harness.authority.bootstrap_started.wait()
    await runtime.close(25)
    with pytest.raises(ContractError) as closed:
        await bootstrap
    assert closed.value.error_code == "runtime_closed"
    assert runtime.health().state is RuntimeState.EMPTY
    await runtime.close(0)
    await asyncio.sleep(0)
    assert _task_names() == set()


@async_test
async def test_explicit_cancellation_never_publishes_ready() -> None:
    from foundation_sdk import Cancellation

    harness = make_harness(max_bootstrap_attempts=1)
    runtime = Runtime(harness.config)
    harness.authority.bootstrap_gate = asyncio.Event()
    token = Cancellation()
    bootstrap = asyncio.create_task(runtime.bootstrap(cancellation=token))
    await harness.authority.bootstrap_started.wait()
    token.cancel("caller-cancelled")
    with pytest.raises(Exception) as cancelled:
        await bootstrap
    assert getattr(cancelled.value, "error_code", None) == "cancelled"
    assert runtime.health().state is RuntimeState.STALE
    assert not runtime.health().readiness
    await asyncio.sleep(0)
    assert _task_names() == set()
    await runtime.close(0)


@async_test
async def test_close_forces_bounded_convergence_after_grace() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    runtime = Runtime(harness.config)

    async def stubborn_bootstrap(*args, **kwargs):
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            await asyncio.sleep(10)

    harness.authority.bootstrap = stubborn_bootstrap
    bootstrap = asyncio.create_task(runtime.bootstrap())
    await asyncio.sleep(0)
    started = time.monotonic()
    await runtime.close(20)
    elapsed = time.monotonic() - started
    await asyncio.gather(bootstrap, return_exceptions=True)
    assert elapsed < 0.5
    assert runtime.health().state is RuntimeState.EMPTY
    assert _task_names() == set()


@async_test
async def test_close_cancellation_shortens_the_remaining_grace_wait() -> None:
    from foundation_sdk import Cancellation

    harness = make_harness(max_bootstrap_attempts=1)
    runtime = Runtime(harness.config)

    async def stubborn_bootstrap(*args, **kwargs):
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            await asyncio.sleep(10)

    harness.authority.bootstrap = stubborn_bootstrap
    bootstrap = asyncio.create_task(runtime.bootstrap())
    await asyncio.sleep(0)
    token = Cancellation()
    token.cancel("stop-close-grace")
    started = time.monotonic()
    await runtime.close(10_000, cancellation=token)
    elapsed = time.monotonic() - started
    await asyncio.gather(bootstrap, return_exceptions=True)
    assert elapsed < 0.5
    assert _task_names() == set()
