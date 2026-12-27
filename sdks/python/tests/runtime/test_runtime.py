from __future__ import annotations

import asyncio
import functools
import hashlib
import time
from dataclasses import replace
from datetime import timedelta

import pytest

from foundation_sdk import Cancellation, ContractError, FoundationSdk, Runtime, RuntimeState

from .support import FaultingClock, STALE_MS, make_harness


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


async def _cancel_refresh_loop(runtime: Runtime) -> None:
    task = runtime._refresh_loop_task
    if task is not None:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


class _CountingFaultClock:
    def __init__(self, delegate) -> None:
        self.delegate = delegate
        self.fail_at: int | None = None
        self.error: Exception | None = None
        self.count = 0
        self.fired = False

    def arm(self, call_number: int, error: Exception) -> None:
        self.fail_at = call_number
        self.error = error
        self.count = 0
        self.fired = False

    def recover(self) -> None:
        self.fail_at = None
        self.error = None
        self.fired = False

    def _sample(self) -> None:
        self.count += 1
        if (
            not self.fired
            and self.fail_at is not None
            and self.error is not None
            and self.count == self.fail_at
        ):
            self.fired = True
            raise self.error

    def wall_time(self):
        self._sample()
        return self.delegate.wall_time()

    def monotonic(self) -> int:
        self._sample()
        return self.delegate.monotonic()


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


@async_test
async def test_runtime_capabilities_are_the_sdk_contract_manifest_core_intersection() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    extra = "urn:omni:capability:foundation:not-implemented"

    def with_extra():
        request = harness.authority.bootstrap_calls[-1]
        evidence = harness.authority.make_verified(request)
        return replace(
            evidence,
            capabilities=evidence.capabilities | frozenset({extra}),
        )

    harness.authority.bootstrap_outcomes.append(with_extra)
    runtime = await FoundationSdk.bootstrap(harness.config)
    assert runtime.capabilities().values == harness.config.required_capabilities
    assert extra not in runtime.capabilities().values
    await runtime.close(0)

    unsupported = make_harness(max_bootstrap_attempts=1)
    unsupported.config = replace(
        unsupported.config,
        required_capabilities=unsupported.config.required_capabilities | frozenset({extra}),
    )
    blocked_runtime = Runtime(unsupported.config)
    with pytest.raises(Exception) as blocked:
        await blocked_runtime.bootstrap()
    assert getattr(blocked.value, "error_code", None) == "capability_unavailable"
    assert blocked_runtime.health().state is RuntimeState.BLOCKED
    assert blocked_runtime.capabilities().values == frozenset()
    await blocked_runtime.close(0)


@async_test
async def test_ordinary_port_exceptions_converge_and_refresh_recovers() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    harness.authority.bootstrap_outcomes.append(RuntimeError("adapter failed"))
    runtime = Runtime(harness.config)
    with pytest.raises(Exception) as bootstrap_error:
        await runtime.bootstrap()
    assert getattr(bootstrap_error.value, "error_code", None) == "unavailable"
    assert runtime.health().state is RuntimeState.STALE
    assert runtime.capabilities().values == frozenset()
    await runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY
    await runtime.close(0)

    snapshot = make_harness(max_bootstrap_attempts=1)
    snapshot.snapshot_store.load_error = OSError("store unavailable")
    snapshot_runtime = Runtime(snapshot.config)
    with pytest.raises(Exception) as store_error:
        await snapshot_runtime.bootstrap()
    assert getattr(store_error.value, "error_code", None) == "unavailable"
    assert snapshot_runtime.health().state is RuntimeState.STALE
    await snapshot_runtime.close(0)

    refresh = make_harness(max_bootstrap_attempts=1)
    refresh_runtime = await FoundationSdk.bootstrap(refresh.config)
    refresh.authority.refresh_outcomes.append(OSError("refresh adapter failed"))
    with pytest.raises(ContractError) as refresh_error:
        await refresh_runtime.refresh_now()
    assert refresh_error.value.error_code == "unavailable"
    assert refresh_runtime.health().state is RuntimeState.DEGRADED
    assert refresh_runtime.capabilities().values == refresh.config.required_capabilities
    refresh.clock.advance(100)
    await refresh_runtime.refresh_now()
    assert refresh_runtime.health().state is RuntimeState.READY
    await refresh_runtime.close(0)


@async_test
async def test_ready_publication_rechecks_freshness_after_snapshot_save() -> None:
    harness = make_harness(max_bootstrap_attempts=1)

    async def expiring_save(expected, bundle, *, deadline, cancellation):
        cancellation.raise_if_cancelled()
        harness.clock.wall += timedelta(milliseconds=STALE_MS)
        harness.snapshot_store.bundle = bundle
        return bundle.watermark

    harness.snapshot_store.compare_and_save = expiring_save
    runtime = Runtime(harness.config)
    with pytest.raises(Exception) as stale:
        await runtime.bootstrap()
    assert getattr(stale.value, "error_code", None) == "snapshot_stale"
    assert runtime.health().state is RuntimeState.STALE
    assert runtime.capabilities().values == frozenset()
    await runtime.close(0)


@async_test
async def test_already_stale_refresh_candidate_never_reaches_save_and_keeps_old_material() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    runtime = await FoundationSdk.bootstrap(harness.config)
    previous = runtime._material
    persisted = harness.snapshot_store.bundle
    assert previous is not None
    assert persisted is not None
    save_calls = 0

    async def unexpected_save(expected, bundle, *, deadline, cancellation):
        nonlocal save_calls
        save_calls += 1
        return bundle.watermark

    harness.snapshot_store.compare_and_save = unexpected_save

    def short_lived_candidate():
        request = harness.authority.refresh_calls[-1]
        return replace(
            harness.authority.make_verified(request),
            max_stale_ms=100,
        )

    harness.authority.refresh_outcomes.append(short_lived_candidate)
    with pytest.raises(ContractError) as stale:
        await runtime.refresh_now()
    assert stale.value.error_code == "snapshot_stale"
    assert save_calls == 0
    health = runtime.health()
    assert health.state is RuntimeState.DEGRADED
    assert health.capabilities.values == harness.config.required_capabilities
    assert runtime._material is previous
    assert harness.snapshot_store.bundle is persisted
    await runtime.close(0)


@async_test
async def test_refresh_trust_and_structure_failures_block_and_clear_capabilities() -> None:
    mutations = (
        ("trust_domain", lambda evidence: replace(evidence, trust_domain="other_trust"), "unauthenticated"),
        ("root_pin", lambda evidence: replace(evidence, pinned_root_id="other_root"), "unauthenticated"),
        ("root_revision", lambda evidence: replace(evidence, pinned_root_revision=0), "revision_conflict"),
        (
            "trust_revision",
            lambda evidence: replace(
                evidence,
                trust_revision=0,
                watermark=replace(evidence.watermark, trust_revision=0),
            ),
            "revision_conflict",
        ),
        (
            "trust_epoch",
            lambda evidence: replace(
                evidence,
                trust_epoch=99,
                watermark=replace(evidence.watermark, trust_epoch=99),
            ),
            "revision_conflict",
        ),
        (
            "manifest_digest",
            lambda evidence: replace(evidence, manifest_digest="sha256:" + "0" * 64),
            "integrity_error",
        ),
        ("capabilities", lambda evidence: replace(evidence, capabilities=frozenset()), "capability_unavailable"),
    )
    for label, mutation, expected_code in mutations:
        harness = make_harness(max_bootstrap_attempts=1)
        runtime = await FoundationSdk.bootstrap(harness.config)

        def invalid_refresh(mutation=mutation, harness=harness):
            request = harness.authority.refresh_calls[-1]
            return mutation(harness.authority.make_verified(request))

        harness.authority.refresh_outcomes.append(invalid_refresh)
        with pytest.raises(ContractError) as blocked:
            await runtime.refresh_now()
        assert blocked.value.error_code == expected_code, label
        health = runtime.health()
        assert health.state is RuntimeState.BLOCKED, label
        assert health.capabilities.values == frozenset(), label
        assert len(runtime._anchored_clock._anchors) == 0, label
        await runtime.close(0)

    harness = make_harness(max_bootstrap_attempts=1)
    runtime = await FoundationSdk.bootstrap(harness.config)
    harness.authority.refresh_outcomes.append(
        ContractError("integrity_error", "malformed signature structure")
    )
    with pytest.raises(ContractError) as malformed:
        await runtime.refresh_now()
    assert malformed.value.error_code == "integrity_error"
    assert runtime.health().state is RuntimeState.BLOCKED
    assert runtime.capabilities().values == frozenset()
    await runtime.close(0)


@async_test
async def test_isolatable_older_refresh_candidate_degrades_without_replacing_material() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    runtime = await FoundationSdk.bootstrap(harness.config)
    persisted = harness.snapshot_store.bundle
    assert persisted is not None

    def older_candidate():
        request = harness.authority.refresh_calls[-1]
        evidence = harness.authority.make_verified(request)
        return replace(
            evidence,
            watermark=replace(
                evidence.watermark,
                policy_revision=max(0, evidence.watermark.policy_revision - 2),
            ),
        )

    harness.authority.refresh_outcomes.append(older_candidate)
    with pytest.raises(ContractError) as conflict:
        await runtime.refresh_now()
    assert conflict.value.error_code == "revision_conflict"
    health = runtime.health()
    assert health.state is RuntimeState.DEGRADED
    assert health.capabilities.values == harness.config.required_capabilities
    assert harness.snapshot_store.bundle is persisted
    await runtime.close(0)


@async_test
async def test_repeated_degraded_failure_updates_in_place_and_preserves_original_error() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    runtime = await FoundationSdk.bootstrap(harness.config)
    harness.authority.refresh_outcomes.append(ContractError("unavailable", "first failure"))
    with pytest.raises(ContractError) as first:
        await runtime.refresh_now()
    assert first.value.error_code == "unavailable"
    first_health = runtime.health()
    assert first_health.state is RuntimeState.DEGRADED
    harness.clock.advance(100)
    harness.authority.refresh_outcomes.append(ContractError("unavailable", "second failure"))
    with pytest.raises(ContractError) as second:
        await runtime.refresh_now()
    assert second.value.error_code == "unavailable"
    second_health = runtime.health()
    assert second_health.state is RuntimeState.DEGRADED
    assert second_health.generation > first_health.generation
    assert second_health.reason_code == "unavailable"
    assert second_health.reason_message == "second failure"
    assert second_health.capabilities.values == harness.config.required_capabilities
    await runtime.close(0)


@async_test
async def test_snapshot_load_close_and_cancel_errors_keep_their_control_classification() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    load_started = asyncio.Event()

    async def slow_load(*, deadline, cancellation):
        load_started.set()
        await cancellation.wait()
        cancellation.raise_if_cancelled()

    harness.snapshot_store.load = slow_load
    runtime = Runtime(harness.config)
    bootstrap = asyncio.create_task(runtime.bootstrap())
    await load_started.wait()
    await runtime.close(timedelta(milliseconds=20))
    with pytest.raises(ContractError) as closed:
        await bootstrap
    assert closed.value.error_code == "runtime_closed"
    assert runtime.health().state is RuntimeState.EMPTY

    cancelled_harness = make_harness(max_bootstrap_attempts=1)
    cancel_load_started = asyncio.Event()

    async def slow_cancelled_load(*, deadline, cancellation):
        cancel_load_started.set()
        await cancellation.wait()
        cancellation.raise_if_cancelled()

    cancelled_harness.snapshot_store.load = slow_cancelled_load
    cancelled_runtime = Runtime(cancelled_harness.config)
    token = Cancellation()
    cancelled_bootstrap = asyncio.create_task(cancelled_runtime.bootstrap(cancellation=token))
    await cancel_load_started.wait()
    token.cancel("caller-cancelled")
    with pytest.raises(Exception) as cancelled:
        await cancelled_bootstrap
    assert getattr(cancelled.value, "error_code", None) == "cancelled"
    assert cancelled_runtime.health().state is RuntimeState.STALE
    await cancelled_runtime.close(0)


@async_test
async def test_port_deadline_cancellation_is_bounded_and_retains_unconverged_owner() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    harness.config = replace(
        harness.config,
        limits=replace(harness.config.limits, bootstrap_timeout_ms=20),
    )
    released = asyncio.Event()
    started = asyncio.Event()

    async def stubborn(*args, **kwargs):
        started.set()
        while not released.is_set():
            try:
                await released.wait()
            except asyncio.CancelledError:
                continue

    harness.authority.bootstrap = stubborn
    runtime = Runtime(harness.config)
    bootstrap = asyncio.create_task(runtime.bootstrap())
    await started.wait()
    measured = time.monotonic()
    with pytest.raises(Exception) as timeout:
        await asyncio.wait_for(bootstrap, timeout=0.7)
    assert time.monotonic() - measured < 0.6
    assert getattr(timeout.value, "error_code", None) == "close_timeout"
    assert runtime.health().state is RuntimeState.BLOCKED
    assert len(runtime._tasks) == 1
    released.set()
    await asyncio.sleep(0.05)
    await runtime.close(0)
    assert _task_names() == set()


@async_test
async def test_close_second_cancellation_is_bounded_and_retry_cleans_owned_tasks() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    released = asyncio.Event()
    started = asyncio.Event()

    async def stubborn(*args, **kwargs):
        started.set()
        while not released.is_set():
            try:
                await released.wait()
            except asyncio.CancelledError:
                continue

    harness.authority.bootstrap = stubborn
    runtime = Runtime(harness.config)
    bootstrap = asyncio.create_task(runtime.bootstrap())
    await started.wait()
    measured = time.monotonic()
    with pytest.raises(ContractError) as timeout:
        await asyncio.wait_for(runtime.close(timedelta(milliseconds=20)), timeout=0.7)
    assert time.monotonic() - measured < 0.6
    assert timeout.value.error_code == "close_timeout"
    health = runtime.health()
    assert health.state is RuntimeState.EMPTY
    assert health.reason_code == "close_timeout"
    assert len(runtime._tasks) == 1
    released.set()
    await asyncio.sleep(0.05)
    await asyncio.wait_for(runtime.close(0), timeout=0.5)
    await asyncio.gather(bootstrap, return_exceptions=True)
    assert runtime.health().reason_code == "closed"
    assert _task_names() == set()


@async_test
async def test_close_racing_final_snapshot_save_cannot_publish_ready() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    save_started = asyncio.Event()
    runtime = Runtime(harness.config)

    async def racing_save(expected, bundle, *, deadline, cancellation):
        save_started.set()
        while not runtime._closed:
            try:
                await asyncio.sleep(0.001)
            except asyncio.CancelledError:
                continue
        return bundle.watermark

    harness.snapshot_store.compare_and_save = racing_save
    bootstrap = asyncio.create_task(runtime.bootstrap())
    await save_started.wait()
    await asyncio.wait_for(runtime.close(500), timeout=0.8)
    with pytest.raises(ContractError) as closed:
        await bootstrap
    assert closed.value.error_code == "runtime_closed"
    assert runtime.health().state is RuntimeState.EMPTY
    assert runtime.capabilities().values == frozenset()
    assert _task_names() == set()


@pytest.mark.parametrize(
    ("method", "error_type", "expected_code"),
    (
        ("wall_time", OSError, "unavailable"),
        ("wall_time", RuntimeError, "unavailable"),
        ("wall_time", TimeoutError, "timeout"),
        ("monotonic", OSError, "unavailable"),
        ("monotonic", RuntimeError, "unavailable"),
        ("monotonic", TimeoutError, "timeout"),
    ),
)
@async_test
async def test_clock_adapter_failures_during_health_converge_without_auto_recovery(
    method: str,
    error_type: type[Exception],
    expected_code: str,
) -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    clock = FaultingClock(harness.clock)
    config = replace(harness.config, clock=clock)
    runtime = await FoundationSdk.bootstrap(config)
    before = runtime.health()
    clock.fail(method, error_type("adapter secret must not leak"))

    observed = runtime.health()
    assert observed.state is RuntimeState.STALE
    assert observed.reason_code == expected_code
    assert "adapter secret" not in observed.reason_message
    assert observed.capabilities.values == frozenset()
    assert observed.generation == before.generation + 1

    clock.recover()
    after = runtime.health()
    assert after.state is RuntimeState.STALE
    assert after.generation == observed.generation
    assert after.capabilities.values == frozenset()
    await runtime.close(0)


@pytest.mark.parametrize("observation", ("health", "state", "capabilities"))
@async_test
async def test_each_runtime_health_entry_point_commits_clock_failure_once(
    observation: str,
) -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    clock = FaultingClock(harness.clock)
    config = replace(harness.config, clock=clock)
    runtime = await FoundationSdk.bootstrap(config)
    before = runtime.health()
    clock.fail("wall_time", OSError("adapter secret must not leak"))

    if observation == "health":
        runtime.health()
    elif observation == "state":
        assert runtime.state is RuntimeState.STALE
    else:
        assert runtime.capabilities().values == frozenset()

    after = runtime.health()
    assert after.state is RuntimeState.STALE
    assert after.reason_code == "unavailable"
    assert after.generation == before.generation + 1
    assert after.capabilities.values == frozenset()
    await runtime.close(0)


@async_test
async def test_clock_failure_from_degraded_state_converges_to_stale() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    clock = FaultingClock(harness.clock)
    config = replace(harness.config, clock=clock)
    runtime = await FoundationSdk.bootstrap(config)
    harness.authority.refresh_outcomes.append(ContractError("unavailable", "refresh unavailable"))
    with pytest.raises(ContractError):
        await runtime.refresh_now()
    degraded = runtime.health()
    assert degraded.state is RuntimeState.DEGRADED
    clock.fail("monotonic", RuntimeError("adapter secret must not leak"))

    stale = runtime.health()
    assert stale.state is RuntimeState.STALE
    assert stale.reason_code == "unavailable"
    assert stale.generation == degraded.generation + 1
    assert stale.capabilities.values == frozenset()
    await runtime.close(0)


@async_test
async def test_same_watermark_different_digest_blocks_without_replacing_material() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    runtime = await FoundationSdk.bootstrap(harness.config)
    persisted = harness.snapshot_store.bundle
    assert persisted is not None

    def conflicting_candidate():
        request = harness.authority.refresh_calls[-1]
        evidence = harness.authority.make_verified(request)
        snapshot_bytes = b"same-watermark-different-digest"
        digest = "sha256:" + hashlib.sha256(snapshot_bytes).hexdigest()
        return replace(
            evidence,
            snapshot_bytes=snapshot_bytes,
            snapshot_digest=digest,
            trust_revision=persisted.watermark.trust_revision,
            trust_epoch=persisted.watermark.trust_epoch,
            watermark=replace(persisted.watermark, digest=digest),
        )

    harness.authority.refresh_outcomes.append(conflicting_candidate)
    with pytest.raises(ContractError) as conflict:
        await runtime.refresh_now()

    assert conflict.value.error_code == "integrity_error"
    health = runtime.health()
    assert health.state is RuntimeState.BLOCKED
    assert health.reason_code == "integrity_error"
    assert health.capabilities.values == frozenset()
    assert harness.snapshot_store.bundle is persisted
    assert len(runtime._anchored_clock._anchors) == 0
    await runtime.close(0)


@async_test
async def test_stale_same_watermark_different_digest_still_blocks_without_saving() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    runtime = await FoundationSdk.bootstrap(harness.config)
    persisted = harness.snapshot_store.bundle
    material = runtime._material
    saves = harness.snapshot_store.saves
    assert persisted is not None

    def stale_conflicting_candidate():
        request = harness.authority.refresh_calls[-1]
        evidence = harness.authority.make_verified(request)
        snapshot_bytes = b"stale-same-watermark-different-digest"
        digest = "sha256:" + hashlib.sha256(snapshot_bytes).hexdigest()
        return replace(
            evidence,
            snapshot_bytes=snapshot_bytes,
            snapshot_digest=digest,
            trust_revision=persisted.watermark.trust_revision,
            trust_epoch=persisted.watermark.trust_epoch,
            watermark=replace(persisted.watermark, digest=digest),
            max_stale_ms=1,
        )

    harness.authority.refresh_outcomes.append(stale_conflicting_candidate)
    with pytest.raises(ContractError) as conflict:
        await runtime.refresh_now()

    assert conflict.value.error_code == "integrity_error"
    health = runtime.health()
    assert health.state is RuntimeState.BLOCKED
    assert health.reason_code == "integrity_error"
    assert health.capabilities.values == frozenset()
    assert runtime._material is material
    assert harness.snapshot_store.bundle is persisted
    assert harness.snapshot_store.saves == saves
    assert len(runtime._anchored_clock._anchors) == 0
    await runtime.close(0)


@async_test
async def test_stale_same_watermark_different_digest_blocks_bootstrap_without_saving() -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    first = await FoundationSdk.bootstrap(harness.config)
    persisted = harness.snapshot_store.bundle
    saves = harness.snapshot_store.saves
    assert persisted is not None
    await first.close(0)

    def stale_conflicting_candidate():
        request = harness.authority.bootstrap_calls[-1]
        evidence = harness.authority.make_verified(request)
        snapshot_bytes = b"bootstrap-stale-same-watermark-different-digest"
        digest = "sha256:" + hashlib.sha256(snapshot_bytes).hexdigest()
        return replace(
            evidence,
            snapshot_bytes=snapshot_bytes,
            snapshot_digest=digest,
            trust_revision=persisted.watermark.trust_revision,
            trust_epoch=persisted.watermark.trust_epoch,
            watermark=replace(persisted.watermark, digest=digest),
            max_stale_ms=1,
        )

    harness.authority.bootstrap_outcomes.append(stale_conflicting_candidate)
    second = Runtime(harness.config)
    with pytest.raises(Exception) as blocked:
        await second.bootstrap()

    assert getattr(blocked.value, "error_code", None) == "integrity_error"
    health = second.health()
    assert health.state is RuntimeState.BLOCKED
    assert health.capabilities.values == frozenset()
    assert second._material is None
    assert harness.snapshot_store.bundle is persisted
    assert harness.snapshot_store.saves == saves
    assert len(second._anchored_clock._anchors) == 0
    await second.close(0)


@pytest.mark.parametrize(
    ("error_type", "expected_code"),
    (
        (OSError, "unavailable"),
        (RuntimeError, "unavailable"),
        (TimeoutError, "timeout"),
    ),
)
@async_test
async def test_explicit_refresh_clock_failure_always_stales_and_requires_bootstrap(
    error_type: type[Exception],
    expected_code: str,
) -> None:
    harness = make_harness(max_bootstrap_attempts=1)
    clock = _CountingFaultClock(harness.clock)
    runtime = await FoundationSdk.bootstrap(replace(harness.config, clock=clock))
    await _cancel_refresh_loop(runtime)
    before = runtime.health()

    # One-shot failure: recovery must not let the state commit keep DEGRADED.
    clock.arm(1, error_type("adapter secret must not leak"))
    with pytest.raises(ContractError) as failure:
        await runtime.refresh_now()

    assert failure.value.error_code == expected_code
    assert "adapter secret" not in str(failure.value)
    stale = runtime.health()
    assert stale.state is RuntimeState.STALE
    assert stale.reason_code == expected_code
    assert stale.generation == before.generation + 1
    assert stale.capabilities.values == frozenset()
    assert len(runtime._anchored_clock._anchors) == 0

    clock.recover()
    with pytest.raises(ContractError) as direct:
        await runtime.refresh_now()
    assert direct.value.error_code == "invalid_transition"
    assert runtime.health().state is RuntimeState.STALE

    await runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY
    await runtime.close(0)


@pytest.mark.parametrize(
    ("error_type", "expected_code"),
    (
        (OSError, "unavailable"),
        (RuntimeError, "unavailable"),
        (TimeoutError, "timeout"),
    ),
)
@async_test
async def test_background_loop_commits_clock_failure_before_any_health_call(
    error_type: type[Exception],
    expected_code: str,
) -> None:
    harness = make_harness(max_bootstrap_attempts=1, refresh_interval_ms=1)
    clock = _CountingFaultClock(harness.clock)
    runtime = await FoundationSdk.bootstrap(replace(harness.config, clock=clock))
    await _cancel_refresh_loop(runtime)
    before = runtime.health()

    # The fifth sample was the loop's second effective-time read before the
    # fix. A single sampled iteration moves it into the guarded refresh path.
    clock.arm(5, error_type("adapter secret must not leak"))
    task = asyncio.create_task(runtime._refresh_loop(), name="test-background-clock-fault")
    runtime._refresh_loop_task = task
    done, pending = await asyncio.wait({task}, timeout=1.0)
    assert not pending
    assert task.exception() is None

    # Inspect the internal committed state before calling health(), proving
    # the background task itself performed the state transition.
    assert runtime._state is RuntimeState.STALE
    assert runtime._reason_code == expected_code
    assert runtime._generation == before.generation + 1
    assert runtime._capabilities.values == frozenset()
    assert len(runtime._anchored_clock._anchors) == 0
    observed = runtime.health()
    assert observed.state is RuntimeState.STALE
    assert observed.generation == before.generation + 1

    clock.recover()
    with pytest.raises(ContractError) as direct:
        await runtime.refresh_now()
    assert direct.value.error_code == "invalid_transition"
    await runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY
    await runtime.close(0)


@async_test
async def test_refresh_save_then_expire_drops_material_and_recovers_by_bootstrap() -> None:
    harness = make_harness(max_bootstrap_attempts=1, refresh_interval_ms=60_000)
    runtime = await FoundationSdk.bootstrap(harness.config)
    await _cancel_refresh_loop(runtime)
    old_store = harness.snapshot_store.bundle
    old_material = runtime._material
    before = runtime.health()
    original_save = harness.snapshot_store.compare_and_save
    save_calls = 0

    async def save_then_expire(expected, bundle, *, deadline, cancellation):
        nonlocal save_calls
        save_calls += 1
        watermark = await original_save(
            expected,
            bundle,
            deadline=deadline,
            cancellation=cancellation,
        )
        harness.clock.wall += timedelta(milliseconds=1000)
        return watermark

    harness.snapshot_store.compare_and_save = save_then_expire

    def short_lived_candidate():
        request = harness.authority.refresh_calls[-1]
        return replace(
            harness.authority.make_verified(request),
            max_stale_ms=1500,
        )

    harness.authority.refresh_outcomes.append(short_lived_candidate)
    with pytest.raises(ContractError) as stale:
        await runtime.refresh_now()

    assert stale.value.error_code == "snapshot_stale"
    assert save_calls == 1
    assert harness.snapshot_store.bundle is not old_store
    stored = harness.snapshot_store.bundle
    assert stored is not None
    assert stored.watermark != old_material.watermark
    health = runtime.health()
    assert health.state is RuntimeState.STALE
    assert health.reason_code == "snapshot_stale"
    assert health.generation == before.generation + 1
    assert health.capabilities.values == frozenset()
    assert runtime._material is None
    assert len(runtime._anchored_clock._anchors) == 0

    with pytest.raises(ContractError) as direct:
        await runtime.refresh_now()
    assert direct.value.error_code == "invalid_transition"
    assert runtime.health().state is RuntimeState.STALE

    harness.snapshot_store.compare_and_save = original_save
    await runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY
    assert runtime._material is not None
    assert harness.snapshot_store.bundle is runtime._material
    await runtime.close(0)


@async_test
async def test_bootstrap_retry_after_save_expiry_uses_committed_watermark() -> None:
    harness = make_harness(max_bootstrap_attempts=2)
    original_save = harness.snapshot_store.compare_and_save
    save_calls = 0

    async def save_then_expire_once(expected, bundle, *, deadline, cancellation):
        nonlocal save_calls
        save_calls += 1
        watermark = await original_save(
            expected,
            bundle,
            deadline=deadline,
            cancellation=cancellation,
        )
        if save_calls == 1:
            harness.clock.wall += timedelta(milliseconds=1000)
        return watermark

    harness.snapshot_store.compare_and_save = save_then_expire_once

    def short_lived_candidate():
        request = harness.authority.bootstrap_calls[-1]
        return replace(
            harness.authority.make_verified(request),
            max_stale_ms=1500,
        )

    harness.authority.bootstrap_outcomes.append(short_lived_candidate)
    runtime = Runtime(harness.config)
    await runtime.bootstrap()

    assert save_calls == 2
    health = runtime.health()
    assert health.state is RuntimeState.READY
    assert runtime._material is not None
    assert harness.snapshot_store.bundle is runtime._material
    await runtime.close(0)
