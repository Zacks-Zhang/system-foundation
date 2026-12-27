from __future__ import annotations

from datetime import timedelta

import pytest

from foundation_sdk import AnchoredClock, ContractError

from .support import FaultingClock, ManualClock


def test_effective_now_keeps_monotonic_elapsed_when_wall_moves_back() -> None:
    clock = ManualClock()
    anchored = AnchoredClock(clock)
    received_wall = clock.wall_time()
    anchor = anchored.capture()
    clock.advance(5_000)
    clock.wall = received_wall - timedelta(hours=1)
    assert anchored.effective_now(anchor) == received_wall + timedelta(seconds=5)


def test_wall_forward_jump_advances_effective_now_and_can_expire() -> None:
    clock = ManualClock()
    anchored = AnchoredClock(clock)
    issued = clock.wall_time()
    anchor = anchored.capture()
    clock.wall += timedelta(seconds=5)
    assert anchored.effective_now(anchor) == issued + timedelta(seconds=5)
    with pytest.raises(ContractError) as stale:
        anchored.ensure_fresh(
            anchor,
            issued_at=issued,
            valid_until=issued + timedelta(seconds=5),
            max_stale_ms=60_000,
        )
    assert stale.value.error_code == "snapshot_stale"


def test_observed_effective_now_high_water_survives_wall_rollback() -> None:
    clock = ManualClock()
    anchored = AnchoredClock(clock)
    received = clock.wall_time()
    anchor = anchored.capture()
    clock.wall += timedelta(seconds=5)
    assert anchored.effective_now(anchor) == received + timedelta(seconds=5)
    clock.wall -= timedelta(seconds=5)
    assert anchored.effective_now(anchor) == received + timedelta(seconds=5)


def test_rejected_anchor_cannot_be_revived_by_wall_rollback() -> None:
    clock = ManualClock()
    anchored = AnchoredClock(clock)
    issued = clock.wall_time()
    anchor = anchored.capture()
    clock.wall += timedelta(seconds=10)
    with pytest.raises(ContractError) as first:
        anchored.ensure_fresh(
            anchor,
            issued_at=issued,
            valid_until=issued + timedelta(hours=1),
            max_stale_ms=10_000,
        )
    assert first.value.error_code == "snapshot_stale"
    clock.wall -= timedelta(seconds=10)
    with pytest.raises(ContractError) as replay:
        anchored.ensure_fresh(
            anchor,
            issued_at=issued,
            valid_until=issued + timedelta(hours=1),
            max_stale_ms=10_000,
        )
    assert replay.value.error_code == "snapshot_stale"


def test_monotonic_regression_fails_closed_instead_of_clamping_to_zero() -> None:
    clock = ManualClock()
    anchored = AnchoredClock(clock)
    anchor = anchored.capture()
    clock.monotonic_back(1)
    with pytest.raises(ContractError) as regression:
        anchored.effective_now(anchor)
    assert regression.value.error_code == "clock_regression"


def test_monotonic_regression_permanently_rejects_the_anchor() -> None:
    clock = ManualClock()
    anchored = AnchoredClock(clock)
    anchor = anchored.capture()
    clock.monotonic_back(1)
    with pytest.raises(ContractError) as first:
        anchored.effective_now(anchor)
    assert first.value.error_code == "clock_regression"
    clock.mono += 1
    with pytest.raises(ContractError) as retry:
        anchored.effective_now(anchor)
    assert retry.value.error_code == "clock_regression"


def test_max_stale_and_valid_until_equality_boundaries_are_rejected() -> None:
    clock = ManualClock()
    anchored = AnchoredClock(clock)
    issued = clock.wall_time()
    anchor = anchored.capture()
    clock.advance(10_000)
    with pytest.raises(ContractError) as age_boundary:
        anchored.ensure_fresh(
            anchor,
            issued_at=issued,
            valid_until=issued + timedelta(hours=1),
            max_stale_ms=10_000,
        )
    assert age_boundary.value.error_code == "snapshot_stale"
    assert anchored.age_ms(anchor, issued_at=issued) == 10_000

    with pytest.raises(ContractError) as valid_boundary:
        anchored.ensure_fresh(
            anchor,
            issued_at=issued,
            valid_until=issued + timedelta(seconds=10),
            max_stale_ms=60_000,
        )
    assert valid_boundary.value.error_code == "snapshot_stale"


def test_one_millisecond_inside_each_boundary_is_accepted() -> None:
    clock = ManualClock()
    anchored = AnchoredClock(clock)
    issued = clock.wall_time()
    anchor = anchored.capture()
    clock.advance(9_999)
    effective = anchored.ensure_fresh(
        anchor,
        issued_at=issued,
        valid_until=issued + timedelta(seconds=60),
        max_stale_ms=10_000,
    )
    assert effective == issued + timedelta(milliseconds=9_999)
    assert anchored.age_ms(anchor, issued_at=issued) == 9_999


def test_anchor_is_process_local_and_a_new_clock_rejects_it() -> None:
    first = AnchoredClock(ManualClock())
    anchor = first.capture()
    second = AnchoredClock(ManualClock())
    with pytest.raises(ContractError) as missing:
        second.effective_now(anchor)
    assert missing.value.error_code == "anchor_missing"


def test_restart_style_offline_material_cannot_reuse_the_old_monotonic_anchor() -> None:
    first = AnchoredClock(ManualClock())
    anchor = first.capture()
    first.clear()
    with pytest.raises(ContractError) as cleared:
        first.effective_now(anchor)
    assert cleared.value.error_code == "anchor_missing"


def test_runtime_owned_anchor_can_be_discarded_after_use() -> None:
    anchored = AnchoredClock(ManualClock())
    anchor = anchored.capture()
    anchored.discard(anchor)
    with pytest.raises(ContractError) as discarded:
        anchored.effective_now(anchor)
    assert discarded.value.error_code == "anchor_missing"
    anchored.discard(anchor)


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
def test_effective_now_normalizes_clock_adapter_failures(
    method: str,
    error_type: type[Exception],
    expected_code: str,
) -> None:
    clock = FaultingClock(ManualClock())
    anchored = AnchoredClock(clock)
    anchor = anchored.capture()
    clock.fail(method, error_type("adapter secret must not leak"))

    with pytest.raises(ContractError) as failure:
        anchored.effective_now(anchor)

    assert failure.value.error_code == expected_code
    assert "adapter secret" not in str(failure.value)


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
def test_clock_recovery_cannot_reuse_a_rejected_anchor(
    method: str,
    error_type: type[Exception],
    expected_code: str,
) -> None:
    clock = ManualClock()
    faulting = FaultingClock(clock)
    anchored = AnchoredClock(faulting)
    anchor = anchored.capture()
    issued = clock.wall_time()
    faulting.fail(method, error_type("adapter secret must not leak"))

    with pytest.raises(ContractError) as first:
        anchored.effective_now(anchor)
    assert first.value.error_code == expected_code

    faulting.recover()
    for operation in (
        lambda: anchored.effective_now(anchor),
        lambda: anchored.age_ms(anchor, issued_at=issued),
        lambda: anchored.ensure_fresh(
            anchor,
            issued_at=issued,
            valid_until=issued + timedelta(seconds=60),
            max_stale_ms=10_000,
        ),
    ):
        with pytest.raises(ContractError) as rejected:
            operation()
        assert rejected.value.error_code == expected_code
        assert "adapter secret" not in str(rejected.value)

    replacement = anchored.capture()
    anchored.ensure_fresh(
        replacement,
        issued_at=issued,
        valid_until=issued + timedelta(seconds=60),
        max_stale_ms=10_000,
    )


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
def test_capture_normalizes_clock_adapter_failures(
    method: str,
    error_type: type[Exception],
    expected_code: str,
) -> None:
    clock = FaultingClock(ManualClock())
    anchored = AnchoredClock(clock)
    clock.fail(method, error_type("adapter secret must not leak"))

    with pytest.raises(ContractError) as failure:
        anchored.capture()

    assert failure.value.error_code == expected_code
    assert "adapter secret" not in str(failure.value)


@pytest.mark.parametrize("method", ("wall_time", "monotonic"))
def test_clock_adapter_contract_errors_keep_their_codes(method: str) -> None:
    clock = FaultingClock(ManualClock())
    anchored = AnchoredClock(clock)
    anchor = anchored.capture()
    clock.fail(method, ContractError("adapter_contract_fault", "domain failure"))

    with pytest.raises(ContractError) as failure:
        anchored.effective_now(anchor)

    assert failure.value.error_code == "adapter_contract_fault"
