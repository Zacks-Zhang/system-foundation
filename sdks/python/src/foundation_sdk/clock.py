"""Process-local monotonic anchoring and effective-time freshness checks."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, TypeVar

from .contract import ContractError


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_FUTURE_SKEW_MS = 5_000
_T = TypeVar("_T")


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _clock_failure(code: str, message: str) -> ContractError:
    error = ContractError(code, message)
    setattr(error, "_clock_failure", True)
    return error


def _is_clock_failure(error: ContractError) -> bool:
    return bool(getattr(error, "_clock_failure", False))


def _read_clock(method: str, read: Callable[[], _T]) -> _T:
    try:
        return read()
    except ContractError:
        raise
    except TimeoutError:
        raise _clock_failure(
            "timeout", f"Clock.{method} port raised TimeoutError"
        ) from None
    except Exception as error:
        raise _clock_failure(
            "unavailable", f"Clock.{method} port raised {type(error).__name__}"
        ) from None


def _aware(value: object, label: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise _invalid(f"{label} must be a timezone-aware datetime")
    return value.astimezone(timezone.utc)


def _timestamp_ns(value: datetime) -> int:
    aware = _aware(value, "timestamp")
    delta = aware - _EPOCH
    return ((delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds) * 1_000


def _datetime_from_ns(value: int) -> datetime:
    seconds, nanoseconds = divmod(value, 1_000_000_000)
    try:
        return _EPOCH + timedelta(seconds=seconds, microseconds=nanoseconds // 1_000)
    except OverflowError as error:
        raise _invalid("effective timestamp is outside datetime range", "clock_regression") from error


class SystemClock:
    """Production wall and monotonic clock with no wall-clock adjustment logic."""

    def wall_time(self) -> datetime:
        return datetime.now(timezone.utc)

    def monotonic(self) -> int:
        return time.monotonic_ns()


@dataclass(frozen=True, slots=True)
class ReceivedAnchor:
    received_wall: datetime
    received_monotonic_ns: int
    token: int


@dataclass(slots=True)
class _AnchorState:
    anchor: ReceivedAnchor
    high_water_ns: int | None = None
    rejected_code: str | None = None
    rejected_message: str | None = None
    rejected_clock: bool = False


class AnchoredClock:
    """Keep received-time anchors only for the lifetime of this process object."""

    def __init__(self, clock: object) -> None:
        if not hasattr(clock, "wall_time") or not hasattr(clock, "monotonic"):
            raise _invalid("clock must provide wall_time() and monotonic()")
        self._clock = clock
        self._lock = threading.RLock()
        self._next_token = 1
        self._anchors: dict[int, _AnchorState] = {}

    def capture(self, *, received_wall: datetime | None = None) -> ReceivedAnchor:
        """Capture one arrived response/material before validation or scheduling."""

        wall = (
            _read_clock("wall_time", self._clock.wall_time)
            if received_wall is None
            else received_wall
        )
        wall = _aware(wall, "received_wall")
        monotonic_now = _read_clock("monotonic", self._clock.monotonic)
        if isinstance(monotonic_now, bool) or not isinstance(monotonic_now, int) or monotonic_now < 0:
            raise _invalid("clock.monotonic() must return a non-negative integer nanosecond value")
        with self._lock:
            token = self._next_token
            self._next_token += 1
            anchor = ReceivedAnchor(wall, monotonic_now, token)
            self._anchors[token] = _AnchorState(anchor)
            return anchor

    def _registered(self, anchor: ReceivedAnchor) -> _AnchorState:
        if not isinstance(anchor, ReceivedAnchor):
            raise _invalid("effective time requires a ReceivedAnchor", "anchor_missing")
        with self._lock:
            registered = self._anchors.get(anchor.token)
            if registered is None or registered.anchor is not anchor:
                raise _invalid(
                    "monotonic anchor is absent or belongs to another process lifetime",
                    "anchor_missing",
                )
            return registered

    @staticmethod
    def _reject_locked(state: _AnchorState, error: ContractError) -> None:
        if state.rejected_code is None:
            state.rejected_code = error.error_code
            state.rejected_message = str(error)
            state.rejected_clock = _is_clock_failure(error)

    @staticmethod
    def _rejected_error(state: _AnchorState) -> ContractError:
        code = state.rejected_code or "invalid_request"
        message = state.rejected_message or "anchor was rejected and cannot be reused"
        if state.rejected_clock:
            return _clock_failure(code, message)
        return ContractError(code, message)

    def effective_now_ns(self, anchor: ReceivedAnchor) -> int:
        with self._lock:
            state = self._registered(anchor)
            if state.rejected_code is not None and (
                state.rejected_code == "clock_regression" or state.rejected_clock
            ):
                raise self._rejected_error(state)
            try:
                wall_now = _aware(
                    _read_clock("wall_time", self._clock.wall_time), "wall_time"
                )
                monotonic_now = _read_clock("monotonic", self._clock.monotonic)
                if (
                    isinstance(monotonic_now, bool)
                    or not isinstance(monotonic_now, int)
                    or monotonic_now < 0
                ):
                    raise _invalid(
                        "clock.monotonic() must return a non-negative integer nanosecond value"
                    )
                if monotonic_now < state.anchor.received_monotonic_ns:
                    raise _invalid(
                        "monotonic clock moved before the received-material anchor",
                        "clock_regression",
                    )
                elapsed_ns = monotonic_now - state.anchor.received_monotonic_ns
                anchored_wall_ns = _timestamp_ns(state.anchor.received_wall) + elapsed_ns
                observed_ns = max(_timestamp_ns(wall_now), anchored_wall_ns)
            except ContractError as error:
                self._reject_locked(state, error)
                raise
            if state.high_water_ns is None or observed_ns > state.high_water_ns:
                state.high_water_ns = observed_ns
            return state.high_water_ns

    def effective_now(self, anchor: ReceivedAnchor) -> datetime:
        return _datetime_from_ns(self.effective_now_ns(anchor))

    def effective_now_and_age_ms(
        self,
        anchor: ReceivedAnchor,
        *,
        issued_at: datetime,
    ) -> tuple[datetime, int]:
        effective_ns = self.effective_now_ns(anchor)
        issued_ns = _timestamp_ns(issued_at)
        return (
            _datetime_from_ns(effective_ns),
            max(0, (effective_ns - issued_ns) // 1_000_000),
        )

    def age_ms(
        self,
        anchor: ReceivedAnchor,
        *,
        issued_at: datetime,
    ) -> int:
        effective_ns = self.effective_now_ns(anchor)
        issued_ns = _timestamp_ns(issued_at)
        return max(0, (effective_ns - issued_ns) // 1_000_000)

    def ensure_fresh(
        self,
        anchor: ReceivedAnchor,
        *,
        issued_at: datetime,
        valid_until: datetime,
        max_stale_ms: int,
    ) -> datetime:
        with self._lock:
            state = self._registered(anchor)
            if state.rejected_code is not None:
                raise self._rejected_error(state)
            try:
                if (
                    isinstance(max_stale_ms, bool)
                    or not isinstance(max_stale_ms, int)
                    or max_stale_ms < 0
                ):
                    raise _invalid("max_stale_ms must be a non-negative integer")
                effective_ns = self.effective_now_ns(anchor)
                issued_ns = _timestamp_ns(issued_at)
                valid_ns = _timestamp_ns(valid_until)
                if issued_ns - effective_ns > _FUTURE_SKEW_MS * 1_000_000:
                    raise _invalid("issued_at is too far in the future", "snapshot_stale")
                age_ms = max(0, (effective_ns - issued_ns) // 1_000_000)
                if age_ms >= max_stale_ms:
                    raise _invalid(
                        "material age reached max_stale at effective_now", "snapshot_stale"
                    )
                if effective_ns >= valid_ns:
                    raise _invalid("effective_now reached valid_until", "snapshot_stale")
                return _datetime_from_ns(effective_ns)
            except ContractError as error:
                self._reject_locked(state, error)
                raise

    def clear(self) -> None:
        """Discard every process-local anchor when a Runtime is closed."""

        with self._lock:
            self._anchors.clear()

    def discard(self, anchor: ReceivedAnchor) -> None:
        """Release one Runtime-owned anchor after use or after candidate rejection."""

        if not isinstance(anchor, ReceivedAnchor):
            return
        with self._lock:
            state = self._anchors.get(anchor.token)
            if state is not None and state.anchor is anchor:
                self._anchors.pop(anchor.token, None)


__all__ = ["AnchoredClock", "ReceivedAnchor", "SystemClock"]
