"""Process-local monotonic anchoring and effective-time freshness checks."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .contract import ContractError


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_FUTURE_SKEW_MS = 5_000


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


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


class AnchoredClock:
    """Keep received-time anchors only for the lifetime of this process object."""

    def __init__(self, clock: object) -> None:
        if not hasattr(clock, "wall_time") or not hasattr(clock, "monotonic"):
            raise _invalid("clock must provide wall_time() and monotonic()")
        self._clock = clock
        self._lock = threading.RLock()
        self._next_token = 1
        self._anchors: dict[int, ReceivedAnchor] = {}

    def capture(self, *, received_wall: datetime | None = None) -> ReceivedAnchor:
        """Capture one arrived response/material before validation or scheduling."""

        wall = self._clock.wall_time() if received_wall is None else received_wall
        wall = _aware(wall, "received_wall")
        monotonic_now = self._clock.monotonic()
        if isinstance(monotonic_now, bool) or not isinstance(monotonic_now, int) or monotonic_now < 0:
            raise _invalid("clock.monotonic() must return a non-negative integer nanosecond value")
        with self._lock:
            token = self._next_token
            self._next_token += 1
            anchor = ReceivedAnchor(wall, monotonic_now, token)
            self._anchors[token] = anchor
            return anchor

    def _registered(self, anchor: ReceivedAnchor) -> ReceivedAnchor:
        if not isinstance(anchor, ReceivedAnchor):
            raise _invalid("effective time requires a ReceivedAnchor", "anchor_missing")
        with self._lock:
            registered = self._anchors.get(anchor.token)
            if registered is not anchor:
                raise _invalid(
                    "monotonic anchor is absent or belongs to another process lifetime",
                    "anchor_missing",
                )
            return registered

    def effective_now_ns(self, anchor: ReceivedAnchor) -> int:
        registered = self._registered(anchor)
        wall_now = _aware(self._clock.wall_time(), "wall_time")
        monotonic_now = self._clock.monotonic()
        if isinstance(monotonic_now, bool) or not isinstance(monotonic_now, int) or monotonic_now < 0:
            raise _invalid("clock.monotonic() must return a non-negative integer nanosecond value")
        if monotonic_now < registered.received_monotonic_ns:
            raise _invalid(
                "monotonic clock moved before the received-material anchor",
                "clock_regression",
            )
        elapsed_ns = monotonic_now - registered.received_monotonic_ns
        anchored_wall_ns = _timestamp_ns(registered.received_wall) + elapsed_ns
        return max(_timestamp_ns(wall_now), anchored_wall_ns)

    def effective_now(self, anchor: ReceivedAnchor) -> datetime:
        return _datetime_from_ns(self.effective_now_ns(anchor))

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
        if isinstance(max_stale_ms, bool) or not isinstance(max_stale_ms, int) or max_stale_ms < 0:
            raise _invalid("max_stale_ms must be a non-negative integer")
        effective_ns = self.effective_now_ns(anchor)
        issued_ns = _timestamp_ns(issued_at)
        valid_ns = _timestamp_ns(valid_until)
        if issued_ns - effective_ns > _FUTURE_SKEW_MS * 1_000_000:
            raise _invalid("issued_at is too far in the future", "snapshot_stale")
        age_ms = max(0, (effective_ns - issued_ns) // 1_000_000)
        if age_ms >= max_stale_ms:
            raise _invalid("material age reached max_stale at effective_now", "snapshot_stale")
        if effective_ns >= valid_ns:
            raise _invalid("effective_now reached valid_until", "snapshot_stale")
        return _datetime_from_ns(effective_ns)

    def clear(self) -> None:
        """Discard every process-local anchor when a Runtime is closed."""

        with self._lock:
            self._anchors.clear()

    def discard(self, anchor: ReceivedAnchor) -> None:
        """Release one Runtime-owned anchor after use or after candidate rejection."""

        if not isinstance(anchor, ReceivedAnchor):
            return
        with self._lock:
            if self._anchors.get(anchor.token) is anchor:
                self._anchors.pop(anchor.token, None)


__all__ = ["AnchoredClock", "ReceivedAnchor", "SystemClock"]
