"""Offline, fail-closed Runtime pin and effective-time demonstration.

This example never claims a successful production bootstrap. It contains only
a public key and no secret. Real Core bootstrap and attestation are UNCOVERED.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from foundation_sdk import AnchoredClock, BootstrapTrustPin, ContractError, public_key_thumbprint


PUBLIC_X = "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc"


class OfflineClock:
    """Deterministic clock used only to explain effective_now arithmetic."""

    def __init__(self) -> None:
        self.wall = datetime(2026, 12, 27, 8, 0, tzinfo=timezone.utc)
        self.mono = 10_000_000_000

    def wall_time(self) -> datetime:
        return self.wall

    def monotonic(self) -> int:
        return self.mono


def _error_code(operation) -> str:
    try:
        operation()
    except ContractError as error:
        return error.error_code
    raise AssertionError("operation unexpectedly passed")


def main() -> None:
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": PUBLIC_X}
    complete = {
        "trust_domain": "trust_example",
        "root_id": "root_example",
        "min_root_revision": "3",
        # Shape-valid only. Production must match the real TrustBundle root.
        "root_digest": "sha256:" + "a" * 64,
        "public_key_jwk": jwk,
        "public_key_thumbprint": public_key_thumbprint(jwk),
    }
    pin = BootstrapTrustPin.from_mapping(complete)
    print("COMPLETE_PIN_LOCAL_SHAPE=ACCEPTED")
    print(f"PUBLIC_KEY_THUMBPRINT={pin.public_key_thumbprint}")

    digest_only = {
        "trust_domain": complete["trust_domain"],
        "root_id": complete["root_id"],
        "min_root_revision": complete["min_root_revision"],
        "root_digest": complete["root_digest"],
    }
    digest_code = _error_code(lambda: BootstrapTrustPin.from_mapping(digest_only))
    print(f"DIGEST_ONLY_PIN=BLOCKED:{digest_code}")

    clock = OfflineClock()
    anchored = AnchoredClock(clock)
    received = clock.wall_time()
    anchor = anchored.capture()
    clock.wall -= timedelta(hours=1)
    clock.mono += 5_000_000_000
    effective = anchored.effective_now(anchor)
    assert effective == received + timedelta(seconds=5)
    print(f"WALL_ROLLBACK_EFFECTIVE_NOW={effective.isoformat()}")

    rejected_clock = OfflineClock()
    rejected_anchored = AnchoredClock(rejected_clock)
    rejected_issued = rejected_clock.wall_time()
    rejected_anchor = rejected_anchored.capture()
    rejected_clock.wall += timedelta(seconds=10)
    first_rejection = _error_code(
        lambda: rejected_anchored.ensure_fresh(
            rejected_anchor,
            issued_at=rejected_issued,
            valid_until=rejected_issued + timedelta(hours=1),
            max_stale_ms=10_000,
        )
    )
    rejected_clock.wall -= timedelta(seconds=10)
    retry_rejection = _error_code(
        lambda: rejected_anchored.ensure_fresh(
            rejected_anchor,
            issued_at=rejected_issued,
            valid_until=rejected_issued + timedelta(hours=1),
            max_stale_ms=10_000,
        )
    )
    assert first_rejection == retry_rejection == "snapshot_stale"
    print(f"REJECTED_ANCHOR_REPLAY=BLOCKED:{retry_rejection}")

    equality_clock = OfflineClock()
    equality_anchored = AnchoredClock(equality_clock)
    issued = equality_clock.wall_time()
    equality_anchor = equality_anchored.capture()
    equality_clock.mono += 10_000_000_000
    equality_code = _error_code(
        lambda: equality_anchored.ensure_fresh(
            equality_anchor,
            issued_at=issued,
            valid_until=issued + timedelta(hours=1),
            max_stale_ms=10_000,
        )
    )
    print(f"AGE_EQUAL_MAX_STALE=BLOCKED:{equality_code}")

    regression_clock = OfflineClock()
    regression_anchored = AnchoredClock(regression_clock)
    regression_anchor = regression_anchored.capture()
    regression_clock.mono -= 1
    regression_code = _error_code(lambda: regression_anchored.effective_now(regression_anchor))
    print(f"MONOTONIC_REGRESSION=BLOCKED:{regression_code}")

    print("REAL_CORE_BOOTSTRAP=UNCOVERED")
    print("REAL_IDP_ATTESTATION=UNCOVERED")
    print("PRODUCTION_PORTS_AND_PERSISTENCE=UNCOVERED")


if __name__ == "__main__":
    main()
