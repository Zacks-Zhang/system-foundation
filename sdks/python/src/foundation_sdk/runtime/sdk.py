"""Bootstrap, six-state Runtime, refresh, and bounded close semantics."""

from __future__ import annotations

import asyncio
import hashlib
import secrets
import threading
from datetime import timedelta
from typing import Awaitable, Callable, TypeVar

from foundation_sdk.clock import AnchoredClock, ReceivedAnchor
from foundation_sdk.contract import ContractError
from foundation_sdk.ports import (
    Cancellation,
    Deadline,
    PortBinding,
    SnapshotWatermark,
    VerifiedMaterialBundle,
    ensure_watermark_not_lower,
)

from .config import SdkConfig
from .core import BootstrapRequest, VerifiedBootstrap
from .state import CapabilitySet, HealthSnapshot, RuntimeState, require_transition


T = TypeVar("T")
_TRANSIENT_CODES = frozenset({"timeout", "unavailable", "snapshot_stale", "cancelled"})


class RuntimeBootstrapError(ContractError):
    """Bootstrap failed without returning an executable Runtime instance."""

    def __init__(self, error: ContractError, health: HealthSnapshot) -> None:
        super().__init__(error.error_code, str(error))
        self.health = health


def _closed_error() -> ContractError:
    return ContractError("runtime_closed", "Runtime is closed and must be replaced with a new instance")


def _grace_ns(grace_ms: int | timedelta) -> int:
    if isinstance(grace_ms, timedelta):
        if grace_ms < timedelta(0):
            raise ContractError("invalid_request", "close grace must be non-negative")
        return (
            (grace_ms.days * 86_400 + grace_ms.seconds) * 1_000_000 + grace_ms.microseconds
        ) * 1_000
    if isinstance(grace_ms, bool) or not isinstance(grace_ms, int) or grace_ms < 0:
        raise ContractError("invalid_request", "close grace must be non-negative milliseconds")
    return grace_ms * 1_000_000


class Runtime:
    """One Foundation SDK runtime instance with serialized state publication."""

    def __init__(self, config: SdkConfig) -> None:
        if not isinstance(config, SdkConfig):
            raise ContractError("invalid_configuration", "Runtime requires an SdkConfig")
        self.config = config
        self._anchored_clock = AnchoredClock(config.clock)
        self._lock = threading.RLock()
        self._state = RuntimeState.EMPTY
        self._generation = 0
        self._closed = False
        self._reason_code = "empty"
        self._reason_message = "Runtime has not been bootstrapped"
        self._material: VerifiedMaterialBundle | None = None
        self._material_anchor: ReceivedAnchor | None = None
        self._capabilities = CapabilitySet.empty()
        self._last_attestation_id: str | None = None
        self._last_issued_at = None
        self._tasks: set[asyncio.Task[object]] = set()
        self._cancellations: set[Cancellation] = set()
        self._bootstrap_task: asyncio.Task[Runtime] | None = None
        self._refresh_task: asyncio.Task[None] | None = None
        self._refresh_loop_task: asyncio.Task[None] | None = None
        self._close_task: asyncio.Task[None] | None = None
        self._active_sequences = 0
        self._waiters = 0
        self._slot_event = asyncio.Event()
        self._slot_event.set()

    @property
    def state(self) -> RuntimeState:
        return self.health().state

    def health(self) -> HealthSnapshot:
        """Return an immutable, no-I/O health view at effective_now."""

        with self._lock:
            if self._state in {RuntimeState.READY, RuntimeState.DEGRADED}:
                material = self._material
                anchor = self._material_anchor
                if material is None or anchor is None:
                    self._transition_locked(
                        RuntimeState.BLOCKED,
                        "anchor_missing",
                        "Published material has no process-local anchor",
                        capabilities=CapabilitySet.empty(),
                    )
                else:
                    try:
                        self._anchored_clock.ensure_fresh(
                            anchor,
                            issued_at=material.issued_at,
                            valid_until=material.valid_until,
                            max_stale_ms=material.max_stale_ms,
                        )
                    except ContractError as error:
                        target = (
                            RuntimeState.BLOCKED
                            if error.error_code in {"clock_regression", "anchor_missing"}
                            else RuntimeState.STALE
                        )
                        self._transition_locked(
                            target,
                            error.error_code,
                            str(error),
                            capabilities=CapabilitySet.empty(),
                        )
            return self._health_locked()

    def capabilities(self) -> CapabilitySet:
        """Return capabilities admitted by the current immutable health view."""

        return self.health().capabilities

    async def bootstrap(self, *, cancellation: Cancellation | None = None) -> "Runtime":
        """Perform complete online bootstrap; failure never returns a ready object."""

        if cancellation is not None and not isinstance(cancellation, Cancellation):
            raise ContractError("invalid_request", "cancellation must be Cancellation")
        with self._lock:
            if self._closed:
                raise _closed_error()
            if self._bootstrap_task is not None and not self._bootstrap_task.done():
                task = self._bootstrap_task
            else:
                if self._state not in {
                    RuntimeState.EMPTY,
                    RuntimeState.STALE,
                    RuntimeState.BLOCKED,
                }:
                    raise ContractError(
                        "invalid_transition",
                        f"bootstrap is not allowed from {self._state.value}",
                    )
                self._generation += 1
                require_transition(self._state, RuntimeState.BOOTSTRAPPING)
                self._state = RuntimeState.BOOTSTRAPPING
                self._reason_code = "bootstrapping"
                self._reason_message = "Validating configuration and retrieving online bootstrap proof"
                self._material = None
                self._material_anchor = None
                self._capabilities = CapabilitySet.empty()
                worker_cancellation = Cancellation()
                task = asyncio.create_task(
                    self._bootstrap_worker(worker_cancellation, self._generation),
                    name="foundation-sdk-bootstrap",
                )
                self._bootstrap_task = task
                self._tasks.add(task)
        if cancellation is None:
            return await task
        watcher = asyncio.create_task(
            cancellation.wait(), name="foundation-sdk-bootstrap-cancel-wait"
        )
        with self._lock:
            if not self._closed:
                self._tasks.add(watcher)
        try:
            done, _ = await asyncio.wait({task, watcher}, return_when=asyncio.FIRST_COMPLETED)
            if watcher in done and not task.done():
                task.cancel()
            return await task
        finally:
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)
            with self._lock:
                self._tasks.discard(watcher)

    async def refresh_now(self) -> None:
        """Run or join one singleflight online refresh in READY/DEGRADED."""

        task = self._ensure_refresh_task(require_active=True)
        await task

    async def close(
        self,
        grace: int | timedelta,
        *,
        cancellation: Cancellation | None = None,
    ) -> None:
        """Idempotently stop all work, force bounded convergence, and discard the instance."""

        grace_ns = _grace_ns(grace)
        if cancellation is not None and not isinstance(cancellation, Cancellation):
            raise ContractError("invalid_request", "cancellation must be Cancellation")
        current = asyncio.current_task()
        with self._lock:
            if self._close_task is not None:
                task = self._close_task
            else:
                self._closed = True
                self._generation += 1
                require_transition(self._state, RuntimeState.EMPTY)
                self._state = RuntimeState.EMPTY
                self._reason_code = "closing"
                self._reason_message = "Runtime is cancelling scoped work"
                self._material = None
                self._material_anchor = None
                self._capabilities = CapabilitySet.empty()
                self._slot_event.set()
                pending = {
                    item
                    for item in self._tasks
                    if not item.done() and item is not current
                }
                for token in tuple(self._cancellations):
                    token.cancel("runtime-close")
                for item in pending:
                    item.cancel()
                task = asyncio.create_task(
                    self._finish_close(pending, grace_ns, cancellation),
                    name="foundation-sdk-close",
                )
                self._close_task = task
        await asyncio.shield(task)

    def _health_locked(self) -> HealthSnapshot:
        return HealthSnapshot(
            state=self._state,
            readiness=self._state is RuntimeState.READY,
            liveness=True,
            generation=self._generation,
            reason_code=self._reason_code,
            reason_message=self._reason_message,
            capabilities=self._capabilities,
        )

    def _transition_locked(
        self,
        target: RuntimeState,
        reason_code: str,
        reason_message: str,
        *,
        capabilities: CapabilitySet,
    ) -> int:
        require_transition(self._state, target)
        self._state = target
        self._generation += 1
        self._reason_code = reason_code
        self._reason_message = reason_message
        self._capabilities = capabilities
        if target in {RuntimeState.STALE, RuntimeState.BLOCKED} and self._material_anchor is not None:
            self._anchored_clock.discard(self._material_anchor)
            self._material_anchor = None
        return self._generation

    def _publish_ready_locked(
        self,
        *,
        expected_generation: int,
        bundle: VerifiedMaterialBundle,
        anchor: ReceivedAnchor,
        reason_code: str,
        reason_message: str,
    ) -> int:
        if self._closed or self._generation != expected_generation:
            self._anchored_clock.discard(anchor)
            raise ContractError("superseded_refresh", "an older runtime generation cannot publish material")
        if self._state is not RuntimeState.READY:
            require_transition(self._state, RuntimeState.READY)
        self._state = RuntimeState.READY
        self._generation += 1
        self._reason_code = reason_code
        self._reason_message = reason_message
        old_anchor = self._material_anchor
        self._material = bundle
        self._material_anchor = anchor
        self._capabilities = CapabilitySet(bundle.capabilities)
        if old_anchor is not None:
            self._anchored_clock.discard(old_anchor)
        return self._generation

    def _request(self, previous: SnapshotWatermark | None) -> BootstrapRequest:
        return BootstrapRequest(
            request_id="req_" + secrets.token_hex(16),
            nonce=secrets.token_urlsafe(24),
            service_id=self.config.service_id,
            workload_id=self.config.workload_id,
            manifest_digest=self.config.manifest_digest,
            manifest_source_version=self.config.manifest_source_version,
            contract_version="1.0",
            required_capabilities=self.config.required_capabilities,
            trust_domain=self.config.trust_domain,
            root_pin=self.config.root_pin,
            min_trust_revision=self.config.min_trust_revision,
            trust_epoch=self.config.trust_epoch,
            previous_watermark=previous,
        )

    async def _bootstrap_worker(
        self,
        cancellation: Cancellation,
        expected_generation: int,
    ) -> "Runtime":
        self._register_cancellation(cancellation)
        persisted: VerifiedMaterialBundle | None = None
        try:
            await self._acquire_slot(cancellation)
            try:
                persisted = await self._load_persisted(cancellation)
                expected_watermark = persisted.watermark if persisted is not None else None
                last_error: ContractError | None = None
                for attempt in range(self.config.limits.max_bootstrap_attempts):
                    cancellation.raise_if_cancelled()
                    request = self._request(expected_watermark)
                    try:
                        evidence = await self._run_port(
                            lambda deadline, token: self.config.bootstrap_authority.bootstrap(
                                request, deadline=deadline, cancellation=token
                            ),
                            timeout_ms=self.config.limits.bootstrap_timeout_ms,
                        )
                        bundle, anchor = self._validate_verified(
                            evidence, request, previous=persisted, active=False
                        )
                        try:
                            stored = await self._save_bundle(
                                expected_watermark, bundle, cancellation
                            )
                            if stored != bundle.watermark:
                                raise ContractError(
                                    "persistent_state_conflict",
                                    "SnapshotStore returned a watermark other than the compare-and-save candidate",
                                )
                            with self._lock:
                                self._publish_ready_locked(
                                    expected_generation=expected_generation,
                                    bundle=bundle,
                                    anchor=anchor,
                                    reason_code="online_bootstrap_ready",
                                    reason_message="Online root pin, trust, manifest, and attestation were verified",
                                )
                                self._last_attestation_id = bundle.attestation_id
                                self._last_issued_at = bundle.issued_at
                        except BaseException:
                            self._anchored_clock.discard(anchor)
                            raise
                        self._ensure_refresh_loop()
                        return self
                    except ContractError as error:
                        if error.error_code in {"cancelled", "runtime_closed"}:
                            raise
                        last_error = error
                        if error.error_code not in _TRANSIENT_CODES:
                            raise
                        if attempt + 1 >= self.config.limits.max_bootstrap_attempts:
                            raise
                        delay_ms = min(
                            self.config.limits.retry_backoff_ms * (2**attempt),
                            60_000,
                        )
                        await asyncio.sleep(delay_ms / 1_000)
                assert last_error is not None
                raise last_error
            finally:
                self._release_slot()
        except asyncio.CancelledError:
            if self._closed:
                raise _closed_error() from None
            error = ContractError("cancelled", "bootstrap was cancelled before publishing READY")
            self._fail_bootstrap(expected_generation, error)
            raise RuntimeBootstrapError(error, self.health()) from None
        except ContractError as error:
            if error.error_code in {"runtime_closed", "superseded_refresh"}:
                raise
            self._fail_bootstrap(expected_generation, error)
            raise RuntimeBootstrapError(error, self.health()) from None
        finally:
            self._unregister_cancellation(cancellation)
            with self._lock:
                if self._bootstrap_task is asyncio.current_task():
                    self._bootstrap_task = None
                self._tasks.discard(asyncio.current_task())

    def _fail_bootstrap(
        self,
        expected_generation: int,
        error: ContractError,
    ) -> None:
        with self._lock:
            if self._closed or self._generation != expected_generation:
                return
            target = (
                RuntimeState.STALE
                if error.error_code in _TRANSIENT_CODES
                else RuntimeState.BLOCKED
            )
            if self._state is RuntimeState.BOOTSTRAPPING:
                self._transition_locked(
                    target,
                    error.error_code,
                    str(error),
                    capabilities=CapabilitySet.empty(),
                )

    async def _load_persisted(self, cancellation: Cancellation) -> VerifiedMaterialBundle | None:
        try:
            stored = await self._run_port(
                lambda deadline, token: self.config.snapshot_store.load(
                    deadline=deadline, cancellation=token
                ),
                timeout_ms=self.config.limits.bootstrap_timeout_ms,
            )
        except ContractError as error:
            if error.error_code in {"timeout", "unavailable"}:
                raise
            raise ContractError(
                "persistent_state_conflict",
                f"SnapshotStore load failed closed: {error}",
            ) from error
        cancellation.raise_if_cancelled()
        if stored is None:
            return None
        if not isinstance(stored, VerifiedMaterialBundle):
            raise ContractError(
                "persistent_state_conflict", "SnapshotStore returned an unverified snapshot type"
            )
        expected_binding = self.config.binding()
        actual_binding = PortBinding(stored.trust_domain, stored.service_id, stored.workload_id)
        if actual_binding != expected_binding:
            raise ContractError(
                "persistent_state_conflict", "persisted snapshot binding differs from configuration"
            )
        return stored

    async def _save_bundle(
        self,
        expected: SnapshotWatermark | None,
        bundle: VerifiedMaterialBundle,
        cancellation: Cancellation,
    ) -> SnapshotWatermark:
        ensure_watermark_not_lower(expected, bundle.watermark)
        try:
            stored = await self._run_port(
                lambda deadline, token: self.config.snapshot_store.compare_and_save(
                    expected,
                    bundle,
                    deadline=deadline,
                    cancellation=token,
                ),
                timeout_ms=self.config.limits.bootstrap_timeout_ms,
            )
        except ContractError as error:
            if error.error_code in {"timeout", "unavailable", "cancelled"}:
                raise
            raise ContractError(
                "persistent_state_conflict",
                f"SnapshotStore rejected compare-and-save: {error}",
            ) from error
        cancellation.raise_if_cancelled()
        if not isinstance(stored, SnapshotWatermark):
            raise ContractError(
                "persistent_state_conflict", "SnapshotStore returned an invalid watermark"
            )
        try:
            ensure_watermark_not_lower(expected, stored)
        except ContractError as error:
            raise ContractError(
                "persistent_state_conflict",
                f"SnapshotStore returned a regressing or conflicting watermark: {error}",
            ) from error
        return stored

    def _validate_verified(
        self,
        evidence: VerifiedBootstrap,
        request: BootstrapRequest,
        *,
        previous: VerifiedMaterialBundle | None,
        active: bool,
    ) -> tuple[VerifiedMaterialBundle, ReceivedAnchor]:
        anchor = self._anchored_clock.capture()
        try:
            bundle = self._validate_verified_material(
                evidence,
                request,
                previous=previous,
                active=active,
                anchor=anchor,
            )
        except BaseException:
            self._anchored_clock.discard(anchor)
            raise
        return bundle, anchor

    def _validate_verified_material(
        self,
        evidence: VerifiedBootstrap,
        request: BootstrapRequest,
        *,
        previous: VerifiedMaterialBundle | None,
        active: bool,
        anchor: ReceivedAnchor,
    ) -> VerifiedMaterialBundle:
        if active:
            if previous is None:
                raise ContractError("anchor_missing", "refresh has no previous material")
            with self._lock:
                previous_anchor = self._material_anchor
            if previous_anchor is None:
                raise ContractError("anchor_missing", "refresh has no current monotonic anchor")
            # A regression during an in-flight refresh must fail before a new
            # process-local anchor can hide it.
            self._anchored_clock.effective_now(previous_anchor)
        if not isinstance(evidence, VerifiedBootstrap):
            raise ContractError("integrity_error", "bootstrap authority returned an invalid proof type")
        if evidence.request_id != request.request_id or evidence.nonce != request.nonce:
            raise ContractError("integrity_error", "bootstrap proof does not echo the fresh request binding")
        if evidence.trust_domain != self.config.trust_domain:
            raise ContractError("unauthenticated", "bootstrap proof trust_domain differs from configuration")
        pin = self.config.root_pin
        if (
            evidence.pinned_root_id != pin.root_id
            or evidence.pinned_root_digest != pin.root_digest
            or evidence.pinned_root_thumbprint != pin.public_key_thumbprint
        ):
            raise ContractError("unauthenticated", "bootstrap proof does not bind the configured root pin")
        if evidence.pinned_root_revision < int(pin.min_root_revision):
            raise ContractError("revision_conflict", "pinned root revision is below the configured minimum")
        if (
            evidence.verified_root_id == evidence.pinned_root_id
            and evidence.verified_root_revision < evidence.pinned_root_revision
        ):
            raise ContractError("revision_conflict", "verified root revision regressed")
        if evidence.trust_epoch != self.config.trust_epoch:
            raise ContractError("revision_conflict", "trust_epoch differs from configuration")
        if evidence.trust_revision < self.config.min_trust_revision:
            raise ContractError("revision_conflict", "trust_revision is below min_trust_revision")
        if evidence.manifest_digest != self.config.manifest_digest:
            raise ContractError("integrity_error", "bootstrap proof manifest digest differs from config bytes")
        if not self.config.required_capabilities.issubset(evidence.capabilities):
            raise ContractError("capability_unavailable", "bootstrap proof omits a required capability")
        self._anchored_clock.ensure_fresh(
            anchor,
            issued_at=evidence.issued_at,
            valid_until=evidence.valid_until,
            max_stale_ms=evidence.max_stale_ms,
        )
        previous_watermark = previous.watermark if previous is not None else None
        ensure_watermark_not_lower(previous_watermark, evidence.watermark)
        if previous is not None and (
            evidence.attestation_id == previous.attestation_id
            or evidence.issued_at <= previous.issued_at
        ):
            raise ContractError(
                "integrity_error",
                "bootstrap/refresh reused a persisted or in-flight attestation identity or timestamp",
            )
        with self._lock:
            previous_attestation_id = self._last_attestation_id
            previous_issued_at = self._last_issued_at
        if previous_attestation_id is not None and (
            evidence.attestation_id == previous_attestation_id
            or previous_issued_at is None
            or evidence.issued_at <= previous_issued_at
        ):
            raise ContractError(
                "integrity_error", "refresh reused an attestation id or did not advance issued_at"
            )
        bundle = VerifiedMaterialBundle(
            snapshot_bytes=evidence.snapshot_bytes,
            snapshot_digest=evidence.snapshot_digest,
            watermark=evidence.watermark,
            trust_domain=evidence.trust_domain,
            service_id=self.config.service_id,
            workload_id=self.config.workload_id,
            attestation_id=evidence.attestation_id,
            issued_at=evidence.issued_at,
            valid_until=evidence.valid_until,
            max_stale_ms=evidence.max_stale_ms,
            capabilities=evidence.capabilities,
        )
        return bundle

    def _ensure_refresh_task(self, *, require_active: bool) -> asyncio.Task[None]:
        with self._lock:
            if self._closed:
                raise _closed_error()
            if require_active and self._state not in {
                RuntimeState.READY,
                RuntimeState.DEGRADED,
            }:
                raise ContractError(
                    "invalid_transition",
                    f"refresh is not allowed from {self._state.value}",
                )
            existing = self._refresh_task
            if existing is not None and not existing.done():
                return existing
            cancellation = Cancellation()
            task = asyncio.create_task(
                self._refresh_cycle(cancellation), name="foundation-sdk-refresh"
            )
            self._refresh_task = task
            self._cancellations.add(cancellation)
            self._tasks.add(task)
            return task

    async def _refresh_cycle(self, cancellation: Cancellation) -> None:
        task = asyncio.current_task()
        assert task is not None
        with self._lock:
            if self._state not in {RuntimeState.READY, RuntimeState.DEGRADED}:
                raise ContractError("invalid_transition", "refresh left READY/DEGRADED before start")
            expected_generation = self._generation
            current = self._material
            if current is None:
                raise ContractError("anchor_missing", "refresh has no current material")
            request = self._request(current.watermark)
        try:
            await self._acquire_slot(cancellation)
            try:
                evidence = await self._run_port(
                    lambda deadline, token: self.config.bootstrap_authority.refresh(
                        request, deadline=deadline, cancellation=token
                    ),
                    timeout_ms=self.config.limits.refresh_timeout_ms,
                )
                bundle, anchor = self._validate_verified(
                    evidence, request, previous=current, active=True
                )
                try:
                    stored = await self._save_bundle(
                        current.watermark, bundle, cancellation
                    )
                    if stored != bundle.watermark:
                        raise ContractError(
                            "persistent_state_conflict",
                            "SnapshotStore returned a watermark other than the refresh candidate",
                        )
                    with self._lock:
                        self._publish_ready_locked(
                            expected_generation=expected_generation,
                            bundle=bundle,
                            anchor=anchor,
                            reason_code="online_refresh_ready",
                            reason_message="Online refresh published a newly attested immutable snapshot",
                        )
                        self._last_attestation_id = bundle.attestation_id
                        self._last_issued_at = bundle.issued_at
                except BaseException:
                    self._anchored_clock.discard(anchor)
                    raise
                return
            finally:
                self._release_slot()
        except asyncio.CancelledError:
            if self._closed:
                return
            raise
        except ContractError as error:
            with self._lock:
                if self._closed or self._generation != expected_generation:
                    raise ContractError(
                        "superseded_refresh", "expired refresh generation was rejected"
                    ) from None
                if error.error_code in {"clock_regression", "anchor_missing", "persistent_state_conflict"}:
                    target = RuntimeState.BLOCKED
                else:
                    try:
                        assert self._material is not None and self._material_anchor is not None
                        self._anchored_clock.ensure_fresh(
                            self._material_anchor,
                            issued_at=self._material.issued_at,
                            valid_until=self._material.valid_until,
                            max_stale_ms=self._material.max_stale_ms,
                        )
                        target = RuntimeState.DEGRADED
                    except ContractError:
                        target = RuntimeState.STALE
                self._transition_locked(
                    target,
                    error.error_code,
                    str(error),
                    capabilities=(
                        self._capabilities
                        if target is RuntimeState.DEGRADED
                        else CapabilitySet.empty()
                    ),
                )
            raise
        finally:
            self._unregister_cancellation(cancellation)
            with self._lock:
                if self._refresh_task is task:
                    self._refresh_task = None
                self._tasks.discard(task)

    def _ensure_refresh_loop(self) -> None:
        with self._lock:
            existing = self._refresh_loop_task
            if self._closed or (existing is not None and not existing.done()):
                return
            task = asyncio.create_task(
                self._refresh_loop(), name="foundation-sdk-refresh-loop"
            )
            self._refresh_loop_task = task
            self._tasks.add(task)

    async def _refresh_loop(self) -> None:
        task = asyncio.current_task()
        assert task is not None
        try:
            while True:
                health = self.health()
                if health.state not in {RuntimeState.READY, RuntimeState.DEGRADED}:
                    return
                with self._lock:
                    material = self._material
                    anchor = self._material_anchor
                if material is None or anchor is None:
                    return
                try:
                    effective_now = self._anchored_clock.effective_now(anchor)
                except ContractError:
                    self.health()
                    return
                age_ms = self._anchored_clock.age_ms(anchor, issued_at=material.issued_at)
                remaining_age_ns = max(0, (material.max_stale_ms - age_ms) * 1_000_000)
                remaining_valid = material.valid_until - effective_now
                remaining_valid_ns = max(
                    0,
                    (
                        (remaining_valid.days * 86_400 + remaining_valid.seconds) * 1_000_000
                        + remaining_valid.microseconds
                    )
                    * 1_000,
                )
                remaining_ms = min(remaining_age_ns, remaining_valid_ns) // 1_000_000
                if remaining_ms <= 0:
                    self.health()
                    return
                delay_ms = min(
                    self.config.limits.refresh_interval_ms,
                    max(1, remaining_ms // 2),
                )
                await asyncio.sleep(delay_ms / 1_000)
                try:
                    refresh_task = self._ensure_refresh_task(require_active=True)
                    await refresh_task
                except ContractError:
                    current = self.health().state
                    if current not in {RuntimeState.READY, RuntimeState.DEGRADED}:
                        return
        except asyncio.CancelledError:
            return
        finally:
            with self._lock:
                if self._refresh_loop_task is task:
                    self._refresh_loop_task = None
                self._tasks.discard(task)

    async def _run_port(
        self,
        call: Callable[[Deadline, Cancellation], Awaitable[T]],
        *,
        timeout_ms: int,
    ) -> T:
        monotonic_now = self.config.clock.monotonic()
        if isinstance(monotonic_now, bool) or not isinstance(monotonic_now, int) or monotonic_now < 0:
            raise ContractError("clock_regression", "clock monotonic value is invalid")
        deadline = Deadline.from_timeout_ms(timeout_ms, monotonic_now_ns=monotonic_now)
        cancellation = Cancellation()
        with self._lock:
            if self._closed:
                raise _closed_error()
            self._cancellations.add(cancellation)
        port_task = asyncio.create_task(
            call(deadline, cancellation), name="foundation-sdk-port-call"
        )
        with self._lock:
            if self._closed:
                cancellation.cancel("runtime-close")
                port_task.cancel()
            self._tasks.add(port_task)
        try:
            try:
                async with asyncio.timeout(
                    max(0, deadline.remaining_ns(monotonic_now)) / 1_000_000_000
                ):
                    result = await port_task
            except TimeoutError:
                cancellation.cancel("deadline")
                if not port_task.done():
                    port_task.cancel()
                await asyncio.gather(port_task, return_exceptions=True)
                raise ContractError("timeout", "port call exceeded its total deadline") from None
            cancellation.raise_if_cancelled()
            deadline.ensure_open(self.config.clock.monotonic(), cancellation)
            return result
        except asyncio.CancelledError:
            cancellation.cancel("runtime-close" if self._closed else "operation-cancelled")
            if self._closed:
                raise _closed_error() from None
            raise
        finally:
            with self._lock:
                self._cancellations.discard(cancellation)
                self._tasks.discard(port_task)

    async def _acquire_slot(self, cancellation: Cancellation) -> None:
        while True:
            cancellation.raise_if_cancelled()
            with self._lock:
                if self._closed:
                    raise _closed_error()
                if self._active_sequences < self.config.limits.max_in_flight:
                    self._active_sequences += 1
                    if self._active_sequences >= self.config.limits.max_in_flight:
                        self._slot_event.clear()
                    return
                if self._waiters >= self.config.limits.max_waiters:
                    raise ContractError("limit_exceeded", "runtime waiter limit reached")
                self._waiters += 1
            try:
                await self._slot_event.wait()
            finally:
                with self._lock:
                    self._waiters -= 1

    def _release_slot(self) -> None:
        with self._lock:
            if self._active_sequences > 0:
                self._active_sequences -= 1
            if self._active_sequences < self.config.limits.max_in_flight:
                self._slot_event.set()

    def _register_cancellation(self, cancellation: Cancellation) -> None:
        with self._lock:
            self._cancellations.add(cancellation)

    def _unregister_cancellation(self, cancellation: Cancellation) -> None:
        with self._lock:
            self._cancellations.discard(cancellation)

    async def _finish_close(
        self,
        pending: set[asyncio.Task[object]],
        grace_ns: int,
        cancellation: Cancellation | None,
    ) -> None:
        remaining = set(pending)
        timer = asyncio.create_task(asyncio.sleep(grace_ns / 1_000_000_000))
        cancel_wait = asyncio.create_task(cancellation.wait()) if cancellation is not None else None
        try:
            while remaining:
                watch: set[asyncio.Task[object]] = set(remaining)
                watch.add(timer)
                if cancel_wait is not None:
                    watch.add(cancel_wait)
                done, _ = await asyncio.wait(watch, return_when=asyncio.FIRST_COMPLETED)
                remaining.difference_update(done)
                if timer in done or (cancel_wait is not None and cancel_wait in done):
                    break
            if remaining:
                for item in tuple(remaining):
                    item.cancel()
                await asyncio.gather(*remaining, return_exceptions=True)
        finally:
            timer.cancel()
            if cancel_wait is not None:
                cancel_wait.cancel()
            await asyncio.gather(
                timer,
                *(tuple([cancel_wait]) if cancel_wait is not None else ()),
                return_exceptions=True,
            )
            with self._lock:
                self._tasks.clear()
                self._cancellations.clear()
                self._bootstrap_task = None
                self._refresh_task = None
                self._refresh_loop_task = None
                self._anchored_clock.clear()
                self._state = RuntimeState.EMPTY
                self._generation += 1
                self._reason_code = "closed"
                self._reason_message = "Runtime was closed and all process-local resources were discarded"
                self._capabilities = CapabilitySet.empty()


class FoundationSdk:
    """Language-neutral Foundation SDK bootstrap entry point."""

    @staticmethod
    async def bootstrap(
        config: SdkConfig,
        *,
        cancellation: Cancellation | None = None,
    ) -> Runtime:
        runtime = Runtime(config)
        await runtime.bootstrap(cancellation=cancellation)
        return runtime


__all__ = ["FoundationSdk", "Runtime", "RuntimeBootstrapError"]
