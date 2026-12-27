from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import json
from collections import deque
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from foundation_sdk import (
    BootstrapTrustPin,
    Cancellation,
    ContractError,
    CoreEndpoint,
    Deadline,
    EndpointPurpose,
    HttpLimits,
    HttpRequest,
    HttpResponse,
    HttpStageTimings,
    KeyMetadata,
    KeyPurpose,
    PortBinding,
    ReplayDisposition,
    RuntimeLimits,
    SdkConfig,
    Signature,
    SnapshotWatermark,
    VerifiedBootstrap,
    VerifiedMaterialBundle,
    canonicalize,
    ensure_watermark_not_lower,
    public_key_thumbprint,
)


REPOSITORY = Path(__file__).resolve().parents[4]
TRUST_DOMAIN = "trust_prod"
SERVICE_ID = "docs"
WORKLOAD_ID = "wl_docs"
STALE_MS = 10_000


def _manifest() -> dict[str, Any]:
    document = json.loads((REPOSITORY / "contract/generated/vectors/manifest.json").read_bytes())
    return next(
        item["input"]["value"]
        for item in document["vectors"]
        if item["vector_id"] == "manifest.accept.base"
    )


MANIFEST = _manifest()
MANIFEST_BYTES = canonicalize(MANIFEST)
REQUIRED_CAPABILITIES = frozenset(MANIFEST["required_capabilities"])


def _pin() -> BootstrapTrustPin:
    private = Ed25519PrivateKey.from_private_bytes(bytes([17]) * 32)
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    jwk = {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": base64.urlsafe_b64encode(public).rstrip(b"=").decode("ascii"),
    }
    return BootstrapTrustPin(
        trust_domain=TRUST_DOMAIN,
        root_id="root_prod",
        min_root_revision="3",
        root_digest="sha256:" + hashlib.sha256(b"root-prod").hexdigest(),
        public_key_jwk=jwk,
        public_key_thumbprint=public_key_thumbprint(jwk),
    )


ROOT_PIN = _pin()


class ManualClock:
    def __init__(self) -> None:
        self.wall = datetime(2026, 12, 27, 8, 0, tzinfo=timezone.utc)
        self.mono = 10_000_000_000

    def wall_time(self) -> datetime:
        return self.wall

    def monotonic(self) -> int:
        return self.mono

    def advance(self, milliseconds: int) -> None:
        delta = timedelta(milliseconds=milliseconds)
        self.wall += delta
        self.mono += milliseconds * 1_000_000

    def wall_back(self, milliseconds: int) -> None:
        self.wall -= timedelta(milliseconds=milliseconds)

    def monotonic_back(self, milliseconds: int) -> None:
        self.mono -= milliseconds * 1_000_000


class FaultingClock:
    def __init__(self, delegate: ManualClock) -> None:
        self._delegate = delegate
        self._failures: dict[str, Exception] = {}

    def fail(self, method: str, error: Exception) -> None:
        if method not in {"wall_time", "monotonic"}:
            raise ValueError(f"unsupported clock method: {method}")
        self._failures[method] = error

    def recover(self) -> None:
        self._failures.clear()

    def wall_time(self) -> datetime:
        error = self._failures.get("wall_time")
        if error is not None:
            raise error
        return self._delegate.wall_time()

    def monotonic(self) -> int:
        error = self._failures.get("monotonic")
        if error is not None:
            raise error
        return self._delegate.monotonic()


@dataclass
class FakeKeyProvider:
    binding: PortBinding
    purposes: frozenset[KeyPurpose] = frozenset({KeyPurpose.CONTEXT_ENVELOPE})
    production_backed: bool = False
    calls: int = 0

    async def sign(
        self,
        key_ref: str,
        payload: bytes,
        purpose: KeyPurpose,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> Signature:
        deadline.ensure_open(1, cancellation)
        self.calls += 1
        return Signature(key_ref, purpose, "EdDSA", b"x" * 64)

    async def public_metadata(
        self,
        key_ref: str,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> KeyMetadata:
        return KeyMetadata(
            key_ref=key_ref,
            public_jwk=dict(ROOT_PIN.public_key_jwk),
            thumbprint=ROOT_PIN.public_key_thumbprint,
            purposes=self.purposes,
        )


@dataclass
class FakeSnapshotStore:
    binding: PortBinding
    production_backed: bool = False
    persistent: bool = False
    atomic_compare_and_save: bool = False
    bundle: VerifiedMaterialBundle | None = None
    load_error: ContractError | None = None
    save_error: ContractError | None = None
    return_watermark: SnapshotWatermark | None = None
    saves: int = 0

    async def load(
        self,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> VerifiedMaterialBundle | None:
        cancellation.raise_if_cancelled()
        if self.load_error is not None:
            raise self.load_error
        return self.bundle

    async def compare_and_save(
        self,
        expected_watermark: SnapshotWatermark | None,
        bundle: VerifiedMaterialBundle,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> SnapshotWatermark:
        cancellation.raise_if_cancelled()
        if self.save_error is not None:
            raise self.save_error
        current = self.bundle.watermark if self.bundle is not None else None
        if expected_watermark != current:
            raise ContractError("revision_conflict", "compare-and-save expected watermark is stale")
        ensure_watermark_not_lower(current, bundle.watermark)
        self.bundle = bundle
        self.saves += 1
        return self.return_watermark if self.return_watermark is not None else bundle.watermark


@dataclass
class FakeReplayStore:
    binding: PortBinding
    production_backed: bool = False
    persistent_cross_instance: bool = False
    atomic: bool = False
    disposition: ReplayDisposition = ReplayDisposition.NEW

    async def consume(
        self,
        namespace: str,
        key: str,
        binding_digest: str,
        ttl: timedelta,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> ReplayDisposition:
        cancellation.raise_if_cancelled()
        return self.disposition


@dataclass
class FakeHttpTransport:
    binding: PortBinding
    purposes: frozenset[EndpointPurpose] = frozenset(EndpointPurpose)
    production_backed: bool = False

    async def send(
        self,
        request: HttpRequest,
        limits: HttpLimits,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> HttpResponse:
        cancellation.raise_if_cancelled()
        return HttpResponse(
            status=200,
            headers=(),
            body=b"{}",
            timings=HttpStageTimings(0, 1, 1, 1, 3),
        )


class FakeAuthority:
    def __init__(
        self,
        *,
        clock: ManualClock,
        binding: PortBinding,
        pin: BootstrapTrustPin = ROOT_PIN,
        production_backed: bool = False,
    ) -> None:
        self.clock = clock
        self.binding = binding
        self.pin = pin
        self.production_backed = production_backed
        self.bootstrap_outcomes: deque[Any] = deque()
        self.refresh_outcomes: deque[Any] = deque()
        self.bootstrap_calls: list[Any] = []
        self.refresh_calls: list[Any] = []
        self.bootstrap_started = asyncio.Event()
        self.refresh_started = asyncio.Event()
        self.bootstrap_gate: asyncio.Event | None = None
        self.refresh_gate: asyncio.Event | None = None
        self._counter = 0

    async def _resolve(self, value: Any) -> VerifiedBootstrap:
        if callable(value):
            value = value()
        if inspect.isawaitable(value):
            value = await value
        if isinstance(value, BaseException):
            raise value
        return value

    def make_verified(
        self,
        request: Any,
        *,
        increment: bool = True,
    ) -> VerifiedBootstrap:
        if increment:
            self._counter += 1
        number = self._counter
        snapshot = f"verified-snapshot-{number}".encode()
        digest = "sha256:" + hashlib.sha256(snapshot).hexdigest()
        trust_revision = max(request.min_trust_revision, 10 + number)
        watermark = SnapshotWatermark(
            policy_revision=10 + number,
            policy_head_revision=10 + number,
            identity_revision=10 + number,
            identity_epoch=1,
            trust_revision=trust_revision,
            trust_epoch=request.trust_epoch,
            registration_revision=10 + number,
            revocation_ordinal=10 + number,
            digest=digest,
        )
        return VerifiedBootstrap(
            request_id=request.request_id,
            nonce=request.nonce,
            trust_domain=request.trust_domain,
            pinned_root_id=self.pin.root_id,
            pinned_root_revision=max(int(self.pin.min_root_revision), 3),
            pinned_root_digest=self.pin.root_digest,
            pinned_root_thumbprint=self.pin.public_key_thumbprint,
            verified_root_id=self.pin.root_id,
            verified_root_revision=max(int(self.pin.min_root_revision), 3),
            trust_revision=trust_revision,
            trust_epoch=request.trust_epoch,
            manifest_digest=request.manifest_digest,
            attestation_id=f"att_{number}",
            issued_at=(
                self.clock.wall_time()
                - timedelta(seconds=1)
                + timedelta(milliseconds=number)
            ),
            valid_until=self.clock.wall_time() + timedelta(seconds=60),
            max_stale_ms=STALE_MS,
            capabilities=request.required_capabilities,
            watermark=watermark,
            snapshot_bytes=snapshot,
            snapshot_digest=digest,
        )

    async def bootstrap(
        self,
        request: Any,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> VerifiedBootstrap:
        self.bootstrap_calls.append(request)
        self.bootstrap_started.set()
        if self.bootstrap_gate is not None:
            await self.bootstrap_gate.wait()
        cancellation.raise_if_cancelled()
        outcome = self.bootstrap_outcomes.popleft() if self.bootstrap_outcomes else None
        if outcome is None:
            return self.make_verified(request)
        return await self._resolve(outcome)

    async def refresh(
        self,
        request: Any,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> VerifiedBootstrap:
        self.refresh_calls.append(request)
        self.refresh_started.set()
        if self.refresh_gate is not None:
            await self.refresh_gate.wait()
        cancellation.raise_if_cancelled()
        outcome = self.refresh_outcomes.popleft() if self.refresh_outcomes else None
        if outcome is None:
            return self.make_verified(request)
        if isinstance(outcome, ContractError):
            raise outcome
        if isinstance(outcome, BaseException):
            raise outcome
        if callable(outcome):
            return await self._resolve(outcome())
        return outcome


@dataclass
class Harness:
    clock: ManualClock
    pin: BootstrapTrustPin
    binding: PortBinding
    key_provider: FakeKeyProvider
    snapshot_store: FakeSnapshotStore
    replay_store: FakeReplayStore
    http_transport: FakeHttpTransport
    authority: FakeAuthority
    config: SdkConfig


def make_harness(
    *,
    production: bool = False,
    refresh_interval_ms: int = 60_000,
    max_bootstrap_attempts: int = 2,
) -> Harness:
    clock = ManualClock()
    pin = ROOT_PIN
    binding = PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID)
    key_provider = FakeKeyProvider(binding, production_backed=production)
    snapshot_store = FakeSnapshotStore(
        binding,
        production_backed=production,
        persistent=production,
        atomic_compare_and_save=production,
    )
    replay_store = FakeReplayStore(
        binding,
        production_backed=production,
        persistent_cross_instance=production,
        atomic=production,
    )
    http_transport = FakeHttpTransport(binding, production_backed=production)
    authority = FakeAuthority(
        clock=clock,
        binding=binding,
        pin=pin,
        production_backed=production,
    )
    kwargs = dict(
        service_id=SERVICE_ID,
        workload_id=WORKLOAD_ID,
        manifest_bytes=MANIFEST_BYTES,
        manifest_source_version=MANIFEST["manifest_revision"],
        core_endpoints=(
            CoreEndpoint(EndpointPurpose.BOOTSTRAP, "https://core.example.test/bootstrap"),
            CoreEndpoint(EndpointPurpose.ATTESTATION, "https://core.example.test/attest"),
            CoreEndpoint(EndpointPurpose.SNAPSHOT, "https://core.example.test/snapshot"),
        ),
        required_capabilities=REQUIRED_CAPABILITIES,
        required_key_purposes=frozenset({KeyPurpose.CONTEXT_ENVELOPE}),
        trust_domain=TRUST_DOMAIN,
        root_pin=pin,
        min_trust_revision=1,
        trust_epoch=4,
        clock=clock,
        key_provider=key_provider,
        snapshot_store=snapshot_store,
        replay_store=replay_store,
        http_transport=http_transport,
        bootstrap_authority=authority,
        http_limits=HttpLimits(50, 100, 100, 100, 300, 1_000_000, 1_000_000),
        limits=RuntimeLimits(
            bootstrap_timeout_ms=1_000,
            refresh_timeout_ms=1_000,
            refresh_interval_ms=refresh_interval_ms,
            max_bootstrap_attempts=max_bootstrap_attempts,
            retry_backoff_ms=1,
            max_manifest_bytes=1_000_000,
            max_in_flight=2,
            max_waiters=4,
        ),
    )
    config = SdkConfig(**kwargs) if production else SdkConfig.for_tests_only(**kwargs)
    return Harness(
        clock,
        pin,
        binding,
        key_provider,
        snapshot_store,
        replay_store,
        http_transport,
        authority,
        config,
    )


def verified_with_number(authority: FakeAuthority, request: Any, number: int) -> VerifiedBootstrap:
    authority._counter = number - 1
    return authority.make_verified(request)


def lower_watermark(value: SnapshotWatermark) -> SnapshotWatermark:
    return replace(value, policy_revision=max(0, value.policy_revision - 1))
