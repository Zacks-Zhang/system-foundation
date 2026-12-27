"""Narrow boundary left for FS-02/FS-03 online bootstrap and attestation."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol, runtime_checkable

from foundation_sdk.contract import ContractError
from foundation_sdk.trust import BootstrapTrustPin

from ..ports import Cancellation, Deadline, PortBinding, SnapshotWatermark


_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
_CAPABILITY = re.compile(r"urn:omni:capability:(?:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*|tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*):[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*", re.ASCII)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_NONCE = re.compile(r"[A-Za-z0-9_-]{22,43}", re.ASCII)
_MAX_REVISION = (1 << 64) - 1


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _aware(value: object, label: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise _invalid(f"{label} must be a timezone-aware datetime")
    return value.astimezone(timezone.utc)


def _revision(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_REVISION:
        raise _invalid(f"{label} must be an unsigned 64-bit integer")
    return value


@dataclass(frozen=True, slots=True)
class BootstrapRequest:
    request_id: str
    nonce: str
    service_id: str
    workload_id: str
    manifest_digest: str
    manifest_source_version: str
    contract_version: str
    required_capabilities: frozenset[str]
    trust_domain: str
    root_pin: BootstrapTrustPin
    min_trust_revision: int
    trust_epoch: int
    previous_watermark: SnapshotWatermark | None

    def __post_init__(self) -> None:
        for label in ("request_id", "service_id", "workload_id", "trust_domain"):
            value = getattr(self, label)
            if not isinstance(value, str) or not _ID.fullmatch(value):
                raise _invalid(f"{label} must be a canonical id")
        if not isinstance(self.nonce, str) or not _NONCE.fullmatch(self.nonce):
            raise _invalid("nonce must be canonical unpadded base64url for 16..32 bytes")
        if not isinstance(self.manifest_digest, str) or not _DIGEST.fullmatch(self.manifest_digest):
            raise _invalid("manifest_digest must be a canonical sha256 digest")
        if not isinstance(self.manifest_source_version, str) or not 1 <= len(self.manifest_source_version) <= 256:
            raise _invalid("manifest_source_version must be a bounded non-empty string")
        if not isinstance(self.contract_version, str) or self.contract_version != "1.0":
            raise _invalid("only Contract 1.0 is accepted by this SDK")
        if not isinstance(self.required_capabilities, frozenset) or any(
            not isinstance(item, str)
            or len(item) > 512
            or not _CAPABILITY.fullmatch(item)
            for item in self.required_capabilities
        ):
            raise _invalid("required_capabilities must be a frozenset of capability ids")
        _revision(self.min_trust_revision, "min_trust_revision")
        _revision(self.trust_epoch, "trust_epoch")
        if not isinstance(self.root_pin, BootstrapTrustPin):
            raise _invalid("root_pin must be a complete BootstrapTrustPin")
        if self.root_pin.trust_domain != self.trust_domain:
            raise _invalid("BootstrapRequest root_pin trust_domain differs from trust_domain", "integrity_error")
        if self.previous_watermark is not None and not isinstance(self.previous_watermark, SnapshotWatermark):
            raise _invalid("previous_watermark must be SnapshotWatermark or null")


@dataclass(frozen=True, slots=True)
class VerifiedBootstrap:
    """Facts returned only by the injected FS-02/FS-03 online verification boundary."""

    request_id: str
    nonce: str
    trust_domain: str
    pinned_root_id: str
    pinned_root_revision: int
    pinned_root_digest: str
    pinned_root_thumbprint: str
    verified_root_id: str
    verified_root_revision: int
    trust_revision: int
    trust_epoch: int
    manifest_digest: str
    attestation_id: str
    issued_at: datetime
    valid_until: datetime
    max_stale_ms: int
    capabilities: frozenset[str]
    watermark: SnapshotWatermark
    snapshot_bytes: bytes
    snapshot_digest: str

    def __post_init__(self) -> None:
        for label in (
            "request_id",
            "trust_domain",
            "pinned_root_id",
            "verified_root_id",
        ):
            value = getattr(self, label)
            if not isinstance(value, str) or not _ID.fullmatch(value):
                raise _invalid(f"{label} must be a canonical id")
        if not isinstance(self.nonce, str) or not _NONCE.fullmatch(self.nonce):
            raise _invalid("nonce must be canonical unpadded base64url for 16..32 bytes")
        for label in ("pinned_root_digest", "manifest_digest", "snapshot_digest"):
            value = getattr(self, label)
            if not isinstance(value, str) or not _DIGEST.fullmatch(value):
                raise _invalid(f"{label} must be a canonical sha256 digest")
        if not isinstance(self.pinned_root_thumbprint, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{43}", self.pinned_root_thumbprint, re.ASCII
        ):
            raise _invalid("pinned_root_thumbprint must be a canonical RFC 7638 thumbprint")
        for label in (
            "pinned_root_revision",
            "verified_root_revision",
            "trust_revision",
            "trust_epoch",
        ):
            _revision(getattr(self, label), label)
        if not isinstance(self.attestation_id, str) or not self.attestation_id or len(self.attestation_id) > 128:
            raise _invalid("attestation_id must be a bounded non-empty string")
        issued = _aware(self.issued_at, "issued_at")
        valid = _aware(self.valid_until, "valid_until")
        if issued >= valid:
            raise _invalid("bootstrap validity window is empty", "integrity_error")
        object.__setattr__(self, "issued_at", issued)
        object.__setattr__(self, "valid_until", valid)
        if isinstance(self.max_stale_ms, bool) or not isinstance(self.max_stale_ms, int) or self.max_stale_ms < 0:
            raise _invalid("max_stale_ms must be a non-negative integer")
        if not isinstance(self.capabilities, frozenset) or any(
            not isinstance(item, str)
            or len(item) > 512
            or not _CAPABILITY.fullmatch(item)
            for item in self.capabilities
        ):
            raise _invalid("capabilities must be a frozenset of canonical capability ids")
        if not isinstance(self.watermark, SnapshotWatermark):
            raise _invalid("watermark must be SnapshotWatermark")
        if not isinstance(self.snapshot_bytes, bytes) or not self.snapshot_bytes:
            raise _invalid("snapshot_bytes must be non-empty bytes")
        actual = "sha256:" + hashlib.sha256(self.snapshot_bytes).hexdigest()
        if actual != self.snapshot_digest:
            raise _invalid("snapshot_digest does not match snapshot_bytes", "integrity_error")
        if self.watermark.digest != self.snapshot_digest:
            raise _invalid("watermark digest does not match snapshot digest", "integrity_error")
        if self.watermark.trust_revision != self.trust_revision:
            raise _invalid("watermark trust_revision differs from verified trust revision", "integrity_error")
        if self.watermark.trust_epoch != self.trust_epoch:
            raise _invalid("watermark trust_epoch differs from verified trust epoch", "integrity_error")


@runtime_checkable
class BootstrapAuthority(Protocol):
    binding: PortBinding
    production_backed: bool

    async def bootstrap(
        self,
        request: BootstrapRequest,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> VerifiedBootstrap: ...

    async def refresh(
        self,
        request: BootstrapRequest,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> VerifiedBootstrap: ...


__all__ = ["BootstrapAuthority", "BootstrapRequest", "VerifiedBootstrap"]
