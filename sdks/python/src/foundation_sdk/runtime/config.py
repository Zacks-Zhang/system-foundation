"""Explicit, fail-closed Runtime configuration and cross-port validation."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from foundation_sdk.contract import ContractError
from foundation_sdk.manifest import ManifestValidation, validate_manifest
from foundation_sdk.ports import (
    Clock,
    CoreEndpoint,
    EndpointPurpose,
    HttpLimits,
    HttpTransport,
    KeyProvider,
    KeyPurpose,
    PortBinding,
    ReplayStore,
    SnapshotStore,
)
from foundation_sdk.trust import BootstrapTrustPin

from .core import BootstrapAuthority


_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
_CAPABILITY = re.compile(r"urn:omni:capability:(?:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*|tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*):[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*", re.ASCII)
_MAX_REVISION = (1 << 64) - 1


def _invalid(message: str, code: str = "invalid_configuration") -> ContractError:
    return ContractError(code, message)


def _nonnegative_revision(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_REVISION:
        raise _invalid(f"{label} must be an unsigned 64-bit integer")
    return value


def _positive_int(value: object, label: str, *, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise _invalid(f"{label} must be a finite positive integer")
    if maximum is not None and value > maximum:
        raise _invalid(f"{label} exceeds maximum {maximum}")
    return value


def _require_bool(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise _invalid(f"{label} must be boolean")
    return value


def _require_uri(uri: object, *, test_mode: bool) -> str:
    if not isinstance(uri, str) or not uri or len(uri) > 2048 or any(ord(char) < 0x21 for char in uri):
        raise _invalid("Core endpoint URI must be a bounded absolute URI")
    parsed = urlsplit(uri)
    allowed_scheme = {"https", "http"} if test_mode else {"https"}
    if parsed.scheme.lower() not in allowed_scheme:
        raise _invalid("Core endpoint URI must use HTTPS outside tests")
    if not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise _invalid("Core endpoint URI must carry only a host, optional port and path/query")
    try:
        _ = parsed.port
    except ValueError as error:
        raise _invalid("Core endpoint URI has an invalid port") from error
    return uri


@dataclass(frozen=True, slots=True)
class RuntimeLimits:
    bootstrap_timeout_ms: int
    refresh_timeout_ms: int
    refresh_interval_ms: int
    max_bootstrap_attempts: int
    retry_backoff_ms: int
    max_manifest_bytes: int
    max_in_flight: int
    max_waiters: int

    def __post_init__(self) -> None:
        _positive_int(self.bootstrap_timeout_ms, "bootstrap_timeout_ms", maximum=3_600_000)
        _positive_int(self.refresh_timeout_ms, "refresh_timeout_ms", maximum=3_600_000)
        _positive_int(self.refresh_interval_ms, "refresh_interval_ms", maximum=300_000)
        _positive_int(self.max_bootstrap_attempts, "max_bootstrap_attempts", maximum=16)
        _positive_int(self.retry_backoff_ms, "retry_backoff_ms", maximum=60_000)
        _positive_int(self.max_manifest_bytes, "max_manifest_bytes", maximum=64 * 1024 * 1024)
        _positive_int(self.max_in_flight, "max_in_flight", maximum=10_000)
        _positive_int(self.max_waiters, "max_waiters", maximum=100_000)


@dataclass(frozen=True, slots=True)
class SdkConfig:
    service_id: str
    workload_id: str
    manifest_bytes: bytes
    manifest_source_version: str
    core_endpoints: tuple[CoreEndpoint, ...]
    required_capabilities: frozenset[str]
    required_key_purposes: frozenset[KeyPurpose]
    trust_domain: str
    root_pin: BootstrapTrustPin
    min_trust_revision: int
    trust_epoch: int
    clock: Clock
    key_provider: KeyProvider
    snapshot_store: SnapshotStore
    replay_store: ReplayStore
    http_transport: HttpTransport
    bootstrap_authority: BootstrapAuthority
    http_limits: HttpLimits
    limits: RuntimeLimits
    _allow_test_adapters: bool = False
    _manifest_digest: str = field(init=False, repr=False, compare=False)
    _manifest_capabilities: frozenset[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        test_mode = _require_bool(self._allow_test_adapters, "_allow_test_adapters")
        for label in ("service_id", "workload_id", "trust_domain"):
            value = getattr(self, label)
            if not isinstance(value, str) or not _ID.fullmatch(value):
                raise _invalid(f"{label} must be a canonical id")
        _nonnegative_revision(self.min_trust_revision, "min_trust_revision")
        _nonnegative_revision(self.trust_epoch, "trust_epoch")
        if not isinstance(self.root_pin, BootstrapTrustPin):
            raise _invalid("root_pin must be a complete BootstrapTrustPin")
        if self.root_pin.trust_domain != self.trust_domain:
            raise _invalid("root_pin.trust_domain differs from SdkConfig.trust_domain")
        if not isinstance(self.manifest_bytes, bytes) or not self.manifest_bytes:
            raise _invalid("manifest_bytes must be non-empty bytes")
        if not isinstance(self.limits, RuntimeLimits):
            raise _invalid("limits must be RuntimeLimits")
        if len(self.manifest_bytes) > self.limits.max_manifest_bytes:
            raise _invalid("manifest_bytes exceed limits.max_manifest_bytes", "limit_exceeded")
        if not isinstance(self.manifest_source_version, str) or not self.manifest_source_version:
            raise _invalid("manifest_source_version must be a non-empty string")
        manifest: ManifestValidation
        try:
            manifest = validate_manifest(self.manifest_bytes)
        except ContractError:
            raise
        except Exception as error:
            raise _invalid("Manifest bytes cannot be validated") from error
        if manifest.value["contract_version"] != "1.0":
            raise _invalid("Manifest contract_version must be 1.0")
        if manifest.value["manifest_revision"] != self.manifest_source_version:
            raise _invalid("manifest_source_version differs from the Manifest manifest_revision")
        if manifest.value["module_id"] != self.service_id:
            raise _invalid("SdkConfig.service_id differs from the Manifest module_id")
        if manifest.value["workload"]["workload_id"] != self.workload_id:
            raise _invalid("SdkConfig.workload_id differs from the Manifest workload_id")
        if not isinstance(self.required_capabilities, frozenset) or any(
            not isinstance(item, str)
            or len(item) > 512
            or not _CAPABILITY.fullmatch(item)
            for item in self.required_capabilities
        ):
            raise _invalid("required_capabilities must be a frozenset of canonical capability ids")
        manifest_capabilities = frozenset(manifest.value["required_capabilities"])
        if not manifest_capabilities.issubset(self.required_capabilities):
            raise _invalid("SdkConfig.required_capabilities omits capabilities required by the Manifest")
        if not isinstance(self.required_key_purposes, frozenset) or not self.required_key_purposes:
            raise _invalid("required_key_purposes must be a non-empty frozenset")
        if not all(isinstance(item, KeyPurpose) for item in self.required_key_purposes):
            raise _invalid("required_key_purposes must contain only restricted KeyPurpose values")

        if not isinstance(self.core_endpoints, tuple) or not self.core_endpoints:
            raise _invalid("core_endpoints must be a non-empty tuple of CoreEndpoint")
        seen_purposes: set[EndpointPurpose] = set()
        for endpoint in self.core_endpoints:
            if not isinstance(endpoint, CoreEndpoint):
                raise _invalid("core_endpoints entries must be CoreEndpoint")
            if endpoint.purpose in seen_purposes:
                raise _invalid("core_endpoints contains a duplicate purpose")
            seen_purposes.add(endpoint.purpose)
            _require_uri(endpoint.uri, test_mode=test_mode)
        required_endpoint_purposes = {
            EndpointPurpose.BOOTSTRAP,
            EndpointPurpose.ATTESTATION,
            EndpointPurpose.SNAPSHOT,
        }
        if seen_purposes != required_endpoint_purposes:
            raise _invalid("core_endpoints must declare exactly bootstrap, attestation and snapshot")

        if not isinstance(self.http_limits, HttpLimits):
            raise _invalid("http_limits must be HttpLimits")
        expected_binding = PortBinding(self.trust_domain, self.service_id, self.workload_id)
        self._validate_ports(expected_binding, seen_purposes, production=not test_mode)
        object.__setattr__(self, "_manifest_digest", manifest.digest)
        object.__setattr__(self, "_manifest_capabilities", manifest_capabilities)

    @classmethod
    def for_tests_only(cls, **kwargs: Any) -> "SdkConfig":
        """Construct a conformance configuration; production uses the constructor."""

        if "_allow_test_adapters" in kwargs:
            raise _invalid("for_tests_only owns its adapter-mode marker")
        return cls(**kwargs, _allow_test_adapters=True)

    @property
    def manifest_digest(self) -> str:
        return self._manifest_digest

    @property
    def manifest_raw_digest(self) -> str:
        return "sha256:" + hashlib.sha256(self.manifest_bytes).hexdigest()

    def _validate_ports(
        self,
        expected_binding: PortBinding,
        endpoint_purposes: set[EndpointPurpose],
        *,
        production: bool,
    ) -> None:
        required_methods = {
            "clock": (self.clock, ("wall_time", "monotonic")),
            "key_provider": (self.key_provider, ("sign", "public_metadata")),
            "snapshot_store": (self.snapshot_store, ("load", "compare_and_save")),
            "replay_store": (self.replay_store, ("consume",)),
            "http_transport": (self.http_transport, ("send",)),
            "bootstrap_authority": (self.bootstrap_authority, ("bootstrap", "refresh")),
        }
        for label, (port, methods) in required_methods.items():
            if port is None or any(not callable(getattr(port, method, None)) for method in methods):
                raise _invalid(f"missing required port or methods: {label}")

        bound_ports = (
            ("key_provider", self.key_provider),
            ("snapshot_store", self.snapshot_store),
            ("replay_store", self.replay_store),
            ("http_transport", self.http_transport),
            ("bootstrap_authority", self.bootstrap_authority),
        )
        for label, port in bound_ports:
            if getattr(port, "binding", None) != expected_binding:
                raise _invalid(f"{label}.binding differs from the configured trust/service/workload identity")

        provider_purposes = getattr(self.key_provider, "purposes", None)
        if not isinstance(provider_purposes, frozenset) or not provider_purposes or not all(
            isinstance(item, KeyPurpose) for item in provider_purposes
        ):
            raise _invalid("key_provider.purposes must contain only restricted KeyPurpose values")
        if not self.required_key_purposes.issubset(provider_purposes):
            raise _invalid("key_provider does not support every configured signing purpose")

        transport_purposes = getattr(self.http_transport, "purposes", None)
        if not isinstance(transport_purposes, frozenset) or not all(
            isinstance(item, EndpointPurpose) for item in transport_purposes
        ):
            raise _invalid("http_transport.purposes must be EndpointPurpose values")
        if not endpoint_purposes.issubset(transport_purposes):
            raise _invalid("http_transport purpose does not match configured Core endpoints")

        production_flags = (
            ("key_provider.production_backed", getattr(self.key_provider, "production_backed", None)),
            ("snapshot_store.production_backed", getattr(self.snapshot_store, "production_backed", None)),
            ("replay_store.production_backed", getattr(self.replay_store, "production_backed", None)),
            ("http_transport.production_backed", getattr(self.http_transport, "production_backed", None)),
            (
                "bootstrap_authority.production_backed",
                getattr(self.bootstrap_authority, "production_backed", None),
            ),
        )
        for label, value in production_flags:
            if not isinstance(value, bool):
                raise _invalid(f"{label} must be boolean")
            if production and not value:
                raise _invalid(f"{label} rejects a non-production port in production configuration")

        store_flags = (
            ("snapshot_store.persistent", getattr(self.snapshot_store, "persistent", None)),
            (
                "snapshot_store.atomic_compare_and_save",
                getattr(self.snapshot_store, "atomic_compare_and_save", None),
            ),
            (
                "replay_store.persistent_cross_instance",
                getattr(self.replay_store, "persistent_cross_instance", None),
            ),
            ("replay_store.atomic", getattr(self.replay_store, "atomic", None)),
        )
        for label, value in store_flags:
            if not isinstance(value, bool):
                raise _invalid(f"{label} must be boolean")
            if production and not value:
                raise _invalid(f"{label} is required for production configuration")

    def binding(self) -> PortBinding:
        return PortBinding(self.trust_domain, self.service_id, self.workload_id)


__all__ = ["RuntimeLimits", "SdkConfig"]
