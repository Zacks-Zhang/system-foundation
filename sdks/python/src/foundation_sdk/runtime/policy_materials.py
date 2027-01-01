"""FS-03 policy material acceptance, SDK-local envelope, refresh, and material source.

The module is SDK-local: it consumes the frozen Wire object schemas and S06
validators, validates complete snapshots against an injected
:class:`PolicySnapshotSource`, persists a versioned SDK-local envelope inside the
existing FS-01 ``SnapshotStore`` (``snapshot_bytes``) and exposes the immutable
:class:`VerifiedPolicySnapshot` used by the local PEP.

Per DEC-034 (D-FS03-05) the bootstrap response ``policy_attestation`` is checked
only for structure, signature, head and content binding and is never treated as
a readiness basis; readiness is derived from an explicit, closed
``AttestationRequest`` round trip whose response is validated with the frozen
S06 ``validate_policy_attestation``. Real Foundation online bootstrap,
attestation signing and platform interoperability stay UNCOVERED.

The persisted envelope carries only snapshot-stable bytes (head, content and
the recovery checkpoint). FS-01 ``Runtime`` requires a byte-identical
``snapshot_bytes`` for an unchanged ``SnapshotWatermark``; per-refresh
attestation facts (``attestation_id``, ``issued_at``, ``valid_until``,
``max_stale_ms``) therefore travel on ``VerifiedBootstrap`` /
``VerifiedMaterialBundle`` and are attached to the material view on access.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import re
import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Callable, Iterable, Mapping, Protocol, runtime_checkable

from foundation_sdk.clock import AnchoredClock
from foundation_sdk.contract import ContractError, _validate_schema, canonicalize, parse_json
from foundation_sdk.manifest import manifest_digest, validate_effective_action
from foundation_sdk.policy import (
    _resource_attribute_names,
    _source_features,
    _validate_decision_bundle,
)
from foundation_sdk.ports import (
    Cancellation,
    Clock,
    Deadline,
    PortBinding,
    SnapshotStore,
    SnapshotWatermark,
    VerifiedMaterialBundle,
)
from foundation_sdk.snapshot import (
    ATTESTATION_REQUEST_DOMAIN,
    BOOTSTRAP_RESPONSE_DOMAIN,
    POLICY_ATTESTATION_DOMAIN,
    POLICY_ATTESTATION_TYP,
    SNAPSHOT_CONTENT_DOMAIN,
    SNAPSHOT_HEAD_DOMAIN,
    _check_head_binding,
    _require_valid_scope,
    _root_authorized,
    _verify_bundle_signatures,
    _without,
    attestation_request_digest,
    bootstrap_request_digest,
    component_digests,
    domain_separated_digest,
    load_snapshot,
    parse_snapshot_time,
    snapshot_content_digest,
    validate_bootstrap_pin,
    validate_policy_attestation,
    validate_snapshot_head,
)
from foundation_sdk.trust import BootstrapTrustPin
from foundation_sdk.workload_jws import _decode_base64url, _public_key

if TYPE_CHECKING:  # pragma: no cover - typing only, avoids an import cycle
    from .sdk import Runtime

ENVELOPE_SCHEMA = "omni.foundation.sdk-policy-material-envelope.v1"
ENVELOPE_VERSION = 1
CHECKPOINT_SCHEMA = "omni.foundation.sdk-policy-recovery-checkpoint.v1"
CHECKPOINT_VERSION = 1
BOOTSTRAP_RESPONSE_TYP = "omni-bootstrap-response+jws"
SDK_VERSION = "0.1.0"
_SDK_SEMVER = (0, 1, 0)

_BOOTSTRAP_RESPONSE_FIELDS = frozenset(
    {
        "schema",
        "contract_version",
        "request_id",
        "request_digest",
        "nonce",
        "workload_id",
        "trust_bundle",
        "snapshot_head",
        "snapshot_content",
        "policy_attestation",
        "sdk_min_version",
        "issued_at",
        "valid_until",
        "response_digest",
        "signatures",
    }
)
_BOOTSTRAP_RESPONSE_SIGNATURE_HEADER = frozenset(
    {"alg", "kid", "typ", "contract_version", "response_digest"}
)
_ENVELOPE_FIELDS = frozenset(
    {"schema", "sdk_version", "snapshot_head", "snapshot_content", "policy_recovery_checkpoint"}
)
_CHECKPOINT_FIELDS = frozenset(
    {
        "schema",
        "version",
        "snapshot_id",
        "policy_revision",
        "policy_head_revision",
        "content_digest",
        "composition_digest",
        "rbac_compiler_owner",
        "rbac_compiler_version",
        "rbac_compiler_revision",
        "rbac_input_digest",
        "policy_dependencies",
        "identity_revision",
        "identity_epoch",
        "trust_revision",
        "trust_epoch",
        "registration_revision",
        "revocation_cursor",
        "revocation_digest",
        "snapshot_digest",
        "head_digest",
    }
)
_SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", re.ASCII)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
_FUTURE_SKEW_MS = 5_000
_CURSOR = re.compile(
    r"rev:(global|tenant:[a-z][a-z0-9-]{0,55}|caller:[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9_-]{0,127}):([1-9][0-9]*)",
    re.ASCII,
)
_MAX_REVISION = (1 << 64) - 1


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _revision(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_REVISION:
        raise _invalid(f"{label} must be an unsigned 64-bit integer")
    return value


def _revision_str(value: Any, label: str) -> int:
    if not isinstance(value, str) or re.fullmatch(r"0|[1-9][0-9]{0,19}", value, re.ASCII) is None:
        raise _invalid(f"{label} is outside the canonical uint64 string grammar")
    parsed = int(value)
    if parsed > _MAX_REVISION:
        raise _invalid(f"{label} exceeds uint64")
    return parsed


def _positive_int(value: Any, label: str, *, allow_zero: bool = False) -> int:
    minimum = 0 if allow_zero else 1
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise _invalid(f"{label} must be an integer >= {minimum}")
    return value


def _canonical_time(value: datetime) -> str:
    aware = value.astimezone(timezone.utc)
    return aware.strftime("%Y-%m-%dT%H:%M:%S.") + f"{aware.microsecond // 1000:03d}Z"


def _delta_ms(later: datetime, earlier: datetime) -> int:
    delta = later - earlier
    return (delta.days * 86_400_000_000 + delta.seconds * 1_000_000 + delta.microseconds) // 1000


def _semver(value: Any, label: str) -> tuple[int, int, int]:
    if not isinstance(value, str) or _SEMVER.fullmatch(value) is None:
        raise _invalid(f"{label} must be a MAJOR.MINOR.PATCH semver")
    major, minor, patch = value.split(".")
    return int(major), int(minor), int(patch)


def _check_sdk_min_version(value: Any) -> None:
    minimum = _semver(value, "sdk_min_version")
    if minimum[0] != _SDK_SEMVER[0] or minimum > _SDK_SEMVER:
        raise ContractError(
            "forbidden",
            "BootstrapResponse sdk_min_version is not compatible with this official SDK version",
        )


def _same(left: Any, right: Any) -> bool:
    return canonicalize(left) == canonicalize(right)


def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return copy.deepcopy(value)


def _monotonic_now(monotonic: Callable[[], int], label: str) -> int:
    try:
        value = monotonic()
    except ContractError:
        raise
    except Exception as error:
        raise _invalid(f"{label} monotonic clock raised {type(error).__name__}", "unavailable") from error
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise _invalid(f"{label} monotonic clock must return non-negative integer nanoseconds", "clock_regression")
    return value


# --------------------------------------------------------------------------- #
# Ports and configuration
# --------------------------------------------------------------------------- #
@runtime_checkable
class PolicySnapshotSource(Protocol):
    """Wire-typed narrow port supplied by a platform adapter or non-production source."""

    async def bootstrap(
        self,
        request: Mapping[str, Any],
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> Mapping[str, Any]: ...

    async def head(
        self,
        scope: Mapping[str, Any],
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> Mapping[str, Any]: ...

    async def snapshot(
        self,
        snapshot_id: str,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> Mapping[str, Any]: ...

    async def attest(
        self,
        request: Mapping[str, Any],
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> Mapping[str, Any]: ...

    async def revocations(
        self,
        cursor: str | None,
        limit: int,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> Mapping[str, Any]: ...


@dataclass(frozen=True, slots=True)
class PolicyMaterialLimits:
    max_envelope_bytes: int = 48 * 1024 * 1024
    max_revocation_page_entries: int = 1000

    def __post_init__(self) -> None:
        _positive_int(self.max_envelope_bytes, "max_envelope_bytes")
        _positive_int(self.max_revocation_page_entries, "max_revocation_page_entries")
        if self.max_revocation_page_entries > 1000:
            raise _invalid("max_revocation_page_entries cannot exceed the frozen 1000 entry page bound")


@dataclass(frozen=True, slots=True)
class PolicyMaterialConfig:
    """Immutable FS-03 material configuration; never widens SdkConfig."""

    service_id: str
    workload_id: str
    trust_domain: str
    snapshot_scope: Mapping[str, Any]
    source: PolicySnapshotSource
    snapshot_store: SnapshotStore
    clock: Clock
    limits: PolicyMaterialLimits = field(default_factory=PolicyMaterialLimits)

    def __post_init__(self) -> None:
        for label in ("service_id", "workload_id", "trust_domain"):
            value = getattr(self, label)
            if not isinstance(value, str) or _ID.fullmatch(value) is None:
                raise _invalid(f"{label} must be a canonical id")
        if not isinstance(self.snapshot_scope, Mapping):
            raise _invalid("snapshot_scope must be a PolicyScope object")
        scope = copy.deepcopy(dict(self.snapshot_scope))
        _validate_schema(scope, "PolicyScope")
        _require_valid_scope(scope)
        object.__setattr__(self, "snapshot_scope", _freeze(scope))
        source = self.source
        for method in ("bootstrap", "head", "snapshot", "attest", "revocations"):
            if not callable(getattr(source, method, None)):
                raise _invalid(f"PolicySnapshotSource is missing {method}()")
        store = self.snapshot_store
        for method in ("load", "compare_and_save"):
            if not callable(getattr(store, method, None)):
                raise _invalid(f"SnapshotStore is missing {method}()")
        if not callable(getattr(self.clock, "wall_time", None)) or not callable(
            getattr(self.clock, "monotonic", None)
        ):
            raise _invalid("clock must provide wall_time() and monotonic()")
        if not isinstance(self.limits, PolicyMaterialLimits):
            raise _invalid("limits must be PolicyMaterialLimits")


# --------------------------------------------------------------------------- #
# Recovery checkpoint
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class PolicyRecoveryCheckpoint:
    """Versioned SDK-local anti-rollback checkpoint persisted inside the envelope."""

    snapshot_id: str
    policy_revision: int
    policy_head_revision: int
    content_digest: str
    composition_digest: str
    rbac_compiler_owner: str
    rbac_compiler_version: str
    rbac_compiler_revision: int
    rbac_input_digest: str
    policy_dependencies: tuple[Mapping[str, Any], ...]
    identity_revision: int
    identity_epoch: int
    trust_revision: int
    trust_epoch: int
    registration_revision: int
    revocation_cursor: str
    revocation_digest: str | None
    snapshot_digest: str
    head_digest: str
    schema: str = CHECKPOINT_SCHEMA
    version: int = CHECKPOINT_VERSION

    def __post_init__(self) -> None:
        if self.schema != CHECKPOINT_SCHEMA or self.version != CHECKPOINT_VERSION:
            raise _invalid("unsupported PolicyRecoveryCheckpoint schema or version", "integrity_error")
        if not isinstance(self.snapshot_id, str) or _ID.fullmatch(self.snapshot_id) is None:
            raise _invalid("checkpoint snapshot_id must be a canonical id")
        for label in (
            "policy_revision",
            "policy_head_revision",
            "rbac_compiler_revision",
            "identity_revision",
            "identity_epoch",
            "trust_revision",
            "trust_epoch",
            "registration_revision",
        ):
            _revision(getattr(self, label), label)
        for label in (
            "content_digest",
            "composition_digest",
            "rbac_input_digest",
            "snapshot_digest",
            "head_digest",
        ):
            value = getattr(self, label)
            if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
                raise _invalid(f"checkpoint {label} must be a sha256 digest")
        if not isinstance(self.rbac_compiler_owner, str) or _ID.fullmatch(self.rbac_compiler_owner) is None:
            raise _invalid("checkpoint rbac_compiler_owner must be a canonical id")
        if self.rbac_compiler_version != "rbac-to-policy.v1":
            raise _invalid("checkpoint rbac_compiler_version must be rbac-to-policy.v1")
        if not isinstance(self.revocation_cursor, str) or _CURSOR.fullmatch(self.revocation_cursor) is None:
            raise _invalid("checkpoint revocation_cursor is not a canonical cursor")
        if self.revocation_digest is not None and (
            not isinstance(self.revocation_digest, str) or _DIGEST.fullmatch(self.revocation_digest) is None
        ):
            raise _invalid("checkpoint revocation_digest must be a sha256 digest or null")
        dependency_fields = {"scope", "revision", "digest", "rbac_input_digest"}
        if not isinstance(self.policy_dependencies, tuple) or any(
            not isinstance(item, Mapping) or set(item) != dependency_fields
            for item in self.policy_dependencies
        ):
            raise _invalid("checkpoint policy_dependencies must be closed PolicyDependency records")
        frozen = tuple(_freeze(copy.deepcopy(dict(item))) for item in self.policy_dependencies)
        object.__setattr__(self, "policy_dependencies", frozen)

    def to_mapping(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "version": self.version,
            "snapshot_id": self.snapshot_id,
            "policy_revision": str(self.policy_revision),
            "policy_head_revision": str(self.policy_head_revision),
            "content_digest": self.content_digest,
            "composition_digest": self.composition_digest,
            "rbac_compiler_owner": self.rbac_compiler_owner,
            "rbac_compiler_version": self.rbac_compiler_version,
            "rbac_compiler_revision": str(self.rbac_compiler_revision),
            "rbac_input_digest": self.rbac_input_digest,
            "policy_dependencies": [_thaw(item) for item in self.policy_dependencies],
            "identity_revision": str(self.identity_revision),
            "identity_epoch": str(self.identity_epoch),
            "trust_revision": str(self.trust_revision),
            "trust_epoch": str(self.trust_epoch),
            "registration_revision": str(self.registration_revision),
            "revocation_cursor": self.revocation_cursor,
            "revocation_digest": self.revocation_digest,
            "snapshot_digest": self.snapshot_digest,
            "head_digest": self.head_digest,
        }

    @classmethod
    def from_mapping(cls, value: Any) -> "PolicyRecoveryCheckpoint":
        if not isinstance(value, dict) or set(value) != _CHECKPOINT_FIELDS:
            raise _invalid("checkpoint must be the closed versioned record", "integrity_error")
        if value["schema"] != CHECKPOINT_SCHEMA or value["version"] != CHECKPOINT_VERSION:
            raise _invalid("unsupported PolicyRecoveryCheckpoint version", "integrity_error")
        if not isinstance(value["policy_dependencies"], list):
            raise _invalid("checkpoint policy_dependencies must be a list", "integrity_error")
        return cls(
            snapshot_id=value["snapshot_id"],
            policy_revision=_revision_str(value["policy_revision"], "policy_revision"),
            policy_head_revision=_revision_str(value["policy_head_revision"], "policy_head_revision"),
            content_digest=value["content_digest"],
            composition_digest=value["composition_digest"],
            rbac_compiler_owner=value["rbac_compiler_owner"],
            rbac_compiler_version=value["rbac_compiler_version"],
            rbac_compiler_revision=_revision_str(value["rbac_compiler_revision"], "rbac_compiler_revision"),
            rbac_input_digest=value["rbac_input_digest"],
            policy_dependencies=tuple(value["policy_dependencies"]),
            identity_revision=_revision_str(value["identity_revision"], "identity_revision"),
            identity_epoch=_revision_str(value["identity_epoch"], "identity_epoch"),
            trust_revision=_revision_str(value["trust_revision"], "trust_revision"),
            trust_epoch=_revision_str(value["trust_epoch"], "trust_epoch"),
            registration_revision=_revision_str(value["registration_revision"], "registration_revision"),
            revocation_cursor=value["revocation_cursor"],
            revocation_digest=value["revocation_digest"],
            snapshot_digest=value["snapshot_digest"],
            head_digest=value["head_digest"],
        )


def _persisted_state_from(checkpoint: PolicyRecoveryCheckpoint | None) -> dict[str, Any]:
    if checkpoint is None:
        return {
            "highest_policy_revision": None,
            "highest_policy_head_revision": None,
            "highest_identity_revision": None,
            "highest_identity_epoch": None,
            "highest_trust_revision": None,
            "highest_registration_revision": None,
            "highest_revocation_cursor": None,
            "highest_revocation_digest": None,
        }
    # A digest-less checkpoint means no revocation entry has been applied yet
    # (e.g. an empty genesis RevocationPage). The frozen snapshot_load
    # eight-field watermark requires cursor and digest to be null together,
    # while the checkpoint keeps the position cursor for compare/rollback.
    digestless = checkpoint.revocation_digest is None
    return {
        "highest_policy_revision": str(checkpoint.policy_revision),
        "highest_policy_head_revision": str(checkpoint.policy_head_revision),
        "highest_identity_revision": str(checkpoint.identity_revision),
        "highest_identity_epoch": str(checkpoint.identity_epoch),
        "highest_trust_revision": str(checkpoint.trust_revision),
        "highest_registration_revision": str(checkpoint.registration_revision),
        "highest_revocation_cursor": None if digestless else checkpoint.revocation_cursor,
        "highest_revocation_digest": checkpoint.revocation_digest,
    }


def _persisted_head_from(checkpoint: PolicyRecoveryCheckpoint | None) -> dict[str, Any] | None:
    if checkpoint is None:
        return None
    return {
        "snapshot_id": checkpoint.snapshot_id,
        "head_digest": checkpoint.head_digest,
        "identity_revision": str(checkpoint.identity_revision),
        "identity_epoch": str(checkpoint.identity_epoch),
        "policy_revision": str(checkpoint.policy_revision),
        "policy_head_revision": str(checkpoint.policy_head_revision),
        "trust_revision": str(checkpoint.trust_revision),
        "registration_revision": str(checkpoint.registration_revision),
        "revocation_cursor": checkpoint.revocation_cursor,
    }


# --------------------------------------------------------------------------- #
# Verified snapshot view
# --------------------------------------------------------------------------- #
_IDENTITY_KEYS = (
    ("clients", "clients", "mapping_id"),
    ("callers", "callers", "caller_id"),
    ("users", "users", "user_id"),
    ("memberships", "memberships", "membership_id"),
    ("sessions", "sessions", "session_id"),
    ("delegations", "delegations", "delegation_id"),
)


class VerifiedPolicySnapshot:
    """Immutable accepted snapshot view; constructed only by the acceptance flow."""

    __slots__ = (
        "_head",
        "_content",
        "_checkpoint",
        "_envelope_digest",
        "_content_digest",
        "_attestation_id",
        "_issued_at",
        "_valid_until",
        "_max_stale_ms",
        "_effective_now",
        "_effective_actions",
        "_manifest_entries",
        "_identity_records",
        "_org_units",
        "_resource_descriptors",
    )

    def __init__(
        self,
        *,
        head: Mapping[str, Any],
        content: Mapping[str, Any],
        checkpoint: PolicyRecoveryCheckpoint,
        envelope_digest: str,
        content_digest: str,
        attestation_id: str,
        issued_at: datetime,
        valid_until: datetime,
        max_stale_ms: int,
        effective_now: Callable[[], datetime],
    ) -> None:
        if not isinstance(checkpoint, PolicyRecoveryCheckpoint):
            raise _invalid("checkpoint must be PolicyRecoveryCheckpoint", "integrity_error")
        head_copy = copy.deepcopy(dict(head))
        content_copy = copy.deepcopy(dict(content))
        content_material = snapshot_content_digest(content_copy)
        try:
            _check_head_binding(head_copy, content_copy)
        except ContractError as error:
            raise _invalid(f"snapshot head/content binding failed: {error}", "integrity_error") from error
        if content_material.digest != head_copy["snapshot_digest"]:
            raise _invalid("snapshot head digest differs from SnapshotContent", "integrity_error")
        if content_digest != head_copy["snapshot_digest"]:
            raise _invalid("snapshot content digest differs from head snapshot_digest", "integrity_error")
        if not isinstance(envelope_digest, str) or _DIGEST.fullmatch(envelope_digest) is None:
            raise _invalid("envelope_digest must be a sha256 digest")
        if not isinstance(attestation_id, str) or not attestation_id or len(attestation_id) > 128:
            raise _invalid("attestation_id must be a bounded non-empty string")
        if issued_at.tzinfo is None or valid_until.tzinfo is None or issued_at >= valid_until:
            raise _invalid("material validity window is empty", "integrity_error")
        _positive_int(max_stale_ms, "max_stale_ms", allow_zero=True)
        if not callable(effective_now):
            raise _invalid("effective_now must be a callable")
        self._head = head_copy
        self._content = content_copy
        self._checkpoint = checkpoint
        self._envelope_digest = envelope_digest
        self._content_digest = content_digest
        self._attestation_id = attestation_id
        self._issued_at = issued_at.astimezone(timezone.utc)
        self._valid_until = valid_until.astimezone(timezone.utc)
        self._max_stale_ms = max_stale_ms
        self._effective_now = effective_now
        bundle = content_copy["policy_bundle"]
        self._effective_actions = {
            descriptor["action"]: copy.deepcopy(descriptor)
            for descriptor in bundle["effective_actions"]
        }
        registration = content_copy["registration_snapshot"]
        self._manifest_entries = {
            entry["subject_digest"]: copy.deepcopy(entry)
            for entry in registration["entries"]
            if entry["subject_type"] == "MANIFEST"
        }
        identity = content_copy["identity_snapshot"]
        records: dict[str, dict[str, Any]] = {}
        for kind, key, field_name in _IDENTITY_KEYS:
            records[kind] = {record[field_name]: copy.deepcopy(record) for record in identity[key]}
        self._identity_records = records
        self._org_units = {
            (unit["tenant_id"], unit["org_unit_id"]): copy.deepcopy(unit)
            for unit in identity["org_units"]
        }
        resources: dict[tuple[str, str], dict[str, Any]] = {}
        for entry in registration["entries"]:
            if entry["subject_type"] != "MANIFEST":
                continue
            for resource in entry["descriptor"].get("resources", []):
                resources[(entry["subject_digest"], resource["resource_type"])] = copy.deepcopy(resource)
        self._resource_descriptors = resources

    # ---- stable snapshot views -------------------------------------------- #
    @property
    def head(self) -> dict[str, Any]:
        return copy.deepcopy(self._head)

    @property
    def content(self) -> dict[str, Any]:
        return copy.deepcopy(self._content)

    @property
    def checkpoint(self) -> PolicyRecoveryCheckpoint:
        return self._checkpoint

    @property
    def envelope_digest(self) -> str:
        return self._envelope_digest

    @property
    def content_digest(self) -> str:
        return self._content_digest

    @property
    def snapshot_id(self) -> str:
        return str(self._head["snapshot_id"])

    @property
    def attestation_id(self) -> str:
        return self._attestation_id

    @property
    def issued_at(self) -> datetime:
        return self._issued_at

    @property
    def valid_until(self) -> datetime:
        return self._valid_until

    @property
    def max_stale_ms(self) -> int:
        return self._max_stale_ms

    @property
    def policy_bundle(self) -> dict[str, Any]:
        return copy.deepcopy(self._content["policy_bundle"])

    @property
    def identity_snapshot(self) -> dict[str, Any]:
        return copy.deepcopy(self._content["identity_snapshot"])

    @property
    def registration_snapshot(self) -> dict[str, Any]:
        return copy.deepcopy(self._content["registration_snapshot"])

    @property
    def trust_bundle(self) -> dict[str, Any]:
        return copy.deepcopy(self._content["trust_bundle"])

    @property
    def revocation_page(self) -> dict[str, Any]:
        return copy.deepcopy(self._content["revocation_page"])

    def effective_now(self) -> datetime:
        value = self._effective_now()
        if not isinstance(value, datetime) or value.tzinfo is None:
            raise _invalid("effective_now provider must return a timezone-aware datetime")
        return value.astimezone(timezone.utc)

    def effective_action(self, action: str) -> dict[str, Any] | None:
        found = self._effective_actions.get(action)
        return None if found is None else copy.deepcopy(found)

    def effective_actions(self) -> tuple[dict[str, Any], ...]:
        return tuple(copy.deepcopy(item) for item in self._effective_actions.values())

    def rules(self) -> tuple[dict[str, Any], ...]:
        return tuple(copy.deepcopy(rule) for rule in self._content["policy_bundle"]["rules"])

    def manifest_entry(self, manifest_digest_value: str) -> dict[str, Any] | None:
        found = self._manifest_entries.get(manifest_digest_value)
        return None if found is None else copy.deepcopy(found)

    def manifest_entry_for_action(self, action: str) -> dict[str, Any] | None:
        descriptor = self._effective_actions.get(action)
        if descriptor is None:
            return None
        return self.manifest_entry(descriptor["manifest_digest"])

    def resource_descriptor_for_action(self, action: str) -> dict[str, Any] | None:
        descriptor = self._effective_actions.get(action)
        if descriptor is None:
            return None
        found = self._resource_descriptors.get((descriptor["manifest_digest"], descriptor["resource_type"]))
        return None if found is None else copy.deepcopy(found)

    def resource_attribute_type_map(self) -> dict[str, str]:
        """Bundle-wide RESOURCE_ATTRIBUTE type map across signed ResourceDescriptors."""

        resources: list[dict[str, Any]] = []
        for descriptor in self._effective_actions.values():
            resource = self._resource_descriptors.get(
                (descriptor["manifest_digest"], descriptor["resource_type"])
            )
            if resource is None:
                raise _invalid(
                    "effective action has no signed ResourceDescriptor", "integrity_error"
                )
            resources.append(resource)
        return _bundle_resource_attribute_type_map(resources)

    def identity_record(self, kind: str, key: str) -> dict[str, Any] | None:
        records = self._identity_records.get(kind)
        if records is None:
            raise _invalid(f"unknown identity record kind: {kind}")
        found = records.get(key)
        return None if found is None else copy.deepcopy(found)

    def org_unit_record(self, tenant_id: str, org_unit_id: str) -> dict[str, Any] | None:
        found = self._org_units.get((tenant_id, org_unit_id))
        return None if found is None else copy.deepcopy(found)

    def org_unit_records(self) -> tuple[dict[str, Any], ...]:
        return tuple(copy.deepcopy(item) for item in self._org_units.values())

    def materials(self) -> dict[str, Any]:
        checkpoint = self._checkpoint
        return {
            "snapshot_id": checkpoint.snapshot_id,
            "policy_revision": checkpoint.policy_revision,
            "content_digest": checkpoint.content_digest,
            "composition_digest": checkpoint.composition_digest,
            "rbac_compiler_owner": checkpoint.rbac_compiler_owner,
            "rbac_compiler_version": checkpoint.rbac_compiler_version,
            "rbac_compiler_revision": checkpoint.rbac_compiler_revision,
            "rbac_input_digest": checkpoint.rbac_input_digest,
            "policy_attestation_id": self._attestation_id,
            "issued_at": self._issued_at,
            "trust_revision": checkpoint.trust_revision,
            "identity_revision": checkpoint.identity_revision,
            "identity_epoch": checkpoint.identity_epoch,
            "registration_revision": checkpoint.registration_revision,
            "revocation_cursor": checkpoint.revocation_cursor,
        }

    def __repr__(self) -> str:  # pragma: no cover - diagnostic only
        return (
            "VerifiedPolicySnapshot("
            f"snapshot_id={self._head['snapshot_id']!r}, "
            f"policy_revision={self._checkpoint.policy_revision}, "
            f"content_digest={self._content_digest!r})"
        )


@dataclass(frozen=True, slots=True)
class _AcceptedMaterial:
    head: dict[str, Any]
    content: dict[str, Any]
    attestation: dict[str, Any]
    attestation_request: dict[str, Any]
    checkpoint: PolicyRecoveryCheckpoint
    envelope_bytes: bytes
    envelope_digest: str
    content_digest: str
    attestation_id: str
    issued_at: datetime
    valid_until: datetime
    max_stale_ms: int
    verified_kid: str
    verified_root_id: str
    verified_root_revision: int


def _build_envelope_bytes(
    head: Mapping[str, Any],
    content: Mapping[str, Any],
    checkpoint: PolicyRecoveryCheckpoint,
) -> bytes:
    return canonicalize(
        {
            "schema": ENVELOPE_SCHEMA,
            "sdk_version": SDK_VERSION,
            "snapshot_head": copy.deepcopy(dict(head)),
            "snapshot_content": copy.deepcopy(dict(content)),
            "policy_recovery_checkpoint": checkpoint.to_mapping(),
        }
    )


def _parse_envelope(envelope_bytes: bytes) -> tuple[dict[str, Any], dict[str, Any], PolicyRecoveryCheckpoint]:
    if not isinstance(envelope_bytes, (bytes, bytearray)) or not envelope_bytes:
        raise _invalid("policy material envelope must be non-empty bytes", "integrity_error")
    try:
        envelope = parse_json(bytes(envelope_bytes))
    except ContractError as error:
        raise _invalid("policy material envelope is not canonical JSON", "integrity_error") from error
    if not isinstance(envelope, dict) or set(envelope) != _ENVELOPE_FIELDS:
        raise _invalid("policy material envelope is not the closed versioned object", "integrity_error")
    if envelope["schema"] != ENVELOPE_SCHEMA or envelope["sdk_version"] != SDK_VERSION:
        raise _invalid("unsupported policy material envelope schema or sdk_version", "integrity_error")
    head = envelope["snapshot_head"]
    content = envelope["snapshot_content"]
    if not isinstance(head, dict) or not isinstance(content, dict):
        raise _invalid("envelope snapshot head/content must be objects", "integrity_error")
    _validate_schema(head, "SnapshotHead")
    _require_valid_scope(head["scope"])
    try:
        snapshot_content_digest(content)
        _check_head_binding(head, content)
    except ContractError as error:
        raise _invalid(f"envelope head/content binding failed: {error}", "integrity_error") from error
    head_body = _without(head, "head_digest", "head_signatures")
    if domain_separated_digest(SNAPSHOT_HEAD_DOMAIN, head_body) != head["head_digest"]:
        raise _invalid("envelope head_digest does not match the SnapshotHead preimage", "integrity_error")
    checkpoint = PolicyRecoveryCheckpoint.from_mapping(envelope["policy_recovery_checkpoint"])
    bundle = content["policy_bundle"]
    mismatches = (
        checkpoint.snapshot_id != head["snapshot_id"],
        checkpoint.policy_revision != _revision_str(head["policy_revision"], "policy_revision"),
        checkpoint.policy_head_revision != _revision_str(head["policy_head_revision"], "policy_head_revision"),
        checkpoint.content_digest != head["snapshot_digest"],
        checkpoint.composition_digest != bundle["composition_digest"],
        checkpoint.rbac_compiler_owner != bundle["rbac_compiler_owner"],
        checkpoint.rbac_compiler_version != bundle["rbac_compiler_version"],
        checkpoint.rbac_compiler_revision
        != _revision_str(bundle["rbac_compiler_revision"], "rbac_compiler_revision"),
        checkpoint.rbac_input_digest != bundle["rbac_input_digest"],
        [_thaw(item) for item in checkpoint.policy_dependencies] != bundle["policy_dependencies"],
        checkpoint.identity_revision != _revision_str(head["identity_revision"], "identity_revision"),
        checkpoint.identity_epoch != _revision_str(head["identity_epoch"], "identity_epoch"),
        checkpoint.trust_revision != _revision_str(head["trust_revision"], "trust_revision"),
        checkpoint.registration_revision
        != _revision_str(head["registration_revision"], "registration_revision"),
        checkpoint.revocation_cursor != head["revocation_cursor"],
        checkpoint.snapshot_digest != head["snapshot_digest"],
        checkpoint.head_digest != head["head_digest"],
    )
    if any(mismatches):
        raise _invalid("recovery checkpoint differs from the envelope snapshot head/content", "integrity_error")
    return head, content, checkpoint


# --------------------------------------------------------------------------- #
# Bootstrap response and attestation structural verification
# --------------------------------------------------------------------------- #
def _verify_bootstrap_response_signature(
    *,
    response: Mapping[str, Any],
    trust_bundle: Mapping[str, Any],
    pin: Mapping[str, Any],
    effective_now: datetime,
) -> str:
    signatures = response.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise _invalid("BootstrapResponse requires at least one signature", "unauthenticated")
    payload = str(response.get("response_digest")).encode("ascii")
    roots = {root["root_id"]: root for root in trust_bundle["roots"]}
    pinned = roots.get(pin["root_id"])
    if pinned is None:
        raise _invalid("pinned root is absent from the response TrustBundle", "unauthenticated")
    keys = trust_bundle["keys"]
    failures: list[ContractError] = []
    for signature in signatures:
        try:
            if not isinstance(signature, str) or signature.count(".") != 2:
                raise _invalid("BootstrapResponse signature is not compact JWS", "unauthenticated")
            header_segment, payload_segment, signature_segment = signature.split(".")
            try:
                header = parse_json(_decode_base64url(header_segment, "protected header"))
            except ContractError as error:
                raise _invalid("BootstrapResponse JWS header is not canonical JSON", "unauthenticated") from error
            if not isinstance(header, dict) or set(header) != _BOOTSTRAP_RESPONSE_SIGNATURE_HEADER:
                raise _invalid(
                    "BootstrapResponse JWS header is not the closed bootstrap set", "unauthenticated"
                )
            if (
                header["alg"] != "EdDSA"
                or header["contract_version"] != "1.0"
                or header["typ"] != BOOTSTRAP_RESPONSE_TYP
            ):
                raise _invalid("BootstrapResponse JWS algorithm or type is not allowlisted", "unauthenticated")
            if header["response_digest"] != response.get("response_digest"):
                raise _invalid("BootstrapResponse JWS header response_digest mismatch", "unauthenticated")
            if _decode_base64url(payload_segment, "payload") != payload:
                raise _invalid("BootstrapResponse JWS payload is not the response_digest binding", "integrity_error")
            kid = header["kid"]
            matches = [key for key in keys if key["kid"] == kid]
            if len(matches) != 1:
                raise _invalid(f"BootstrapResponse kid {kid!r} does not resolve", "unauthenticated")
            key = matches[0]
            root = roots.get(key["root_id"])
            if root is None or "CONTENT" not in key["usages"] or "CONTENT" not in root["usages"]:
                raise _invalid("BootstrapResponse signing key lacks CONTENT usage", "unauthenticated")
            if key["state"] != "ACTIVE" or root["state"] == "REVOKED":
                raise _invalid("BootstrapResponse signing key or root is not active", "unauthenticated")
            start = parse_snapshot_time(key["not_before"], "key not_before")
            end = parse_snapshot_time(key["valid_until"], "key valid_until")
            if not start <= effective_now < end:
                raise _invalid("BootstrapResponse signing key is outside its validity window", "unauthenticated")
            if not _root_authorized(key["root_id"], pinned, trust_bundle["root_rotation_proofs"], roots):
                raise _invalid(
                    "BootstrapResponse signing root is neither pinned nor rotation-authorized",
                    "unauthenticated",
                )
            public_key = _public_key(key["public_key_jwk"])
            try:
                public_key.verify(
                    _decode_base64url(signature_segment, "signature"),
                    f"{header_segment}.{payload_segment}".encode("ascii"),
                )
            except Exception as error:  # cryptography InvalidSignature/ValueError
                raise _invalid("BootstrapResponse Ed25519 signature mismatch", "unauthenticated") from error
            return str(kid)
        except ContractError as error:
            if error.error_code not in {"unauthenticated", "integrity_error"}:
                raise
            failures.append(error)
    raise _invalid(
        "no trust key verified the BootstrapResponse signature: "
        + "; ".join(str(error) for error in failures),
        "unauthenticated",
    )


def _validate_attestation_binding(
    attestation: Any,
    *,
    snapshot_head: Any,
    snapshot_content: Any,
    trust_bundle: Any,
    effective_now: datetime,
) -> str:
    """Verify a PolicyAttestation without reconstructing an AttestationRequest.

    DEC-034 D-FS03-05: bootstrap responses do not carry the AttestationRequest
    that binds ``policy_attestation``. Only closed structure, digest, signature,
    head and content bindings are verified here; this result is never used as a
    readiness basis.
    """

    if not isinstance(attestation, dict):
        raise _invalid("PolicyAttestation must be an object")
    _validate_schema(attestation, "PolicyAttestation")
    _require_valid_scope(attestation["scope"])
    content = snapshot_content
    snapshot_content_digest(content)
    roots = {root["root_id"]: root for root in trust_bundle["roots"]}
    body = _without(attestation, "attestation_digest", "signatures")
    if domain_separated_digest(POLICY_ATTESTATION_DOMAIN, body) != attestation["attestation_digest"]:
        raise _invalid("attestation_digest does not match the PolicyAttestation preimage", "integrity_error")
    expected_components = component_digests(content)
    if set(attestation["component_digests"]) != set(expected_components) or any(
        value is None for value in attestation["component_digests"].values()
    ):
        raise _invalid("component_digests must carry exactly the five component digests")
    payload = canonicalize(body)
    verified_kid = _verify_bundle_signatures(
        attestation["signatures"],
        payload=payload,
        domain=POLICY_ATTESTATION_DOMAIN,
        typ=POLICY_ATTESTATION_TYP,
        usage="ATTESTATION",
        keys=trust_bundle["keys"],
        roots=roots,
        effective_now=effective_now,
        extra={"attestation_id": attestation["attestation_id"]},
    )
    if attestation["component_digests"] != expected_components:
        raise _invalid("attestation component_digests differ from SnapshotContent", "integrity_error")
    if attestation["content_digest"] != domain_separated_digest(SNAPSHOT_CONTENT_DOMAIN, content):
        raise _invalid("attestation content_digest binds a different SnapshotContent", "context_mismatch")
    validate_snapshot_head(
        attestation["head"],
        snapshot_content=content,
        trust_bundle=trust_bundle,
        effective_now=effective_now,
    )
    if not _same(attestation["head"], snapshot_head):
        raise _invalid("PolicyAttestation head differs from the bootstrap snapshot_head", "integrity_error")
    if attestation["snapshot_id"] != attestation["head"]["snapshot_id"] or not _same(
        attestation["scope"], attestation["head"]["scope"]
    ):
        raise _invalid("attestation snapshot identity differs from its head", "integrity_error")
    issued = parse_snapshot_time(attestation["issued_at"], "attestation issued_at")
    not_before = parse_snapshot_time(attestation["not_before"], "attestation not_before")
    valid_until = parse_snapshot_time(attestation["valid_until"], "attestation valid_until")
    if not_before >= valid_until or _delta_ms(effective_now, issued) < -_FUTURE_SKEW_MS:
        raise _invalid("attestation time window is empty or issued in the future", "snapshot_stale")
    if effective_now < not_before or effective_now >= valid_until:
        raise _invalid("attestation is outside its validity window at effective_now", "snapshot_stale")
    if _delta_ms(effective_now, issued) >= attestation["max_stale_ms"]:
        raise _invalid("attestation exceeds max_stale_ms at effective_now", "snapshot_stale")
    return str(verified_kid)


def _validate_bootstrap_response(
    response: Any,
    *,
    request_id: str,
    request_nonce: str,
    workload_id: str,
    request_digest: str,
    pin_wire: Mapping[str, Any],
    min_trust_revision: int,
    effective_now: datetime,
) -> dict[str, Any]:
    if not isinstance(response, dict):
        raise _invalid("BootstrapResponse must be an object")
    _validate_schema(response, "BootstrapResponse")
    if set(response) != _BOOTSTRAP_RESPONSE_FIELDS:
        raise _invalid("BootstrapResponse is not the closed response object")
    if response["request_id"] != request_id or response["nonce"] != request_nonce:
        raise _invalid("BootstrapResponse does not echo the bootstrap request identity", "context_mismatch")
    if response["workload_id"] != workload_id:
        raise _invalid("BootstrapResponse workload_id differs from the request", "context_mismatch")
    if response["request_digest"] != request_digest:
        raise _invalid("BootstrapResponse request_digest differs from the request digest", "context_mismatch")
    body = _without(response, "response_digest", "signatures")
    if response["response_digest"] != domain_separated_digest(BOOTSTRAP_RESPONSE_DOMAIN, body):
        raise _invalid("BootstrapResponse response_digest does not match the response body", "integrity_error")
    trust_bundle = response["trust_bundle"]
    validate_bootstrap_pin(pin_wire, trust_bundle=trust_bundle, effective_now=effective_now)
    if _revision_str(trust_bundle["trust_revision"], "trust_revision") < min_trust_revision:
        raise _invalid("TrustBundle trust_revision is below min_trust_revision", "revision_conflict")
    if not _same(trust_bundle, response["snapshot_content"]["trust_bundle"]):
        raise _invalid(
            "BootstrapResponse trust_bundle differs from SnapshotContent.trust_bundle", "integrity_error"
        )
    _check_sdk_min_version(response["sdk_min_version"])
    issued = parse_snapshot_time(response["issued_at"], "response issued_at")
    valid = parse_snapshot_time(response["valid_until"], "response valid_until")
    if issued >= valid:
        raise _invalid("BootstrapResponse time window is empty", "integrity_error")
    if _delta_ms(effective_now, issued) < -_FUTURE_SKEW_MS:
        raise _invalid("BootstrapResponse issued_at is in the future", "snapshot_stale")
    if effective_now >= valid:
        raise _invalid("BootstrapResponse is outside its validity window at effective_now", "snapshot_stale")
    _verify_bootstrap_response_signature(
        response=response, trust_bundle=trust_bundle, pin=pin_wire, effective_now=effective_now
    )
    _validate_attestation_binding(
        response["policy_attestation"],
        snapshot_head=response["snapshot_head"],
        snapshot_content=response["snapshot_content"],
        trust_bundle=trust_bundle,
        effective_now=effective_now,
    )
    return response


# --------------------------------------------------------------------------- #
# FS-03 acceptance checks (effective action/Manifest/DataScope/checkpoint)
# --------------------------------------------------------------------------- #
def _policy_approval_required(bundle: Mapping[str, Any], action: str) -> bool:
    return any(
        rule["effect"] == "APPROVAL_REQUIRED" and action in rule["actions"]
        for rule in bundle["rules"]
    )


def _bundle_resource_attribute_type_map(
    resources: Iterable[Mapping[str, Any]],
) -> dict[str, str]:
    """Derive the bundle-wide RESOURCE_ATTRIBUTE type map from signed descriptors.

    The map is the union over every ``ResourceDescriptor`` the bundle references;
    a name declared with two different types is ambiguous and rejected fail-closed.
    """

    type_map: dict[str, str] = {}
    for resource in resources:
        for attribute in resource["attributes"]:
            name = attribute["name"]
            declared = attribute["type"]
            existing = type_map.get(name)
            if existing is not None and existing != declared:
                raise _invalid(
                    f"ResourceDescriptor attribute {name} is declared with conflicting types",
                    "integrity_error",
                )
            type_map[name] = declared
    return type_map


def _enforce_effective_action_cross_checks(
    content: Mapping[str, Any],
    *,
    effective_now: datetime,
) -> None:
    """Cross-validate effective actions, Manifests, DataScope and features."""

    bundle = content["policy_bundle"]
    registration = content["registration_snapshot"]
    entries_by_manifest = {
        entry["subject_digest"]: entry
        for entry in registration["entries"]
        if entry["subject_type"] == "MANIFEST"
    }
    descriptors = {item["action"]: item for item in bundle["effective_actions"]}
    for action, descriptor in descriptors.items():
        manifest_digest_value = descriptor["manifest_digest"]
        entry = entries_by_manifest.get(manifest_digest_value)
        expected_subject_id = "manifest-" + manifest_digest_value[7:]
        if entry is None or entry["subject_id"] != expected_subject_id:
            raise _invalid(
                f"EffectiveActionDescriptor {action} references an uncovered Manifest", "integrity_error"
            )
        if entry["state"] != "ACTIVE":
            raise _invalid(f"Manifest {entry['subject_id']} is not ACTIVE", "integrity_error")
        manifest = entry["descriptor"]
        if manifest_digest(manifest) != manifest_digest_value or manifest.get("manifest_digest") != manifest_digest_value:
            raise _invalid(
                "Manifest descriptor digest differs from its registration subject digest", "integrity_error"
            )
        request_action = descriptor["approval_request_action"]
        approval_request_effective = None
        if descriptor["effective_category"] == "CRITICAL_APPROVAL":
            if not isinstance(request_action, str) or request_action not in descriptors:
                raise _invalid("CRITICAL_APPROVAL requires a covered approval request action", "integrity_error")
            approval_request_effective = descriptors[request_action]
        validate_effective_action(
            descriptor,
            manifest=manifest,
            policy_approval_required=_policy_approval_required(bundle, action),
            approval_request_effective=approval_request_effective,
            effective_now=_canonical_time(effective_now),
        )
        action_resource = next((item for item in manifest["actions"] if item["action"] == action), None)
        if action_resource is None:
            raise _invalid(f"Manifest for {action} lacks the declared action", "integrity_error")
        if action_resource["declared_category"] != descriptor["declared_category"]:
            raise _invalid("declared_category must equal the Manifest ActionDescriptor", "integrity_error")
    for rule in bundle["rules"]:
        for action in rule["actions"]:
            if action not in descriptors:
                raise _invalid(
                    f"PolicyRule {rule['rule_id']} references an action without a descriptor", "integrity_error"
                )
        if not any(dependency["scope"] == rule["source_scope"] for dependency in bundle["policy_dependencies"]):
            raise _invalid("rule source_scope is not a bundle dependency", "integrity_error")
    resource_descriptors: dict[tuple[str, str], dict[str, Any]] = {}
    for manifest_digest_value, entry in entries_by_manifest.items():
        for resource in entry["descriptor"].get("resources", []):
            key = (manifest_digest_value, resource["resource_type"])
            if key in resource_descriptors:
                raise _invalid("Manifest declares duplicate resource descriptors", "integrity_error")
            resource_descriptors[key] = resource
    for action, descriptor in descriptors.items():
        if (descriptor["manifest_digest"], descriptor["resource_type"]) not in resource_descriptors:
            raise _invalid(f"ResourceDescriptor is missing for {action}", "integrity_error")
    bundle_type_map = _bundle_resource_attribute_type_map(
        resource_descriptors[(descriptor["manifest_digest"], descriptor["resource_type"])]
        for descriptor in descriptors.values()
    )
    rule_actions: set[str] = set()
    for rule in bundle["rules"]:
        for action in rule["actions"]:
            descriptor = descriptors[action]
            resource = resource_descriptors[(descriptor["manifest_digest"], descriptor["resource_type"])]
            declared = {attribute["name"]: attribute["type"] for attribute in resource["attributes"]}
            rule_actions.add(action)
            data_scope_names = set(resource["data_scope_features"]) - {"resource-instance-digest-v1"}
            if data_scope_names - set(declared):
                raise _invalid("data_scope_features names an undeclared attribute", "integrity_error")
            condition_names = _resource_attribute_names(rule["conditions"])
            if not condition_names <= set(declared):
                raise _invalid(
                    f"rule {rule['rule_id']} references an undeclared RESOURCE_ATTRIBUTE", "integrity_error"
                )
            if rule["data_scope"] is not None:
                scope_names = _resource_attribute_names(rule["data_scope"]["expression"])
                if not scope_names <= data_scope_names:
                    raise _invalid(
                        f"rule {rule['rule_id']} DataScope references an attribute outside data_scope_features",
                        "integrity_error",
                    )
            for expression in (
                rule["conditions"],
                None if rule["data_scope"] is None else rule["data_scope"]["expression"],
            ):
                if "resource-instance-digest-v1" in _source_features(expression) and (
                    "resource-instance-digest-v1" not in resource["data_scope_features"]
                ):
                    raise _invalid(
                        "RESOURCE_INSTANCE requires resource-instance-digest-v1 in data_scope_features",
                        "integrity_error",
                    )
    # Type-bound bundle validation uses the bundle-wide ResourceDescriptor type map.
    for action in rule_actions:
        _validate_decision_bundle(bundle, bundle_type_map, action, clock=lambda: 0.0)


def _check_workload_manifest_binding(
    content: Mapping[str, Any], *, workload_id: str, manifest_digest_value: str
) -> None:
    registration = content["registration_snapshot"]
    workloads = [
        entry
        for entry in registration["entries"]
        if entry["subject_type"] == "WORKLOAD" and entry["subject_id"] == workload_id
    ]
    if len(workloads) != 1:
        raise _invalid("RegistrationSnapshot lacks the requesting workload entry", "integrity_error")
    workload = workloads[0]
    if workload["state"] != "ACTIVE":
        raise _invalid("requesting workload is not ACTIVE", "integrity_error")
    if workload["descriptor"]["manifest_digest"] != manifest_digest_value:
        raise _invalid(
            "requesting workload descriptor manifest_digest differs from the configured Manifest",
            "integrity_error",
        )


def _compute_revocation_digest(
    page: Mapping[str, Any],
    revocation_cursor: str,
    previous: PolicyRecoveryCheckpoint | None,
) -> str | None:
    for entry in page["entries"]:
        if entry["cursor"] == revocation_cursor:
            return str(entry["revocation_digest"])
    if previous is not None and previous.revocation_cursor == revocation_cursor:
        return previous.revocation_digest
    return None


def _cursor_parts(cursor: str) -> tuple[str, int]:
    match = _CURSOR.fullmatch(cursor)
    if match is None:
        raise _invalid("cursor is not a canonical revocation cursor")
    return match.group(1), int(match.group(2))


def _compare_checkpoints(
    previous: PolicyRecoveryCheckpoint | None,
    candidate: PolicyRecoveryCheckpoint,
) -> None:
    if previous is None:
        return
    if candidate.trust_epoch != previous.trust_epoch:
        raise _invalid("recovery checkpoint trust_epoch changed without a re-pin", "revision_conflict")
    levels = (
        ("policy_revision", previous.policy_revision, candidate.policy_revision),
        ("policy_head_revision", previous.policy_head_revision, candidate.policy_head_revision),
        ("identity_revision", previous.identity_revision, candidate.identity_revision),
        ("identity_epoch", previous.identity_epoch, candidate.identity_epoch),
        ("trust_revision", previous.trust_revision, candidate.trust_revision),
        ("registration_revision", previous.registration_revision, candidate.registration_revision),
    )
    for label, old, new in levels:
        if new < old:
            raise _invalid(f"recovery checkpoint {label} regressed", "snapshot_stale")
    if previous.revocation_cursor != candidate.revocation_cursor:
        old_key, old_sequence = _cursor_parts(previous.revocation_cursor)
        new_key, new_sequence = _cursor_parts(candidate.revocation_cursor)
        if new_key != old_key or new_sequence < old_sequence:
            raise _invalid("recovery checkpoint revocation cursor regressed", "snapshot_stale")
    if (
        candidate.policy_revision == previous.policy_revision
        and candidate.policy_head_revision == previous.policy_head_revision
    ):
        if (
            candidate.content_digest != previous.content_digest
            or candidate.snapshot_digest != previous.snapshot_digest
            or candidate.head_digest != previous.head_digest
            or candidate.composition_digest != previous.composition_digest
            or candidate.rbac_compiler_owner != previous.rbac_compiler_owner
            or candidate.rbac_compiler_version != previous.rbac_compiler_version
            or candidate.rbac_compiler_revision != previous.rbac_compiler_revision
            or candidate.rbac_input_digest != previous.rbac_input_digest
            or [_thaw(item) for item in candidate.policy_dependencies]
            != [_thaw(item) for item in previous.policy_dependencies]
        ):
            raise _invalid(
                "same policy revision cannot change content, compiler provenance or composition",
                "integrity_error",
            )
    if candidate.snapshot_id == previous.snapshot_id and candidate.head_digest != previous.head_digest:
        raise _invalid("snapshot_id was reused for different head bytes", "integrity_error")
    if (
        candidate.revocation_cursor == previous.revocation_cursor
        and previous.revocation_digest is not None
        and candidate.revocation_digest is not None
        and candidate.revocation_digest != previous.revocation_digest
    ):
        raise _invalid("same revocation cursor cannot change its revocation digest", "integrity_error")


def _signing_kid(attestation: Mapping[str, Any]) -> str:
    signatures = attestation["signatures"]
    if not isinstance(signatures, list) or not signatures:
        raise _invalid("attestation carries no signature", "unauthenticated")
    for signature in signatures:
        header_segment = str(signature).split(".")[0]
        try:
            header = parse_json(_decode_base64url(header_segment, "protected header"))
        except ContractError:
            continue
        if isinstance(header, dict) and isinstance(header.get("kid"), str):
            return header["kid"]
    raise _invalid("attestation signature carries no kid", "unauthenticated")


# --------------------------------------------------------------------------- #
# PolicySnapshotAuthority
# --------------------------------------------------------------------------- #
class PolicySnapshotAuthority:
    """FS-01 ``BootstrapAuthority`` backed by a wire-typed ``PolicySnapshotSource``."""

    def __init__(self, config: PolicyMaterialConfig) -> None:
        if not isinstance(config, PolicyMaterialConfig):
            raise _invalid("PolicySnapshotAuthority requires a PolicyMaterialConfig", "invalid_configuration")
        self.config = config
        self.binding = PortBinding(config.trust_domain, config.service_id, config.workload_id)
        self.production_backed = bool(getattr(config.source, "production_backed", False))
        self._target_scope = _thaw(config.snapshot_scope)
        self._anchored = AnchoredClock(config.clock)
        self._lock = threading.RLock()
        self._last_attestation: dict[str, Any] | None = None
        self._last_accepted: _AcceptedMaterial | None = None

    # ---- public port ------------------------------------------------------ #
    async def bootstrap(
        self,
        request: Any,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> Any:
        self._validate_request_binding(request)
        cancellation.raise_if_cancelled()
        previous_bundle = await self._load_previous_bundle(deadline, cancellation)
        previous_checkpoint = self._checkpoint_from_bundle(previous_bundle)
        wire_request = self._wire_bootstrap_request(request)
        request_material = bootstrap_request_digest(wire_request)
        response = await self._call_source(
            self.config.source.bootstrap, wire_request, deadline=deadline, cancellation=cancellation
        )
        anchor = self._anchored.capture()
        effective_now = self._anchored.effective_now(anchor)
        try:
            validated = _validate_bootstrap_response(
                response,
                request_id=request.request_id,
                request_nonce=request.nonce,
                workload_id=request.workload_id,
                request_digest=request_material.digest,
                pin_wire=wire_request["trust_pin"],
                min_trust_revision=int(request.min_trust_revision),
                effective_now=effective_now,
            )
            head = validated["snapshot_head"]
            content = validated["snapshot_content"]
            trust_bundle = validated["trust_bundle"]
            # D-FS03-05: the bootstrap response policy_attestation was only
            # structurally/signature/head/content bound; readiness requires a
            # fresh AttestationRequest-bound attestation from the source.
            attestation_request = self._attestation_request(
                snapshot_id=head["snapshot_id"],
                workload_id=request.workload_id,
                known_content_digest=head["snapshot_digest"],
            )
            attestation = await self._call_source(
                self.config.source.attest,
                attestation_request,
                deadline=deadline,
                cancellation=cancellation,
            )
            assert_anchor = self._anchored.capture()
            effective_now = self._anchored.effective_now(assert_anchor)
            try:
                validate_policy_attestation(
                    attestation,
                    attestation_request=attestation_request,
                    snapshot_content=content,
                    trust_bundle=trust_bundle,
                    effective_now=effective_now,
                    previous_attestation=None,
                    persisted_head=_persisted_head_from(previous_checkpoint),
                )
                if not _same(attestation["head"], head):
                    raise _invalid(
                        "fresh PolicyAttestation head differs from the bootstrap SnapshotHead",
                        "integrity_error",
                    )
                return self._finalize(
                    request=request,
                    head=head,
                    content=content,
                    attestation=attestation,
                    attestation_request=attestation_request,
                    trust_bundle=trust_bundle,
                    pin_wire=wire_request["trust_pin"],
                    previous_checkpoint=previous_checkpoint,
                    previous_bundle=previous_bundle,
                    effective_now=effective_now,
                    restarted=previous_bundle is not None,
                )
            finally:
                self._anchored.discard(assert_anchor)
        finally:
            self._anchored.discard(anchor)

    async def refresh(
        self,
        request: Any,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> Any:
        self._validate_request_binding(request)
        cancellation.raise_if_cancelled()
        previous_bundle = await self._load_previous_bundle(deadline, cancellation)
        previous_checkpoint = self._checkpoint_from_bundle(previous_bundle)
        with self._lock:
            previous_attestation = copy.deepcopy(self._last_attestation)
        head = await self._call_source(
            self.config.source.head,
            self._target_scope,
            deadline=deadline,
            cancellation=cancellation,
        )
        if not isinstance(head, dict):
            raise _invalid("PolicySnapshotSource.head must return a SnapshotHead object", "integrity_error")
        _validate_schema(head, "SnapshotHead")
        _require_valid_scope(head["scope"])
        if not _same(head["scope"], self._target_scope):
            raise _invalid("SnapshotHead scope differs from the configured snapshot_scope", "context_mismatch")
        snapshot_id = head["snapshot_id"]
        if not isinstance(snapshot_id, str) or _ID.fullmatch(snapshot_id) is None:
            raise _invalid("SnapshotHead snapshot_id is not a canonical id", "integrity_error")
        content: dict[str, Any] | None = None
        with self._lock:
            accepted = self._last_accepted
        if accepted is not None and accepted.head["snapshot_id"] == snapshot_id:
            if not _same(accepted.head, head):
                raise _invalid("snapshot_id was reused for different head bytes", "integrity_error")
            content = copy.deepcopy(accepted.content)
        attestation_request = self._attestation_request(
            snapshot_id=snapshot_id,
            workload_id=request.workload_id,
            known_content_digest=head["snapshot_digest"],
        )
        attestation = await self._call_source(
            self.config.source.attest,
            attestation_request,
            deadline=deadline,
            cancellation=cancellation,
        )
        anchor = self._anchored.capture()
        effective_now = self._anchored.effective_now(anchor)
        try:
            if content is None:
                downloaded = await self._call_source(
                    self.config.source.snapshot,
                    snapshot_id,
                    deadline=deadline,
                    cancellation=cancellation,
                )
                if not isinstance(downloaded, dict):
                    raise _invalid("PolicySnapshotSource.snapshot must return SnapshotContent", "integrity_error")
                content = downloaded
            trust_bundle = content["trust_bundle"]
            validate_policy_attestation(
                attestation,
                attestation_request=attestation_request,
                snapshot_content=content,
                trust_bundle=trust_bundle,
                effective_now=effective_now,
                previous_attestation=previous_attestation,
                persisted_head=_persisted_head_from(previous_checkpoint),
            )
            if not _same(attestation["head"], head):
                raise _invalid(
                    "fresh PolicyAttestation head differs from the head returned by the source",
                    "integrity_error",
                )
            wire_request = self._wire_bootstrap_request(request)
            return self._finalize(
                request=request,
                head=head,
                content=content,
                attestation=attestation,
                attestation_request=attestation_request,
                trust_bundle=trust_bundle,
                pin_wire=wire_request["trust_pin"],
                previous_checkpoint=previous_checkpoint,
                previous_bundle=previous_bundle,
                effective_now=effective_now,
                restarted=previous_bundle is not None,
            )
        finally:
            self._anchored.discard(anchor)

    # ---- helpers ---------------------------------------------------------- #
    def _validate_request_binding(self, request: Any) -> None:
        from .core import BootstrapRequest

        if not isinstance(request, BootstrapRequest):
            raise _invalid("authority requires a BootstrapRequest")
        if request.trust_domain != self.config.trust_domain:
            raise _invalid("BootstrapRequest trust_domain differs from configuration", "integrity_error")
        if request.workload_id != self.config.workload_id:
            raise _invalid("BootstrapRequest workload_id differs from configuration", "integrity_error")
        if request.contract_version != "1.0":
            raise _invalid("only Contract 1.0 is accepted")

    def _wire_bootstrap_request(self, request: Any) -> dict[str, Any]:
        pin = request.root_pin
        wire_pin = {
            "trust_domain": pin.trust_domain,
            "root_id": pin.root_id,
            "min_root_revision": pin.min_root_revision,
            "root_digest": pin.root_digest,
            "public_key_jwk": dict(pin.public_key_jwk),
            "public_key_thumbprint": pin.public_key_thumbprint,
        }
        wire = {
            "schema": "omni.foundation.bootstrap-request.v1",
            "contract_version": "1.0",
            "request_id": request.request_id,
            "nonce": request.nonce,
            "workload_id": request.workload_id,
            "trust_pin": wire_pin,
            "snapshot_scope": _thaw(self.config.snapshot_scope),
        }
        bootstrap_request_digest(wire)
        return wire

    def _attestation_request(
        self,
        *,
        snapshot_id: str,
        workload_id: str,
        known_content_digest: str | None,
    ) -> dict[str, Any]:
        request = {
            "schema": "omni.foundation.attestation-request.v1",
            "contract_version": "1.0",
            "snapshot_id": snapshot_id,
            "workload_id": workload_id,
            "request_id": "req_" + secrets.token_hex(16),
            "nonce": secrets.token_urlsafe(24),
            "known_content_digest": known_content_digest,
        }
        attestation_request_digest(request)
        return request

    async def _call_source(
        self,
        method: Callable[..., Any],
        argument: Any,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> Any:
        cancellation.raise_if_cancelled()
        started = _monotonic_now(self.config.clock.monotonic, "PolicySnapshotSource")
        try:
            result = await method(argument, deadline=deadline, cancellation=cancellation)
        except ContractError:
            raise
        except asyncio.CancelledError:
            raise
        except Exception as error:
            code = "timeout" if isinstance(error, TimeoutError) else "unavailable"
            raise ContractError(code, f"PolicySnapshotSource port raised {type(error).__name__}") from error
        finished = _monotonic_now(self.config.clock.monotonic, "PolicySnapshotSource")
        if finished < started:
            raise ContractError("clock_regression", "PolicySnapshotSource monotonic clock moved backwards")
        cancellation.raise_if_cancelled()
        deadline.ensure_open(finished, cancellation)
        return result

    async def _load_previous_bundle(
        self, deadline: Deadline, cancellation: Cancellation
    ) -> VerifiedMaterialBundle | None:
        try:
            stored = await self.config.snapshot_store.load(deadline=deadline, cancellation=cancellation)
        except ContractError:
            raise
        except Exception as error:
            raise _invalid(
                f"SnapshotStore load failed closed: {type(error).__name__}", "persistent_state_conflict"
            ) from error
        cancellation.raise_if_cancelled()
        if stored is None:
            return None
        if not isinstance(stored, VerifiedMaterialBundle):
            raise _invalid("SnapshotStore returned an unverified snapshot type", "persistent_state_conflict")
        return stored

    def _checkpoint_from_bundle(
        self, bundle: VerifiedMaterialBundle | None
    ) -> PolicyRecoveryCheckpoint | None:
        if bundle is None:
            return None
        try:
            _, _, checkpoint = _parse_envelope(bundle.snapshot_bytes)
        except ContractError as error:
            raise _invalid(
                f"persisted SDK-local material envelope is corrupted or unsupported: {error}",
                "persistent_state_conflict",
            ) from error
        return checkpoint

    def _finalize(
        self,
        *,
        request: Any,
        head: dict[str, Any],
        content: dict[str, Any],
        attestation: dict[str, Any],
        attestation_request: dict[str, Any],
        trust_bundle: dict[str, Any],
        pin_wire: Mapping[str, Any],
        previous_checkpoint: PolicyRecoveryCheckpoint | None,
        previous_bundle: VerifiedMaterialBundle | None,
        effective_now: datetime,
        restarted: bool,
    ) -> Any:
        from .core import VerifiedBootstrap

        _validate_schema(head, "SnapshotHead")
        _require_valid_scope(head["scope"])
        if not _same(head["scope"], self._target_scope):
            raise _invalid("SnapshotHead scope differs from the configured snapshot_scope", "context_mismatch")
        validate_bootstrap_pin(pin_wire, trust_bundle=trust_bundle, effective_now=effective_now)
        if _revision_str(trust_bundle["trust_revision"], "trust_revision") < int(request.min_trust_revision):
            raise _invalid("TrustBundle trust_revision is below min_trust_revision", "revision_conflict")
        if not _same(trust_bundle, content["trust_bundle"]):
            raise _invalid("external TrustBundle differs from SnapshotContent.trust_bundle", "integrity_error")
        _enforce_effective_action_cross_checks(content, effective_now=effective_now)
        _check_workload_manifest_binding(
            content, workload_id=request.workload_id, manifest_digest_value=request.manifest_digest
        )
        loaded = load_snapshot(
            snapshot_head=head,
            snapshot_content=content,
            policy_attestation=attestation,
            attestation_request=attestation_request,
            persisted_state=_persisted_state_from(previous_checkpoint),
            trust_bundle=trust_bundle,
            effective_now=effective_now,
            process={"restarted": restarted, "monotonic_anchor": True},
        )
        if not _same(loaded.head, head):
            raise _invalid("loaded head differs from the supplied SnapshotHead", "integrity_error")
        bundle = content["policy_bundle"]
        identity = content["identity_snapshot"]
        page = content["revocation_page"]
        trust = content["trust_bundle"]
        content_digest = domain_separated_digest(SNAPSHOT_CONTENT_DOMAIN, content)
        revocation_digest = _compute_revocation_digest(page, loaded.revocation_cursor, previous_checkpoint)
        checkpoint = PolicyRecoveryCheckpoint(
            snapshot_id=head["snapshot_id"],
            policy_revision=_revision_str(head["policy_revision"], "policy_revision"),
            policy_head_revision=_revision_str(head["policy_head_revision"], "policy_head_revision"),
            content_digest=content_digest,
            composition_digest=bundle["composition_digest"],
            rbac_compiler_owner=bundle["rbac_compiler_owner"],
            rbac_compiler_version=bundle["rbac_compiler_version"],
            rbac_compiler_revision=_revision_str(bundle["rbac_compiler_revision"], "rbac_compiler_revision"),
            rbac_input_digest=bundle["rbac_input_digest"],
            policy_dependencies=tuple(copy.deepcopy(bundle["policy_dependencies"])),
            identity_revision=_revision_str(head["identity_revision"], "identity_revision"),
            identity_epoch=_revision_str(head["identity_epoch"], "identity_epoch"),
            trust_revision=_revision_str(head["trust_revision"], "trust_revision"),
            trust_epoch=int(request.trust_epoch),
            registration_revision=_revision_str(head["registration_revision"], "registration_revision"),
            revocation_cursor=loaded.revocation_cursor,
            revocation_digest=revocation_digest,
            snapshot_digest=head["snapshot_digest"],
            head_digest=head["head_digest"],
        )
        _compare_checkpoints(previous_checkpoint, checkpoint)
        envelope_bytes = _build_envelope_bytes(head, content, checkpoint)
        if len(envelope_bytes) > self.config.limits.max_envelope_bytes:
            raise _invalid("policy material envelope exceeds max_envelope_bytes", "limit_exceeded")
        envelope_digest = "sha256:" + hashlib.sha256(envelope_bytes).hexdigest()
        issued_at = parse_snapshot_time(attestation["issued_at"], "attestation issued_at")
        valid_until = min(
            parse_snapshot_time(attestation["valid_until"], "attestation valid_until"),
            parse_snapshot_time(bundle["valid_until"], "policy bundle valid_until"),
            parse_snapshot_time(trust["valid_until"], "trust bundle valid_until"),
            parse_snapshot_time(identity["valid_until"], "identity snapshot valid_until"),
        )
        max_stale_ms = min(
            int(attestation["max_stale_ms"]),
            int(bundle["max_stale_ms"]),
            int(trust["max_stale_ms"]),
            int(identity["max_stale_ms"]),
        )
        if issued_at >= valid_until:
            raise _invalid("effective material validity window is empty", "snapshot_stale")
        if previous_bundle is not None:
            if (
                attestation["attestation_id"] == previous_bundle.attestation_id
                or issued_at <= previous_bundle.issued_at
            ):
                raise _invalid(
                    "refresh reused an attestation id or did not advance issued_at", "integrity_error"
                )
        pin_id = pin_wire["root_id"]
        roots = {root["root_id"]: root for root in trust["roots"]}
        pinned = roots.get(pin_id)
        if pinned is None:
            raise _invalid("pinned root is absent from the accepted TrustBundle", "unauthenticated")
        signer_kid = _signing_kid(attestation)
        keys = {key["kid"]: key for key in trust["keys"]}
        signer_key = keys.get(signer_kid)
        if signer_key is None:
            raise _invalid("attestation signing key is absent from the accepted TrustBundle", "unauthenticated")
        verified_root = roots.get(signer_key["root_id"])
        if verified_root is None:
            raise _invalid("attestation signing root is absent from the accepted TrustBundle", "unauthenticated")
        manifest_capabilities: set[str] = set()
        for entry in content["registration_snapshot"]["entries"]:
            if entry["subject_type"] == "MANIFEST":
                manifest_capabilities.update(entry["descriptor"].get("required_capabilities", []))
        capabilities = frozenset(
            capability for capability in request.required_capabilities if capability in manifest_capabilities
        )
        watermark = SnapshotWatermark(
            policy_revision=checkpoint.policy_revision,
            policy_head_revision=checkpoint.policy_head_revision,
            identity_revision=checkpoint.identity_revision,
            identity_epoch=checkpoint.identity_epoch,
            trust_revision=checkpoint.trust_revision,
            trust_epoch=checkpoint.trust_epoch,
            registration_revision=checkpoint.registration_revision,
            revocation_ordinal=_cursor_parts(checkpoint.revocation_cursor)[1],
            digest=envelope_digest,
        )
        evidence = VerifiedBootstrap(
            request_id=request.request_id,
            nonce=request.nonce,
            trust_domain=request.trust_domain,
            pinned_root_id=pin_id,
            pinned_root_revision=_revision_str(pinned["root_revision"], "root_revision"),
            pinned_root_digest=pin_wire["root_digest"],
            pinned_root_thumbprint=pin_wire["public_key_thumbprint"],
            verified_root_id=verified_root["root_id"],
            verified_root_revision=_revision_str(verified_root["root_revision"], "root_revision"),
            trust_revision=checkpoint.trust_revision,
            trust_epoch=checkpoint.trust_epoch,
            manifest_digest=request.manifest_digest,
            attestation_id=attestation["attestation_id"],
            issued_at=issued_at,
            valid_until=valid_until,
            max_stale_ms=max_stale_ms,
            capabilities=capabilities,
            watermark=watermark,
            snapshot_bytes=envelope_bytes,
            snapshot_digest=envelope_digest,
        )
        accepted = _AcceptedMaterial(
            head=copy.deepcopy(head),
            content=copy.deepcopy(content),
            attestation=copy.deepcopy(attestation),
            attestation_request=copy.deepcopy(attestation_request),
            checkpoint=checkpoint,
            envelope_bytes=envelope_bytes,
            envelope_digest=envelope_digest,
            content_digest=content_digest,
            attestation_id=attestation["attestation_id"],
            issued_at=issued_at,
            valid_until=valid_until,
            max_stale_ms=max_stale_ms,
            verified_kid=signer_kid,
            verified_root_id=verified_root["root_id"],
            verified_root_revision=_revision_str(verified_root["root_revision"], "root_revision"),
        )
        with self._lock:
            self._last_attestation = copy.deepcopy(attestation)
            self._last_accepted = accepted
        return evidence


# --------------------------------------------------------------------------- #
# Material source, refresh report and refresher
# --------------------------------------------------------------------------- #
@runtime_checkable
class PolicyMaterialSource(Protocol):
    def current(self) -> VerifiedPolicySnapshot | None: ...

    def effective_now(self) -> datetime: ...


class RuntimePolicyMaterialSource:
    """Sync, no-I/O material view bound to one published ``Runtime``."""

    def __init__(self, runtime: "Runtime") -> None:
        self._runtime = runtime
        self._lock = threading.RLock()
        self._parsed_digest: str | None = None
        self._parsed_parts: tuple[dict[str, Any], dict[str, Any], PolicyRecoveryCheckpoint, str, str] | None = None
        self._cached_key: tuple[Any, ...] | None = None
        self._cached_snapshot: VerifiedPolicySnapshot | None = None

    def current(self) -> VerifiedPolicySnapshot | None:
        health = self._runtime.health()
        if health.state.value not in {"READY", "DEGRADED"}:
            return None
        bundle = self._runtime.material
        if bundle is None:
            return None
        key = (
            bundle.snapshot_digest,
            bundle.attestation_id,
            bundle.issued_at,
            bundle.valid_until,
            bundle.max_stale_ms,
        )
        with self._lock:
            if self._cached_key == key and self._cached_snapshot is not None:
                return self._cached_snapshot
            if self._parsed_digest != bundle.snapshot_digest or self._parsed_parts is None:
                head, content, checkpoint = _parse_envelope(bundle.snapshot_bytes)
                if domain_separated_digest(SNAPSHOT_CONTENT_DOMAIN, content) != head["snapshot_digest"]:
                    raise _invalid("envelope content digest differs from head snapshot_digest", "integrity_error")
                self._parsed_parts = (head, content, checkpoint, head["snapshot_digest"], bundle.snapshot_digest)
                self._parsed_digest = bundle.snapshot_digest
            head, content, checkpoint, content_digest, envelope_digest = self._parsed_parts
            snapshot = VerifiedPolicySnapshot(
                head=head,
                content=content,
                checkpoint=checkpoint,
                envelope_digest=envelope_digest,
                content_digest=content_digest,
                attestation_id=bundle.attestation_id,
                issued_at=bundle.issued_at,
                valid_until=bundle.valid_until,
                max_stale_ms=bundle.max_stale_ms,
                effective_now=self.effective_now,
            )
            self._cached_key = key
            self._cached_snapshot = snapshot
            return snapshot

    def effective_now(self) -> datetime:
        return self._runtime.effective_now()


@dataclass(frozen=True, slots=True)
class RefreshReport:
    reason: str
    outcome: str
    snapshot_id: str | None
    attestation_id: str | None
    issued_at: datetime | None
    valid_until: datetime | None
    max_stale_ms: int | None
    policy_revision: int | None
    policy_head_revision: int | None
    trust_revision: int | None
    identity_revision: int | None
    identity_epoch: int | None
    registration_revision: int | None
    revocation_cursor: str | None
    generation: int
    error_code: str | None


class PolicyRefresher:
    """Async singleflight wrapper over the published Runtime refresh state machine."""

    def __init__(
        self,
        runtime: "Runtime",
        *,
        material_source: RuntimePolicyMaterialSource | None = None,
    ) -> None:
        self._runtime = runtime
        source = (
            material_source if material_source is not None else RuntimePolicyMaterialSource(runtime)
        )
        if not isinstance(source, RuntimePolicyMaterialSource):
            raise _invalid("material_source must be RuntimePolicyMaterialSource")
        self._source = source
        self._closed = False

    @property
    def material_source(self) -> RuntimePolicyMaterialSource:
        return self._source

    def current(self) -> VerifiedPolicySnapshot | None:
        return self._source.current()

    async def bootstrap(self, *, cancellation: Cancellation | None = None) -> RefreshReport:
        if self._closed:
            raise ContractError("runtime_closed", "PolicyRefresher is closed")
        if cancellation is not None and not isinstance(cancellation, Cancellation):
            raise _invalid("cancellation must be Cancellation")
        error_code: str | None = None
        try:
            await self._runtime.bootstrap(cancellation=cancellation)
        except ContractError as error:
            error_code = error.error_code
        return self._report(reason="bootstrap", error_code=error_code)

    async def refresh_now(
        self,
        reason: str = "manual",
        *,
        cancellation: Cancellation | None = None,
    ) -> RefreshReport:
        if self._closed:
            raise ContractError("runtime_closed", "PolicyRefresher is closed")
        if not isinstance(reason, str) or not reason or len(reason) > 256:
            raise _invalid("reason must be a non-empty bounded string")
        if cancellation is not None and not isinstance(cancellation, Cancellation):
            raise _invalid("cancellation must be Cancellation")
        error_code: str | None = None
        if cancellation is None:
            try:
                await self._runtime.refresh_now(reason=reason)
            except ContractError as error:
                error_code = error.error_code
            return self._report(reason=reason, error_code=error_code)
        if cancellation.cancelled:
            return self._report(reason=reason, error_code="cancelled")
        task = asyncio.ensure_future(self._runtime.refresh_now(reason=reason))
        task.add_done_callback(
            lambda finished: finished.exception() if not finished.cancelled() else None
        )
        watcher = asyncio.ensure_future(cancellation.wait())
        try:
            done, _ = await asyncio.wait({task, watcher}, return_when=asyncio.FIRST_COMPLETED)
            if watcher in done and not task.done():
                error_code = "cancelled"
            else:
                try:
                    await task
                except ContractError as error:
                    error_code = error.error_code
        finally:
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)
        return self._report(reason=reason, error_code=error_code)

    async def close(
        self,
        grace: int | timedelta = 0,
        *,
        cancellation: Cancellation | None = None,
    ) -> None:
        if self._closed:
            return
        self._closed = True
        await self._runtime.close(grace, cancellation=cancellation)

    def _report(self, *, reason: str, error_code: str | None) -> RefreshReport:
        health = self._runtime.health()
        snapshot = self.current()
        outcome = "PUBLISHED" if error_code is None and health.state.value == "READY" else health.state.value
        return RefreshReport(
            reason=reason,
            outcome=outcome,
            snapshot_id=snapshot.snapshot_id if snapshot is not None else None,
            attestation_id=snapshot.attestation_id if snapshot is not None else None,
            issued_at=snapshot.issued_at if snapshot is not None else None,
            valid_until=snapshot.valid_until if snapshot is not None else None,
            max_stale_ms=snapshot.max_stale_ms if snapshot is not None else None,
            policy_revision=snapshot.checkpoint.policy_revision if snapshot is not None else None,
            policy_head_revision=snapshot.checkpoint.policy_head_revision if snapshot is not None else None,
            trust_revision=snapshot.checkpoint.trust_revision if snapshot is not None else None,
            identity_revision=snapshot.checkpoint.identity_revision if snapshot is not None else None,
            identity_epoch=snapshot.checkpoint.identity_epoch if snapshot is not None else None,
            registration_revision=snapshot.checkpoint.registration_revision if snapshot is not None else None,
            revocation_cursor=snapshot.checkpoint.revocation_cursor if snapshot is not None else None,
            generation=health.generation,
            error_code=error_code,
        )


__all__ = [
    "PolicyMaterialConfig",
    "PolicyMaterialLimits",
    "PolicyMaterialSource",
    "PolicyRecoveryCheckpoint",
    "PolicyRefresher",
    "PolicySnapshotAuthority",
    "PolicySnapshotSource",
    "RefreshReport",
    "RuntimePolicyMaterialSource",
    "VerifiedPolicySnapshot",
]
