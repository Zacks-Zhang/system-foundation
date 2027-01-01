from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

from foundation_contract.jsonio import canonicalize
from foundation_contract.semantics import domain_separated_digest

from foundation_core.policy.errors import PolicyError


UINT64_MAX = 18_446_744_073_709_551_615
REVISION = re.compile(r"^(?:0|[1-9][0-9]{0,19})$", re.ASCII)
ID = re.compile(r"^[a-z][a-z0-9_-]{0,127}$", re.ASCII)
TENANT_ID = re.compile(r"^[a-z][a-z0-9-]{0,55}$", re.ASCII)
TIME = re.compile(
    r"^(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$",
    re.ASCII,
)
SCOPE_RANK = {"GLOBAL": 0, "TENANT": 1, "CALLER": 2}
COMPILER_VERSION = "rbac-to-policy.v1"
COMPILER_DEFINITION_SCHEMA = "omni.foundation.rbac-compiler-definition.v1"
COMPILER_DEFINITION_DOMAIN = "omni.foundation.rbac-compiler-definition.v1"
CHECKPOINT_SCHEMA = "omni.foundation.policy-recovery-checkpoint.v1"
CHECKPOINT_DOMAIN = "omni.foundation.policy-recovery-checkpoint.v1"
CHECKPOINT_TYP = "omni-policy-recovery-checkpoint+jws"
POLICY_HEAD_SCHEMA = "omni.foundation.policy-head.v1"
POLICY_HEAD_DOMAIN = "omni.foundation.policy-head.v1"
POLICY_HEAD_TYP = "omni-policy-head+jws"
POLICY_BUNDLE_SCHEMA = "omni.foundation.policy-bundle.v1"
RBAC_INPUT_DOMAIN = "omni.foundation.rbac-input.v1"
POLICY_FRAGMENT_DOMAIN = "omni.foundation.policy-fragment.v1"
POLICY_PROVENANCE_PROOF_DOMAIN = "omni.foundation.policy-provenance-proof.v1"
COMPILER_REVISION_FIRST = 1


def parse_revision(value: Any, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool):
        raise PolicyError("invalid_request", f"{label} is not a canonical uint64 revision")
    if isinstance(value, str) and REVISION.fullmatch(value):
        parsed = int(value)
    elif isinstance(value, int):
        parsed = value
    else:
        raise PolicyError("invalid_request", f"{label} is not a canonical uint64 revision")
    if not minimum <= parsed <= UINT64_MAX:
        raise PolicyError("invalid_request", f"{label} is outside its allowed revision range")
    return parsed


def format_revision(value: int, label: str = "revision") -> str:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= UINT64_MAX:
        raise PolicyError("invalid_request", f"{label} is outside uint64")
    return str(value)


def require_time(value: Any, label: str) -> str:
    if not isinstance(value, str) or not TIME.fullmatch(value):
        raise PolicyError("invalid_request", f"{label} must use YYYY-MM-DDTHH:mm:ss.sssZ")
    return value


def format_utc_ms(value: datetime) -> str:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise PolicyError("integrity_error", "timestamp must be timezone-aware")
    utc = value.astimezone(timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


def require_id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise PolicyError("invalid_request", f"{label} must be a canonical Foundation id")
    return value


def scope_sort_key(scope: Mapping[str, Any]) -> tuple[int, str]:
    return SCOPE_RANK[str(scope["scope_type"])], str(scope["scope_key"])


def same_scope(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    return all(
        left[field] == right[field]
        for field in ("scope_type", "tenant_id", "caller_id", "scope_key")
    )


def global_scope() -> dict[str, Any]:
    return {"scope_type": "GLOBAL", "tenant_id": None, "caller_id": None, "scope_key": "global"}


def tenant_scope(tenant_id: str) -> dict[str, Any]:
    return {
        "scope_type": "TENANT",
        "tenant_id": tenant_id,
        "caller_id": None,
        "scope_key": f"tenant:{tenant_id}",
    }


def caller_scope(tenant_id: str, caller_id: str) -> dict[str, Any]:
    return {
        "scope_type": "CALLER",
        "tenant_id": tenant_id,
        "caller_id": caller_id,
        "scope_key": f"caller:{tenant_id}:{caller_id}",
    }


def applicable_scopes(target_scope: Mapping[str, Any]) -> list[dict[str, Any]]:
    kind = target_scope["scope_type"]
    if kind == "GLOBAL":
        return [global_scope()]
    if kind == "TENANT":
        assert isinstance(target_scope["tenant_id"], str)
        return [global_scope(), tenant_scope(str(target_scope["tenant_id"]))]
    assert isinstance(target_scope["tenant_id"], str) and isinstance(target_scope["caller_id"], str)
    return [
        global_scope(),
        tenant_scope(str(target_scope["tenant_id"])),
        caller_scope(str(target_scope["tenant_id"]), str(target_scope["caller_id"])),
    ]


def without(value: Mapping[str, Any], *keys: str) -> dict[str, Any]:
    return {key: item for key, item in value.items() if key not in keys}


def canonical_without(value: Mapping[str, Any], *keys: str) -> bytes:
    return canonicalize(without(value, *keys))


def bundle_body_bytes(bundle: Mapping[str, Any]) -> bytes:
    return canonical_without(bundle, "content_digest", "content_signatures")


def head_body_bytes(head: Mapping[str, Any]) -> bytes:
    return canonical_without(head, "head_digest", "head_signatures")


def checkpoint_body_bytes(document: Mapping[str, Any]) -> bytes:
    return canonical_without(document, "digest", "signatures")


def provenance_proof_digest(proof: Mapping[str, Any]) -> str:
    return domain_separated_digest(
        POLICY_PROVENANCE_PROOF_DOMAIN,
        without(proof, "proof_digest"),
    )


@dataclass(frozen=True)
class CompilerIdentity:
    owner: str
    version: str
    revision: int

    def __post_init__(self) -> None:
        if not isinstance(self.owner, str) or not ID.fullmatch(self.owner):
            raise PolicyError("configuration_error", "compiler owner must be a canonical Foundation id")
        if self.version != COMPILER_VERSION:
            raise PolicyError(
                "configuration_error",
                f"compiler version must be {COMPILER_VERSION}",
            )
        if (
            isinstance(self.revision, bool)
            or not isinstance(self.revision, int)
            or not COMPILER_REVISION_FIRST <= self.revision <= UINT64_MAX
        ):
            raise PolicyError("configuration_error", "compiler revision must be a positive uint64")

    def as_mapping(self) -> dict[str, str]:
        return {
            "rbac_compiler_owner": self.owner,
            "rbac_compiler_version": self.version,
            "rbac_compiler_revision": str(self.revision),
        }

    def definition_body(self) -> dict[str, Any]:
        return {
            "schema": COMPILER_DEFINITION_SCHEMA,
            "contract_version": "1.0",
            **self.as_mapping(),
        }

    def definition_bytes(self) -> bytes:
        return canonicalize(self.definition_body())

    def definition_digest(self) -> str:
        return domain_separated_digest(COMPILER_DEFINITION_DOMAIN, self.definition_body())


@dataclass(frozen=True)
class NormalizedRbacInput:
    scope: dict[str, Any]
    document: dict[str, Any]
    digest: str
    canonical_bytes: bytes


@dataclass(frozen=True)
class CompiledFragment:
    scope: dict[str, Any]
    policy_revision: int
    fragment_digest: str
    rbac_input_digest: str
    rbac_input_revision: int | None
    document: dict[str, Any]
    canonical_bytes: bytes


@dataclass(frozen=True)
class CompiledBundle:
    scope: dict[str, Any]
    bundle: dict[str, Any]
    canonical_bytes: bytes
    content_digest: str
    composition_digest: str
    rbac_input_digest: str
    manifest_set_digest: str
    compiler: CompilerIdentity
    dependencies: list[dict[str, Any]]
    fragments: tuple[CompiledFragment, ...]
    rbac_inputs: tuple[NormalizedRbacInput, ...]
    input_windows: list[dict[str, Any]]
    manifest_actions: dict[str, str]
    resource_attribute_types: list[str]
    resource_attribute_type_map: dict[str, str]
    available_features: list[str]
    provenance_proof: dict[str, Any]
    provenance_proof_digest: str
    verified_kid: str

    def as_dict(self) -> dict[str, object]:
        return {
            "status": "ok",
            "operation": "compile",
            "scope_key": self.scope["scope_key"],
            "bundle": self.bundle,
            "content_digest": self.content_digest,
            "composition_digest": self.composition_digest,
            "rbac_input_digest": self.rbac_input_digest,
            "manifest_set_digest": self.manifest_set_digest,
            "provenance_proof": self.provenance_proof,
            "provenance_proof_digest": self.provenance_proof_digest,
            "verified_kid": self.verified_kid,
            "policy_dependencies": self.dependencies,
        }


@dataclass(frozen=True)
class RbacInputRow:
    scope: dict[str, Any]
    input_revision: int
    rbac_input_digest: str
    canonical_bytes: bytes


@dataclass(frozen=True)
class FragmentRow:
    scope: dict[str, Any]
    policy_revision: int
    rbac_input_revision: int
    rbac_input_digest: str
    fragment_digest: str
    canonical_bytes: bytes


@dataclass(frozen=True)
class RevisionRow:
    scope: dict[str, Any]
    policy_revision: int
    bundle_id: str
    content_digest: str
    rbac_input_digest: str
    composition_digest: str
    manifest_set_digest: str
    compiler: CompilerIdentity
    policy_dependencies: list[dict[str, Any]]
    input_windows: list[dict[str, Any]]
    manifest_actions: dict[str, str]
    resource_attribute_types: list[str]
    resource_attribute_type_map: dict[str, str]
    available_features: list[str]
    provenance_proof: dict[str, Any]
    provenance_proof_digest: str
    max_stale_ms: int
    effective_now: datetime
    canonical_bytes: bytes


@dataclass(frozen=True)
class HeadRow:
    scope: dict[str, Any]
    document: dict[str, Any]
    canonical_bytes: bytes


@dataclass(frozen=True)
class CheckpointRow:
    scope: dict[str, Any]
    checkpoint_revision: int
    document: dict[str, Any]
    canonical_bytes: bytes


@dataclass(frozen=True)
class HeadRecord:
    scope: dict[str, Any]
    document: dict[str, Any]
    canonical_bytes: bytes
    verified_kid: str

    def as_dict(self) -> dict[str, object]:
        return {
            "status": "ok",
            "operation": "head",
            "scope_key": self.scope["scope_key"],
            "head": self.document,
            "verified_kid": self.verified_kid,
        }


@dataclass(frozen=True)
class RbacInputOutcome:
    scope_key: str
    input_revision: int
    rbac_input_digest: str
    replayed: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "status": "ok",
            "operation": "rbac put",
            "scope_key": self.scope_key,
            "input_revision": str(self.input_revision),
            "rbac_input_digest": self.rbac_input_digest,
            "replayed": self.replayed,
        }


@dataclass(frozen=True)
class PublishOutcome:
    scope_key: str
    head_revision: int
    policy_revision: int
    content_digest: str
    head_digest: str
    verified_content_kid: str
    verified_head_kid: str
    checkpoint_revision: int
    head_changed: bool
    replayed: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "status": "ok",
            "operation": "publish",
            "scope_key": self.scope_key,
            "head_revision": str(self.head_revision),
            "policy_revision": str(self.policy_revision),
            "content_digest": self.content_digest,
            "head_digest": self.head_digest,
            "verified_content_kid": self.verified_content_kid,
            "verified_head_kid": self.verified_head_kid,
            "checkpoint_revision": str(self.checkpoint_revision),
            "head_changed": self.head_changed,
            "replayed": self.replayed,
        }


@dataclass(frozen=True)
class RecoveryVerification:
    scope_key: str
    head_revision: int
    policy_revision: int
    content_digest: str
    head_digest: str
    checkpoint_revision: int
    provenance_proof_digest: str
    verified_content_kid: str
    verified_head_kid: str
    verified_checkpoint_kid: str

    def as_dict(self) -> dict[str, object]:
        return {
            "status": "ok",
            "operation": "checkpoint verify",
            "scope_key": self.scope_key,
            "head_revision": str(self.head_revision),
            "policy_revision": str(self.policy_revision),
            "content_digest": self.content_digest,
            "head_digest": self.head_digest,
            "checkpoint_revision": str(self.checkpoint_revision),
            "provenance_proof_digest": self.provenance_proof_digest,
            "verified_content_kid": self.verified_content_kid,
            "verified_head_kid": self.verified_head_kid,
            "verified_checkpoint_kid": self.verified_checkpoint_kid,
        }
