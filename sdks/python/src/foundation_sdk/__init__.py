"""Read-only Foundation wire-contract semantics."""

import hashlib
import re
from typing import Any, cast

from ._generated._constants import REGISTRATION_FACTS_DIGEST_DOMAIN
from ._generated.types import RegistrationFacts
from .contract import (
    CompatibilityResult,
    ContractError,
    _validate_schema,
    canonicalize,
    canonicalize_json,
    check_compatibility,
    descriptor_digest,
    map_error,
    parse_json,
    validate_descriptor,
)
from .workload_jws import (
    WorkloadRegistrationTrustView,
    WorkloadRegistrationVerification,
    sign_workload_registration_descriptor,
    verify_workload_registration_descriptor,
)

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)


def _read_registration_facts(value: Any) -> tuple[RegistrationFacts, bytes]:
    parsed = parse_json(value) if isinstance(value, bytes) else value
    if not isinstance(parsed, dict):
        raise ContractError("invalid_request", "RegistrationFacts must be an object")
    canonical = canonicalize(parsed)
    _validate_schema(parsed, "RegistrationFacts")
    return cast(RegistrationFacts, parsed), canonical


def registration_facts_digest(value: Any) -> str:
    """Digest a closed RegistrationFacts value with its Contract 1.0 domain."""

    _, canonical = _read_registration_facts(value)
    digest = hashlib.sha256(
        REGISTRATION_FACTS_DIGEST_DOMAIN.encode("ascii") + b"\x00" + canonical
    ).hexdigest()
    return "sha256:" + digest


def validate_registration_facts(
    value: Any,
    *,
    expected_manifest_digest: str,
    expected_workload_id: str,
    registration_facts_digest: str,
    executable: bool = False,
) -> RegistrationFacts:
    """Validate structure and exact bindings; optionally require execution eligibility."""

    if not isinstance(executable, bool):
        raise ContractError("invalid_request", "executable must be boolean")
    if not isinstance(expected_manifest_digest, str) or not _DIGEST.fullmatch(
        expected_manifest_digest
    ):
        raise ContractError("invalid_request", "expected_manifest_digest is not a canonical SHA-256 digest")
    if not isinstance(registration_facts_digest, str) or not _DIGEST.fullmatch(
        registration_facts_digest
    ):
        raise ContractError("invalid_request", "registration_facts_digest is not a canonical SHA-256 digest")
    if not isinstance(expected_workload_id, str) or not _ID.fullmatch(expected_workload_id):
        raise ContractError("invalid_request", "expected_workload_id is not a canonical id")
    facts, canonical = _read_registration_facts(value)
    actual_digest = hashlib.sha256(
        REGISTRATION_FACTS_DIGEST_DOMAIN.encode("ascii") + b"\x00" + canonical
    ).hexdigest()
    actual_digest = "sha256:" + actual_digest
    if actual_digest != registration_facts_digest:
        raise ContractError("integrity_error", "registration_facts_digest does not match the closed object")
    if facts["manifest"]["manifest_digest"] != expected_manifest_digest:
        raise ContractError("integrity_error", "RegistrationFacts manifest digest binding mismatch")
    if facts["workload"]["workload_id"] != expected_workload_id:
        raise ContractError("integrity_error", "RegistrationFacts workload binding mismatch")
    if executable and (
        facts["manifest"]["state"] != "ACTIVE" or facts["workload"]["state"] != "ACTIVE"
    ):
        raise ContractError("forbidden", "RegistrationFacts manifest and workload must both be ACTIVE")
    return facts


__all__ = [
    "CompatibilityResult",
    "ContractError",
    "RegistrationFacts",
    "canonicalize",
    "canonicalize_json",
    "check_compatibility",
    "descriptor_digest",
    "map_error",
    "parse_json",
    "registration_facts_digest",
    "validate_descriptor",
    "validate_registration_facts",
    "WorkloadRegistrationTrustView",
    "WorkloadRegistrationVerification",
    "sign_workload_registration_descriptor",
    "verify_workload_registration_descriptor",
]
