"""Read-only Foundation wire-contract semantics."""

import hashlib
import re
from typing import Any, cast

from ._generated import (
    APPROVAL_OPERATION_DIGEST_DOMAIN,
    APPROVAL_REQUEST_OPERATION_DIGEST_DOMAIN,
    APPROVAL_REQUEST_PAYLOAD_DIGEST_DOMAIN,
    EFFECTIVE_ACTION_DIGEST_DOMAIN,
    EVENT_SCHEMA_DIGEST_DOMAIN,
    MANIFEST_DIGEST_DOMAIN,
    MANIFEST_SET_DIGEST_DOMAIN,
    ActionDescriptor,
    ApiDescriptor,
    ApiOperation,
    ApprovalRequestOperation,
    DataSchema,
    EffectiveActionDescriptor,
    EnvironmentBinding,
    EventDescriptor,
    EventSchema,
    HookDescriptor,
    Manifest,
    ManifestSet,
    MicrofrontendCSP,
    MicrofrontendDescriptor,
    NamespaceOwnership,
    ReconciliationDescriptor,
    RegistrationFacts,
    ResourceAttribute,
    ResourceDescriptor,
    SdkRequirement,
    UsageMeterDescriptor,
    WorkloadDescriptor,
    WorkloadRegistrationDescriptor,
    WorkloadRegistrationDescriptorPreimage,
)
from ._generated._constants import REGISTRATION_FACTS_DIGEST_DOMAIN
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
from .manifest import (
    ApprovalRequestDerivation,
    EffectiveActionValidation,
    ManifestSetValidation,
    ManifestSubmission,
    ManifestValidation,
    NamespaceOwnershipValidation,
    check_manifest_submission,
    derive_approval_request,
    effective_action_digest,
    event_schema_digest,
    manifest_digest,
    required_effective_category,
    validate_effective_action,
    validate_manifest,
    validate_manifest_set,
    validate_namespace_ownership,
    validate_urn,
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
    "APPROVAL_OPERATION_DIGEST_DOMAIN",
    "APPROVAL_REQUEST_OPERATION_DIGEST_DOMAIN",
    "APPROVAL_REQUEST_PAYLOAD_DIGEST_DOMAIN",
    "ActionDescriptor",
    "ApiDescriptor",
    "ApiOperation",
    "ApprovalRequestDerivation",
    "ApprovalRequestOperation",
    "CompatibilityResult",
    "ContractError",
    "DataSchema",
    "EFFECTIVE_ACTION_DIGEST_DOMAIN",
    "EVENT_SCHEMA_DIGEST_DOMAIN",
    "EffectiveActionDescriptor",
    "EffectiveActionValidation",
    "EnvironmentBinding",
    "EventDescriptor",
    "EventSchema",
    "HookDescriptor",
    "MANIFEST_DIGEST_DOMAIN",
    "MANIFEST_SET_DIGEST_DOMAIN",
    "Manifest",
    "ManifestSet",
    "ManifestSetValidation",
    "ManifestSubmission",
    "ManifestValidation",
    "MicrofrontendCSP",
    "MicrofrontendDescriptor",
    "NamespaceOwnership",
    "NamespaceOwnershipValidation",
    "ReconciliationDescriptor",
    "RegistrationFacts",
    "ResourceAttribute",
    "ResourceDescriptor",
    "SdkRequirement",
    "UsageMeterDescriptor",
    "WorkloadDescriptor",
    "WorkloadRegistrationDescriptor",
    "WorkloadRegistrationDescriptorPreimage",
    "canonicalize",
    "canonicalize_json",
    "check_compatibility",
    "check_manifest_submission",
    "derive_approval_request",
    "descriptor_digest",
    "effective_action_digest",
    "event_schema_digest",
    "manifest_digest",
    "map_error",
    "parse_json",
    "registration_facts_digest",
    "required_effective_category",
    "validate_descriptor",
    "validate_effective_action",
    "validate_manifest",
    "validate_manifest_set",
    "validate_namespace_ownership",
    "validate_registration_facts",
    "validate_urn",
    "WorkloadRegistrationTrustView",
    "WorkloadRegistrationVerification",
    "sign_workload_registration_descriptor",
    "verify_workload_registration_descriptor",
]
