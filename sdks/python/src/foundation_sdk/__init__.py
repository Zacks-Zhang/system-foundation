"""Read-only Foundation wire-contract semantics."""

from .contract import (
    CompatibilityResult,
    ContractError,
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

__all__ = [
    "CompatibilityResult",
    "ContractError",
    "canonicalize",
    "canonicalize_json",
    "check_compatibility",
    "descriptor_digest",
    "map_error",
    "parse_json",
    "validate_descriptor",
    "WorkloadRegistrationTrustView",
    "WorkloadRegistrationVerification",
    "sign_workload_registration_descriptor",
    "verify_workload_registration_descriptor",
]
