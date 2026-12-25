"""Generated-contract validation and language-neutral semantics."""

from .errors import ContractError
from .jsonio import canonicalize, canonicalize_json, parse_json
# The only Policy public entry: raw UTF-8 bytes in; exactly the catalog
# S05-06 stage allowlist (eighteen operations) is routed, and operation-named
# helpers stay module-private in .policy.
from .policy import execute_policy_operation
from .semantics import (
    CompatibilityResult,
    check_compatibility,
    descriptor_digest,
    domain_separated_digest,
    problem_details,
    validate_descriptor,
)
from .workload_jws import (
    WorkloadRegistrationTrustView,
    WorkloadRegistrationVerification,
    sign_workload_registration_descriptor,
    verify_workload_registration_descriptor,
)
from .wire_identity import WireIdentity, parse_wire, parse_wire_text, validate_provenance_document

__all__ = [
    "CompatibilityResult",
    "ContractError",
    "canonicalize",
    "canonicalize_json",
    "check_compatibility",
    "descriptor_digest",
    "domain_separated_digest",
    "execute_policy_operation",
    "parse_json",
    "problem_details",
    "validate_descriptor",
    "WorkloadRegistrationTrustView",
    "WorkloadRegistrationVerification",
    "sign_workload_registration_descriptor",
    "verify_workload_registration_descriptor",
    "WireIdentity",
    "parse_wire",
    "parse_wire_text",
    "validate_provenance_document",
]
