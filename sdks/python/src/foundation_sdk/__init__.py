"""Read-only Foundation wire-contract semantics."""

import hashlib
import re
from typing import Any, cast

from ._generated import (
    ACTOR_ASSERTION_DIGEST_DOMAIN,
    ACTOR_CONTEXT_DIGEST_DOMAIN,
    APPROVAL_OPERATION_DIGEST_DOMAIN,
    APPROVAL_REQUEST_OPERATION_DIGEST_DOMAIN,
    APPROVAL_REQUEST_PAYLOAD_DIGEST_DOMAIN,
    ASYNC_CONTEXT_RECORD_DIGEST_DOMAIN,
    AUTHORIZATION_SCOPE_DIGEST_DOMAIN,
    CONTEXT_ENVELOPE_DIGEST_DOMAIN,
    DELEGATION_CHAIN_DIGEST_DOMAIN,
    DELEGATION_GRANT_DIGEST_DOMAIN,
    EFFECTIVE_ACTION_DIGEST_DOMAIN,
    EVENT_SCHEMA_DIGEST_DOMAIN,
    EXECUTION_CONTEXT_DIGEST_DOMAIN,
    EXTERNAL_SUBJECT_DIGEST_DOMAIN,
    FIELD_PROJECTION_DIGEST_DOMAIN,
    HTTP_BODY_DIGEST_DOMAIN,
    MANIFEST_DIGEST_DOMAIN,
    MANIFEST_SET_DIGEST_DOMAIN,
    PRINCIPAL_CONTEXT_DIGEST_DOMAIN,
    REQUEST_BINDING_DIGEST_DOMAIN,
    RESOURCE_FACTS_DIGEST_DOMAIN,
    SEMANTIC_HEADERS_DIGEST_DOMAIN,
    ActionDescriptor,
    ActionInvocation,
    ActorAssertion,
    ActorAssertionReference,
    ActorAssertionVerificationEvidence,
    ActorContext,
    ApiDescriptor,
    ApiOperation,
    ApprovalRequestOperation,
    AssertionActorContext,
    AssertionExecutionFacts,
    AsyncContextRecord,
    AuthorizationScope,
    ContextEnvelope,
    DataSchema,
    DelegationGrant,
    EffectiveActionDescriptor,
    EnvironmentBinding,
    EventDescriptor,
    EventSchema,
    ExecutionContext,
    ExternalSubject,
    FieldProjection,
    HookDescriptor,
    Manifest,
    ManifestSet,
    MicrofrontendCSP,
    MicrofrontendDescriptor,
    NamespaceOwnership,
    PrincipalContext,
    ReconciliationDescriptor,
    RegistrationFacts,
    ResourceAttribute,
    ResourceDescriptor,
    ResourceFacts,
    SdkRequirement,
    SemanticHeaders,
    RequestBinding,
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
# The only Policy public entry: raw UTF-8 bytes in; exactly the catalog
# S05-04 stage allowlist (fourteen operations) is routed, and operation-named
# helpers stay module-private in .policy.
from .policy import execute_policy_operation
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
from .identity_context import (
    ActorAssertionTrustView,
    ActorAssertionVerification,
    DelegationChainValidation,
    DelegationProofTrustView,
    IdentityMaterial,
    actor_assertion_digest,
    delegation_chain_digest,
    delegation_grant_digest,
    execution_context_digest,
    external_subject_digest,
    field_projection_digest,
    parse_time,
    principal_context_digest,
    sign_actor_assertion,
    sign_delegation_grant,
    validate_actor_context,
    validate_delegation_chain,
    verify_actor_assertion,
)
from .context_envelope import (
    ActionInvocationValidation,
    AsyncContextRecordTrustView,
    AsyncContextValidation,
    ContextEnvelopeTrustView,
    ContextMaterial,
    HTTPBody,
    InMemoryNonceStore,
    InMemoryReplayStore,
    NonceRecord,
    ReplayGuard,
    ReplayRecord,
    VerifiedAuthorizationScope,
    VerifiedContext,
    async_context_record_digest,
    attenuate_authorization_scope,
    authorization_scope_digest,
    build_request_binding,
    context_envelope_digest,
    http_body_digest,
    normalize_request_uri,
    normalize_semantic_headers,
    raw_envelope_digest,
    request_binding_digest,
    resource_facts_digest,
    restore_async_context_record,
    semantic_headers_digest,
    sign_async_context_record,
    sign_context_envelope,
    validate_action_invocation,
    validate_authorization_scope,
    validate_resource_facts,
    verify_async_context_record,
    verify_context_envelope,
    verify_request_binding,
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
    "ACTOR_ASSERTION_DIGEST_DOMAIN",
    "ACTOR_CONTEXT_DIGEST_DOMAIN",
    "APPROVAL_OPERATION_DIGEST_DOMAIN",
    "APPROVAL_REQUEST_OPERATION_DIGEST_DOMAIN",
    "APPROVAL_REQUEST_PAYLOAD_DIGEST_DOMAIN",
    "ASYNC_CONTEXT_RECORD_DIGEST_DOMAIN",
    "AUTHORIZATION_SCOPE_DIGEST_DOMAIN",
    "CONTEXT_ENVELOPE_DIGEST_DOMAIN",
    "ActionDescriptor",
    "ActionInvocation",
    "ActionInvocationValidation",
    "ActorAssertion",
    "ActorAssertionReference",
    "ActorAssertionTrustView",
    "ActorAssertionVerification",
    "ActorAssertionVerificationEvidence",
    "ActorContext",
    "ApiDescriptor",
    "ApiOperation",
    "ApprovalRequestDerivation",
    "ApprovalRequestOperation",
    "AssertionActorContext",
    "AssertionExecutionFacts",
    "AsyncContextRecord",
    "AsyncContextRecordTrustView",
    "AsyncContextValidation",
    "AuthorizationScope",
    "CompatibilityResult",
    "ContractError",
    "ContextEnvelope",
    "ContextEnvelopeTrustView",
    "ContextMaterial",
    "DataSchema",
    "DELEGATION_CHAIN_DIGEST_DOMAIN",
    "DELEGATION_GRANT_DIGEST_DOMAIN",
    "DelegationChainValidation",
    "DelegationGrant",
    "DelegationProofTrustView",
    "EFFECTIVE_ACTION_DIGEST_DOMAIN",
    "EVENT_SCHEMA_DIGEST_DOMAIN",
    "EXECUTION_CONTEXT_DIGEST_DOMAIN",
    "EXTERNAL_SUBJECT_DIGEST_DOMAIN",
    "EffectiveActionDescriptor",
    "EffectiveActionValidation",
    "EnvironmentBinding",
    "EventDescriptor",
    "EventSchema",
    "ExecutionContext",
    "ExternalSubject",
    "FIELD_PROJECTION_DIGEST_DOMAIN",
    "FieldProjection",
    "HookDescriptor",
    "HTTPBody",
    "HTTP_BODY_DIGEST_DOMAIN",
    "IdentityMaterial",
    "InMemoryNonceStore",
    "InMemoryReplayStore",
    "MANIFEST_DIGEST_DOMAIN",
    "MANIFEST_SET_DIGEST_DOMAIN",
    "PRINCIPAL_CONTEXT_DIGEST_DOMAIN",
    "Manifest",
    "ManifestSet",
    "ManifestSetValidation",
    "ManifestSubmission",
    "ManifestValidation",
    "MicrofrontendCSP",
    "MicrofrontendDescriptor",
    "NamespaceOwnership",
    "NamespaceOwnershipValidation",
    "NonceRecord",
    "PrincipalContext",
    "ReconciliationDescriptor",
    "RegistrationFacts",
    "ReplayGuard",
    "ReplayRecord",
    "RequestBinding",
    "REQUEST_BINDING_DIGEST_DOMAIN",
    "ResourceAttribute",
    "ResourceDescriptor",
    "ResourceFacts",
    "RESOURCE_FACTS_DIGEST_DOMAIN",
    "SdkRequirement",
    "SemanticHeaders",
    "SEMANTIC_HEADERS_DIGEST_DOMAIN",
    "UsageMeterDescriptor",
    "WorkloadDescriptor",
    "WorkloadRegistrationDescriptor",
    "WorkloadRegistrationDescriptorPreimage",
    "actor_assertion_digest",
    "async_context_record_digest",
    "attenuate_authorization_scope",
    "authorization_scope_digest",
    "build_request_binding",
    "canonicalize",
    "canonicalize_json",
    "check_compatibility",
    "check_manifest_submission",
    "context_envelope_digest",
    "delegation_chain_digest",
    "delegation_grant_digest",
    "derive_approval_request",
    "descriptor_digest",
    "effective_action_digest",
    "event_schema_digest",
    "execution_context_digest",
    "execute_policy_operation",
    "external_subject_digest",
    "field_projection_digest",
    "http_body_digest",
    "manifest_digest",
    "map_error",
    "normalize_request_uri",
    "normalize_semantic_headers",
    "parse_json",
    "parse_time",
    "principal_context_digest",
    "raw_envelope_digest",
    "registration_facts_digest",
    "required_effective_category",
    "request_binding_digest",
    "resource_facts_digest",
    "restore_async_context_record",
    "semantic_headers_digest",
    "sign_actor_assertion",
    "sign_async_context_record",
    "sign_context_envelope",
    "sign_delegation_grant",
    "sign_workload_registration_descriptor",
    "validate_actor_context",
    "validate_action_invocation",
    "validate_authorization_scope",
    "validate_descriptor",
    "validate_delegation_chain",
    "validate_effective_action",
    "validate_manifest",
    "validate_manifest_set",
    "validate_namespace_ownership",
    "validate_registration_facts",
    "validate_resource_facts",
    "validate_urn",
    "verify_actor_assertion",
    "verify_async_context_record",
    "verify_context_envelope",
    "verify_request_binding",
    "VerifiedAuthorizationScope",
    "VerifiedContext",
    "WorkloadRegistrationTrustView",
    "WorkloadRegistrationVerification",
    "verify_workload_registration_descriptor",
]
