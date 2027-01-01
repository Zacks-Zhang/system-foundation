from __future__ import annotations

import argparse
import ast
import base64
from datetime import datetime, timezone
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
from typing import Any
import zipfile

from common import ARTIFACT_ENV, artifact_metadata, prepare_artifacts, run, sha256
from policy.oracle.runner import OracleError, project_oracle_result, stage_oracle_cases


HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent
# The artifact-level Policy oracle runs the current stage's stage-owned cases
# through every published archive, so the wheel, the sdist and the npm tarball
# execute the same oracle as the checkout.
POLICY_ORACLE_STAGES = ("S05-02", "S05-03", "S05-04", "S05-05", "S05-06")
DEFAULT_POLICY_ORACLE_STAGE = "S05-06"
CONSUMER_VECTOR_DOMAINS = (
    ("workload_jws", "workload-registration-jws.json"),
    ("registration_facts", "registration-facts.json"),
    ("manifest", "manifest.json"),
    ("identity_context", "identity-context.json"),
    ("context_envelope", "context-envelope.json"),
    ("snapshot", "snapshot.json"),
    ("compatibility", "compatibility.json"),
    ("jcs", "jcs.json"),
    ("workload_registration", "workload-registration.json"),
    ("problem", "problem.json"),
    ("fence_approval", "fence-approval.json"),
    ("http_events", "http-events.json"),
)
PYTHON_DEPENDENCIES = sorted([
    "cryptography==46.0.3",
    "jsonschema==4.26.0",
    "rfc3986-validator==0.1.1",
    "rfc8785==0.1.4",
])
NODE_DEPENDENCIES = {
    "@humanwhocodes/momoa": "3.3.13",
    "@noble/curves": "2.0.1",
    "@noble/hashes": "2.0.1",
    "ajv": "8.20.0",
    "ajv-formats": "3.0.1",
    "canonicalize": "5.1.0",
}
PYTHON_EXPORTS = {
    "ACTOR_ASSERTION_DIGEST_DOMAIN",
    "ACTOR_CONTEXT_DIGEST_DOMAIN",
    "APPROVAL_OPERATION_DIGEST_DOMAIN",
    "APPROVAL_REQUEST_OPERATION_DIGEST_DOMAIN",
    "APPROVAL_REQUEST_PAYLOAD_DIGEST_DOMAIN",
    "ActionDescriptor",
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
    "CompatibilityResult",
    "ContractError",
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
    "IdentityMaterial",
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
    "PrincipalContext",
    "RegistrationFacts",
    "ReconciliationDescriptor",
    "ResourceAttribute",
    "ResourceDescriptor",
    "SdkRequirement",
    "UsageMeterDescriptor",
    "WorkloadDescriptor",
    "WorkloadRegistrationDescriptor",
    "WorkloadRegistrationDescriptorPreimage",
    "WorkloadRegistrationTrustView",
    "WorkloadRegistrationVerification",
    "actor_assertion_digest",
    "canonicalize",
    "canonicalize_json",
    "check_compatibility",
    "check_manifest_submission",
    "delegation_chain_digest",
    "delegation_grant_digest",
    "derive_approval_request",
    "descriptor_digest",
    "effective_action_digest",
    "event_schema_digest",
    "execute_policy_operation",
    "execution_context_digest",
    "external_subject_digest",
    "field_projection_digest",
    "manifest_digest",
    "map_error",
    "parse_json",
    "parse_time",
    "principal_context_digest",
    "required_effective_category",
    "registration_facts_digest",
    "sign_actor_assertion",
    "sign_delegation_grant",
    "sign_workload_registration_descriptor",
    "validate_actor_context",
    "validate_descriptor",
    "validate_delegation_chain",
    "validate_effective_action",
    "validate_manifest",
    "validate_manifest_set",
    "validate_namespace_ownership",
    "validate_registration_facts",
    "validate_urn",
    "verify_actor_assertion",
    "verify_workload_registration_descriptor",    "IDENTITY_SNAPSHOT_DOMAIN",
    "POLICY_ATTESTATION_DOMAIN",
    "REGISTRATION_SNAPSHOT_DOMAIN",
    "REVOCATION_DOMAIN",
    "REVOCATION_PAGE_DOMAIN",
    "SNAPSHOT_CONTENT_DOMAIN",
    "SNAPSHOT_HEAD_DOMAIN",
    "SnapshotLoad",
    "SnapshotMaterial",
    "TRUST_BUNDLE_DOMAIN",
    "TRUST_ROOT_PIN_DOMAIN",
    "apply_revocation_page",
    "attestation_request_digest",
    "bootstrap_request_digest",
    "component_digests",
    "execute_snapshot_operation",
    "FENCE_APPROVAL_OPERATIONS",
    "execute_fence_approval_operation",
    "HTTP_EVENT_OPERATIONS",
    "UsageLedger",
    "execute_http_event_operation",
    "http_request_digest",
    "issue_cursor",
    "validate_idempotency_key",
    "validate_audit_record",
    "validate_cloud_event",
    "validate_usage_record",
    "verify_cursor",
    "load_snapshot",
    "match_org_unit",
    "parse_snapshot_time",
    "registration_coverage_digest",
    "snapshot_content_digest",
    "trust_root_digest",
    "validate_bootstrap_pin",
    "validate_identity_snapshot",
    "validate_policy_attestation",
    "validate_registration_snapshot",
    "validate_revocation",
    "validate_snapshot_head",
    "validate_trust_bundle",
    "verify_root_rotation",

    "AnchoredClock",
    "AuditDispatcher",
    "AuditOutboxBatch",
    "AuditOutboxPort",
    "BootstrapAuthority",
    "BootstrapRequest",
    "BootstrapTrustPin",
    "Cancellation",
    "CapabilitySet",
    "Clock",
    "CoreEndpoint",
    "Deadline",
    "DeliveryResult",
    "DispatchReport",
    "DispatchRequest",
    "EndpointPurpose",
    "FoundationSdk",
    "HealthSnapshot",
    "HttpLimits",
    "HttpRequest",
    "HttpResponse",
    "HttpStageTimings",
    "HttpTransport",
    "KeyMetadata",
    "KeyProvider",
    "KeyPurpose",
    "OutboxLease",
    "OutboxLeaseResult",
    "OutboxSender",
    "PIN_FIELDS",
    "PortBinding",
    "ReceivedAnchor",
    "ReplayDisposition",
    "ReplayStore",
    "Runtime",
    "RuntimeBootstrapError",
    "RuntimeLimits",
    "RuntimeState",
    "SdkConfig",
    "Signature",
    "SnapshotStore",
    "SnapshotWatermark",
    "SystemClock",
    "TransactionContext",
    "UsageDispatcher",
    "UsageOutboxBatch",
    "UsageOutboxPort",
    "VerifiedBootstrap",
    "VerifiedMaterialBundle",
    "call_http_transport",
    "consume_replay_once",
    "ensure_watermark_not_lower",
    "public_key_thumbprint",
    "sign_audit_record",
    "sign_cloud_event",
    "sign_usage_record",
    "sign_with_key_provider",
    "validate_http_exchange",
    "validate_replay_arguments",
    "verify_bootstrap_pin",
}
PYTHON_EXPORTS |= {
    "ASYNC_CONTEXT_RECORD_DIGEST_DOMAIN",
    "AUTHORIZATION_SCOPE_DIGEST_DOMAIN",
    "CONTEXT_ENVELOPE_DIGEST_DOMAIN",
    "ActionInvocation",
    "ActionInvocationValidation",
    "AsyncContextRecord",
    "AsyncContextRecordTrustView",
    "AsyncContextValidation",
    "AuthorizationScope",
    "ContextEnvelope",
    "ContextEnvelopeTrustView",
    "ContextMaterial",
    "HTTPBody",
    "HTTP_BODY_DIGEST_DOMAIN",
    "InMemoryNonceStore",
    "InMemoryReplayStore",
    "NonceRecord",
    "REQUEST_BINDING_DIGEST_DOMAIN",
    "RESOURCE_FACTS_DIGEST_DOMAIN",
    "ReplayGuard",
    "ReplayRecord",
    "RequestBinding",
    "ResourceFacts",
    "SEMANTIC_HEADERS_DIGEST_DOMAIN",
    "SemanticHeaders",
    "VerifiedContext",
    "VerifiedAuthorizationScope",
    "async_context_record_digest",
    "attenuate_authorization_scope",
    "authorization_scope_digest",
    "build_request_binding",
    "context_envelope_digest",
    "http_body_digest",
    "normalize_request_uri",
    "normalize_semantic_headers",
    "raw_envelope_digest",
    "request_binding_digest",
    "restore_async_context_record",
    "resource_facts_digest",
    "semantic_headers_digest",
    "sign_async_context_record",
    "sign_context_envelope",
    "validate_action_invocation",
    "validate_authorization_scope",
    "validate_resource_facts",
    "verify_async_context_record",
    "verify_context_envelope",
    "verify_request_binding",
}
PYTHON_EXPORTS |= {
    "ActorAssertionCredential",
    "ActorAssertionExpectation",
    "ContextEnvelopeSigningInput",
    "ContextFactory",
    "ContextReduction",
    "ContextVerifyExpectation",
    "IdentityMappingSource",
    "IdentityVerificationError",
    "IdentityVerifier",
    "JwksFetchLimits",
    "JwksFetcher",
    "JwksHttpResponse",
    "OidcCredential",
    "OidcIdentityExpectation",
    "OidcTrustConfig",
    "ReplayReceipt",
    "SigningKeyBinding",
    "TrustBundleMaterial",
    "VerifiedContextMaterial",
    "VerifiedExternalIdentity",
    "VerifiedIdentity",
    "VerifiedIdentityMapping",
    "VerifiedMaterialSource",
    "context_envelope_signing_input",
}
NODE_EXPORTS = {
    "ContractError",
    "actorAssertionDigest",
    "actorAssertionMaterial",
    "canonicalize",
    "checkCompatibility",
    "checkManifestSubmission",
    "delegationBodyDigest",
    "delegationChainDigest",
    "deriveApprovalRequest",
    "descriptorDigest",
    "effectiveActionDigest",
    "eventSchemaDigest",
    "executePolicyOperation",
    "executionContextDigest",
    "executionContextMaterial",
    "externalSubjectDigest",
    "externalSubjectMaterial",
    "fieldProjectionDigest",
    "fieldProjectionMaterial",
    "manifestDigest",
    "mapError",
    "parseUrn",
    "principalContextDigest",
    "principalContextMaterial",
    "registrationFactsDigest",
    "requiredEffectiveCategory",
    "signActorAssertion",
    "signDelegation",
    "signWorkloadRegistrationDescriptor",
    "validateActorContext",
    "validateCompactShape",
    "validateDelegationChain",
    "validateDescriptor",
    "validateEffectiveAction",
    "validateEventType",
    "validateFieldProjection",
    "validateManifest",
    "validateManifestSet",
    "validateNamespaceOwnership",
    "validateRegistrationFacts",
    "validateUrn",
    "verifyActorAssertion",
    "verifyWorkloadRegistrationDescriptor",    "SNAPSHOT_OPERATIONS",
    "applyRevocationPage",
    "attestationRequestDigest",
    "bootstrapRequestDigest",
    "componentDigests",
    "executeSnapshotOperation",
    "FENCE_APPROVAL_OPERATIONS",
    "executeFenceApprovalOperation",
    "HTTP_EVENT_OPERATIONS",
    "UsageLedger",
    "applyCloudEvent",
    "auditRecordDigest",
    "checkWireCompatibility",
    "cloudEventDigest",
    "executeHttpEventOperation",
    "httpRequestDigest",
    "issueCursor",
    "usageDimensionsDigest",
    "usageRecordDigest",
    "validateAuditRecord",
    "validateIdempotencyKey",
    "validateCloudEvent",
    "validateUsageRecord",
    "verifyCursor",
    "loadSnapshot",
    "matchOrgUnit",
    "parseSnapshotTime",
    "registrationCoverageDigest",
    "snapshotContentDigest",
    "snapshotDomains",
    "trustRootDigest",
    "validateBootstrapPin",
    "validateIdentitySnapshot",
    "validatePolicyAttestation",
    "validateRegistrationSnapshot",
    "validateRevocation",
    "validateSnapshotHead",
    "validateTrustBundle",
    "verifyCompactJws",
    "verifyRootRotation",

}
NODE_EXPORTS |= {
    "HttpBody",
    "InMemoryNonceStore",
    "InMemoryReplayStore",
    "ReplayGuard",
    "asyncContextRecordDigest",
    "attenuateAuthorizationScope",
    "authorizationScopeDigest",
    "buildRequestBinding",
    "contextEnvelopeDigest",
    "httpBodyDigest",
    "normalizeContentType",
    "normalizeRequestUri",
    "normalizeSemanticHeaders",
    "parseJson",
    "prepareContextEnvelopeSigning",
    "rawEnvelopeDigest",
    "requestBindingDigest",
    "restoreAsyncContextRecord",
    "resourceFactsDigest",
    "semanticHeadersDigest",
    "signAsyncContextRecord",
    "signContextEnvelope",
    "validateActionInvocation",
    "validateAuthorizationScope",
    "validateResourceFacts",
    "verifyAsyncContextRecord",
    "verifyContextEnvelope",
    "verifyRequestBinding",
}
PYTHON_EXPORTS |= {
    "Decision",
    "LocalPep",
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
}
NODE_EXPORTS |= {
    "DECISION_INPUT_SCHEMA",
    "evaluateLocalPepDecision",
    "validateLocalPepBundleBindings",
}
NONPRODUCTION_SOURCES = {
    "sdks/python/src/foundation_sdk/conformance_probe.py",
    "sdks/typescript/src/conformance.ts",
    "sdks/typescript/src/test-only-trust.ts",
    "sdks/typescript/src/test-only-policy-fault.ts",
}
CODE_SUFFIXES = {".py", ".js", ".ts", ".json", ".jwk", ".key", ".pem"}
PYTHON_CACHE_SUFFIXES = {".pyc", ".pyo"}
CONTEXT_SCHEMA_FILES = {
    "action-invocation.json",
    "async-context-record.json",
    "authorization-scope.json",
    "context-envelope.json",
    "http-body.json",
    "nonce-record.json",
    "replay-record.json",
    "request-binding.json",
    "resource-facts.json",
    "semantic-headers.json",
}
CONTEXT_TS_SCHEMA_MARKERS = {
    b'"title": "ActionInvocation"',
    b'"title": "AsyncContextRecord"',
    b'"title": "AuthorizationScope"',
    b'"title": "ContextEnvelope"',
    b'"title": "HTTPBody"',
    b'"title": "NonceRecord"',
    b'"title": "ReplayRecord"',
    b'"title": "RequestBinding"',
    b'"title": "ResourceFacts"',
    b'"title": "SemanticHeaders"',
}
CONTENT_RULES = [
    ("private_key", re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")),
    ("private_jwk", re.compile(rb"[\"']d[\"']\s*:\s*[\"'][A-Za-z0-9_-]{43}[\"']")),
    ("conformance_import", re.compile(rb"(?:from|import|require\s*\()[^\r\n]{0,180}conformance", re.I)),
    ("remote_key_fetch", re.compile(rb"\bfetch\s*\(|\burllib\.request\b|\b(?:requests|httpx)\.(?:get|post|put|request)\s*\(|\bnode:(?:http|https|net)\b|\b(?:jku|x5u)\b[^\r\n]{0,240}(?:https?:|\/\/)", re.I)),
    ("test_only_material", re.compile(rb"\btest[-_ ]only(?:[-_ ](?:private[-_ ]jwk|trust|root|key))?\b", re.I)),
    ("test_only_runtime_fault", re.compile(rb"(?:\bthrow\s+new\s+Error\s*\(|\braise\s+(?:[A-Za-z_][A-Za-z0-9_.]*\s*)?\()[^\r\n]{0,160}\binjected\s+policy\s+runtime\s+fault\b", re.I)),
    ("fake_foundation", re.compile(rb"fake[-_ ]?foundation", re.I)),
    ("allow_all_pep", re.compile(rb"\bAllowAll(?:PEP|PolicyEnforcementPoint)?\b|allow_all_pep", re.I)),
    ("fixed_tenant_provider", re.compile(rb"FixedTenantProvider|fixed_tenant_provider", re.I)),
    ("signature_verification_switch", re.compile(rb"disable[_-]?(?:jws[_-]?)?(?:signature[_-]?)?verif|skip[_-]?(?:jws|signature)[_-]?verif|allow[_-]?unsigned", re.I)),
]
UNCOVERED = [
    "真实 Keycloak、PostgreSQL、Foundation API、worker 与 Portal BFF",
    "真实 Collector、生产事件投递与持久并发组件",
    "持久 Replay/Nonce store、跨重启重放约束、清理保留期与并发消费语义",
    "真实 IdP、TrustBundle 发布/bootstrap、fresh 在线 attestation 与生产密钥管理",
    "真实 Policy service/store、PolicyHead/Decision/LocalPEP、PolicyBundle 发布与生产 dispatcher",
    "真实 Fence/Approval 服务、grant/permit 生命周期、回调、外部副作用与生产状态机",
    "完整 L2/L3、生产部署、真实副作用、性能、安全、HA、灾备与容量验证",
    "生产发布、供应链准入与 GA",
    "extensions/evidence_extensions 的外部 namespace 注册权威校验",
    "registration_revision 首次分配值、并发与恢复分配规则",
]


class ArchiveEntries(dict[str, bytes]):
    def __init__(self) -> None:
        super().__init__()
        self.duplicates: list[str] = []


def _entries(path: Path) -> ArchiveEntries:
    result = ArchiveEntries()
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                name = info.filename
                if name.startswith("/") or ".." in PurePosixPath(name).parts:
                    raise RuntimeError(f"unsafe wheel entry: {name}")
                content = archive.read(info)
                if name in result:
                    result[name] += b"\n" + content
                    result.duplicates.append(name)
                else:
                    result[name] = content
    else:
        with tarfile.open(path, "r:gz") as archive:
            for member in archive.getmembers():
                if member.isdir():
                    continue
                name = member.name
                if not member.isfile() or name.startswith("/") or ".." in PurePosixPath(name).parts:
                    raise RuntimeError(f"unsafe or non-regular tar entry: {name}")
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise RuntimeError(f"cannot read tar entry: {name}")
                content = extracted.read()
                if name in result:
                    result[name] += b"\n" + content
                    result.duplicates.append(name)
                else:
                    result[name] = content
    return result


def _finding(artifact: str, rule: str, path: str, detail: str) -> dict[str, str]:
    return {"artifact": artifact, "rule": rule, "path": path, "detail": detail}


def _path_findings(artifact: str, name: str) -> list[dict[str, str]]:
    parts = [part.lower() for part in PurePosixPath(name).parts]
    basename = parts[-1]
    rules = []
    if any(part in {"test", "tests", "fixture", "fixtures", "vector", "vectors", "conformance"} for part in parts) or basename.startswith(("test_", "test-")) or ".test." in basename or ".spec." in basename:
        rules.append("tests_or_fixtures")
    if any("conformance" in part for part in parts):
        rules.append("conformance_runner")
    if any(part in {"generator", "foundation_sdk_generator", "foundation_contract"} or part.endswith("_generator") for part in parts):
        rules.append("contract_generator")
    if "test-only" in basename or "test_only" in basename:
        rules.append("test_only_material")
    if basename == "workload-registration-jws.json":
        rules.append("test_vectors")
    if basename in {"root.pem", "root.key", "root-private.pem", "test-root.pem", "private.key"}:
        rules.append("test_root")
    return [_finding(artifact, rule, name, "forbidden runtime path") for rule in rules]


def _golden_key_markers() -> list[bytes]:
    markers = set()
    paths = [
        REPOSITORY / "contract/generated/vectors/workload-registration-jws.json",
        REPOSITORY / "contract/generated/vectors/identity-context.json",
        REPOSITORY / "contract/generated/vectors/context-envelope.json",
    ]
    for path in paths:
        document = json.loads(path.read_text(encoding="utf-8"))
        for vector in document["vectors"]:
            inputs = vector.get("input", {})
            private = inputs.get("test_only_private_jwk")
            if private:
                markers.add(private["d"])
            trust = inputs.get("test_only_trust")
            if trust:
                markers.add(trust.get("profile", ""))
                public_key = trust.get("public_key_jwk")
                markers.update({trust.get("kid", ""), public_key.get("x", "") if isinstance(public_key, dict) else ""})
                trusted_roots = trust.get("keys", ())
                for key in trusted_roots if isinstance(trusted_roots, (list, tuple)) else ():
                    if isinstance(key, dict):
                        markers.update({key.get("root_id", ""), key.get("kid", ""), key.get("public_key_jwk", {}).get("x", "")})
            delegation_trust = inputs.get("test_only_proof_trust")
            if delegation_trust:
                for key in delegation_trust.get("keys", {}).values():
                    markers.update({key.get("public_key_jwk", {}).get("x", "")})
            context_trust = inputs.get("test_only_trust")
            if context_trust:
                markers.update({context_trust.get("warning", ""), context_trust.get("issuer", ""), context_trust.get("workload_id", "")})
                trusted_keys = context_trust.get("keys", {})
                if isinstance(trusted_keys, dict):
                    trusted_keys = [
                        {**key, "kid": kid}
                        for kid, key in trusted_keys.items()
                        if isinstance(key, dict)
                    ]
                for key in trusted_keys if isinstance(trusted_keys, list) else ():
                    if isinstance(key, dict):
                        markers.update({key.get("kid", ""), key.get("public_key_jwk", {}).get("x", key.get("x", ""))})
    return sorted(marker.encode("utf-8") for marker in markers if marker)


def _context_golden_marker_digest(document: dict[str, Any]) -> str:
    markers: set[str] = set()
    for vector in document["vectors"]:
        trust = vector.get("input", {}).get("test_only_trust")
        if not isinstance(trust, dict):
            continue
        for field in ("issuer", "warning", "workload_id"):
            if isinstance(trust.get(field), str):
                markers.add(trust[field])
        trusted_keys = trust.get("keys", {})
        if isinstance(trusted_keys, dict):
            trusted_keys = [
                {**key, "kid": kid}
                for kid, key in trusted_keys.items()
                if isinstance(key, dict)
            ]
        for key in trusted_keys if isinstance(trusted_keys, list) else ():
            if not isinstance(key, dict):
                continue
            if isinstance(key.get("kid"), str):
                markers.add(key["kid"])
            public = key.get("public_key_jwk")
            value = key.get("x")
            if isinstance(public, dict) and isinstance(public.get("x"), str):
                value = public["x"]
            if isinstance(value, str):
                markers.add(value)
    digest = hashlib.sha256()
    for marker in sorted(markers):
        digest.update(marker.encode("utf-8") + b"\x00")
    return digest.hexdigest()


def _scan_content(artifact: str, entries: dict[str, bytes], key_markers: list[bytes]) -> list[dict[str, str]]:
    findings = []
    for name, content in entries.items():
        findings.extend(_path_findings(artifact, name))
        for marker in key_markers:
            if marker in content:
                findings.append(_finding(artifact, "test_only_key_material", name, "independent JWS golden key/root marker in runtime content"))
        if PurePosixPath(name).suffix.lower() not in CODE_SUFFIXES:
            continue
        for rule, pattern in CONTENT_RULES:
            if pattern.search(content):
                findings.append(_finding(artifact, rule, name, "forbidden production content"))
    return findings


def _signature_verification_findings(artifact: str, entries: dict[str, bytes]) -> list[dict[str, str]]:
    findings = []
    for name, content in entries.items():
        marker = None
        if name.endswith("foundation_sdk/workload_jws.py"):
            marker = b"public_key.verify("
        elif name.endswith("foundation_sdk/identity_context.py"):
            marker = b"_public_key(public_jwk).verify("
        elif name.endswith("foundation_sdk/context_envelope.py"):
            marker = b"_public_key(public_key_jwk).verify("
        elif name.endswith("/dist/jws.js") or name == "sdks/typescript/src/jws.ts":
            marker = b"ed25519.verify("
        elif name.endswith("/dist/identity-context.js") or name == "sdks/typescript/src/identity-context.ts":
            marker = b"ed25519.verify("
        elif name.endswith("/dist/context-envelope.js") or name == "sdks/typescript/src/context-envelope.ts":
            marker = b"ed25519.verify("
        if marker is not None and marker not in content:
            findings.append(_finding(artifact, "signature_verification_required", name, f"required cryptographic verification call is absent: {marker.decode()}"))
    return findings


def _is_python_bytecode_cache(path: Path) -> bool:
    return "__pycache__" in path.parts or path.suffix in PYTHON_CACHE_SUFFIXES


def inspect_sources(repository: Path = REPOSITORY) -> dict[str, Any]:
    roots = [repository / "sdks/python/src", repository / "sdks/typescript/src"]
    entries = {}
    for root in roots:
        for path in sorted(
            item for item in root.rglob("*")
            if item.is_file() and not _is_python_bytecode_cache(item)
        ):
            relative = path.relative_to(repository).as_posix()
            if relative in NONPRODUCTION_SOURCES:
                continue
            entries[relative] = path.read_bytes()
    required = {
        "sdks/python/src/foundation_sdk/context_envelope.py",
        "sdks/python/src/foundation_sdk/_generated/schemas/async-context-record.json",
        "sdks/python/src/foundation_sdk/_generated/schemas/authorization-scope.json",
        "sdks/python/src/foundation_sdk/_generated/schemas/context-envelope.json",
        "sdks/python/src/foundation_sdk/_generated/schemas/policy-operation-request.json",
        "sdks/python/src/foundation_sdk/_generated/schemas/policy-operation-result.json",
        "sdks/python/src/foundation_sdk/_generated/schemas/request-binding.json",
        "sdks/python/src/foundation_sdk/manifest.py",
        "sdks/python/src/foundation_sdk/identity_context.py",
        "sdks/python/src/foundation_sdk/policy.py",
        "sdks/python/src/foundation_sdk/workload_jws.py",
        "sdks/typescript/src/identity-context.ts",
        "sdks/typescript/src/context-envelope.ts",
        "sdks/typescript/src/_generated/index.ts",
        "sdks/typescript/src/jws.ts",
        "sdks/typescript/src/manifest.ts",
        "sdks/typescript/src/policy.ts",
    }
    findings = [
        _finding("production_sources", "missing_production_source", name, "required production source is absent")
        for name in sorted(required - entries.keys())
    ]
    findings.extend(_scan_content("production_sources", entries, _golden_key_markers()))
    findings.extend(_signature_verification_findings("production_sources", entries))
    return {
        "findings": findings,
        "inventory": {
            "files": sorted(entries),
            "file_count": len(entries),
            "required_production_sources": sorted(required),
            "nonproduction_exclusions": sorted(NONPRODUCTION_SOURCES),
        },
    }


def _metadata(entries: dict[str, bytes], suffix: str) -> Any:
    names = [name for name in entries if name.endswith(suffix)]
    if len(names) != 1:
        raise RuntimeError(f"expected one {suffix} metadata file, got {names}")
    return BytesParser().parsebytes(entries[names[0]])


def _python_exports(entries: dict[str, bytes], suffix: str) -> set[str]:
    names = [name for name in entries if name.endswith(suffix)]
    if len(names) != 1:
        raise RuntimeError(f"expected one Python export file {suffix}")
    tree = ast.parse(entries[names[0]].decode("utf-8"), filename=names[0])
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "__all__" for target in node.targets):
            return set(ast.literal_eval(node.value))
    raise RuntimeError("Python __all__ not found")


def _node_exports(source: bytes) -> set[str]:
    exports = set()
    for match in re.finditer(rb"(?m)^\s*export\s+(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", source):
        exports.add(match.group(1).decode("ascii"))
    for group in re.findall(rb"export\s*\{([^}]+)\}\s*from", source, re.S):
        for item in group.decode("utf-8").split(","):
            name = item.strip()
            if name:
                exports.add(name.split(" as ")[-1].strip())
    return exports


def inspect_artifacts(paths: dict[str, object]) -> dict[str, Any]:
    archives = {name: _entries(Path(paths[name])) for name in ARTIFACT_ENV}
    findings = []
    inventory = {}
    key_markers = _golden_key_markers()
    for name, entries in archives.items():
        for duplicate in entries.duplicates:
            findings.append(_finding(name, "archive_duplicate_entry", duplicate, "duplicate archive path"))
        findings.extend(_scan_content(name, entries, key_markers))
        findings.extend(_signature_verification_findings(name, entries))
        inventory[name] = {"entries": sorted(entries)}
    wheel = archives["python_wheel"]
    sdist = archives["python_sdist"]
    node = archives["typescript_tarball"]
    wheel_metadata = _metadata(wheel, ".dist-info/METADATA")
    sdist_metadata = _metadata(sdist, "/PKG-INFO")
    wheel_dependencies = sorted(wheel_metadata.get_all("Requires-Dist", []))
    sdist_dependencies = sorted(sdist_metadata.get_all("Requires-Dist", []))
    wheel_exports = _python_exports(wheel, "foundation_sdk/__init__.py")
    sdist_exports = _python_exports(sdist, "src/foundation_sdk/__init__.py")
    package_names = [name for name in node if name.endswith("/package.json")]
    if len(package_names) != 1:
        raise RuntimeError("npm tarball must contain one package.json")
    package = json.loads(node[package_names[0]])
    node_dependencies = package.get("dependencies")
    index_names = [name for name in node if name.endswith("/dist/index.js")]
    if len(index_names) != 1:
        raise RuntimeError("npm tarball must contain one dist/index.js")
    node_exports = _node_exports(node[index_names[0]])
    checks = {
        "python_wheel": {"dependencies": wheel_dependencies, "exports": sorted(wheel_exports)},
        "python_sdist": {"dependencies": sdist_dependencies, "exports": sorted(sdist_exports)},
        "typescript_tarball": {"dependencies": node_dependencies, "exports": sorted(node_exports), "export_map": package.get("exports"), "development_dependencies_not_installed": package.get("devDependencies", {})},
    }
    for artifact, dependencies in (("python_wheel", wheel_dependencies), ("python_sdist", sdist_dependencies)):
        if dependencies != PYTHON_DEPENDENCIES:
            findings.append(_finding(artifact, "production_dependencies", "METADATA", f"expected {PYTHON_DEPENDENCIES}, got {dependencies}"))
    if node_dependencies != NODE_DEPENDENCIES:
        findings.append(_finding("typescript_tarball", "production_dependencies", package_names[0], "npm production dependencies differ"))
    for artifact, exports in (("python_wheel", wheel_exports), ("python_sdist", sdist_exports)):
        if exports != PYTHON_EXPORTS:
            findings.append(_finding(artifact, "export_symbols", "__init__.py", f"unexpected exports: {sorted(exports)}"))
    if node_exports != NODE_EXPORTS:
        findings.append(_finding("typescript_tarball", "export_symbols", index_names[0], f"unexpected exports: {sorted(node_exports)}"))
    for artifact, entries in archives.items():
        jws_names = [name for name in entries if name.endswith("foundation_sdk/workload_jws.py") or name.endswith("/dist/jws.js")]
        if len(jws_names) != 1:
            findings.append(_finding(artifact, "missing_jws_artifact", "archive", f"expected one runtime JWS implementation, got {jws_names}"))
        manifest_names = [
            name for name in entries
            if name.endswith("foundation_sdk/manifest.py") or name.endswith("/dist/manifest.js")
        ]
        if len(manifest_names) != 1:
            findings.append(_finding(artifact, "missing_manifest_artifact", "archive", f"expected one runtime Manifest implementation, got {manifest_names}"))
        if artifact == "typescript_tarball":
            declarations = [name for name in entries if name.endswith("/dist/manifest.d.ts")]
            if len(declarations) != 1:
                findings.append(_finding(artifact, "missing_manifest_artifact", "archive", f"expected one Manifest declaration file, got {declarations}"))
        policy_names = [
            name for name in entries
            if name.endswith("foundation_sdk/policy.py")
            or name.endswith("/dist/policy.js")
        ]
        if len(policy_names) != 1:
            findings.append(_finding(artifact, "missing_policy_artifact", "archive", f"expected one policy runtime module, got {policy_names}"))
        if artifact == "typescript_tarball":
            policy_declarations = [name for name in entries if name.endswith("/dist/policy.d.ts")]
            if len(policy_declarations) != 1:
                findings.append(_finding(artifact, "missing_policy_artifact", "archive", f"expected one policy declaration file, got {policy_declarations}"))
            generated_indexes = [
                content for name, content in entries.items()
                if name.endswith("/dist/_generated/index.js")
            ]
            if len(generated_indexes) != 1 or b"policy-operation-request-v1" not in generated_indexes[0] or b"policy-operation-result-v1" not in generated_indexes[0]:
                findings.append(_finding(artifact, "missing_policy_schema", "dist/_generated/index.js", "policy request/result schemas are absent"))
        else:
            for schema_name in ("policy-operation-request.json", "policy-operation-result.json"):
                matches = [name for name in entries if name.endswith(f"_generated/schemas/{schema_name}")]
                if len(matches) != 1:
                    findings.append(_finding(artifact, "missing_policy_schema", "archive", f"expected one {schema_name}, got {matches}"))
        context_names = [
            name for name in entries
            if name.endswith("foundation_sdk/context_envelope.py")
            or name.endswith("/dist/context-envelope.js")
        ]
        if len(context_names) != 1:
            findings.append(_finding(artifact, "missing_context_artifact", "archive", f"expected one context runtime module, got {context_names}"))
        if artifact == "typescript_tarball":
            context_declarations = [name for name in entries if name.endswith("/dist/context-envelope.d.ts")]
            if len(context_declarations) != 1:
                findings.append(_finding(artifact, "missing_context_artifact", "archive", f"expected one context declaration file, got {context_declarations}"))
            generated = [name for name in entries if name.endswith("/dist/_generated/index.js")]
            if len(generated) != 1:
                findings.append(_finding(artifact, "missing_context_schema", "archive", f"expected one generated schema module, got {generated}"))
            elif any(marker not in entries[generated[0]] for marker in CONTEXT_TS_SCHEMA_MARKERS):
                findings.append(_finding(artifact, "missing_context_schema", generated[0], "context schema titles are absent from the generated runtime"))
        else:
            schema_names = {
                PurePosixPath(name).name for name in entries
                if "/_generated/schemas/" in f"/{name}"
            }
            missing_schemas = sorted(CONTEXT_SCHEMA_FILES - schema_names)
            if missing_schemas:
                findings.append(_finding(artifact, "missing_context_schema", "archive", f"expected context schemas, missing {missing_schemas}"))
    for name, values in checks.items():
        inventory[name].update(values)
    return {"findings": findings, "inventory": inventory}


def _source_digest(paths: list[Path]) -> dict[str, Any]:
    files = []
    for path in paths:
        if path.is_dir():
            files.extend(
                item for item in path.rglob("*")
                if item.is_file() and not _is_python_bytecode_cache(item)
            )
        else:
            files.append(path)
    entries = []
    aggregate = hashlib.sha256()
    for path in sorted(set(files)):
        relative = path.relative_to(REPOSITORY).as_posix()
        digest = sha256(path)
        entries.append({"path": relative, "sha256": digest})
        aggregate.update(relative.encode() + b"\0" + digest.encode() + b"\n")
    return {"algorithm": "path-sha256-v1", "digest": aggregate.hexdigest(), "files": entries}


def _versions() -> dict[str, str]:
    return {
        "python": sys.version.split()[0],
        "node": run(["node", "--version"], cwd=REPOSITORY).strip(),
        "uv": run(["uv", "--version"], cwd=REPOSITORY).strip(),
        "npm": run(["npm", "--version"], cwd=REPOSITORY).strip(),
        "platform": platform.platform(),
        "machine": platform.machine(),
    }


PYTHON_CONSUMER = r'''
import json
import sys
import base64
import re
from datetime import datetime, timezone
import hashlib
from foundation_sdk import (
    HTTPBody,
    InMemoryNonceStore,
    InMemoryReplayStore,
    ReplayGuard,
    ContractError,
    async_context_record_digest,
    actor_assertion_digest,
    attenuate_authorization_scope,
    authorization_scope_digest,
    build_request_binding,
    canonicalize,
    canonicalize_json,
    check_compatibility,
    check_manifest_submission,
    context_envelope_digest,
    derive_approval_request,
    descriptor_digest,
    execute_fence_approval_operation,
    execute_http_event_operation,
    execution_context_digest,
    execute_snapshot_operation,
    external_subject_digest,
    field_projection_digest,
    http_body_digest,
    map_error,
    normalize_semantic_headers,
    parse_time,
    principal_context_digest,
    raw_envelope_digest,
    registration_facts_digest,
    request_binding_digest,
    restore_async_context_record,
    resource_facts_digest,
    semantic_headers_digest,
    sign_workload_registration_descriptor,
    validate_action_invocation,
    validate_authorization_scope,
    validate_effective_action,
    validate_actor_context,
    validate_delegation_chain,
    validate_descriptor,
    validate_manifest,
    validate_manifest_set,
    validate_namespace_ownership,
    validate_resource_facts,
    validate_registration_facts,
    validate_urn,
    verify_async_context_record,
    verify_actor_assertion,
    verify_context_envelope,
    verify_request_binding,
    verify_workload_registration_descriptor,
)

golden_document = json.load(open(sys.argv[1], encoding="utf-8"))
_TEST_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", re.ASCII)
_TEST_TRUST_PROFILE = "fc01b-independent-test-only-trust-view-v1"
_TEST_KEY_FIELDS = {
    "test_only", "kid", "root_id", "issuer", "usages", "public_key_jwk",
    "not_before", "valid_until", "state", "key_revision",
}

def parse_test_time(value):
    if not isinstance(value, str) or not _TEST_TIME.fullmatch(value):
        raise ContractError("invalid_request", "test-only time must use YYYY-MM-DDTHH:mm:ss.sssZ")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise ContractError("invalid_request", "invalid test-only time") from error

class TrustView:
    def __init__(self, value):
        if not isinstance(value, dict) or set(value) != {"test_only", "profile", "warning", "keys"}:
            raise ContractError("invalid_request", "test-only trust view has forbidden or missing members")
        if value["test_only"] is not True or value["profile"] != _TEST_TRUST_PROFILE:
            raise ContractError("invalid_request", "test-only trust profile marker is required")
        if not isinstance(value["warning"], str) or "not a production TrustBundle" not in value["warning"]:
            raise ContractError("invalid_request", "test-only trust warning is required")
        if not isinstance(value["keys"], list) or not value["keys"]:
            raise ContractError("invalid_request", "test-only trust keys must be non-empty")
        self._keys = {}
        for entry in value["keys"]:
            if not isinstance(entry, dict) or set(entry) != _TEST_KEY_FIELDS or entry["test_only"] is not True:
                raise ContractError("invalid_request", "test-only SigningKey fixture is not closed")
            kid = entry["kid"]
            if not isinstance(kid, str) or kid in self._keys:
                raise ContractError("invalid_request", "test-only SigningKey kid is invalid or duplicated")
            if not isinstance(entry["usages"], list) or not all(isinstance(item, str) for item in entry["usages"]):
                raise ContractError("invalid_request", "test-only SigningKey usages must be strings")
            self._keys[kid] = entry

    def get_workload_registration_key(self, kid, *, issuer, effective_now):
        entry = self._keys.get(kid)
        if entry is None:
            raise ContractError("unauthenticated", "unknown local test-only kid")
        not_before = parse_test_time(entry["not_before"])
        valid_until = parse_test_time(entry["valid_until"])
        if (
            entry["issuer"] != issuer
            or "CONTENT" not in entry["usages"]
            or "ATTESTATION" in entry["usages"]
            or "FENCE_ATTESTATION" in entry["usages"]
            or entry["state"] != "ACTIVE"
            or not not_before <= effective_now < valid_until
        ):
            raise ContractError("unauthenticated", "test-only SigningKey is not eligible for Descriptor content verification")
        return entry["public_key_jwk"]

workload_jws_results = []
for vector in golden_document["vectors"]:
    operation = vector["operation"]
    inputs = vector["input"]
    result = {
        "vector_id": vector["vector_id"],
        "accepted": False,
        "error_code": None,
        "canonical_hex": None,
        "digest": None,
        "jws": None,
        "verified_kids": None,
    }
    try:
        if operation == "workload_jws_sign":
            descriptor = sign_workload_registration_descriptor(
                inputs["value"],
                private_key_jwk=inputs["test_only_private_jwk"],
                kid=inputs["kid"],
                typ=inputs["typ"],
            )
            preimage = {field: descriptor[field] for field in (
                "contract_version", "manifest_digest", "registration_revision",
                "schema", "workload_id", "workload_key_thumbprint",
            )}
            result.update(
                accepted=True,
                canonical_hex=canonicalize(preimage).hex(),
                digest=descriptor["descriptor_digest"],
                jws=descriptor["signatures"],
            )
        elif operation == "workload_jws_verify":
            verified = verify_workload_registration_descriptor(
                inputs["value"],
                trust_view=TrustView(inputs["test_only_trust"]),
                issuer=inputs["issuer"],
                effective_now=parse_test_time(inputs["effective_now"]),
            )
            result.update(
                accepted=True,
                canonical_hex=verified.payload.hex(),
                digest=verified.descriptor_digest,
                jws=verified.descriptor["signatures"],
                verified_kids=list(verified.verified_kids),
            )
        else:
            raise ContractError("invalid_request", f"unsupported JWS operation: {operation}")
    except ContractError as error:
        result["error_code"] = error.error_code
    expected = vector["expected"]
    for field, expected_value in expected.items():
        assert field in result, (vector["vector_id"], field)
        assert result[field] == expected_value, (vector["vector_id"], field, result[field], expected_value)
    workload_jws_results.append(result)
workload_jws_accepted = sum(1 for item in workload_jws_results if item["accepted"])

registration_document = json.load(open(sys.argv[2], encoding="utf-8"))
registration_results = []
for vector in registration_document["vectors"]:
    inputs = vector["input"]
    assert vector["operation"] in {"registration_facts_read", "registration_facts_execute"}
    result = {"vector_id": vector["vector_id"], "canonical_hex": None, "digest": None, "accepted": False, "error_code": None}
    try:
        facts = validate_registration_facts(inputs["value"], expected_manifest_digest=inputs["expected_manifest_digest"], expected_workload_id=inputs["expected_workload_id"], registration_facts_digest=inputs["registration_facts_digest"], executable=vector["operation"] == "registration_facts_execute")
    except ContractError as error:
        result["error_code"] = error.error_code
    else:
        result.update(canonical_hex=canonicalize(facts).hex(), digest=registration_facts_digest(facts), accepted=True, error_code=None)
    expected = vector["expected"]
    assert result["accepted"] is expected["accepted"], vector["vector_id"]
    assert result["error_code"] == expected["error_code"], vector["vector_id"]
    if result["accepted"]:
        assert result["canonical_hex"] == expected["canonical_hex"], vector["vector_id"]
        assert result["digest"] == expected["digest"], vector["vector_id"]
    else:
        assert result["canonical_hex"] is None and result["digest"] is None, vector["vector_id"]
    registration_results.append(result)
assert len(registration_results) == 25
assert len({item["vector_id"] for item in registration_results}) == 25
registration_accepted = sum(item["accepted"] for item in registration_results)
assert (registration_accepted, len(registration_results) - registration_accepted) == (7, 18)

manifest_document = json.load(open(sys.argv[3], encoding="utf-8"))
manifest_results = []
def projection(vector):
    result = {"vector_id": vector["vector_id"], "canonical_hex": None, "digest": None, "accepted": False, "error_code": None}
    if vector["operation"] == "manifest_submission":
        result["status"] = None
    elif vector["operation"] == "approval_request_derive":
        result.update(operation_digest=None, payload_digest=None)
    return result

for vector in manifest_document["vectors"]:
    operation = vector["operation"]
    inputs = vector["input"]
    result = projection(vector)
    try:
        if operation == "manifest_validate":
            checked = validate_manifest(inputs["value"], registered_extension_namespaces=inputs.get("registered_extension_namespaces", ()), namespace_ownerships=inputs.get("namespace_ownerships", ()), effective_now=inputs.get("effective_now"))
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest)
        elif operation == "manifest_submission":
            result["status"] = check_manifest_submission(inputs["value"], inputs["existing"]).status
        elif operation == "manifest_set_validate":
            checked = validate_manifest_set(inputs["value"])
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest)
        elif operation == "effective_action_validate":
            checked = validate_effective_action(inputs["value"], manifest=inputs["manifest"], policy_approval_required=inputs.get("policy_approval_required", False), hook_approval_required=inputs.get("hook_approval_required", False), approval_request_effective=inputs.get("approval_request_effective"), registered_extension_namespaces=inputs.get("registered_extension_namespaces", ()), namespace_ownerships=inputs.get("namespace_ownerships", ()), effective_now=inputs.get("effective_now"))
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest)
        elif operation == "approval_request_derive":
            derived = derive_approval_request(**inputs)
            result.update(canonical_hex=derived.operation_canonical.hex(), digest=derived.operation_digest, operation_digest=derived.operation_digest, payload_digest=derived.payload_digest)
        elif operation == "urn_validate":
            result["canonical_hex"] = validate_urn(inputs["kind"], inputs["value"]).encode("utf-8").hex()
        elif operation == "namespace_validate":
            checked = validate_namespace_ownership(inputs["ownership"], kind=inputs["kind"], value=inputs["value"], effective_now=inputs["effective_now"])
            result["canonical_hex"] = checked.namespace.encode("utf-8").hex()
        else:
            raise ContractError("invalid_request", "unsupported installed Manifest operation")
        result["accepted"] = True
    except ContractError as error:
        result["error_code"] = error.error_code
    except (KeyError, TypeError, ValueError):
        result["error_code"] = "invalid_request"
    finally:
        if not result["accepted"]:
            result["canonical_hex"] = None
            result["digest"] = None
            for field in ("status", "operation_digest", "payload_digest"):
                if field in result:
                    result[field] = None
    expected = vector["expected"]
    for field, value in expected.items():
        assert result[field] == value, (vector["vector_id"], field, result[field], value)
    if not result["accepted"]:
        assert all(result[field] is None for field in ("canonical_hex", "digest", "status", "operation_digest", "payload_digest") if field in result), vector["vector_id"]
    assert vector["forbidden_side_effects"] == ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"]
    manifest_results.append(result)
assert len(manifest_results) == 103
assert len({item["vector_id"] for item in manifest_results}) == 103
manifest_accepted = sum(item["accepted"] for item in manifest_results)
assert (manifest_accepted, len(manifest_results) - manifest_accepted) == (27, 76)

identity_document = json.load(open(sys.argv[4], encoding="utf-8"))
identity_results = []
unordered_fields = {"org_unit_ids", "audience", "allowed_actions", "allowed_resource_types", "fields"}
def normalize(value, field=None, opaque=False):
    if isinstance(value, dict):
        return {key: normalize(child, key, opaque or key in {"extensions", "evidence_extensions"}) for key, child in value.items()}
    if isinstance(value, list):
        items = [normalize(child, field, opaque) for child in value]
        if not opaque and field in unordered_fields:
            unique = {canonicalize(child): child for child in items}
            return [unique[key] for key in sorted(unique)]
        return items
    return value

class ActorTrust:
    def __init__(self, value):
        assert value["test_only"] is True
        self.value = value
    def get_actor_assertion_key(self, kid, *, issuer, effective_now):
        if kid != self.value["kid"] or issuer != self.value["issuer"]:
            raise ContractError("integrity_error", "actor trust fixture mismatch")
        return self.value["public_key_jwk"]

class DelegationTrust:
    def __init__(self, value):
        assert value["test_only"] is True
        self.keys = value["keys"]
    def get_delegation_proof_key(self, kid, *, issuer, effective_now):
        item = self.keys.get(kid)
        if item is None:
            raise ContractError("integrity_error", "delegation trust fixture mismatch")
        if item["issuer"] != issuer:
            raise ContractError("unauthenticated", "delegation issuer is not registered")
        return item["public_key_jwk"], item["signer_principal_digest"], item["signer_workload_id"]

def identity_projection(vector):
    result = {"vector_id": vector["vector_id"], "canonical_hex": None, "digest": None, "accepted": False, "error_code": None}
    if vector["operation"] == "actor_context_validate":
        result.update(actor_context_digest=None, execution_digest=None)
    elif vector["operation"] == "actor_assertion_verify":
        result.update(actor_assertion_reference=None, actor_context_digest=None, execution_digest=None, verified_kid=None)
    elif vector["operation"] == "delegation_validate":
        result.update(chain_digest=None, chain_refs=None, remaining_depth=None)
    return result

for vector in identity_document["vectors"]:
    operation = vector["operation"]
    inputs = vector["input"]
    result = identity_projection(vector)
    try:
        if operation == "principal_context_digest":
            value = inputs["value"]
            result.update(canonical_hex=canonicalize(normalize(value)).hex(), digest=principal_context_digest(value))
        elif operation == "execution_context_digest":
            value = inputs["value"]
            result.update(canonical_hex=canonicalize(normalize(value)).hex(), digest=execution_context_digest(value))
        elif operation == "external_subject_digest":
            value = inputs["value"]
            result.update(canonical_hex=canonicalize(normalize(value)).hex(), digest=external_subject_digest(value))
        elif operation == "field_projection_digest":
            value = inputs["value"]
            result.update(canonical_hex=canonicalize(normalize(value)).hex(), digest=field_projection_digest(value))
        elif operation == "actor_assertion_digest":
            value = inputs["value"]
            body = {key: child for key, child in value.items() if key != "signatures"}
            result.update(canonical_hex=canonicalize(normalize(body)).hex(), digest=actor_assertion_digest(value))
        elif operation == "actor_context_validate":
            checked = validate_actor_context(inputs["value"])
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest, actor_context_digest=checked.digest, execution_digest=execution_context_digest(checked.value["execution"]))
        elif operation == "actor_assertion_verify":
            checked = verify_actor_assertion(inputs["value"], trust_view=ActorTrust(inputs["test_only_trust"]), expected_issuer=inputs["expected_issuer"], expected_audiences=inputs["expected_audiences"], effective_now=parse_time(inputs["effective_now"]))
            result.update(digest=checked.assertion_digest, actor_assertion_reference=checked.reference, actor_context_digest=checked.actor_context_digest, execution_digest=checked.execution_digest, verified_kid=checked.verified_kid)
        elif operation == "delegation_validate":
            checked = validate_delegation_chain(inputs["grants"], trust_view=DelegationTrust(inputs["test_only_proof_trust"]), expected_audiences=inputs["expected_audiences"], current_states=inputs["current_states"], principal_bindings=inputs["principal_bindings"], effective_now=parse_time(inputs["effective_now"]), revoked_delegation_ids=inputs.get("revoked_delegation_ids", ()))
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest, chain_digest=checked.digest, chain_refs=checked.projection["chain_refs"], remaining_depth=checked.projection["remaining_depth"])
        else:
            raise ContractError("invalid_request", "unsupported installed identity operation")
        result["accepted"] = True
    except ContractError as error:
        result["error_code"] = error.error_code
    except (KeyError, TypeError, ValueError):
        result["error_code"] = "invalid_request"
    finally:
        if not result["accepted"]:
            for field in ("canonical_hex", "digest", "actor_assertion_reference", "actor_context_digest", "chain_digest", "chain_refs", "execution_digest", "remaining_depth", "verified_kid"):
                if field in result:
                    result[field] = None
    for field, value in vector["expected"].items():
        assert result[field] == value, (vector["vector_id"], field, result[field], value)
    assert vector["forbidden_side_effects"] == ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"]
    identity_results.append(result)
assert len(identity_results) == 64
assert len({item["vector_id"] for item in identity_results}) == 64
identity_accepted = sum(item["accepted"] for item in identity_results)
assert (identity_accepted, len(identity_results) - identity_accepted) == (14, 50)

context_document = json.load(open(sys.argv[5], encoding="utf-8"))
class ContextTrust:
    def __init__(self, value):
        assert value["test_only"] is True
        assert "not a production TrustBundle" in value["warning"]
        self.value = value
    def get_context_envelope_key(self, kid, *, issuer, workload_id, effective_now):
        if issuer != self.value["issuer"] or workload_id != self.value["workload_id"]:
            raise ContractError("unauthenticated", "context workload owner mismatch")
        if kid not in self.value["keys"]:
            raise ContractError("unauthenticated", "context key is not registered")
        return self.value["keys"][kid]
    def get_async_context_record_key(self, kid, *, workload_id, effective_now):
        if workload_id != self.value["workload_id"]:
            raise ContractError("unauthenticated", "async record workload owner mismatch")
        if kid not in self.value["keys"]:
            raise ContractError("unauthenticated", "async record key is not registered")
        return self.value["keys"][kid]

def context_options(inputs):
    return {
        "effective_action": inputs["effective_action"],
        "resource_descriptor": inputs["resource_descriptor"],
        "declared_fields": inputs["declared_fields"],
        "expected_resource_instance_digest": inputs.get("expected_resource_instance_digest"),
    }

def context_projection(vector):
    result = {"vector_id": vector["vector_id"], "canonical_hex": None, "digest": None, "accepted": False, "error_code": None}
    if vector["operation"] == "context_envelope_validate":
        result.update(jti=None, raw_envelope_digest=None, request_binding_digest=None, scope_digest=None, verified_kid=None)
    elif vector["operation"] == "replay_consume":
        result["jti"] = None
    elif vector["operation"] in {"async_context_validate", "async_context_restore"}:
        result.update(record_digest=None, verified_kid=None)
    return result

context_results = []
for vector in context_document["vectors"]:
    operation = vector["operation"]
    inputs = vector["input"]
    result = context_projection(vector)
    try:
        if operation == "semantic_headers_digest":
            result.update(canonical_hex=canonicalize(normalize_semantic_headers(inputs["headers"])).hex(), digest=semantic_headers_digest(inputs["headers"]))
        elif operation == "raw_envelope_digest":
            result["digest"] = raw_envelope_digest(inputs["jws"])
        elif operation == "http_body_digest":
            raw = base64.b64decode(inputs["raw_base64"], validate=True)
            body = HTTPBody.create(raw, content_type=inputs.get("content_type"))
            assert body.digest == http_body_digest(raw)
            result["digest"] = body.digest
        elif operation in {"request_binding_build", "request_binding_validate"}:
            raw = base64.b64decode(inputs["raw_base64"], validate=True)
            request = {
                "method": inputs["method"],
                "uri": inputs["uri"],
                "body": HTTPBody.create(raw, content_type=inputs.get("content_type")),
                "semantic_headers": inputs["semantic_headers"],
                "operation_digest": inputs["operation_digest"],
            }
            if operation == "request_binding_build":
                binding = build_request_binding(**request)
                result.update(canonical_hex=canonicalize(binding).hex(), digest=request_binding_digest(binding))
            else:
                result["digest"] = verify_request_binding(inputs["value"], **request)
        elif operation == "resource_facts_validate":
            facts = validate_resource_facts(inputs["value"], resource_descriptor=inputs["resource_descriptor"])
            assert facts.digest == resource_facts_digest(inputs["value"], resource_descriptor=inputs["resource_descriptor"])
            result.update(canonical_hex=facts.canonical.hex(), digest=facts.digest)
        elif operation == "authorization_scope_validate":
            scope = validate_authorization_scope(inputs["value"], **context_options(inputs))
            result.update(canonical_hex=scope.canonical.hex(), digest=scope.digest)
        elif operation == "action_invocation_validate":
            checked = verify_context_envelope(
                inputs["jws"], trust_view=ContextTrust(inputs["test_only_trust"]),
                expected_issuer=inputs["expected_issuer"], expected_workload_id=inputs["expected_workload_id"],
                expected_audience=inputs["expected_audience"], effective_now=parse_time(inputs["effective_now"]),
                **context_options(inputs),
            )
            invocation = validate_action_invocation(
                inputs["value"], expected_scope=checked.scope, **context_options(inputs)
            )
            assert invocation.scope_digest == checked.scope.digest
            result.update(canonical_hex=checked.scope.canonical.hex(), digest=invocation.scope_digest)
        elif operation == "scope_attenuate":
            scope = attenuate_authorization_scope(inputs["parent"], inputs["child"], **context_options(inputs))
            assert scope.digest == authorization_scope_digest(scope.value, **context_options(inputs))
            result.update(canonical_hex=scope.canonical.hex(), digest=scope.digest)
        elif operation == "context_envelope_validate":
            checked = verify_context_envelope(
                inputs["jws"], trust_view=ContextTrust(inputs["test_only_trust"]),
                expected_issuer=inputs["expected_issuer"], expected_workload_id=inputs["expected_workload_id"],
                expected_audience=inputs["expected_audience"], effective_now=parse_time(inputs["effective_now"]),
                enforce_time=inputs.get("enforce_time", True), **context_options(inputs),
            )
            assert checked.payload_digest == context_envelope_digest(checked.payload)
            result.update(jti=checked.payload["jti"], raw_envelope_digest=checked.raw_envelope_digest, request_binding_digest=checked.request_binding_digest, scope_digest=checked.scope.digest, verified_kid=checked.verified_kid)
        elif operation == "replay_consume":
            checked = verify_context_envelope(
                inputs["jws"], trust_view=ContextTrust(inputs["test_only_trust"]),
                expected_issuer=inputs["expected_issuer"], expected_workload_id=inputs["expected_workload_id"],
                expected_audience=inputs["expected_audience"], effective_now=parse_time(inputs["effective_now"]),
                **context_options(inputs),
            )
            store = InMemoryReplayStore(initial_records=inputs["records"], unavailable=inputs.get("store_unavailable", False))
            record = ReplayGuard(store).consume(checked, effective_now=parse_time(inputs["effective_now"]))
            if record is not None:
                assert record.jti == checked.payload["jti"]
                result["jti"] = record.jti
        elif operation == "nonce_consume":
            store = InMemoryNonceStore(initial_records=inputs["records"], unavailable=inputs.get("store_unavailable", False))
            store.consume(purpose=inputs["purpose"], nonce=inputs["nonce"], valid_until=parse_time(inputs["valid_until"]), effective_now=parse_time(inputs["effective_now"]))
        elif operation in {"async_context_validate", "async_context_restore"}:
            arguments = {
                "trust_view": ContextTrust(inputs["test_only_trust"]),
                "expected_original_workload_id": inputs["expected_original_workload_id"],
                "effective_now": parse_time(inputs["effective_now"]),
                **context_options(inputs),
            }
            if operation == "async_context_restore":
                checked = restore_async_context_record(
                    inputs["value"], current_actor=inputs["current_actor"], **arguments
                )
            else:
                checked = verify_async_context_record(inputs["value"], **arguments)
            assert checked.digest == async_context_record_digest(checked.record)
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest, record_digest=checked.digest, verified_kid=checked.verified_kids[0])
        else:
            raise ContractError("invalid_request", "unsupported installed Context operation")
        result["accepted"] = True
    except ContractError as error:
        result["error_code"] = error.error_code
    except (KeyError, TypeError, ValueError):
        result["error_code"] = "invalid_request"
    finally:
        if not result["accepted"]:
            for field in ("canonical_hex", "digest", "jti", "raw_envelope_digest", "request_binding_digest", "scope_digest", "record_digest", "verified_kid"):
                if field in result:
                    result[field] = None
    for field, value in vector["expected"].items():
        assert result[field] == value, (vector["vector_id"], field, result[field], value)
    if not result["accepted"]:
        assert all(result[field] is None for field in result if field not in {"vector_id", "accepted", "error_code"}), vector["vector_id"]
    assert vector["forbidden_side_effects"] == ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"]
    context_results.append(result)
assert len(context_results) == 58
assert len({item["vector_id"] for item in context_results}) == 58
context_accepted = sum(item["accepted"] for item in context_results)
assert (context_accepted, len(context_results) - context_accepted) == (16, 42)

snapshot_document = json.load(open(sys.argv[6], encoding="utf-8"))
assert snapshot_document["source_id"] == "vectors.snapshot.v1"
assert snapshot_document["test_only"] is True
assert snapshot_document["production_trust_bundle"] == "UNCOVERED"
snapshot_signed_operations = {
    "bootstrap_pin_validate", "identity_snapshot_validate", "policy_attestation_validate",
    "registration_snapshot_validate", "revocation_validate", "root_rotation_verify",
    "snapshot_head_validate", "trust_bundle_validate",
}
snapshot_results = []
snapshot_mismatches = 0
for vector in snapshot_document["vectors"]:
    operation = vector["operation"]
    result = {"vector_id": vector["vector_id"], "canonical_hex": None, "digest": None, "accepted": False, "error_code": None}
    if operation in snapshot_signed_operations:
        result["verified_kid"] = None
    elif operation == "revocation_page_apply":
        result["next_cursor"] = None
    try:
        material = execute_snapshot_operation(operation, vector["input"])
    except ContractError as error:
        result["error_code"] = error.error_code
    else:
        result.update(
            canonical_hex=material.canonical.hex() if material.canonical is not None else None,
            digest=material.digest,
            accepted=True,
            error_code=None,
        )
        if "verified_kid" in result:
            result["verified_kid"] = material.verified_kid
        if "next_cursor" in result:
            result["next_cursor"] = material.next_cursor
    for field, value in vector["expected"].items():
        if result.get(field) != value:
            snapshot_mismatches += 1
    if vector["forbidden_side_effects"] != ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"]:
        snapshot_mismatches += 1
    snapshot_results.append(result)
snapshot_accepted = sum(item["accepted"] for item in snapshot_results)
assert len(snapshot_results) == len(snapshot_document["vectors"])
assert len({item["vector_id"] for item in snapshot_results}) == len(snapshot_results)
def check_expected(vectors, results):
    assert len(results) == len(vectors)
    assert len({item["vector_id"] for item in results}) == len(results)
    for vector, result in zip(vectors, results, strict=True):
        for field, value in vector["expected"].items():
            if field == "equivalent_to":
                continue
            if field == "digest_not_equal":
                assert result.get("digest") != value, (vector["vector_id"], field, result.get("digest"), value)
                continue
            assert result.get(field) == value, (vector["vector_id"], field, result.get(field), value)
        if "forbidden_side_effects" in vector:
            assert vector["forbidden_side_effects"] == ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"]
    return sum(item["accepted"] for item in results)

compatibility_document = json.load(open(sys.argv[7], encoding="utf-8"))
compatibility_results = []
for vector in compatibility_document["vectors"]:
    result = {"vector_id": vector["vector_id"], "accepted": False, "error_code": None}
    try:
        checked = check_compatibility(**vector["input"])
        result.update(accepted=checked.accepted, error_code=checked.error_code)
        if checked.reason is not None:
            result["reason"] = checked.reason
    except ContractError as error:
        result["error_code"] = error.error_code
    compatibility_results.append(result)
compatibility_accepted = check_expected(compatibility_document["vectors"], compatibility_results)
assert (len(compatibility_results), compatibility_accepted) == (11, 3)

jcs_document = json.load(open(sys.argv[8], encoding="utf-8"))
jcs_results = []
for vector in jcs_document["vectors"]:
    result = {"vector_id": vector["vector_id"], "accepted": False, "error_code": None, "canonical_hex": None}
    try:
        inputs = vector["input"]
        if "raw_base64" in inputs:
            canonical = canonicalize_json(base64.b64decode(inputs["raw_base64"], validate=True))
        else:
            canonical = canonicalize(inputs["value"])
        result.update(accepted=True, canonical_hex=canonical.hex())
    except (ContractError, ValueError) as error:
        result["error_code"] = error.error_code if isinstance(error, ContractError) else "invalid_request"
    jcs_results.append(result)
jcs_accepted = check_expected(jcs_document["vectors"], jcs_results)
assert (len(jcs_results), jcs_accepted) == (16, 9)

workload_document = json.load(open(sys.argv[9], encoding="utf-8"))
preimage_fields = ("schema", "contract_version", "workload_id", "registration_revision", "manifest_digest", "workload_key_thumbprint")
workload_results = []
for vector in workload_document["vectors"]:
    result = {"vector_id": vector["vector_id"], "accepted": False, "error_code": None, "canonical_hex": None, "digest": None}
    try:
        operation = vector["operation"]
        inputs = vector["input"]
        value = inputs.get("value")
        if operation == "descriptor":
            candidate = base64.b64decode(inputs["raw_base64"], validate=True) if "raw_base64" in inputs else value
            parsed = validate_descriptor(candidate, full=vector.get("form") == "full")
            preimage = {field: parsed[field] for field in preimage_fields}
            result.update(accepted=True, canonical_hex=canonicalize(preimage).hex(), digest=descriptor_digest(preimage))
        elif operation == "digest":
            result.update(accepted=True, canonical_hex=canonicalize(value).hex(), digest=descriptor_digest(value, domain=vector.get("domain")))
        elif operation == "digest_without_separator":
            correct = descriptor_digest(value)
            wrong = "sha256:" + hashlib.sha256((value.get("schema", "") if isinstance(value, dict) else "").encode() + canonicalize(value)).hexdigest()
            assert correct != wrong
            result.update(error_code="integrity_error", digest_not_equal=correct)
        else:
            raise ContractError("invalid_request", "unsupported installed Workload operation")
    except ContractError as error:
        result["error_code"] = error.error_code
    workload_results.append(result)
workload_accepted = check_expected(workload_document["vectors"], workload_results)
assert (len(workload_results), workload_accepted) == (28, 11)

problem_document = json.load(open(sys.argv[10], encoding="utf-8"))
problem_results = []
for vector in problem_document["vectors"]:
    result = {"vector_id": vector["vector_id"], "accepted": False, "error_code": None, "response": None, "status": None}
    try:
        inputs = dict(vector["input"])
        cause = inputs.pop("cause")
        response = map_error(cause, **inputs)
        result.update(accepted=True, response=response, status=response["body"]["status"])
    except ContractError as error:
        result["error_code"] = error.error_code
    problem_results.append(result)
problem_accepted = check_expected(problem_document["vectors"], problem_results)
assert (len(problem_results), problem_accepted) == (15, 5)

fence_document = json.load(open(sys.argv[11], encoding="utf-8"))
fence_results = []
for vector in fence_document["vectors"]:
    result = {"vector_id": vector["vector_id"], "accepted": False, "error_code": None, "canonical_hex": None, "digest": None}
    try:
        material = execute_fence_approval_operation(vector["operation"], vector["input"], signer=lambda _payload, _domain: "fixture.signature.part")
        result.update(accepted=True, canonical_hex=material.canonical.hex(), digest=material.digest)
    except ContractError as error:
        result["error_code"] = error.error_code
    fence_results.append(result)
fence_accepted = check_expected(fence_document["vectors"], fence_results)
assert (len(fence_results), fence_accepted) == (46, 18)

http_document = json.load(open(sys.argv[12], encoding="utf-8"))
http_results = []
for vector in http_document["vectors"]:
    result = {"vector_id": vector["vector_id"], "accepted": False, "error_code": None, "canonical_hex": None, "digest": None}
    try:
        material = execute_http_event_operation(vector["operation"], vector["input"])
        result.update(accepted=True, canonical_hex=material.canonical.hex(), digest=material.digest)
    except ContractError as error:
        result["error_code"] = error.error_code
    http_results.append(result)
http_accepted = check_expected(http_document["vectors"], http_results)
assert (len(http_results), http_accepted) == (80, 26)

golden_verify_result = next(item for item in workload_jws_results if item["vector_id"] == "workload.jws.golden.verify-one")
summary = {"status": "PASS", "signature_golden": True, "digest": golden_verify_result["digest"],
    "workload_jws": {"vectors": len(workload_jws_results), "accepted": workload_jws_accepted, "rejected": len(workload_jws_results) - workload_jws_accepted},
    "registration_facts": {"vectors": len(registration_results), "accepted": registration_accepted, "rejected": len(registration_results) - registration_accepted},
    "manifest": {"vectors": len(manifest_results), "accepted": manifest_accepted, "rejected": len(manifest_results) - manifest_accepted},
    "identity_context": {"vectors": len(identity_results), "accepted": identity_accepted, "rejected": len(identity_results) - identity_accepted},
    "context_envelope": {"vectors": len(context_results), "accepted": context_accepted, "rejected": len(context_results) - context_accepted},
    "snapshot": {"vectors": len(snapshot_results), "accepted": snapshot_accepted, "rejected": len(snapshot_results) - snapshot_accepted, "mismatches": snapshot_mismatches},
    "compatibility": {"vectors": len(compatibility_results), "accepted": compatibility_accepted, "rejected": len(compatibility_results) - compatibility_accepted},
    "jcs": {"vectors": len(jcs_results), "accepted": jcs_accepted, "rejected": len(jcs_results) - jcs_accepted},
    "workload_registration": {"vectors": len(workload_results), "accepted": workload_accepted, "rejected": len(workload_results) - workload_accepted},
    "problem": {"vectors": len(problem_results), "accepted": problem_accepted, "rejected": len(problem_results) - problem_accepted},
    "fence_approval": {"vectors": len(fence_results), "accepted": fence_accepted, "rejected": len(fence_results) - fence_accepted},
    "http_events": {"vectors": len(http_results), "accepted": http_accepted, "rejected": len(http_results) - http_accepted}}
print(json.dumps(summary))

'''

NODE_CONSUMER = r'''
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { isDeepStrictEqual } from "node:util";
import { evaluate, parse } from "@humanwhocodes/momoa";
import {
  ContractError,
  HttpBody,
  InMemoryNonceStore,
  InMemoryReplayStore,
  ReplayGuard,
  actorAssertionMaterial,
  asyncContextRecordDigest,
  attenuateAuthorizationScope,
  authorizationScopeDigest,
  buildRequestBinding,
  canonicalize,
  checkCompatibility,
  checkManifestSubmission,
  contextEnvelopeDigest,
  deriveApprovalRequest,
  descriptorDigest,
  executeFenceApprovalOperation,
  executeHttpEventOperation,
  executionContextDigest,
  executeSnapshotOperation,
  executionContextMaterial,
  externalSubjectMaterial,
  fieldProjectionMaterial,
  httpBodyDigest,
  mapError,
  normalizeSemanticHeaders,
  principalContextMaterial,
  rawEnvelopeDigest,
  registrationFactsDigest,
  requestBindingDigest,
  restoreAsyncContextRecord,
  resourceFactsDigest,
  semanticHeadersDigest,
  signWorkloadRegistrationDescriptor,
  validateActionInvocation,
  validateAuthorizationScope,
  validateEffectiveAction,
  validateActorContext,
  validateDelegationChain,
  validateDescriptor,
  validateManifest,
  validateManifestSet,
  validateNamespaceOwnership,
  validateRegistrationFacts,
  validateResourceFacts,
  validateUrn,
  verifyAsyncContextRecord,
  verifyActorAssertion,
  verifyContextEnvelope,
  verifyRequestBinding,
  verifyWorkloadRegistrationDescriptor,
} from "@foundation/sdk-core";

const goldenDocument = JSON.parse(await readFile(process.argv[2], "utf8"));
const TEST_TIME = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const TEST_TRUST_PROFILE = "fc01b-independent-test-only-trust-view-v1";
const TEST_KEY_FIELDS = [
  "test_only", "kid", "root_id", "issuer", "usages", "public_key_jwk",
  "not_before", "valid_until", "state", "key_revision",
];
function isRecord(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function exactKeys(value, expected) {
  const actual = Object.keys(value);
  return actual.length === expected.length && expected.every((key) => Object.hasOwn(value, key));
}
function parseTestTime(value) {
  if (typeof value !== "string" || !TEST_TIME.test(value)) {
    throw new ContractError("invalid_request", "test-only time must use YYYY-MM-DDTHH:mm:ss.sssZ");
  }
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds) || new Date(milliseconds).toISOString() !== value) {
    throw new ContractError("invalid_request", "invalid test-only time");
  }
  return new Date(milliseconds);
}
class TrustView {
  #keys = new Map();
  constructor(value) {
    if (!isRecord(value) || !exactKeys(value, ["test_only", "profile", "warning", "keys"])) {
      throw new ContractError("invalid_request", "test-only trust view has forbidden or missing members");
    }
    if (value.test_only !== true || value.profile !== TEST_TRUST_PROFILE) {
      throw new ContractError("invalid_request", "test-only trust profile marker is required");
    }
    if (typeof value.warning !== "string" || !value.warning.includes("not a production TrustBundle")) {
      throw new ContractError("invalid_request", "test-only trust warning is required");
    }
    if (!Array.isArray(value.keys) || value.keys.length === 0) {
      throw new ContractError("invalid_request", "test-only trust keys must be non-empty");
    }
    for (const entry of value.keys) {
      if (!isRecord(entry) || !exactKeys(entry, TEST_KEY_FIELDS) || entry.test_only !== true) {
        throw new ContractError("invalid_request", "test-only SigningKey fixture is not closed");
      }
      if (typeof entry.kid !== "string" || this.#keys.has(entry.kid)) {
        throw new ContractError("invalid_request", "test-only SigningKey kid is invalid or duplicated");
      }
      if (!Array.isArray(entry.usages) || entry.usages.some((usage) => typeof usage !== "string")) {
        throw new ContractError("invalid_request", "test-only SigningKey usages must be strings");
      }
      this.#keys.set(entry.kid, entry);
    }
  }
  getWorkloadRegistrationKey(kid, context) {
    const entry = this.#keys.get(kid);
    if (entry === undefined) {
      throw new ContractError("unauthenticated", "unknown local test-only kid");
    }
    const notBefore = parseTestTime(entry.not_before).getTime();
    const validUntil = parseTestTime(entry.valid_until).getTime();
    if (
      entry.issuer !== context.issuer
      || !entry.usages.includes("CONTENT")
      || entry.usages.includes("ATTESTATION")
      || entry.usages.includes("FENCE_ATTESTATION")
      || entry.state !== "ACTIVE"
      || !(notBefore <= context.effectiveNow.getTime() && context.effectiveNow.getTime() < validUntil)
    ) {
      throw new ContractError("unauthenticated", "test-only SigningKey is not eligible for Descriptor content verification");
    }
    return entry.public_key_jwk;
  }
}

const workloadJwsResults = [];
for (const vector of goldenDocument.vectors) {
  const result = {
    vector_id: vector.vector_id,
    accepted: false,
    error_code: null,
    canonical_hex: null,
    digest: null,
    jws: null,
    verified_kids: null,
  };
  try {
    if (vector.operation === "workload_jws_sign") {
      const descriptor = signWorkloadRegistrationDescriptor(vector.input.value, {
        privateKeyJwk: vector.input.test_only_private_jwk,
        kid: vector.input.kid,
        typ: vector.input.typ,
      });
      const preimage = Object.fromEntries([
        "contract_version", "manifest_digest", "registration_revision",
        "schema", "workload_id", "workload_key_thumbprint",
      ].map((field) => [field, descriptor[field]]));
      Object.assign(result, {
        accepted: true,
        canonical_hex: Buffer.from(canonicalize(preimage)).toString("hex"),
        digest: descriptor.descriptor_digest,
        jws: descriptor.signatures,
      });
    } else if (vector.operation === "workload_jws_verify") {
      const verified = verifyWorkloadRegistrationDescriptor(vector.input.value, {
        trustView: new TrustView(vector.input.test_only_trust),
        issuer: vector.input.issuer,
        effectiveNow: parseTestTime(vector.input.effective_now),
      });
      Object.assign(result, {
        accepted: true,
        canonical_hex: Buffer.from(verified.payload).toString("hex"),
        digest: verified.descriptorDigest,
        jws: verified.descriptor.signatures,
        verified_kids: verified.verifiedKids,
      });
    } else {
      throw new ContractError("invalid_request", "unsupported JWS operation");
    }
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  }
  for (const [field, expected] of Object.entries(vector.expected)) {
    assert.ok(Object.hasOwn(result, field), `${vector.vector_id}:${field}`);
    assert.ok(isDeepStrictEqual(result[field], expected), `${vector.vector_id}:${field}`);
  }
  workloadJwsResults.push(result);
}
const workloadJwsAccepted = workloadJwsResults.filter((item) => item.accepted).length;

const registrationDocument = JSON.parse(await readFile(process.argv[3], "utf8"));
const registrationResults = [];
for (const vector of registrationDocument.vectors) {
  const inputs = vector.input;
  assert.ok(vector.operation === "registration_facts_read" || vector.operation === "registration_facts_execute");
  const result = { vector_id: vector.vector_id, canonical_hex: null, digest: null, accepted: false, error_code: null };
  try {
    const facts = validateRegistrationFacts(inputs.value, { expectedManifestDigest: inputs.expected_manifest_digest, expectedWorkloadId: inputs.expected_workload_id, registrationFactsDigest: inputs.registration_facts_digest, executable: vector.operation === "registration_facts_execute" });
    result.canonical_hex = Buffer.from(canonicalize(facts)).toString("hex");
    result.digest = registrationFactsDigest(facts);
    result.accepted = true;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  }
  const expected = vector.expected;
  assert.equal(result.accepted, expected.accepted, vector.vector_id);
  assert.equal(result.error_code, expected.error_code, vector.vector_id);
  if (result.accepted) {
    assert.equal(result.canonical_hex, expected.canonical_hex, vector.vector_id);
    assert.equal(result.digest, expected.digest, vector.vector_id);
  } else {
    assert.equal(result.canonical_hex, null, vector.vector_id);
    assert.equal(result.digest, null, vector.vector_id);
  }
  registrationResults.push(result);
}
assert.equal(registrationResults.length, 25);
assert.equal(new Set(registrationResults.map((item) => item.vector_id)).size, 25);
const registrationAccepted = registrationResults.filter((item) => item.accepted).length;
assert.equal(registrationAccepted, 7);

const manifestDocument = JSON.parse(await readFile(process.argv[4], "utf8"));
const manifestResults = [];
function projection(vector) {
  const result = { vector_id: vector.vector_id, canonical_hex: null, digest: null, accepted: false, error_code: null };
  if (vector.operation === "manifest_submission") result.status = null;
  if (vector.operation === "approval_request_derive") Object.assign(result, { operation_digest: null, payload_digest: null });
  return result;
}
for (const vector of manifestDocument.vectors) {
  const operation = vector.operation;
  const inputs = vector.input;
  const result = projection(vector);
  try {
    if (operation === "manifest_validate") {
      const checked = validateManifest(inputs.value, {
        registeredExtensionNamespaces: inputs.registered_extension_namespaces ?? [],
        namespaceOwnerships: inputs.namespace_ownerships ?? [],
        effectiveNow: inputs.effective_now,
      });
      Object.assign(result, { canonical_hex: Buffer.from(checked.canonical).toString("hex"), digest: checked.digest });
    } else if (operation === "manifest_submission") {
      result.status = checkManifestSubmission(inputs.value, inputs.existing).status;
    } else if (operation === "manifest_set_validate") {
      const checked = validateManifestSet(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(checked.canonical).toString("hex"), digest: checked.digest });
    } else if (operation === "effective_action_validate") {
      const checked = validateEffectiveAction(inputs.value, {
        manifest: inputs.manifest,
        policyApprovalRequired: inputs.policy_approval_required ?? false,
        hookApprovalRequired: inputs.hook_approval_required ?? false,
        approvalRequestEffective: inputs.approval_request_effective,
        registeredExtensionNamespaces: inputs.registered_extension_namespaces ?? [],
        namespaceOwnerships: inputs.namespace_ownerships ?? [],
        effectiveNow: inputs.effective_now,
      });
      Object.assign(result, { canonical_hex: Buffer.from(checked.canonical).toString("hex"), digest: checked.digest });
    } else if (operation === "approval_request_derive") {
      const derived = deriveApprovalRequest({
        targetScopeDigest: inputs.target_scope_digest,
        approvalRequestAction: inputs.approval_request_action,
        approvalOperation: inputs.approval_operation,
        targetFieldProjection: inputs.target_field_projection,
        approvalRequestFieldProjection: inputs.approval_request_field_projection,
      });
      Object.assign(result, { canonical_hex: Buffer.from(derived.operationCanonical).toString("hex"), digest: derived.operationDigest, operation_digest: derived.operationDigest, payload_digest: derived.payloadDigest });
    } else if (operation === "urn_validate") {
      result.canonical_hex = Buffer.from(validateUrn(inputs.kind, inputs.value), "utf8").toString("hex");
    } else if (operation === "namespace_validate") {
      const checked = validateNamespaceOwnership(inputs.ownership, { kind: inputs.kind, value: inputs.value, effectiveNow: inputs.effective_now });
      result.canonical_hex = Buffer.from(checked.namespace, "utf8").toString("hex");
    } else {
      throw new ContractError("invalid_request", "unsupported installed Manifest operation");
    }
    result.accepted = true;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  } finally {
    if (!result.accepted) {
      result.canonical_hex = null;
      result.digest = null;
      for (const field of ["status", "operation_digest", "payload_digest"]) {
        if (Object.hasOwn(result, field)) result[field] = null;
      }
    }
  }
  for (const [field, value] of Object.entries(vector.expected)) assert.deepEqual(result[field], value, `${vector.vector_id}:${field}`);
  if (!result.accepted) {
    for (const field of ["canonical_hex", "digest", "status", "operation_digest", "payload_digest"]) {
      if (Object.hasOwn(result, field)) assert.equal(result[field], null, `${vector.vector_id}:${field}`);
    }
  }
  assert.deepEqual(vector.forbidden_side_effects, ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"]);
  manifestResults.push(result);
}
assert.equal(manifestResults.length, 103);
assert.equal(new Set(manifestResults.map((item) => item.vector_id)).size, 103);
const manifestAccepted = manifestResults.filter((item) => item.accepted).length;
assert.equal(manifestAccepted, 27);

const identityDocument = JSON.parse(await readFile(process.argv[5], "utf8"));
class ActorTrust {
  constructor(value) {
    assert.equal(value.test_only, true);
    this.value = value;
  }
  getActorAssertionKey(kid, context) {
    if (kid !== this.value.kid || context.issuer !== this.value.issuer) {
      throw new ContractError("integrity_error", "actor trust fixture mismatch");
    }
    return structuredClone(this.value.public_key_jwk);
  }
}
class DelegationTrust {
  constructor(value) {
    assert.equal(value.test_only, true);
    this.keys = value.keys;
  }
  getDelegationProofKey(kid, context) {
    const value = this.keys[kid];
    if (value === undefined) throw new ContractError("integrity_error", "delegation trust fixture mismatch");
    if (context.issuer !== value.issuer) throw new ContractError("unauthenticated", "delegation issuer is not registered");
    return [structuredClone(value.public_key_jwk), value.signer_principal_digest, value.signer_workload_id];
  }
}
function identityProjection(vector) {
  const result = { vector_id: vector.vector_id, canonical_hex: null, digest: null, accepted: false, error_code: null };
  if (vector.operation === "actor_context_validate") Object.assign(result, { actor_context_digest: null, execution_digest: null });
  if (vector.operation === "actor_assertion_verify") Object.assign(result, { actor_assertion_reference: null, actor_context_digest: null, execution_digest: null, verified_kid: null });
  if (vector.operation === "delegation_validate") Object.assign(result, { chain_digest: null, chain_refs: null, remaining_depth: null });
  return result;
}
const identityResults = [];
for (const vector of identityDocument.vectors) {
  const operation = vector.operation;
  const inputs = vector.input;
  const result = identityProjection(vector);
  try {
    if (operation === "principal_context_digest") {
      const value = principalContextMaterial(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest });
    } else if (operation === "execution_context_digest") {
      const value = executionContextMaterial(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest });
    } else if (operation === "external_subject_digest") {
      const value = externalSubjectMaterial(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest });
    } else if (operation === "field_projection_digest") {
      const value = fieldProjectionMaterial(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest });
    } else if (operation === "actor_assertion_digest") {
      const value = actorAssertionMaterial(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest });
    } else if (operation === "actor_context_validate") {
      const value = validateActorContext(inputs.value);
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest, actor_context_digest: value.digest, execution_digest: executionContextDigest(value.value.execution) });
    } else if (operation === "actor_assertion_verify") {
      const value = verifyActorAssertion(inputs.value, {
        trustView: new ActorTrust(inputs.test_only_trust),
        expectedIssuer: inputs.expected_issuer,
        expectedAudiences: inputs.expected_audiences,
        effectiveNow: new Date(inputs.effective_now),
      });
      Object.assign(result, { digest: value.assertionDigest, actor_assertion_reference: value.reference, actor_context_digest: value.actorContextDigest, execution_digest: value.executionDigest, verified_kid: value.verifiedKid });
    } else if (operation === "delegation_validate") {
      const value = validateDelegationChain(inputs.grants, {
        trustView: new DelegationTrust(inputs.test_only_proof_trust),
        expectedAudiences: inputs.expected_audiences,
        currentStates: inputs.current_states,
        principalBindings: inputs.principal_bindings,
        effectiveNow: new Date(inputs.effective_now),
        ...(inputs.revoked_delegation_ids === undefined ? {} : { revokedDelegationIds: inputs.revoked_delegation_ids }),
      });
      Object.assign(result, { canonical_hex: Buffer.from(value.canonical).toString("hex"), digest: value.digest, chain_digest: value.digest, chain_refs: value.projection.chain_refs, remaining_depth: value.projection.remaining_depth });
    } else {
      throw new ContractError("invalid_request", "unsupported installed identity operation");
    }
    result.accepted = true;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  } finally {
    if (!result.accepted) {
      for (const field of ["canonical_hex", "digest", "actor_assertion_reference", "actor_context_digest", "chain_digest", "chain_refs", "execution_digest", "remaining_depth", "verified_kid"]) {
        if (Object.hasOwn(result, field)) result[field] = null;
      }
    }
  }
  for (const [field, value] of Object.entries(vector.expected)) assert.deepEqual(result[field], value, `${vector.vector_id}:${field}`);
  assert.deepEqual(vector.forbidden_side_effects, ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"]);
  identityResults.push(result);
}
assert.equal(identityResults.length, 64);
assert.equal(new Set(identityResults.map((item) => item.vector_id)).size, 64);
const identityAccepted = identityResults.filter((item) => item.accepted).length;
assert.equal(identityAccepted, 14);
const contextDocument = JSON.parse(await readFile(process.argv[6], "utf8"));
class ContextTrust {
  constructor(value) {
    assert.equal(value.test_only, true);
    assert.match(value.warning, /not a production TrustBundle/);
    this.value = value;
  }
  getContextEnvelopeKey(kid, context) {
    assert.equal(context.issuer, this.value.issuer);
    assert.equal(context.workloadId, this.value.workload_id);
    const key = this.value.keys[kid];
    if (key === undefined) throw new ContractError("unauthenticated", "context key is not registered");
    return structuredClone(key);
  }
  getAsyncContextRecordKey(kid, context) {
    assert.equal(context.workloadId, this.value.workload_id);
    const key = this.value.keys[kid];
    if (key === undefined) throw new ContractError("unauthenticated", "async record key is not registered");
    return structuredClone(key);
  }
}
function contextOptions(inputs) {
  return {
    effectiveAction: inputs.effective_action,
    resourceDescriptor: inputs.resource_descriptor,
    declaredFields: inputs.declared_fields,
    ...(inputs.expected_resource_instance_digest === undefined
      ? {}
      : { expectedResourceInstanceDigest: inputs.expected_resource_instance_digest }),
  };
}
function contextProjection(vector) {
  const result = { vector_id: vector.vector_id, canonical_hex: null, digest: null, accepted: false, error_code: null };
  if (vector.operation === "context_envelope_validate") {
    Object.assign(result, { jti: null, raw_envelope_digest: null, request_binding_digest: null, scope_digest: null, verified_kid: null });
  } else if (vector.operation === "replay_consume") {
    result.jti = null;
  } else if (vector.operation === "async_context_validate" || vector.operation === "async_context_restore") {
    Object.assign(result, { record_digest: null, verified_kid: null });
  }
  return result;
}
const contextResults = [];
for (const vector of contextDocument.vectors) {
  const operation = vector.operation;
  const inputs = vector.input;
  const result = contextProjection(vector);
  try {
    if (operation === "semantic_headers_digest") {
      Object.assign(result, {
        canonical_hex: Buffer.from(canonicalize(normalizeSemanticHeaders(inputs.headers))).toString("hex"),
        digest: semanticHeadersDigest(inputs.headers),
      });
    } else if (operation === "raw_envelope_digest") {
      result.digest = rawEnvelopeDigest(inputs.jws);
    } else if (operation === "http_body_digest") {
      const raw = Buffer.from(inputs.raw_base64, "base64");
      const body = HttpBody.create(raw, inputs.content_type);
      assert.equal(body.digest, httpBodyDigest(raw));
      result.digest = body.digest;
    } else if (operation === "request_binding_build" || operation === "request_binding_validate") {
      const request = {
        method: inputs.method,
        uri: inputs.uri,
        body: HttpBody.create(Buffer.from(inputs.raw_base64, "base64"), inputs.content_type),
        semanticHeaders: inputs.semantic_headers,
        operationDigest: inputs.operation_digest,
      };
      if (operation === "request_binding_build") {
        const binding = buildRequestBinding(request);
        Object.assign(result, { canonical_hex: Buffer.from(canonicalize(binding)).toString("hex"), digest: requestBindingDigest(binding) });
      } else {
        result.digest = verifyRequestBinding(inputs.value, request);
      }
    } else if (operation === "resource_facts_validate") {
      const facts = validateResourceFacts(inputs.value, { resourceDescriptor: inputs.resource_descriptor });
      assert.equal(facts.digest, resourceFactsDigest(inputs.value, { resourceDescriptor: inputs.resource_descriptor }));
      Object.assign(result, { canonical_hex: Buffer.from(facts.canonical).toString("hex"), digest: facts.digest });
    } else if (operation === "authorization_scope_validate") {
      const scope = validateAuthorizationScope(inputs.value, contextOptions(inputs));
      assert.equal(scope.digest, authorizationScopeDigest(inputs.value, contextOptions(inputs)));
      Object.assign(result, { canonical_hex: Buffer.from(scope.canonical).toString("hex"), digest: scope.digest });
    } else if (operation === "action_invocation_validate") {
      const checked = verifyContextEnvelope(inputs.jws, {
        trustView: new ContextTrust(inputs.test_only_trust),
        ...contextOptions(inputs),
        expectedIssuer: inputs.expected_issuer,
        expectedWorkloadId: inputs.expected_workload_id,
        expectedAudience: inputs.expected_audience,
        effectiveNow: new Date(inputs.effective_now),
      });
      const invocation = validateActionInvocation(inputs.value, { verifiedScope: checked.authorizationScope });
      assert.equal(invocation.scopeDigest, checked.scope.digest);
      Object.assign(result, { canonical_hex: Buffer.from(checked.scope.canonical).toString("hex"), digest: invocation.scopeDigest });
    } else if (operation === "scope_attenuate") {
      const scope = attenuateAuthorizationScope(inputs.parent, inputs.child, contextOptions(inputs));
      assert.equal(scope.digest, authorizationScopeDigest(scope.value, contextOptions(inputs)));
      Object.assign(result, { canonical_hex: Buffer.from(scope.canonical).toString("hex"), digest: scope.digest });
    } else if (operation === "context_envelope_validate") {
      const checked = verifyContextEnvelope(inputs.jws, {
        trustView: new ContextTrust(inputs.test_only_trust),
        ...contextOptions(inputs),
        expectedIssuer: inputs.expected_issuer,
        expectedWorkloadId: inputs.expected_workload_id,
        expectedAudience: inputs.expected_audience,
        effectiveNow: new Date(inputs.effective_now),
        ...(inputs.enforce_time === undefined ? {} : { enforceTime: inputs.enforce_time }),
      });
      assert.equal(checked.payloadDigest, contextEnvelopeDigest(checked.payload));
      Object.assign(result, {
        jti: checked.payload.jti,
        raw_envelope_digest: checked.rawEnvelopeDigest,
        request_binding_digest: checked.requestBindingDigest,
        scope_digest: checked.scope.digest,
        verified_kid: checked.verifiedKid,
      });
    } else if (operation === "replay_consume") {
      const effectiveNow = new Date(inputs.effective_now);
      const checked = verifyContextEnvelope(inputs.jws, {
        trustView: new ContextTrust(inputs.test_only_trust),
        ...contextOptions(inputs),
        expectedIssuer: inputs.expected_issuer,
        expectedWorkloadId: inputs.expected_workload_id,
        expectedAudience: inputs.expected_audience,
        effectiveNow,
      });
      const store = new InMemoryReplayStore({ unavailable: inputs.store_unavailable === true, initialRecords: inputs.records });
      const record = new ReplayGuard(store).consume(checked, { effectiveNow });
      if (record !== undefined && record !== null) {
        assert.equal(record.jti, checked.payload.jti);
        result.jti = record.jti;
      }
    } else if (operation === "nonce_consume") {
      const store = new InMemoryNonceStore({ unavailable: inputs.store_unavailable === true, initialRecords: inputs.records });
      store.consume({
        purpose: inputs.purpose,
        nonce: inputs.nonce,
        validUntil: new Date(inputs.valid_until),
        effectiveNow: new Date(inputs.effective_now),
      });
    } else if (operation === "async_context_validate" || operation === "async_context_restore") {
      const options = {
        trustView: new ContextTrust(inputs.test_only_trust),
        ...contextOptions(inputs),
        expectedOriginalWorkloadId: inputs.expected_original_workload_id,
        effectiveNow: new Date(inputs.effective_now),
      };
      const checked = operation === "async_context_restore"
        ? restoreAsyncContextRecord(inputs.value, { ...options, currentActor: inputs.current_actor })
        : verifyAsyncContextRecord(inputs.value, options);
      assert.equal(checked.digest, asyncContextRecordDigest(checked.record));
      Object.assign(result, {
        canonical_hex: Buffer.from(checked.canonical).toString("hex"),
        digest: checked.digest,
        record_digest: checked.digest,
        verified_kid: checked.verifiedKids[0],
      });
    } else {
      throw new ContractError("invalid_request", "unsupported installed Context operation");
    }
    result.accepted = true;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  } finally {
    if (!result.accepted) {
      for (const field of ["canonical_hex", "digest", "jti", "raw_envelope_digest", "request_binding_digest", "scope_digest", "record_digest", "verified_kid"]) {
        if (Object.hasOwn(result, field)) result[field] = null;
      }
    }
  }
  for (const [field, value] of Object.entries(vector.expected)) {
    assert.deepEqual(result[field], value, `${vector.vector_id}:${field}`);
  }
  if (!result.accepted) {
    for (const field of ["canonical_hex", "digest", "jti", "raw_envelope_digest", "request_binding_digest", "scope_digest", "record_digest", "verified_kid"]) {
      if (Object.hasOwn(result, field)) assert.equal(result[field], null, `${vector.vector_id}:${field}`);
    }
  }
  assert.deepEqual(vector.forbidden_side_effects, ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"]);
  contextResults.push(result);
}
assert.equal(contextResults.length, 58);
assert.equal(new Set(contextResults.map((item) => item.vector_id)).size, 58);
const contextAccepted = contextResults.filter((item) => item.accepted).length;
assert.equal(contextAccepted, 16);
const snapshotDocument = JSON.parse(await readFile(process.argv[7], "utf8"));
assert.equal(snapshotDocument.source_id, "vectors.snapshot.v1");
assert.equal(snapshotDocument.test_only, true);
assert.equal(snapshotDocument.production_trust_bundle, "UNCOVERED");
const snapshotSignedOperations = new Set([
  "bootstrap_pin_validate", "identity_snapshot_validate", "policy_attestation_validate",
  "registration_snapshot_validate", "revocation_validate", "root_rotation_verify",
  "snapshot_head_validate", "trust_bundle_validate",
]);
const snapshotResults = [];
let snapshotMismatches = 0;
for (const vector of snapshotDocument.vectors) {
  const operation = vector.operation;
  const result = { vector_id: vector.vector_id, canonical_hex: null, digest: null, accepted: false, error_code: null };
  if (snapshotSignedOperations.has(operation)) result.verified_kid = null;
  else if (operation === "revocation_page_apply") result.next_cursor = null;
  try {
    const material = executeSnapshotOperation(operation, vector.input);
    Object.assign(result, {
      canonical_hex: material.canonical === null ? null : Buffer.from(material.canonical).toString("hex"),
      digest: material.digest,
      accepted: true,
      error_code: null,
    });
    if (Object.hasOwn(result, "verified_kid")) result.verified_kid = material.verifiedKid;
    if (Object.hasOwn(result, "next_cursor")) result.next_cursor = material.nextCursor;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  }
  for (const [field, value] of Object.entries(vector.expected)) {
    if (!isDeepStrictEqual(result[field], value)) snapshotMismatches += 1;
  }
  if (!isDeepStrictEqual(vector.forbidden_side_effects, ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"])) {
    snapshotMismatches += 1;
  }
  snapshotResults.push(result);
}
const snapshotAccepted = snapshotResults.filter((item) => item.accepted).length;
assert.equal(snapshotResults.length, snapshotDocument.vectors.length);
assert.equal(new Set(snapshotResults.map((item) => item.vector_id)).size, snapshotResults.length);
function checkExpected(vectors, results) {
  assert.equal(results.length, vectors.length);
  assert.equal(new Set(results.map((item) => item.vector_id)).size, results.length);
  for (let index = 0; index < vectors.length; index += 1) {
    const vector = vectors[index];
    const result = results[index];
    for (const [field, value] of Object.entries(vector.expected)) {
      if (field === "equivalent_to") continue;
      if (field === "digest_not_equal") {
        assert.notDeepEqual(result.digest, value, `${vector.vector_id}:${field}`);
        continue;
      }
      assert.deepEqual(result[field], value, `${vector.vector_id}:${field}`);
    }
    if (Object.hasOwn(vector, "forbidden_side_effects")) {
      assert.deepEqual(vector.forbidden_side_effects, ["business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"]);
    }
  }
  return results.filter((item) => item.accepted).length;
}

function assertUnicodeScalars(value) {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) throw new ContractError("invalid_request", "lone UTF-16 surrogate");
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new ContractError("invalid_request", "lone UTF-16 surrogate");
    }
  }
}

function checkRawNode(node) {
  if (node.type === "Object") {
    const keys = new Set();
    for (const member of node.members) {
      assert.equal(member.name.type, "String");
      assertUnicodeScalars(member.name.value);
      if (keys.has(member.name.value)) throw new ContractError("invalid_request", "duplicate object key");
      keys.add(member.name.value);
      checkRawNode(member.value);
    }
  } else if (node.type === "Array") {
    for (const element of node.elements) checkRawNode(element.value);
  } else if (node.type === "String") {
    assertUnicodeScalars(node.value);
  } else if (node.type === "Number") {
    if (!Number.isFinite(node.value)) throw new ContractError("invalid_request", "non-finite number");
  }
}

function parseRawJson(raw) {
  let source;
  try {
    source = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  } catch {
    throw new ContractError("invalid_request", "invalid UTF-8");
  }
  if (source.charCodeAt(0) === 0xfeff) throw new ContractError("invalid_request", "BOM is forbidden");
  let document;
  try {
    document = parse(source, { ranges: true });
  } catch {
    throw new ContractError("invalid_request", "malformed JSON");
  }
  checkRawNode(document.body);
  return evaluate(document);
}

const compatibilityDocument = JSON.parse(await readFile(process.argv[8], "utf8"));
const compatibilityResults = compatibilityDocument.vectors.map((vector) => {
  const result = { vector_id: vector.vector_id, accepted: false, error_code: null };
  try {
    const checked = checkCompatibility(vector.input);
    result.accepted = checked.accepted;
    result.error_code = checked.error_code;
    if (checked.reason !== null && checked.reason !== undefined) result.reason = checked.reason;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  }
  return result;
});
const compatibilityAccepted = checkExpected(compatibilityDocument.vectors, compatibilityResults);
assert.equal(compatibilityResults.length, 11);
assert.equal(compatibilityAccepted, 3);

const jcsDocument = JSON.parse(await readFile(process.argv[9], "utf8"));
const jcsResults = jcsDocument.vectors.map((vector) => {
  const result = { vector_id: vector.vector_id, accepted: false, error_code: null, canonical_hex: null };
  try {
    const inputs = vector.input;
    const value = inputs.raw_base64 === undefined
      ? inputs.value
      : parseRawJson(new Uint8Array(Buffer.from(inputs.raw_base64, "base64")));
    result.canonical_hex = Buffer.from(canonicalize(value)).toString("hex");
    result.accepted = true;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  }
  return result;
});
const jcsAccepted = checkExpected(jcsDocument.vectors, jcsResults);
assert.equal(jcsResults.length, 16);
assert.equal(jcsAccepted, 9);

const workloadDocument = JSON.parse(await readFile(process.argv[10], "utf8"));
const preimageFields = ["schema", "contract_version", "workload_id", "registration_revision", "manifest_digest", "workload_key_thumbprint"];
const workloadResults = workloadDocument.vectors.map((vector) => {
  const result = { vector_id: vector.vector_id, accepted: false, error_code: null, canonical_hex: null, digest: null };
  try {
    const operation = vector.operation;
    const inputs = vector.input;
    const value = inputs.value;
    if (operation === "descriptor") {
      const candidate = inputs.raw_base64 === undefined
        ? value
        : new Uint8Array(Buffer.from(inputs.raw_base64, "base64"));
      const parsed = validateDescriptor(candidate, { full: vector.form === "full" });
      const preimage = Object.fromEntries(preimageFields.map((field) => [field, parsed[field]]));
      result.canonical_hex = Buffer.from(canonicalize(preimage)).toString("hex");
      result.digest = descriptorDigest(preimage);
      result.accepted = true;
    } else if (operation === "digest") {
      result.canonical_hex = Buffer.from(canonicalize(value)).toString("hex");
      result.digest = descriptorDigest(value, vector.domain === undefined ? {} : { domain: vector.domain });
      result.accepted = true;
    } else if (operation === "digest_without_separator") {
      const correct = descriptorDigest(value);
      const canonical = Buffer.from(canonicalize(value));
      const wrong = `sha256:${createHash("sha256").update(String(value.schema)).update(canonical).digest("hex")}`;
      assert.notEqual(correct, wrong);
      result.error_code = "integrity_error";
      result.digest_not_equal = correct;
    } else {
      throw new ContractError("invalid_request", "unsupported installed Workload operation");
    }
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  }
  return result;
});
const workloadAccepted = checkExpected(workloadDocument.vectors, workloadResults);
assert.equal(workloadResults.length, 28);
assert.equal(workloadAccepted, 11);

const problemDocument = JSON.parse(await readFile(process.argv[11], "utf8"));
const problemResults = problemDocument.vectors.map((vector) => {
  const result = { vector_id: vector.vector_id, accepted: false, error_code: null, response: null, status: null };
  try {
    result.response = mapError(vector.input);
    result.status = result.response.body.status;
    result.accepted = true;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  }
  return result;
});
const problemAccepted = checkExpected(problemDocument.vectors, problemResults);
assert.equal(problemResults.length, 15);
assert.equal(problemAccepted, 5);

const fenceDocument = JSON.parse(await readFile(process.argv[12], "utf8"));
const fenceResults = fenceDocument.vectors.map((vector) => {
  const result = { vector_id: vector.vector_id, accepted: false, error_code: null, canonical_hex: null, digest: null };
  try {
    const material = executeFenceApprovalOperation(vector.operation, { ...vector.input, signer: () => "fixture.signature.part" });
    result.canonical_hex = Buffer.from(material.canonical).toString("hex");
    result.digest = material.digest;
    result.accepted = true;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  }
  return result;
});
const fenceAccepted = checkExpected(fenceDocument.vectors, fenceResults);
assert.equal(fenceResults.length, 46);
assert.equal(fenceAccepted, 18);

const httpDocument = JSON.parse(await readFile(process.argv[13], "utf8"));
const httpResults = httpDocument.vectors.map((vector) => {
  const result = { vector_id: vector.vector_id, accepted: false, error_code: null, canonical_hex: null, digest: null };
  try {
    const material = executeHttpEventOperation(vector.operation, vector.input);
    result.canonical_hex = Buffer.from(material.canonical).toString("hex");
    result.digest = material.digest;
    result.accepted = true;
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    result.error_code = error.error_code;
  }
  return result;
});
const httpAccepted = checkExpected(httpDocument.vectors, httpResults);
assert.equal(httpResults.length, 80);
assert.equal(httpAccepted, 26);

const goldenVerifyResult = workloadJwsResults.find((item) => item.vector_id === "workload.jws.golden.verify-one");
console.log(JSON.stringify({ status: "PASS", signature_golden: true, digest: goldenVerifyResult.digest,
  workload_jws: { vectors: workloadJwsResults.length, accepted: workloadJwsAccepted, rejected: workloadJwsResults.length - workloadJwsAccepted },
  registration_facts: { vectors: registrationResults.length, accepted: registrationAccepted, rejected: registrationResults.length - registrationAccepted },
  manifest: { vectors: manifestResults.length, accepted: manifestAccepted, rejected: manifestResults.length - manifestAccepted },
  identity_context: { vectors: identityResults.length, accepted: identityAccepted, rejected: identityResults.length - identityAccepted },
  context_envelope: { vectors: contextResults.length, accepted: contextAccepted, rejected: contextResults.length - contextAccepted },
  snapshot: { vectors: snapshotResults.length, accepted: snapshotAccepted, rejected: snapshotResults.length - snapshotAccepted, mismatches: snapshotMismatches },
  compatibility: { vectors: compatibilityResults.length, accepted: compatibilityAccepted, rejected: compatibilityResults.length - compatibilityAccepted },
  jcs: { vectors: jcsResults.length, accepted: jcsAccepted, rejected: jcsResults.length - jcsAccepted },
  workload_registration: { vectors: workloadResults.length, accepted: workloadAccepted, rejected: workloadResults.length - workloadAccepted },
  problem: { vectors: problemResults.length, accepted: problemAccepted, rejected: problemResults.length - problemAccepted },
  fence_approval: { vectors: fenceResults.length, accepted: fenceAccepted, rejected: fenceResults.length - fenceAccepted },
  http_events: { vectors: httpResults.length, accepted: httpAccepted, rejected: httpResults.length - httpAccepted }}));
'''


POLICY_ORACLE_CONSUMER = r'''
import base64
import json
import sys

from foundation_sdk import execute_policy_operation
from foundation_sdk import policy as policy_module

payload = json.load(sys.stdin)
previous_clock = policy_module._TEST_CLOCK
policy_module._TEST_CLOCK = lambda: 0.0
try:
    results = [
        execute_policy_operation(base64.b64decode(item["raw"], validate=True))
        for item in payload
    ]
finally:
    policy_module._TEST_CLOCK = previous_clock
print(json.dumps(results, ensure_ascii=False, separators=(",", ":")))
'''


POLICY_ORACLE_NODE_CONSUMER = r'''
import fs from "node:fs";

const dispatcher = await import("@foundation/sdk-core");
const payload = JSON.parse(fs.readFileSync(0, "utf8"));
const originalNow = performance.now;
performance.now = () => 0;
let results;
try {
  results = payload.map((item) => dispatcher.executePolicyOperation(Buffer.from(item.raw, "base64")));
} finally {
  performance.now = originalNow;
}
process.stdout.write(JSON.stringify(results));
'''


POLICY_CLOCK_CONTROL_CONSUMER = r'''
import base64
import json
import sys

from foundation_sdk import execute_policy_operation
from foundation_sdk import policy as policy_module

payload = json.load(sys.stdin)
ticks = iter((0.0, 1.0))
previous_clock = policy_module._TEST_CLOCK
policy_module._TEST_CLOCK = lambda: next(ticks, 1.0)
try:
    results = [
        execute_policy_operation(base64.b64decode(item["raw"], validate=True))
        for item in payload
    ]
finally:
    policy_module._TEST_CLOCK = previous_clock
print(json.dumps(results, ensure_ascii=False, separators=(",", ":")))
'''


POLICY_CLOCK_CONTROL_NODE_CONSUMER = r'''
import fs from "node:fs";

const dispatcher = await import("@foundation/sdk-core");
const payload = JSON.parse(fs.readFileSync(0, "utf8"));
const originalNow = performance.now;
let clockCalls = 0;
performance.now = () => (clockCalls++ === 0 ? 0 : 1000);
let results;
try {
  results = payload.map((item) => dispatcher.executePolicyOperation(Buffer.from(item.raw, "base64")));
} finally {
  performance.now = originalNow;
}
process.stdout.write(JSON.stringify(results));
'''


def _policy_oracle_plan(stage: str) -> dict[str, Any]:
    """The stage-owned oracle cases and the payload the consumers execute.

    A case whose fixture carries oracle controls expects a deadline clock
    injection, a named runtime fault or a budget measurement.  Those are
    harness injections that never enter the public request, so a published
    archive cannot reproduce them and the artifact-level oracle compares the
    remaining public-request cases only.  The excluded cases stay in the
    report instead of disappearing silently.
    """

    stage_cases = stage_oracle_cases(stage, repository=REPOSITORY)
    cases = [item for item in stage_cases if not item["oracle_controls"]]
    excluded = [
        {
            "case_id": item["case"]["case_id"],
            "controls": sorted(item["oracle_controls"]),
        }
        for item in stage_cases
        if item["oracle_controls"]
    ]
    payload = json.dumps(
        [
            {
                "case_id": item["case"]["case_id"],
                "raw": base64.b64encode(item["raw"]).decode("ascii"),
            }
            for item in cases
        ],
        separators=(",", ":"),
    )
    control_item = next(
        (
            item for item in cases
            if item["case"]["case_id"] == "case.rel-bundle-provenance-context"
        ),
        None,
    )
    if control_item is None:
        control_item = next(
            item for item in cases if item["case"]["expected"].get("accepted") is True
        )
    control_payload = json.dumps(
        [{
            "case_id": control_item["case"]["case_id"],
            "raw": base64.b64encode(control_item["raw"]).decode("ascii"),
        }],
        separators=(",", ":"),
    )
    return {
        "stage": stage,
        "cases": cases,
        "excluded": excluded,
        "stage_case_count": len(stage_cases),
        "payload": payload,
        "control_case_id": control_item["case"]["case_id"],
        "control_expected": control_item["case"]["expected"],
        "control_payload": control_payload,
    }


def _run_policy_oracle_consumer(
    command: list[str], *, cwd: Path, env: dict[str, str], payload: str
) -> list[Any]:
    completed = subprocess.run(
        command, cwd=cwd, env=env, input=payload, text=True, capture_output=True
    )
    if completed.returncode:
        raise RuntimeError(
            f"policy oracle consumer exited {completed.returncode}: {' '.join(command)}\n"
            f"stdout: {completed.stdout.strip()}\nstderr: {completed.stderr.strip()}"
        )
    try:
        results = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"policy oracle consumer did not return JSON: {completed.stdout.strip()!r}"
        ) from error
    if not isinstance(results, list):
        raise RuntimeError("policy oracle consumer did not return a result list")
    return results


def _policy_result_digest(results: list[Any]) -> str:
    encoded = json.dumps(
        results, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _policy_oracle_finding(
    artifact: str,
    rule: str,
    case_id: str | None,
    expected: Any,
    actual: Any,
    detail: str,
) -> dict[str, Any]:
    return {
        **_finding(artifact, rule, case_id or "policy-oracle", detail),
        "case_id": case_id,
        "expected": expected,
        "actual": actual,
    }


def _policy_oracle_findings(
    artifact: str, cases: list[dict[str, Any]], results: list[Any]
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if len(results) != len(cases):
        findings.append(
            _policy_oracle_finding(
                artifact,
                "policy_oracle_result_count",
                None,
                len(cases),
                len(results),
                f"expected {len(cases)} results, got {len(results)}",
            )
        )
        return findings
    for item, result in zip(cases, results, strict=True):
        case = item["case"]
        if not isinstance(result, dict):
            findings.append(
                _policy_oracle_finding(
                    artifact,
                    "policy_oracle_result_invalid",
                    case["case_id"],
                    case["expected"],
                    result,
                    f"dispatcher returned a non-object result: {result!r}",
                )
            )
            continue
        try:
            projected = project_oracle_result(
                case["operation"], result, case["expected"], []
            )
        except (OracleError, TypeError, ValueError) as error:
            findings.append(
                _policy_oracle_finding(
                    artifact,
                    "policy_oracle_result_invalid",
                    case["case_id"],
                    case["expected"],
                    result,
                    f"{error}: {result!r}",
                )
            )
            continue
        if projected != case["expected"]:
            findings.append(
                _policy_oracle_finding(
                    artifact,
                    "policy_oracle_mismatch",
                    case["case_id"],
                    case["expected"],
                    projected,
                    f"expected={case['expected']!r} actual={projected!r}",
                )
            )
    return findings


def _policy_clock_control_findings(
    artifact: str,
    plan: dict[str, Any],
    frozen_result: Any,
    advancing_result: Any,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    frozen_expected = plan["control_expected"]
    if not isinstance(frozen_result, dict) or frozen_result.get("accepted") is not True:
        findings.append(
            _policy_oracle_finding(
                artifact,
                "policy_clock_frozen_control_failed",
                plan["control_case_id"],
                frozen_expected,
                frozen_result,
                "the frozen-clock control must preserve the original accepted result",
            )
        )
    advancing_expected = {"accepted": False, "error_code": "invalid_request"}
    if (
        not isinstance(advancing_result, dict)
        or advancing_result.get("accepted") is not False
        or advancing_result.get("error_code") != "invalid_request"
    ):
        findings.append(
            _policy_oracle_finding(
                artifact,
                "policy_clock_advancing_control_failed",
                plan["control_case_id"],
                advancing_expected,
                advancing_result,
                "the advancing-clock control must be rejected by the production deadline",
            )
        )
    return findings


def _policy_stage_findings(
    artifact: str, summary: Any
) -> list[dict[str, str]]:
    expected = {
        "stage": "S05-06",
        "stage_case_count": 314,
        "case_count": 296,
        "excluded_control_case_count": 18,
    }
    if not isinstance(summary, dict):
        return [
            _finding(
                artifact,
                "policy_stage_missing",
                "policy-oracle",
                "installed artifact did not report the final Policy stage",
            )
        ]
    findings = [
        _finding(
            artifact,
            "policy_stage_drift",
            field,
            f"expected {field}={value!r}, got {summary.get(field)!r}",
        )
        for field, value in expected.items()
        if summary.get(field) != value
    ]
    clock = summary.get("clock_control")
    if (
        not isinstance(clock, dict)
        or clock.get("deterministic_slice") is not True
        or clock.get("repeat_count") != 2
        or not isinstance(clock.get("result_sha256"), list)
        or len(clock["result_sha256"]) != 2
        or len(set(clock["result_sha256"])) != 1
    ):
        findings.append(
            _finding(
                artifact,
                "policy_control_drift",
                "clock_control",
                "the final Policy stage must execute deterministic repeated frozen-clock public cases",
            )
        )
    return findings


def _policy_oracle_summary(
    plan: dict[str, Any],
    results: list[Any],
    findings: list[dict[str, Any]],
    *,
    repeated_results: list[Any],
    advancing_results: list[Any],
) -> dict[str, Any]:
    accepted = sum(
        1
        for item, result in zip(plan["cases"], results, strict=False)
        if isinstance(result, dict) and result.get("accepted") is True
    )
    control_index = next(
        (
            index for index, item in enumerate(plan["cases"])
            if item["case"]["case_id"] == plan["control_case_id"]
        ),
        None,
    )
    frozen_control = results[control_index] if control_index is not None and control_index < len(results) else None
    advancing_control = advancing_results[0] if len(advancing_results) == 1 else advancing_results
    result_sha256 = _policy_result_digest(results)
    repeated_sha256 = _policy_result_digest(repeated_results)
    return {
        "stage": plan["stage"],
        "case_count": len(plan["cases"]),
        "stage_case_count": plan["stage_case_count"],
        "excluded_control_case_count": len(plan["excluded"]),
        "excluded_control_cases": plan["excluded"],
        "accepted": accepted,
        "rejected": len(plan["cases"]) - accepted,
        "operations": sorted({item["case"]["operation"] for item in plan["cases"]}),
        "finding_count": len(findings),
        "findings": findings,
        "result_sha256": result_sha256,
        "clock_control": {
            "mode": "frozen_monotonic_zero",
            "frozen_value_ms": 0,
            "repeat_count": 2,
            "deterministic_slice": result_sha256 == repeated_sha256,
            "result_sha256": [result_sha256, repeated_sha256],
            "control_case_id": plan["control_case_id"],
            "control_frozen": frozen_control,
            "control_advancing_clock_ms": 1000,
            "control_advancing": advancing_control,
        },
    }


def _policy_oracle_installation_summary(
    artifact: str,
    plan: dict[str, Any],
    results: list[Any],
    repeated_results: list[Any],
    advancing_results: list[Any],
) -> dict[str, Any]:
    findings = _policy_oracle_findings(artifact, plan["cases"], results)
    first_digest = _policy_result_digest(results)
    repeated_digest = _policy_result_digest(repeated_results)
    if first_digest != repeated_digest:
        findings.append(
            _policy_oracle_finding(
                artifact,
                "policy_oracle_nondeterministic",
                plan["control_case_id"],
                {"result_sha256": first_digest},
                {"result_sha256": repeated_digest},
                "two frozen-clock executions of the same 296 cases produced different results",
            )
        )
    control_index = next(
        (
            index for index, item in enumerate(plan["cases"])
            if item["case"]["case_id"] == plan["control_case_id"]
        ),
        None,
    )
    frozen_control = results[control_index] if control_index is not None and control_index < len(results) else None
    advancing_control = advancing_results[0] if len(advancing_results) == 1 else advancing_results
    findings.extend(
        _policy_clock_control_findings(artifact, plan, frozen_control, advancing_control)
    )
    return _policy_oracle_summary(
        plan,
        results,
        findings,
        repeated_results=repeated_results,
        advancing_results=advancing_results,
    )


def _snapshot_consumer_findings(
    artifact: str, document: dict[str, Any], summary: Any
) -> list[dict[str, str]]:
    vectors = document["vectors"]
    accepted = sum(1 for vector in vectors if vector["expected"]["accepted"])
    expected = {
        "vectors": len(vectors),
        "accepted": accepted,
        "rejected": len(vectors) - accepted,
        "mismatches": 0,
    }
    if not isinstance(summary, dict):
        return [
            _finding(
                artifact,
                "snapshot_consumer_mismatch",
                "snapshot",
                f"isolated snapshot consumer returned no summary: {summary!r}",
            )
        ]
    return [
        _finding(
            artifact,
            "snapshot_consumer_mismatch",
            "snapshot",
            f"expected {field}={value!r}, got {summary.get(field)!r}",
        )
        for field, value in expected.items()
        if summary.get(field) != value
    ]


def _consumer_domain_findings(
    artifact: str,
    domain: str,
    document: dict[str, Any],
    summary: Any,
) -> list[dict[str, str]]:
    vectors = document["vectors"]
    accepted = sum(1 for vector in vectors if vector["expected"]["accepted"])
    expected = {
        "vectors": len(vectors),
        "accepted": accepted,
        "rejected": len(vectors) - accepted,
    }
    if domain == "snapshot":
        expected["mismatches"] = 0
    if not isinstance(summary, dict):
        return [
            _finding(
                artifact,
                f"{domain}_consumer_mismatch",
                domain,
                f"isolated {domain} consumer returned no summary: {summary!r}",
            )
        ]
    return [
        _finding(
            artifact,
            f"{domain}_consumer_mismatch",
            domain,
            f"expected {field}={value!r}, got {summary.get(field)!r}",
        )
        for field, value in expected.items()
        if summary.get(field) != value
    ]


def _python_install(
    artifact: str,
    path: Path,
    vectors: list[Path],
    oracle: dict[str, Any],
    temporary: Path,
) -> dict[str, Any]:
    directory = temporary / artifact
    directory.mkdir()
    environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH="", PYTHONNOUSERSITE="1", UV_CACHE_DIR=str(temporary / f"{artifact}-uv-cache"))
    python = directory / "venv/bin/python"
    run(["uv", "venv", "--python", sys.executable, str(directory / "venv")], cwd=directory, env=environment)
    command = ["uv", "pip", "install", "--python", str(python), "--no-cache", str(path)]
    run(command, cwd=directory, env=environment)
    consumer = directory / "consumer.py"
    consumer.write_text(PYTHON_CONSUMER, encoding="utf-8")
    output = run(
        [str(python), "-I", str(consumer), *[str(vector) for vector in vectors]],
        cwd=directory,
        env=environment,
    )
    oracle_consumer = directory / "policy_oracle_consumer.py"
    oracle_consumer.write_text(POLICY_ORACLE_CONSUMER, encoding="utf-8")
    oracle_results = _run_policy_oracle_consumer(
        [str(python), "-I", str(oracle_consumer)],
        cwd=directory,
        env=environment,
        payload=oracle["payload"],
    )
    repeated_oracle_results = _run_policy_oracle_consumer(
        [str(python), "-I", str(oracle_consumer)],
        cwd=directory,
        env=environment,
        payload=oracle["payload"],
    )
    clock_control_consumer = directory / "policy_clock_control_consumer.py"
    clock_control_consumer.write_text(POLICY_CLOCK_CONTROL_CONSUMER, encoding="utf-8")
    advancing_results = _run_policy_oracle_consumer(
        [str(python), "-I", str(clock_control_consumer)],
        cwd=directory,
        env=environment,
        payload=oracle["control_payload"],
    )
    return {
        "artifact": artifact,
        "sha256": sha256(path),
        "install_command": " ".join(command),
        "consumer": json.loads(output),
        "policy_oracle": _policy_oracle_installation_summary(
            artifact, oracle, oracle_results, repeated_oracle_results, advancing_results
        ),
    }


def _node_install(
    path: Path,
    vectors: list[Path],
    oracle: dict[str, Any],
    temporary: Path,
) -> dict[str, Any]:
    directory = temporary / "typescript_tarball"
    directory.mkdir()
    (directory / "package.json").write_text(json.dumps({"private": True, "type": "module"}), encoding="utf-8")
    environment = dict(os.environ, NODE_PATH="", npm_config_cache=str(temporary / "npm-install-cache"))
    command = ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--package-lock=false", str(path)]
    run(command, cwd=directory, env=environment)
    consumer = directory / "consumer.mjs"
    consumer.write_text(NODE_CONSUMER, encoding="utf-8")
    output = run(
        ["node", str(consumer), *[str(vector) for vector in vectors]],
        cwd=directory,
        env=environment,
    )
    oracle_consumer = directory / "policy_oracle_consumer.mjs"
    oracle_consumer.write_text(POLICY_ORACLE_NODE_CONSUMER, encoding="utf-8")
    oracle_results = _run_policy_oracle_consumer(
        ["node", str(oracle_consumer)],
        cwd=directory,
        env=environment,
        payload=oracle["payload"],
    )
    repeated_oracle_results = _run_policy_oracle_consumer(
        ["node", str(oracle_consumer)],
        cwd=directory,
        env=environment,
        payload=oracle["payload"],
    )
    clock_control_consumer = directory / "policy_clock_control_consumer.mjs"
    clock_control_consumer.write_text(POLICY_CLOCK_CONTROL_NODE_CONSUMER, encoding="utf-8")
    advancing_results = _run_policy_oracle_consumer(
        ["node", str(clock_control_consumer)],
        cwd=directory,
        env=environment,
        payload=oracle["control_payload"],
    )
    return {
        "artifact": "typescript_tarball",
        "sha256": sha256(path),
        "install_command": " ".join(command),
        "consumer": json.loads(output),
        "policy_oracle": _policy_oracle_installation_summary(
            "typescript_tarball", oracle, oracle_results, repeated_oracle_results, advancing_results
        ),
    }


def verify_installations(
    artifacts: dict[str, object], policy_stage: str = DEFAULT_POLICY_ORACLE_STAGE
) -> list[dict[str, Any]]:
    vectors = [
        REPOSITORY / "contract/generated/vectors" / filename
        for _, filename in CONSUMER_VECTOR_DOMAINS
    ]
    oracle = _policy_oracle_plan(policy_stage)
    with tempfile.TemporaryDirectory(prefix="fc04b-isolated-consumers-") as directory:
        temporary = Path(directory)
        return [
            _python_install("python_wheel", Path(artifacts["python_wheel"]), vectors, oracle, temporary),
            _python_install("python_sdist", Path(artifacts["python_sdist"]), vectors, oracle, temporary),
            _node_install(Path(artifacts["typescript_tarball"]), vectors, oracle, temporary),
        ]


def _schema_metadata(catalog: dict[str, Any]) -> list[dict[str, Any]]:
    result = []
    for artifact in catalog["artifacts"]:
        if artifact["kind"] != "json-schema":
            continue
        path = REPOSITORY / "contract/generated" / artifact["path"]
        actual = "sha256:" + sha256(path)
        if actual != artifact["sha256"]:
            raise RuntimeError(f"schema digest differs from catalog: {artifact['path']}")
        result.append({**artifact, "actual_sha256": actual})
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect FC-04B production sources and actual isolated archives")
    parser.add_argument("--output", type=Path, default=HERE / "reports/isolation-report.json")
    parser.add_argument(
        "--policy-stage",
        choices=POLICY_ORACLE_STAGES,
        default=DEFAULT_POLICY_ORACLE_STAGE,
        help="Policy oracle stage executed against every published archive",
    )
    args = parser.parse_args()
    started = datetime.now(timezone.utc)
    artifacts = prepare_artifacts(REPOSITORY)
    source_result = inspect_sources()
    archive_result = inspect_artifacts(artifacts)
    findings = [*source_result["findings"], *archive_result["findings"]]
    if args.policy_stage != DEFAULT_POLICY_ORACLE_STAGE:
        findings.append(
            _finding(
                "policy-oracle",
                "policy_stage_drift",
                "stage",
                f"final gate requires {DEFAULT_POLICY_ORACLE_STAGE}, got {args.policy_stage}",
            )
        )
    failed = bool(findings)
    installations = [] if failed else verify_installations(artifacts, args.policy_stage)
    oracle_findings = [
        finding
        for installation in installations
        for finding in installation["policy_oracle"]["findings"]
    ]
    if oracle_findings:
        findings = [*findings, *oracle_findings]
        failed = True
    policy_stage_findings = [
        finding
        for installation in installations
        for finding in _policy_stage_findings(
            installation["artifact"], installation["policy_oracle"]
        )
    ]
    if policy_stage_findings:
        findings = [*findings, *policy_stage_findings]
        failed = True
    consumer_documents: dict[str, tuple[Path, dict[str, Any]]] = {}
    consumer_findings: list[dict[str, str]] = []
    for domain, filename in CONSUMER_VECTOR_DOMAINS:
        path = REPOSITORY / "contract/generated/vectors" / filename
        document = json.loads(path.read_text(encoding="utf-8"))
        consumer_documents[domain] = (path, document)
        for installation in installations:
            consumer_findings.extend(
                _consumer_domain_findings(
                    installation["artifact"],
                    domain,
                    document,
                    installation["consumer"].get(domain),
                )
            )
    if consumer_findings:
        findings = [*findings, *consumer_findings]
        failed = True
    catalog_path = REPOSITORY / "contract/generated/catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    provenance_path = REPOSITORY / "contract/provenance/wire-source.json"
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    catalog_inventory = {
        "artifacts": len(catalog["artifacts"]),
        "schemas": sum(item["kind"] == "json-schema" for item in catalog["artifacts"]),
        "vector_artifacts": sum(item["kind"] == "vectors" for item in catalog["artifacts"]),
        "openapi_artifacts": sum(item["kind"] == "openapi" for item in catalog["artifacts"]),
    }
    expected_catalog_inventory = {
        "artifacts": 123,
        "schemas": 109,
        "vector_artifacts": 13,
        "openapi_artifacts": 1,
    }
    if catalog_inventory != expected_catalog_inventory:
        findings.append(
            _finding(
                "catalog",
                "catalog_inventory_mismatch",
                "catalog",
                f"expected {expected_catalog_inventory}, got {catalog_inventory}",
            )
        )
        failed = True
    manifest_document = consumer_documents["manifest"][1]
    manifest_accepted = sum(vector["expected"]["accepted"] for vector in manifest_document["vectors"])
    identity_document = consumer_documents["identity_context"][1]
    identity_accepted = sum(vector["expected"]["accepted"] for vector in identity_document["vectors"])
    context_path, context_document = consumer_documents["context_envelope"]
    context_accepted = sum(vector["expected"]["accepted"] for vector in context_document["vectors"])
    snapshot_path, snapshot_document = consumer_documents["snapshot"]
    snapshot_accepted = sum(vector["expected"]["accepted"] for vector in snapshot_document["vectors"])
    snapshot_mismatches = 0
    for installation in installations:
        summary = installation["consumer"].get("snapshot")
        if isinstance(summary, dict) and isinstance(summary.get("mismatches"), int):
            snapshot_mismatches += summary["mismatches"]
    consumer_domains = []
    for domain, filename in CONSUMER_VECTOR_DOMAINS:
        path, document = consumer_documents[domain]
        accepted = sum(vector["expected"]["accepted"] for vector in document["vectors"])
        consumer_domains.append({
            "domain": domain,
            "source_id": document["source_id"],
            "path": str(path),
            "sha256": sha256(path),
            "vector_count": len(document["vectors"]),
            "accepted_count": accepted,
            "rejected_count": len(document["vectors"]) - accepted,
            "executed_by_artifacts": [
                {
                    "artifact": installation["artifact"],
                    "summary": installation["consumer"].get(domain),
                }
                for installation in installations
            ],
        })
    # Isolation has a different report structure and deliberately declares no L0 report schema.
    report = {
        "status": "FAIL" if failed else "PASS",
        "kit": {"name": "FC/FS-00-L0", "level": "FC-FS-00/OP306 L0"},
        "scope": "FC/FS-00 S02-S08 conformance, Policy S05-06 public cases, wheel/sdist/npm installation isolation and public-API execution of all 12 runnable vector sources; no production admission",
        "git_head": run(["git", "rev-parse", "HEAD"], cwd=REPOSITORY).strip(),
        "catalog": {
            "path": str(catalog_path),
            "sha256": sha256(catalog_path),
            "catalog_version": catalog["catalog_version"],
            "machine_identity": catalog["machine_identity"],
            "generation_profile": catalog["generation_profile"],
            "provenance": {
                "path": str(provenance_path),
                "sha256": sha256(provenance_path),
                "digest": provenance["provenance_digest"],
            },
            "artifact_counts": catalog_inventory,
        },
        "schemas": _schema_metadata(catalog),
        "consumer_domains": consumer_domains,
        "manifest": {
            "vector_count": len(manifest_document["vectors"]),
            "accepted_count": manifest_accepted,
            "rejected_count": len(manifest_document["vectors"]) - manifest_accepted,
            "executed_by_isolated_consumers": 3,
        },
        "identity_context": {
            "vector_count": len(identity_document["vectors"]),
            "accepted_count": identity_accepted,
            "rejected_count": len(identity_document["vectors"]) - identity_accepted,
            "executed_by_isolated_consumers": 3,
        },
        "context_envelope": {
            "path": str(context_path),
            "sha256": sha256(context_path),
            "source_id": context_document["source_id"],
            "machine_identity": context_document["machine_identity"],
            "generation_profile": context_document["generation_profile"],
            "provenance_digest": provenance["provenance_digest"],
            "test_only": context_document["test_only"],
            "production_trust_bundle": context_document["production_trust_bundle"],
            "golden_marker_sha256": _context_golden_marker_digest(context_document),
            "vector_count": len(context_document["vectors"]),
            "accepted_count": context_accepted,
            "rejected_count": len(context_document["vectors"]) - context_accepted,
            "executed_by_isolated_consumers": 3,
        },
        "snapshot": {
            "path": str(snapshot_path),
            "sha256": sha256(snapshot_path),
            "source_id": snapshot_document["source_id"],
            "machine_identity": snapshot_document["machine_identity"],
            "generation_profile": snapshot_document["generation_profile"],
            "provenance_digest": provenance["provenance_digest"],
            "test_only": snapshot_document["test_only"],
            "production_trust_bundle": snapshot_document["production_trust_bundle"],
            "vector_count": len(snapshot_document["vectors"]),
            "accepted_count": snapshot_accepted,
            "rejected_count": len(snapshot_document["vectors"]) - snapshot_accepted,
            "executed_by_isolated_consumers": 3,
            "mismatch_count": snapshot_mismatches,
        },
        "implementations": {
            "python": _source_digest([REPOSITORY / "sdks/python/src", REPOSITORY / "sdks/python/pyproject.toml", REPOSITORY / "sdks/python/uv.lock"]),
            "typescript": _source_digest([REPOSITORY / "sdks/typescript/src", REPOSITORY / "sdks/typescript/package.json", REPOSITORY / "sdks/typescript/package-lock.json", REPOSITORY / "sdks/typescript/tsconfig.json"]),
        },
        "source_inventory": source_result["inventory"],
        "artifacts": artifact_metadata(artifacts),
        "build": artifacts["build"],
        "install_verification": installations,
        "policy_oracle": {
            "stage": args.policy_stage,
            "selection_rule": "stage-owned cases of the requested stage whose fixture carries no oracle control, executed by every published archive; harness-injected deadline, runtime-fault and budget cases stay in the source-tree oracle because their controls never enter the public request",
            "artifacts": [
                {
                    "artifact": installation["artifact"],
                    **installation["policy_oracle"],
                }
                for installation in installations
            ],
        },
        "inventory": archive_result["inventory"],
        "findings": findings,
        "deployment": {"status": "UNCOVERED", "manifests": [], "reason": "No deployment manifest or production startup definition exists in this repository snapshot; this L0 report is not production admission"},
        "environment": _versions(),
        "time": {"started_at": started.isoformat(), "finished_at": datetime.now(timezone.utc).isoformat()},
        "UNCOVERED": UNCOVERED,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for finding in findings:
        if {"artifact", "case_id", "expected", "actual"} <= finding.keys():
            print(
                json.dumps(
                    {
                        "artifact": finding["artifact"],
                        "rule": finding["rule"],
                        "case_id": finding["case_id"],
                        "expected": finding["expected"],
                        "actual": finding["actual"],
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
                file=sys.stderr,
            )
    first_policy = report["policy_oracle"]["artifacts"][0] if installations else {}
    print(json.dumps({
        "status": report["status"],
        "findings": len(findings),
        "isolated_consumers": len(installations),
        "policy_oracle": {
            "stage": args.policy_stage,
            "stage_case_count": first_policy.get("stage_case_count", 0),
            "case_count": first_policy.get("case_count", 0),
            "excluded_control_case_count": first_policy.get("excluded_control_case_count", 0),
            "mismatches": len(oracle_findings),
        },
        "domains": {
            domain: {
                "vectors": len(document["vectors"]),
                "accepted": sum(vector["expected"]["accepted"] for vector in document["vectors"]),
                "rejected": sum(not vector["expected"]["accepted"] for vector in document["vectors"]),
            }
            for domain, (_, document) in consumer_documents.items()
        },
        "report": str(args.output),
        "sha256": sha256(args.output),
    }, ensure_ascii=False))
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, OSError, zipfile.BadZipFile, tarfile.TarError, json.JSONDecodeError) as error:
        print(f"FC/FS-00 isolation FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)
