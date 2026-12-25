from __future__ import annotations

import argparse
import base64
from collections import Counter
from collections.abc import Iterator
import contextlib
from datetime import datetime, timezone
import functools
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator
import rfc8785

from common import artifact_metadata, prepare_artifacts, run, sha256


HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent
FIELDS = ("vector_id", "canonical_hex", "digest", "accepted", "error_code")
JWS_FIELDS = ("jws", "verified_kids")
APPROVAL_FIELDS = ("operation_digest", "payload_digest")
SUBMISSION_FIELDS = ("status",)
ACTOR_CONTEXT_FIELDS = ("actor_context_digest", "execution_digest")
ACTOR_ASSERTION_FIELDS = (
    "actor_assertion_reference",
    "actor_context_digest",
    "execution_digest",
    "verified_kid",
)
DELEGATION_FIELDS = ("chain_digest", "chain_refs", "remaining_depth")
CONTEXT_ENVELOPE_FIELDS = (
    "jti",
    "raw_envelope_digest",
    "request_binding_digest",
    "scope_digest",
    "verified_kid",
)
REPLAY_FIELDS = ("jti",)
ASYNC_CONTEXT_FIELDS = ("record_digest", "verified_kid")
JWS_OPERATIONS = {"workload_jws_sign", "workload_jws_verify"}
APPROVAL_OPERATIONS = {"approval_request_derive"}
SUBMISSION_OPERATIONS = {"manifest_submission"}
ACTOR_CONTEXT_OPERATIONS = {"actor_context_validate"}
ACTOR_ASSERTION_OPERATIONS = {"actor_assertion_verify"}
DELEGATION_OPERATIONS = {"delegation_validate"}
IDENTITY_DIGEST_OPERATIONS = {
    "actor_assertion_digest",
    "execution_context_digest",
    "external_subject_digest",
    "field_projection_digest",
    "principal_context_digest",
}
IDENTITY_OPERATIONS = (
    IDENTITY_DIGEST_OPERATIONS
    | ACTOR_CONTEXT_OPERATIONS
    | ACTOR_ASSERTION_OPERATIONS
    | DELEGATION_OPERATIONS
)
CONTEXT_ENVELOPE_OPERATIONS = {
    "action_invocation_validate",
    "async_context_restore",
    "async_context_validate",
    "authorization_scope_validate",
    "context_envelope_validate",
    "http_body_digest",
    "nonce_consume",
    "raw_envelope_digest",
    "replay_consume",
    "request_binding_build",
    "request_binding_validate",
    "resource_facts_validate",
    "scope_attenuate",
    "semantic_headers_digest",
}
MACHINE_IDENTITY_ALGORITHM = "omni.foundation.catalog-machine-identity.v1"
PROSE_PROJECTION_ALGORITHM = "omni.foundation.wire-prose-projection.v1"
MACHINE_MANIFEST_SCHEMA = "omni.foundation.machine-manifest.v1"
MACHINE_BLOCK_DOMAIN = "omni.foundation.machine-block.v1"
PROVENANCE_SCHEMA = "omni.foundation.wire-source-provenance.v1"
PROVENANCE_DIGEST_DOMAIN = "omni.foundation.wire-provenance.v1"
GENERATION_PROFILE_DOMAIN = "omni.foundation.generation-profile.v1"
EXPECTED_GENERATION_PROFILE = {
    "profile_schema": "omni.foundation.generation-profile.v1",
    "profile_version": "1.0.0",
    "digest": "sha256:eae6266e15837ab6234aaa6108087a73657cd670247e2174907f9f6ea98ae45d",
}
ARTIFACT_IDENTITY_FIELDS = ("path", "kind", "source_id", "contract_version")
CRITICAL = {
    "workload.golden.preimage",
    "workload.digest.known-answer",
    "context.async-context.reject-request-binding-tamper",
    "context.async-context.reject-scope-digest",
    "context.async-context.reject-add-assertion",
    "context.async-context.reject-add-delegation",
    "context.async-context.reject-delegation-depth-change",
    "context.async-context.reject-session-revision-change",
    "context.action-invocation.reject-self-reported-write",
    "context.envelope.reject-credential",
    "context.envelope.reject-camel-private-key",
    "context.envelope.reject-duplicate-identity",
    "context.envelope.reject-extension-structural-credential-key",
    "context.envelope.reject-numericdate-overflow",
    "context.http-body.reject-content-type-over-256",
    "context.nonce.reject-replay",
    "context.replay.local-read.reject-replay",
    "context.replay.local-read.reject-same-jti-different-binding",
    "context.request-binding.reject.body-tamper",
    "context.request-binding.reject.content-type-mismatch",
    "context.request-binding.reject.missing-content-type",
    "context.request-binding.reject.query-duplicate",
    "context.semantic-headers.reject-auth-token-name",
    "context.semantic-headers.reject-structural-credential-name",
}
PROBLEM_HEADERS = {"Content-Type", "X-Request-Id", "X-Contract-Version"}
MILLISECOND_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", re.ASCII)
THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
IDENTITY_UNORDERED_FIELDS = {
    "org_unit_ids", "audience", "allowed_actions", "allowed_resource_types", "fields"
}
PROBLEM_SOURCE_ID = "vectors.problem.v1"
REGISTRATION_SOURCE_ID = "vectors.registration-facts.v1"
MANIFEST_SOURCE_ID = "vectors.manifest.v1"
IDENTITY_SOURCE_ID = "vectors.identity-context.v1"
CONTEXT_ENVELOPE_SOURCE_ID = "vectors.context-envelope.v1"
POLICY_INVENTORY_SOURCE_ID = "vectors.policy.v1"
SNAPSHOT_SOURCE_ID = "vectors.snapshot.v1"
FENCE_APPROVAL_SOURCE_ID = "vectors.fence-approval.v1"
HTTP_EVENTS_SOURCE_ID = "vectors.http-events.v1"
FULL_COVERAGE_PATH = HERE / "full-coverage.json"
FINAL_STAGE = "S05-06"
FINAL_BASELINE_MAIN = "bfbe396d4f5bea7e41497bf732cbbbebb31a8453"
FINAL_BASELINE_TREE = "d6c6c26be881330ae6427c9bf58cf04c474f41ae"
FINAL_IMPLEMENTATION_PLAN_SHA256 = "9d46971eb4172e2c7fc1c372629db8141952a3d6811249753a03f9800f30c565"
FINAL_CATALOG_INVENTORY = {
    "artifacts": 123,
    "schemas": 109,
    "vector_artifacts": 13,
    "runnable_vector_artifacts": 12,
    "openapi_artifacts": 1,
}
FINAL_POLICY_STAGE = {
    "stage": FINAL_STAGE,
    "implemented_operation_count": 18,
    "runnable_operation_count": 18,
    "future_operation_count": 0,
    "stage_owned_case_count": 314,
    "fixture_count": 534,
    "public_case_count": 296,
    "excluded_control_case_count": 18,
    "side_effect_count": 0,
}
FINAL_OBJECT_COUNT = 112
FINAL_OBJECT_IDS = frozenset(
    """
    ActionDescriptor ActionInvocation ActorAssertion ActorAssertionReference ActorContext
    ApiDescriptor ApiOperation ApprovalCallback ApprovalCase ApprovalDecision ApprovalGrant
    ApprovalOperation ApprovalRequestOperation ApprovalRequestPayload AssertionActorContext
    AssertionExecutionFacts AsyncContextRecord AttestationRequest AuditRecord AuthorizationScope
    BootstrapRequest BootstrapResponse BootstrapTrustPin CallerRecord ClientMappingRecord CloudEvent
    CorrectionScope DataSchema DataScope DelegationChain DelegationGrant DelegationRecord
    EffectiveActionDescriptor Envelope EnvironmentBinding EventData EventDescriptor EventSchema
    ExecutionContext ExecutionPermit ExecutionPermitDiscoveryResponse ExecutionPermitRequest
    ExecutionPermitResponse ExternalSubject FenceAttestation FenceEvidence FenceIdentityFacts
    FenceObserved FenceRequest FenceResponse FenceSource FenceState FieldProjection HTTPBody
    HookDescriptor IdempotencyRecord IdentitySnapshot IssuerTrust Manifest ManifestSet
    MembershipRecord MicrofrontendDescriptor NamespaceOwnership NonceStore OrgUnitRecord
    PermitConsumption PermitIssueRecord PolicyAttestation PolicyBundle PolicyComposition
    PolicyDependency PolicyExpr PolicyFragment PolicyHead PolicyRBACInputs PolicyRule PolicyScope
    PolicySource PrincipalContext Problem RBACInput ReconciliationDescriptor RegistrationCoverage
    RegistrationFacts RegistrationSnapshot RegistrationStateRecord ReplayGuard ReplayStore
    RequestBinding ResourceAttribute ResourceDescriptor ResourceFacts Revocation RevocationPage
    RoleBinding RoleDefinition RolePermission RootRotationProof SdkRequirement SemanticHeaders
    SessionRecord SigningKey SnapshotContent SnapshotHead TrustBundle TrustRoot UsageDimensions
    UsageMeterDescriptor UsageRecord UserRecord WorkloadDescriptor WorkloadRegistrationDescriptor
    """.split()
)
FINAL_OBJECT_MAPPING_SHA256 = "748aefd056548978667ac7c764bf7d31415fe95ff6b817403e117f777c5d9be3"
FINAL_SCHEMA_ALIASES = {
    "ApprovalRequestPayload": ("schema.approval-request-operation.v1",),
    "CallerRecord": ("schema.identity-snapshot.v1",),
    "ClientMappingRecord": ("schema.identity-snapshot.v1",),
    "DelegationChain": ("schema.delegation-grant.v1",),
    "DelegationRecord": ("schema.identity-snapshot.v1",),
    "Envelope": ("schema.context-envelope.v1",),
    "FenceIdentityFacts": ("schema.fence-response.v1",),
    "FenceState": ("schema.fence-response.v1",),
    "MembershipRecord": ("schema.identity-snapshot.v1",),
    "NonceStore": ("schema.nonce-record.v1",),
    "OrgUnitRecord": ("schema.identity-snapshot.v1",),
    "RBACInput": ("schema.policy-rbac-input.v1",),
    "RegistrationCoverage": ("schema.snapshot-content.v1",),
    "ReplayGuard": ("schema.replay-record.v1",),
    "ReplayStore": ("schema.replay-record.v1",),
    "SessionRecord": ("schema.identity-snapshot.v1",),
    "UserRecord": ("schema.identity-snapshot.v1",),
}
FINAL_SCHEMA_ONLY_OBJECTS = {
    "ApprovalRequestPayload": ("schema.approval-request-operation.v1",),
    "FenceIdentityFacts": ("schema.fence-response.v1",),
}
HTTP_EVENT_OPERATIONS = {
    "http_request_digest", "idempotency_key_validate", "idempotency_record_validate", "idempotency_replay",
    "cursor_issue", "cursor_verify", "cloud_event_validate", "cloud_event_inbox_apply",
    "audit_record_validate", "usage_record_validate", "usage_ledger_apply", "compatibility_check",
    "rolling_upgrade_check",
}
FENCE_APPROVAL_OPERATIONS = {
    "approval_operation_digest",
    "approval_request_scope_derive",
    "approval_case_create",
    "approval_case_decide",
    "approval_callback_apply",
    "approval_grant_revoke",
    "execution_permit_logical_digest",
    "execution_permit_digest",
    "execution_permit_issue_or_recover",
    "execution_permit_discover",
    "permit_consumption_register",
    "permit_send_start",
    "permit_send_outcome",
    "fence_state_digest",
}
# S06 (Wire 6.2-6.6): the projection contract is shared verbatim by the
# TypeScript probe (conformance.ts) and the Python probe (examples/snapshot.py).
SNAPSHOT_SIGNED_OPERATIONS = {
    "bootstrap_pin_validate",
    "identity_snapshot_validate",
    "policy_attestation_validate",
    "registration_snapshot_validate",
    "revocation_validate",
    "root_rotation_verify",
    "snapshot_head_validate",
    "trust_bundle_validate",
}
SNAPSHOT_OPERATIONS = SNAPSHOT_SIGNED_OPERATIONS | {
    "attestation_request_digest",
    "bootstrap_request_digest",
    "identity_org_unit_match",
    "registration_coverage_digest",
    "revocation_page_apply",
    "revocation_validate",
    "snapshot_content_digest",
    "snapshot_load",
    "trust_root_digest",
}
HISTORICAL_SOURCE_IDS = {
    "vectors.compatibility.v1",
    "vectors.jcs.v1",
    "vectors.problem.v1",
    "vectors.registration-facts.v1",
    "vectors.workload-registration-jws.v1",
    "vectors.workload-registration.v1",
}
SOURCE_ROUTES: dict[str, dict[str, Any]] = {
    "vectors.compatibility.v1": {
        "adapter": "standard",
        "operations": {"compatibility"},
    },
    "vectors.jcs.v1": {
        "adapter": "standard",
        "operations": {"jcs"},
    },
    PROBLEM_SOURCE_ID: {
        "adapter": "problem",
        "operations": {"problem"},
    },
    REGISTRATION_SOURCE_ID: {
        "adapter": "registration",
        "operations": {"registration_facts_read", "registration_facts_execute"},
    },
    MANIFEST_SOURCE_ID: {
        "adapter": "manifest",
        "operations": {
            "approval_request_derive",
            "effective_action_validate",
            "manifest_set_validate",
            "manifest_submission",
            "manifest_validate",
            "namespace_validate",
            "urn_validate",
        },
    },
    IDENTITY_SOURCE_ID: {
        "adapter": "identity",
        "operations": IDENTITY_OPERATIONS,
    },
    CONTEXT_ENVELOPE_SOURCE_ID: {
        "adapter": "context",
        "operations": CONTEXT_ENVELOPE_OPERATIONS,
    },
    "vectors.workload-registration-jws.v1": {
        "adapter": "standard",
        "operations": {"workload_jws_sign", "workload_jws_verify"},
    },
    "vectors.workload-registration.v1": {
        "adapter": "standard",
        "operations": {"descriptor", "digest", "digest_without_separator"},
    },
    SNAPSHOT_SOURCE_ID: {
        "adapter": "snapshot",
        "operations": set(SNAPSHOT_OPERATIONS),
    },
    FENCE_APPROVAL_SOURCE_ID: {
        "adapter": "fence-approval",
        "operations": FENCE_APPROVAL_OPERATIONS,
    },
    HTTP_EVENTS_SOURCE_ID: {
        "adapter": "http-events",
        "operations": HTTP_EVENT_OPERATIONS,
    },
}
UNCOVERED = [
    "真实 Policy service/store、网络与业务 SQL/query executor",
    "真实 TrustBundle 发布/bootstrap/fresh 在线 attestation、Fence、Approval 与 HTTP 实装（S06 只交付契约级校验与 test_only 向量）",
    "真实 IdP、当前身份/撤销持久化和生产密钥管理",
    "extensions/evidence_extensions 的外部 namespace 注册权威校验",
    "HTTP、Event、Audit、Usage 全量路径与真实组件",
    "registration_revision 首次分配值、并发与恢复分配规则",
    "真实 Foundation/Fence/Core 与生产 bootstrap",
    "完整 L2/L3 互操作、生产部署、安全、性能、灾备和容量验证",
    "生产准入、签名发布、包仓库发布、供应链准入与 GA",
]


class ComparisonError(RuntimeError):
    pass


def _context_golden_marker_digest(vectors: list[dict[str, Any]]) -> str:
    markers: set[str] = set()
    for vector in vectors:
        trust = vector.get("input", {}).get("test_only_trust")
        if not isinstance(trust, dict):
            continue
        for field in ("issuer", "warning", "workload_id"):
            if isinstance(trust.get(field), str):
                markers.add(trust[field])
        for kid, key in trust.get("keys", {}).items():
            markers.add(kid)
            if isinstance(key.get("x"), str):
                markers.add(key["x"])
    digest = hashlib.sha256()
    for marker in sorted(markers):
        digest.update(marker.encode("utf-8") + b"\x00")
    return digest.hexdigest()


def _json(command: list[str], *, cwd: Path = REPOSITORY, env: dict[str, str] | None = None) -> Any:
    return json.loads(run(command, cwd=cwd, env=env))


def _identity_normalize(value: Any, *, field: str | None = None, opaque: bool = False) -> Any:
    if isinstance(value, dict):
        return {
            key: _identity_normalize(
                child,
                field=key,
                opaque=opaque or key in {"extensions", "evidence_extensions"},
            )
            for key, child in value.items()
        }
    if isinstance(value, list):
        items = [_identity_normalize(child, field=field, opaque=opaque) for child in value]
        if not opaque and field in IDENTITY_UNORDERED_FIELDS:
            unique = {rfc8785.dumps(child): child for child in items}
            return [unique[key] for key in sorted(unique)]
        return items
    return value


def _projection_fields(operation: str) -> tuple[str, ...]:
    if operation in JWS_OPERATIONS:
        return FIELDS + JWS_FIELDS
    if operation in APPROVAL_OPERATIONS:
        return FIELDS + APPROVAL_FIELDS
    if operation in SUBMISSION_OPERATIONS:
        return FIELDS + SUBMISSION_FIELDS
    if operation in ACTOR_CONTEXT_OPERATIONS:
        return FIELDS + ACTOR_CONTEXT_FIELDS
    if operation in ACTOR_ASSERTION_OPERATIONS:
        return FIELDS + ACTOR_ASSERTION_FIELDS
    if operation in DELEGATION_OPERATIONS:
        return FIELDS + DELEGATION_FIELDS
    if operation == "context_envelope_validate":
        return FIELDS + CONTEXT_ENVELOPE_FIELDS
    if operation == "replay_consume":
        return FIELDS + REPLAY_FIELDS
    if operation in {"async_context_validate", "async_context_restore"}:
        return FIELDS + ASYNC_CONTEXT_FIELDS
    if operation in SNAPSHOT_SIGNED_OPERATIONS:
        return FIELDS + ("verified_kid",)
    if operation == "revocation_page_apply":
        return FIELDS + ("next_cursor",)
    if operation in CONTEXT_ENVELOPE_OPERATIONS:
        return FIELDS
    if operation == "problem":
        raise ComparisonError("Problem vectors require the dedicated Problem adapter")
    supported = set(SOURCE_ROUTES["vectors.manifest.v1"]["operations"])
    supported.update(SOURCE_ROUTES["vectors.compatibility.v1"]["operations"])
    supported.update(SOURCE_ROUTES["vectors.jcs.v1"]["operations"])
    supported.update(SOURCE_ROUTES["vectors.workload-registration.v1"]["operations"])
    supported.update(SOURCE_ROUTES["vectors.registration-facts.v1"]["operations"])
    supported.update(IDENTITY_OPERATIONS)
    supported.update(CONTEXT_ENVELOPE_OPERATIONS)
    supported.update(SNAPSHOT_OPERATIONS)
    supported.update(FENCE_APPROVAL_OPERATIONS)
    supported.update(HTTP_EVENT_OPERATIONS)
    if operation not in supported:
        raise ComparisonError(f"unsupported probe operation: {operation}")
    return FIELDS


def _nullable_string(value: Any, label: str) -> str | None:
    if value is not None and not isinstance(value, str):
        raise ComparisonError(f"{label} must be a string or null")
    return value


def _closed_probe(value: Any, operation: str) -> dict[str, Any]:
    fields = _projection_fields(operation)
    if not isinstance(value, dict) or not set(fields).issubset(value):
        label = "JWS probe item" if operation in JWS_OPERATIONS else f"{operation} probe item"
        raise ComparisonError(
            f"{label} must have exactly {len(fields)} closed fields; got {value!r}"
        )
    allowed_diagnostics = {"reason"} if operation == "compatibility" else set()
    if set(value) - set(fields) - allowed_diagnostics:
        raise ComparisonError(
            f"{operation} probe item has extra fields outside the {len(fields)} closed fields: {value!r}"
        )
    result = {field: value[field] for field in fields}
    vector_id = result["vector_id"]
    if not isinstance(vector_id, str) or not vector_id:
        raise ComparisonError("vector_id must be a non-empty string")
    if not isinstance(result["accepted"], bool):
        raise ComparisonError(f"accepted must be boolean: {vector_id}")
    for field in ("canonical_hex", "digest", "error_code"):
        _nullable_string(result[field], f"{field}: {vector_id}")
    for field in _projection_fields(operation)[len(FIELDS):]:
        if field in {"jws", "verified_kids"}:
            projection = result[field]
            if projection is not None and (
                not isinstance(projection, list) or not all(isinstance(item, str) for item in projection)
            ):
                raise ComparisonError(f"{field} must be a string array or null: {vector_id}")
        elif field == "actor_assertion_reference":
            projection = result[field]
            if projection is not None and not isinstance(projection, dict):
                raise ComparisonError(f"{field} must be an object or null: {vector_id}")
        elif field == "chain_refs":
            projection = result[field]
            if projection is not None and (
                not isinstance(projection, list)
                or not all(isinstance(item, dict) for item in projection)
            ):
                raise ComparisonError(f"{field} must be an object array or null: {vector_id}")
        elif field == "remaining_depth":
            projection = result[field]
            if projection is not None and (
                not isinstance(projection, int) or isinstance(projection, bool)
            ):
                raise ComparisonError(f"{field} must be an integer or null: {vector_id}")
        else:
            _nullable_string(result[field], f"{field}: {vector_id}")
    if not result["accepted"] and (
        result["canonical_hex"] is not None or result["digest"] is not None
    ):
        raise ComparisonError(f"rejected result must have empty canonical_hex/digest: {vector_id}")
    if not result["accepted"] and any(result[field] is not None for field in fields[len(FIELDS):]):
        raise ComparisonError(f"rejected result operation-specific fields must be empty: {vector_id}")
    return result


def _validate_semantics(item: dict[str, Any], vector: dict[str, Any]) -> None:
    vector_id = vector["vector_id"]
    operation = vector["operation"]
    if not item["accepted"]:
        return
    if operation == "workload_jws_sign":
        if item["jws"] is None or item["verified_kids"] is not None:
            raise ComparisonError(f"accepted sign result lacks jws or violates verified_kids=null: {vector_id}")
    elif operation == "workload_jws_verify":
        if item["jws"] is None or item["verified_kids"] is None:
            raise ComparisonError(f"accepted verify result lacks JWS projections: {vector_id}")
    elif operation in SUBMISSION_OPERATIONS:
        if not isinstance(item["status"], str) or not item["status"]:
            raise ComparisonError(f"accepted manifest submission lacks status: {vector_id}")
    elif operation in APPROVAL_OPERATIONS:
        if not all(isinstance(item[field], str) and item[field] for field in APPROVAL_FIELDS):
            raise ComparisonError(f"accepted approval derivation lacks both domain-separated digests: {vector_id}")
    elif operation in ACTOR_CONTEXT_OPERATIONS:
        if not all(isinstance(item[field], str) and item[field] for field in ACTOR_CONTEXT_FIELDS):
            raise ComparisonError(f"accepted ActorContext lacks bound execution/context digests: {vector_id}")
    elif operation in ACTOR_ASSERTION_OPERATIONS:
        if not isinstance(item["actor_assertion_reference"], dict):
            raise ComparisonError(f"accepted ActorAssertion verification lacks its reference: {vector_id}")
        if not all(isinstance(item[field], str) and item[field] for field in ACTOR_ASSERTION_FIELDS[1:]):
            raise ComparisonError(f"accepted ActorAssertion verification lacks bound digest/key projections: {vector_id}")
    elif operation in DELEGATION_OPERATIONS:
        if not isinstance(item["chain_digest"], str) or not item["chain_digest"]:
            raise ComparisonError(f"accepted delegation validation lacks chain digest: {vector_id}")
        if not isinstance(item["chain_refs"], list) or not item["chain_refs"]:
            raise ComparisonError(f"accepted delegation validation lacks chain refs: {vector_id}")
        if not isinstance(item["remaining_depth"], int) or isinstance(item["remaining_depth"], bool):
            raise ComparisonError(f"accepted delegation validation lacks remaining depth: {vector_id}")
    elif operation == "context_envelope_validate":
        if not all(isinstance(item[field], str) and item[field] for field in CONTEXT_ENVELOPE_FIELDS):
            raise ComparisonError(f"accepted ContextEnvelope lacks verified bindings: {vector_id}")
    elif operation in {"async_context_validate", "async_context_restore"}:
        if not all(isinstance(item[field], str) and item[field] for field in ASYNC_CONTEXT_FIELDS):
            raise ComparisonError(f"accepted AsyncContextRecord lacks verified bindings: {vector_id}")
    elif operation in SNAPSHOT_SIGNED_OPERATIONS:
        if not isinstance(item["verified_kid"], str) or not item["verified_kid"]:
            raise ComparisonError(f"accepted S06 verification lacks verified_kid: {vector_id}")
    elif operation == "revocation_page_apply":
        if not isinstance(item["next_cursor"], str) or not item["next_cursor"]:
            raise ComparisonError(f"accepted S06 revocation page lacks next_cursor: {vector_id}")
    elif operation == "replay_consume" and item["jti"] is not None:
        if not isinstance(item["jti"], str) or not item["jti"]:
            raise ComparisonError(f"accepted replay record has an invalid jti: {vector_id}")


def _indexed(
    values: Any,
    side: str,
    vectors_by_id: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    if not isinstance(values, list):
        raise ComparisonError(f"{side} probe output must be an array")
    result: dict[str, dict[str, Any]] = {}
    for value in values:
        if not isinstance(value, dict) or not isinstance(value.get("vector_id"), str):
            raise ComparisonError(f"invalid {side} probe item")
        vector_id = value["vector_id"]
        vector = vectors_by_id.get(vector_id)
        if vector is None:
            raise ComparisonError(f"{side} returned extra/unknown vector ID: {vector_id}")
        item = _closed_probe(value, vector["operation"])
        _validate_semantics(item, vector)
        if vector_id in result:
            raise ComparisonError(f"{side} duplicate vector ID: {vector_id}")
        result[vector_id] = item
    return result


def _compare_expected(item: dict[str, Any], vector: dict[str, Any], side: str) -> None:
    vector_id = vector["vector_id"]
    operation = vector["operation"]
    expected = vector.get("expected")
    if not isinstance(expected, dict) or not isinstance(expected.get("accepted"), bool):
        raise ComparisonError(f"source expected is invalid: {vector_id}")
    if expected.get("error_code") is not None and not isinstance(expected["error_code"], str):
        raise ComparisonError(f"source expected error_code is invalid: {vector_id}")
    fields = set(_projection_fields(operation))
    allowed_expectations = fields | {"digest_not_equal"}
    if operation == "compatibility":
        allowed_expectations.add("reason")
    unknown = set(expected) - allowed_expectations
    if unknown:
        raise ComparisonError(
            f"source expected fields are outside the closed {operation} projection: "
            f"{vector_id}: {sorted(unknown)}"
        )
    for field in ("accepted", "error_code"):
        if item[field] != expected[field]:
            raise ComparisonError(
                f"{side} source expected mismatch: {vector_id} field={field} "
                f"expected={expected[field]!r} actual={item[field]!r}"
            )
    for field in fields - {"vector_id", "accepted", "error_code"}:
        if field in expected and item[field] != expected[field]:
            raise ComparisonError(
                f"{side} source expected mismatch: {vector_id} field={field} "
                f"expected={expected[field]!r} actual={item[field]!r}"
            )
    if "digest_not_equal" in expected and item["digest"] == expected["digest_not_equal"]:
        raise ComparisonError(f"{side} forbidden digest matched: {vector_id}")


def compare_probe_results(
    vectors: list[dict[str, Any]],
    python_values: Any,
    typescript_values: Any,
    *,
    source_id: str | None = None,
) -> list[dict[str, Any]]:
    if not isinstance(vectors, list) or not all(isinstance(vector, dict) for vector in vectors):
        raise ComparisonError("source vectors must be an array of objects")
    expected_ids = [vector.get("vector_id") for vector in vectors]
    if any(not isinstance(vector_id, str) or not vector_id for vector_id in expected_ids):
        raise ComparisonError("source vector IDs must be non-empty strings")
    if len(expected_ids) != len(set(expected_ids)):
        raise ComparisonError("source vectors contain duplicate IDs")
    for vector in vectors:
        operation = vector.get("operation")
        if not isinstance(operation, str):
            raise ComparisonError("source vector operations must be strings")
        _projection_fields(operation)
        if source_id is not None:
            route = SOURCE_ROUTES.get(source_id)
            if route is None:
                raise ComparisonError(f"unknown vector source route: {source_id}")
            if operation not in route["operations"]:
                raise ComparisonError(f"operation {operation} is not routed for {source_id}")
    by_id = {vector["vector_id"]: vector for vector in vectors}
    python = _indexed(python_values, "python", by_id)
    typescript = _indexed(typescript_values, "typescript", by_id)
    expected = set(expected_ids)
    for side, values in (("python", python), ("typescript", typescript)):
        missing = sorted(expected - values.keys())
        extra = sorted(values.keys() - expected)
        if missing or extra or len(values) != len(expected_ids):
            raise ComparisonError(f"{side} vector IDs differ; missing={missing}, extra={extra}")
    comparisons = []
    mismatches = []
    for vector in vectors:
        vector_id = vector["vector_id"]
        for side, item in (("python", python[vector_id]), ("typescript", typescript[vector_id])):
            _compare_expected(item, vector, side)
        matched = python[vector_id] == typescript[vector_id]
        comparison = {
            "vector_id": vector_id,
            "operation": vector["operation"],
            "critical": vector_id in CRITICAL,
            "source_expected": dict(vector["expected"]),
            "python": python[vector_id],
            "typescript": typescript[vector_id],
            "expected_matched": {"python": True, "typescript": True},
            "cross_language_matched": matched,
            "matched": matched,
        }
        comparisons.append(comparison)
        if not matched:
            mismatches.append(comparison)
    if mismatches:
        raise ComparisonError("cross-language probe mismatches: " + json.dumps(mismatches, ensure_ascii=False))
    return comparisons


def check_registration_facts_semantics(vectors: list[dict[str, Any]]) -> None:
    """Independently pin the RegistrationFacts state machine before running either SDK."""

    if len(vectors) != 25:
        raise ComparisonError(f"RegistrationFacts expected 25 vectors, got {len(vectors)}")
    ids = [vector.get("vector_id") for vector in vectors]
    if any(not isinstance(vector_id, str) or not vector_id for vector_id in ids) or len(ids) != len(set(ids)):
        raise ComparisonError("RegistrationFacts vector IDs must be 25 unique non-empty strings")
    accepted = sum(vector["expected"]["accepted"] is True for vector in vectors)
    rejected = len(vectors) - accepted
    if (accepted, rejected) != (7, 18):
        raise ComparisonError(f"RegistrationFacts expected 7 accepted and 18 rejected, got {accepted}/{rejected}")
    errors = {
        vector["expected"]["error_code"]
        for vector in vectors
        if not vector["expected"]["accepted"]
    }
    if errors != {"invalid_request", "integrity_error", "forbidden"}:
        raise ComparisonError(f"RegistrationFacts rejection classes differ: {sorted(errors)}")
    by_id = {vector["vector_id"]: vector for vector in vectors}
    manifest_states = ("ACCEPTED", "ACTIVE", "DISABLED", "REVOKED")
    read_states = set()
    for state in manifest_states:
        suffix = state.lower()
        read = by_id.get(f"registration.read.manifest.{suffix}")
        execute = by_id.get(f"registration.execute.manifest.{suffix}")
        if read is None or execute is None:
            raise ComparisonError(f"RegistrationFacts missing manifest {state} read/execute pair")
        if read["operation"] != "registration_facts_read" or read["input"]["value"]["manifest"]["state"] != state:
            raise ComparisonError(f"RegistrationFacts manifest {state} read input/operation mismatch")
        if read["expected"]["accepted"] is not True or read["expected"]["error_code"] is not None:
            raise ComparisonError(f"RegistrationFacts manifest {state} must be readable")
        read_states.add(read["input"]["value"]["manifest"]["state"])
        if execute["operation"] != "registration_facts_execute" or execute["input"]["value"]["manifest"]["state"] != state:
            raise ComparisonError(f"RegistrationFacts manifest {state} execute input/operation mismatch")
        expected = execute["expected"]
        if state == "ACTIVE":
            if expected["accepted"] is not True or expected["error_code"] is not None:
                raise ComparisonError("RegistrationFacts only ACTIVE manifest must execute")
        elif expected["accepted"] is not False or expected["error_code"] != "forbidden":
            raise ComparisonError(f"RegistrationFacts manifest {state} execution must be forbidden")
    if read_states != set(manifest_states):
        raise ComparisonError(f"RegistrationFacts manifest read states differ: {sorted(read_states)}")
    for state in ("DISABLED", "REVOKED"):
        suffix = state.lower()
        read = by_id.get(f"registration.read.workload.{suffix}")
        execute = by_id.get(f"registration.execute.workload.{suffix}")
        if read is None or execute is None:
            raise ComparisonError(f"RegistrationFacts missing workload {state} read/execute pair")
        if read["input"]["value"]["workload"]["state"] != state or execute["input"]["value"]["workload"]["state"] != state:
            raise ComparisonError(f"RegistrationFacts workload {state} input mismatch")
        if read["expected"]["accepted"] is not True or read["expected"]["error_code"] is not None:
            raise ComparisonError(f"RegistrationFacts workload {state} must be readable")
        if execute["expected"]["accepted"] is not False or execute["expected"]["error_code"] != "forbidden":
            raise ComparisonError(f"RegistrationFacts workload {state} execution must be forbidden")
    accepted_workload = by_id.get("registration.read.workload.accepted-unknown")
    if (
        accepted_workload is None
        or accepted_workload["input"]["value"]["workload"]["state"] != "ACCEPTED"
        or accepted_workload["expected"]["accepted"] is not False
        or accepted_workload["expected"]["error_code"] != "invalid_request"
    ):
        raise ComparisonError("RegistrationFacts workload ACCEPTED must be invalid_request")
    for vector in vectors:
        expected = vector["expected"]
        has_answers = "canonical_hex" in expected or "digest" in expected
        if expected["accepted"] != has_answers:
            raise ComparisonError(f"RegistrationFacts canonical/digest answer boundary mismatch: {vector['vector_id']}")
        if expected["accepted"] and not all(expected.get(field) for field in ("canonical_hex", "digest")):
            raise ComparisonError(f"RegistrationFacts accepted vector lacks canonical/digest: {vector['vector_id']}")


def check_manifest_semantics(vectors: list[dict[str, Any]]) -> None:
    if len(vectors) != 103:
        raise ComparisonError(f"Manifest expected 103 vectors, got {len(vectors)}")
    ids = [vector.get("vector_id") for vector in vectors]
    if any(not isinstance(vector_id, str) or not vector_id for vector_id in ids) or len(ids) != len(set(ids)):
        raise ComparisonError("Manifest vector IDs must be 103 unique non-empty strings")
    counts = Counter(vector["operation"] for vector in vectors)
    accepted_counts = Counter(
        vector["operation"] for vector in vectors if vector["expected"]["accepted"]
    )
    expected_counts = {
        "approval_request_derive": 5,
        "effective_action_validate": 11,
        "manifest_set_validate": 4,
        "manifest_submission": 8,
        "manifest_validate": 51,
        "namespace_validate": 12,
        "urn_validate": 12,
    }
    expected_accepted = {
        "approval_request_derive": 2,
        "effective_action_validate": 3,
        "manifest_set_validate": 3,
        "manifest_submission": 3,
        "manifest_validate": 8,
        "namespace_validate": 4,
        "urn_validate": 4,
    }
    if dict(counts) != expected_counts or dict(accepted_counts) != expected_accepted:
        raise ComparisonError(
            f"Manifest operation inventory differs: counts={dict(counts)} accepted={dict(accepted_counts)}"
        )
    accepted = sum(accepted_counts.values())
    if (accepted, len(vectors) - accepted) != (27, 76):
        raise ComparisonError(f"Manifest expected 27 accepted and 76 rejected, got {accepted}/{len(vectors) - accepted}")
    for vector in vectors:
        operation = vector["operation"]
        expected = vector["expected"]
        if operation == "manifest_submission":
            if expected["accepted"]:
                if expected.get("status") not in {"ACCEPTED", "IDEMPOTENT"}:
                    raise ComparisonError(f"Manifest submission lacks accepted status: {vector['vector_id']}")
            elif "status" in expected:
                raise ComparisonError(f"Rejected Manifest submission has a status: {vector['vector_id']}")
        if operation == "approval_request_derive":
            derived = {"operation_digest", "payload_digest"} & set(expected)
            if expected["accepted"] and derived != {"operation_digest", "payload_digest"}:
                raise ComparisonError(f"Accepted approval derivation lacks both digests: {vector['vector_id']}")
            if not expected["accepted"] and derived:
                raise ComparisonError(f"Rejected approval derivation has partial digests: {vector['vector_id']}")
    by_id = {vector["vector_id"]: vector for vector in vectors}
    required_outcomes = {
        "approval-request.accept.unrestricted-target": (True, None),
        "approval-request.reject.empty-target-projection": (False, "forbidden"),
        "manifest.submission.lower-revision": (False, "revision_conflict"),
        "manifest.submission.min-reader-too-high": (False, "invalid_request"),
        "manifest.submission.unknown-feature": (False, "invalid_request"),
        "manifest.accept.optional-key-thumbprints": (True, None),
        "manifest.reject.duplicate-key-thumbprints": (False, "invalid_request"),
        "manifest.reject.created-at-non-utc": (False, "invalid_request"),
        "manifest.reject.foreign-event-namespace": (False, "invalid_request"),
        "manifest.reject.event-schema-open-object": (False, "invalid_request"),
        "manifest.reject.event-schema-required-missing": (False, "invalid_request"),
        "manifest.reject.data-scope-unknown-feature": (False, "invalid_request"),
        "manifest.reject.conflicting-approval-hooks": (False, "invalid_request"),
        "manifest.reject.foundation-delete-risk": (False, "invalid_request"),
        "manifest.reject.foundation-manage-risk": (False, "invalid_request"),
        "manifest.reject.foundation-execute-risk": (False, "invalid_request"),
        "manifest.reject.duplicate-signature-kid": (False, "invalid_request"),
        "manifest.reject.microfrontend-duplicate-signature-kid": (False, "invalid_request"),
        "namespace.reject.valid-until-non-utc": (False, "invalid_request"),
        "namespace.reject.effective-now-naive": (False, "invalid_request"),
        "manifest.accept.created-at-milliseconds": (True, None),
        "manifest.reject.created-at-no-milliseconds": (False, "invalid_request"),
        "manifest.reject.created-at-four-milliseconds": (False, "invalid_request"),
        "manifest.reject.created-at-year-zero": (False, "invalid_request"),
        "manifest.accept.registered-crit-b64": (True, None),
        "manifest.reject.b64-false": (False, "invalid_request"),
        "manifest.reject.unknown-crit": (False, "invalid_request"),
        "microfrontend.accept.registered-crit-b64": (True, None),
        "microfrontend.reject.b64-false": (False, "invalid_request"),
        "microfrontend.reject.unknown-crit": (False, "invalid_request"),
        "namespace.accept.effective-now-milliseconds": (True, None),
        "namespace.reject.effective-now-no-milliseconds": (False, "invalid_request"),
        "manifest.reject.module-namespace-not-owned": (False, "forbidden"),
        "namespace.accept.delegated-module-namespace": (True, None),
        "manifest.reject.event-property-string": (False, "invalid_request"),
        "manifest.reject.event-property-number": (False, "invalid_request"),
        "manifest.reject.event-property-array": (False, "invalid_request"),
        "manifest.reject.event-property-boolean": (False, "invalid_request"),
        "manifest.reject.event-property-null": (False, "invalid_request"),
        "manifest.accept.event-type-63-byte-suffix": (True, None),
        "manifest.reject.event-type-numeric-middle-segment": (False, "invalid_request"),
        "manifest.reject.event-type-numeric-final-segment": (False, "invalid_request"),
        "manifest.reject.event-type-64-byte-segment": (False, "invalid_request"),
        "manifest.reject.event-type-empty-segment": (False, "invalid_request"),
        "manifest.reject.event-type-trailing-dot": (False, "invalid_request"),
    }
    for vector_id, outcome in required_outcomes.items():
        vector = by_id.get(vector_id)
        if vector is None:
            raise ComparisonError(f"Manifest semantic vector is missing: {vector_id}")
        actual = (vector["expected"]["accepted"], vector["expected"]["error_code"])
        if actual != outcome:
            raise ComparisonError(f"Manifest semantic outcome differs: {vector_id}: {actual}")
    for vector in vectors:
        if vector["operation"] != "manifest_validate" or not vector["expected"]["accepted"]:
            continue
        manifest = vector["input"]["value"]
        created_at = manifest["created_at"]
        if not isinstance(created_at, str) or not MILLISECOND_UTC.fullmatch(created_at):
            raise ComparisonError(f"Accepted Manifest time lacks three millisecond digits: {vector['vector_id']}")
        datetime.fromisoformat(created_at[:-1] + "+00:00")
        namespace = manifest.get("module_namespace")
        if not isinstance(namespace, str) or not namespace:
            raise ComparisonError(f"Accepted Manifest lacks module_namespace: {vector['vector_id']}")
        for event in manifest.get("events", []):
            if not event["event_type"].startswith(namespace + "."):
                raise ComparisonError(f"Accepted event is outside module_namespace: {vector['vector_id']}")
        signature_groups = [manifest["signatures"]]
        signature_groups.extend(item["artifact_signatures"] for item in manifest["microfrontends"])
        for signatures in signature_groups:
            for signature in signatures:
                header = json.loads(
                    base64.urlsafe_b64decode(signature.split(".")[0] + "=" * (-len(signature.split(".")[0]) % 4))
                )
                if header.get("b64") is False:
                    raise ComparisonError(f"Accepted JWS uses b64=false: {vector['vector_id']}")
                if "crit" in header and (header["crit"] != ["b64"] or header.get("b64") is not True):
                    raise ComparisonError(f"Accepted JWS crit extension differs: {vector['vector_id']}")
    optional = by_id["manifest.accept.optional-key-thumbprints"]["input"]["value"]
    if "key_thumbprints" in optional["workload"]:
        raise ComparisonError("Optional workload key_thumbprints must remain omitted")
    unrestricted = by_id["approval-request.accept.unrestricted-target"]["input"]
    empty_target = by_id["approval-request.reject.empty-target-projection"]["input"]
    if unrestricted["target_field_projection"] is not None or empty_target["target_field_projection"] != []:
        raise ComparisonError("Approval target projection null/empty boundary differs")
    owned = by_id["manifest.accept.owned-namespaces"]["input"]
    module_namespace = owned["value"]["module_namespace"]
    publisher_id = owned["value"]["publisher_id"]
    module_ownerships = [
        ownership for ownership in owned.get("namespace_ownerships", [])
        if ownership["namespace"] == module_namespace
    ]
    if len(module_ownerships) != 1 or module_ownerships[0]["owner_publisher_id"] != publisher_id:
        raise ComparisonError("Accepted module_namespace lacks its exact publisher ownership")
    delegated = by_id["namespace.accept.delegated-module-namespace"]["input"]
    if (
        delegated["kind"] != "namespace"
        or delegated["value"] not in delegated["ownership"]["allowed_prefixes"]
        or delegated["ownership"]["delegation_revision"] != "2"
    ):
        raise ComparisonError("Delegated module namespace vector does not exercise its exact prefix")
    for vector_id in (
        "manifest.reject.event-property-string",
        "manifest.reject.event-property-number",
        "manifest.reject.event-property-array",
        "manifest.reject.event-property-boolean",
        "manifest.reject.event-property-null",
    ):
        properties = by_id[vector_id]["input"]["value"]["events"][0]["data_schema"]["schema"]["properties"]
        if not isinstance(properties, dict) or any(isinstance(value, dict) for value in properties.values()):
            raise ComparisonError(f"F-01 vector does not use a primitive property position: {vector_id}")
    accepted_manifest = by_id["manifest.accept.event-type-63-byte-suffix"]["input"]["value"]
    accepted_event = accepted_manifest["events"][0]
    accepted_suffix = accepted_event["event_type"].removeprefix(accepted_manifest["module_namespace"] + ".")
    if len(accepted_suffix.encode("ascii")) != 63 or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", accepted_suffix, re.ASCII):
        raise ComparisonError("F-02 accepted event suffix must be one valid 63-byte segment")
    for vector in vectors:
        if vector["operation"] != "namespace_validate" or not vector["expected"]["accepted"]:
            continue
        inputs = vector["input"]
        for field, value in (
            ("effective_now", inputs["effective_now"]),
            ("valid_until", inputs["ownership"]["valid_until"]),
        ):
            if not isinstance(value, str) or not MILLISECOND_UTC.fullmatch(value):
                raise ComparisonError(f"Accepted namespace {field} lacks three millisecond digits: {vector['vector_id']}")


def check_snapshot_semantics(vectors: list[dict[str, Any]]) -> None:
    """Pin the S06 trust/identity/registration/snapshot boundaries before either SDK runs."""
    operation_counts: dict[str, int] = {}
    accepted_counts: dict[str, int] = {}
    for vector in vectors:
        operation = vector["operation"]
        if operation not in SNAPSHOT_OPERATIONS:
            raise ComparisonError(f"S06 inventory carries an unrouted operation: {operation}")
        operation_counts[operation] = operation_counts.get(operation, 0) + 1
        if vector["expected"]["accepted"]:
            accepted_counts[operation] = accepted_counts.get(operation, 0) + 1
            outputs = {"verified_kid"} if operation in SNAPSHOT_SIGNED_OPERATIONS else {"next_cursor"} if operation == "revocation_page_apply" else set()
            if set(vector["expected"]) != {"accepted", "error_code"} | outputs | ({"canonical_hex", "digest"} if operation != "revocation_page_apply" else set()):
                raise ComparisonError(f"S06 accepted vector projection differs: {vector['vector_id']}")
        elif set(vector["expected"]) != {"accepted", "error_code"}:
            raise ComparisonError(f"S06 rejected vector carries derived outputs: {vector['vector_id']}")
    if set(operation_counts) != set(SNAPSHOT_OPERATIONS):
        raise ComparisonError("S06 inventory must exercise all sixteen operations")
    required_negatives = {
        "snapshot.bootstrap.reject.digest-only-pin": "invalid_request",
        "snapshot.bootstrap.reject.missing-jwk": "invalid_request",
        "snapshot.bootstrap.reject.missing-thumbprint": "invalid_request",
        "snapshot.bootstrap.reject.self-signed-root": "unauthenticated",
        "snapshot.bootstrap.reject.test-only-fixture-root": "unauthenticated",
        "snapshot.bootstrap.reject.root-revision-below-min": "revision_conflict",
        "snapshot.org-unit.reject.disabled-org-unit": "forbidden",
        "snapshot.registration.reject.tombstone-missing-after-1000-revocations": "integrity_error",
        "snapshot.registration.reject.coverage-missing-workload": "integrity_error",
        "snapshot.attestation.reject.same-attestation-replayed": "snapshot_stale",
        "snapshot.load.reject.offline-restart-without-anchor": "snapshot_stale",
        # S06 review rework regressions: B-01 load-chain binding, B-03 revocation signatures, I-01 overlap digest.
        "snapshot.revocation.reject.tampered-signature": "unauthenticated",
        "snapshot.load.reject.external-trust-bundle-invalid": "integrity_error",
        "snapshot.load.reject.external-trust-bundle-divergent": "integrity_error",
        "snapshot.load.reject.snapshot-head-divergence": "integrity_error",
        "snapshot.load.reject.policy-bundle-self-validation": "integrity_error",
        "snapshot.load.reject.manifest-descriptor-digest-mismatch": "integrity_error",
        "snapshot.revocation-page.reject.overlap-highest-digest-mismatch": "integrity_error",
        # B-02 inclusive start: old page-boundary semantics and empty-page cursor mismatch.
        "snapshot.revocation-page.reject.previous-cursor-equals-from-cursor": "integrity_error",
        "snapshot.revocation-page.reject.empty-page-next-cursor-mismatch": "integrity_error",
    }
    by_id = {vector["vector_id"]: vector for vector in vectors}
    for vector_id, code in required_negatives.items():
        vector = by_id.get(vector_id)
        if vector is None or vector["expected"]["accepted"] or vector["expected"]["error_code"] != code:
            raise ComparisonError(f"S06 required negative vector differs: {vector_id}")


def check_fence_approval_semantics(vectors: list[dict[str, Any]]) -> None:
    """Pin S07 state-machine, recovery and side-effect boundaries."""
    if len(vectors) != 46:
        raise ComparisonError("S07 fence/approval inventory must contain 46 vectors")
    accepted = sum(vector["expected"]["accepted"] for vector in vectors)
    if (accepted, len(vectors) - accepted) != (18, 28):
        raise ComparisonError("S07 fence/approval inventory differs from 46=18/28")
    by_id = {vector["vector_id"]: vector for vector in vectors}
    required = {
        "fence.approval-request-scope.reject.disguised-action": "invalid_request",
        "fence.case.reject.idempotency-conflict": "idempotency_conflict",
        "fence.case.reject.self-approval": "forbidden",
        "fence.consumption.reject.second-owner": "forbidden",
        "fence.consumption.reject.non-idempotent-retry": "forbidden",
        "fence.permit.reject.invalid-proof-digest": "integrity_error",
        "fence.permit.reject.future-grant": "grant_invalid",
        "fence.permit.reject.expired-grant": "grant_invalid",
        "fence.permit.reject.expired-permit-window": "snapshot_stale",
        "fence.permit.reject.permit-outlives-grant": "grant_invalid",
        "fence.permit.reject.expired-permit-recovery": "snapshot_stale",
        "fence.permit.reject.revoked-permit-recovery": "grant_invalid",
        "fence.permit.reject.same-epoch-conflicting-digest": "integrity_error",
        "fence.permit-send.reject.revoked-grant": "grant_invalid",
        "fence.permit-send.reject.expired-permit": "snapshot_stale",
        "fence.permit-send.reject.revoked-permit": "grant_invalid",
        "fence.permit-send.reject.before-registration": "integrity_error",
        "fence.permit-send.reject.same-epoch-conflicting-digest": "integrity_error",
        "fence.consumption.reject.wrong-owner-outcome": "forbidden",
        "fence.consumption.reject.retry-budget-exhausted": "forbidden",
        "fence.consumption.reject.after-terminal": "forbidden",
        "fence.consumption.reject.retry-after-permit-deadline": "snapshot_stale",
        "fence.consumption.reject.retry-after-grant-revocation": "grant_invalid",
        "fence.consumption.reject.retry-after-permit-revocation": "grant_invalid",
        "fence.consumption.reject.retry-after-fence-revocation": "snapshot_stale",
        "fence.consumption.reject.retry-invalid-time": "invalid_request",
        "fence.consumption.reject.retry-before-send-started": "integrity_error",
        "fence.permit.discover.reject.wrong-operation": "idempotency_conflict",
    }
    for vector_id, code in required.items():
        vector = by_id.get(vector_id)
        if vector is None or vector["expected"]["accepted"] or vector["expected"]["error_code"] != code:
            raise ComparisonError(f"S07 required negative vector differs: {vector_id}")
    for vector_id in (
        "fence.permit.accept.discover-read-only", "fence.case.accept.replay",
        "fence.callback.accept.replay", "fence.consumption.accept.same-owner-idempotent-retry",
        "fence.permit.accept.recover-same-epoch-same-digest", "fence.permit-send.accept.higher-epoch",
    ):
        if vector_id not in by_id or not by_id[vector_id]["expected"]["accepted"]:
            raise ComparisonError(f"S07 replay/read-only vector missing: {vector_id}")


def check_identity_context_semantics(vectors: list[dict[str, Any]]) -> None:
    """Pin the S03 identity boundaries before either SDK consumes the vectors."""

    ids = [vector.get("vector_id") for vector in vectors]
    if any(not isinstance(vector_id, str) or not vector_id for vector_id in ids):
        raise ComparisonError("IdentityContext vector IDs must be non-empty strings")
    if len(ids) != len(set(ids)):
        raise ComparisonError("IdentityContext vector IDs must be unique")
    counts = Counter(vector["operation"] for vector in vectors)
    accepted_counts = Counter(
        vector["operation"] for vector in vectors if vector["expected"]["accepted"]
    )
    expected_counts = {
        "actor_assertion_digest": 3,
        "actor_assertion_verify": 7,
        "actor_context_validate": 3,
        "delegation_validate": 27,
        "execution_context_digest": 3,
        "external_subject_digest": 10,
        "field_projection_digest": 5,
        "principal_context_digest": 6,
    }
    expected_accepted_counts = {
        "actor_assertion_digest": 1,
        "actor_assertion_verify": 1,
        "actor_context_validate": 2,
        "delegation_validate": 3,
        "execution_context_digest": 1,
        "external_subject_digest": 1,
        "field_projection_digest": 2,
        "principal_context_digest": 3,
    }
    if dict(counts) != expected_counts or dict(accepted_counts) != expected_accepted_counts:
        raise ComparisonError(
            f"IdentityContext operation inventory differs: counts={dict(counts)} accepted={dict(accepted_counts)}"
        )
    operation_prefixes = (
        ("identity.principal.", "principal_context_digest"),
        ("identity.execution.", "execution_context_digest"),
        ("identity.external-subject.", "external_subject_digest"),
        ("identity.field-projection.", "field_projection_digest"),
        ("identity.actor-context.", "actor_context_validate"),
        ("identity.actor-assertion-verify.", "actor_assertion_verify"),
        ("identity.actor-assertion.", "actor_assertion_digest"),
        ("identity.delegation.", "delegation_validate"),
    )
    for vector in vectors:
        vector_id = vector["vector_id"]
        expected_operation = next(
            (operation for prefix, operation in operation_prefixes if vector_id.startswith(prefix)),
            None,
        )
        if expected_operation is None:
            raise ComparisonError(f"IdentityContext vector ID has no operation family: {vector_id}")
        if vector["operation"] != expected_operation:
            raise ComparisonError(f"IdentityContext vector operation differs: {vector_id}")

    by_id = {vector["vector_id"]: vector for vector in vectors}
    required_outcomes = {
        "identity.principal.accept.end-user": (True, None),
        "identity.principal.accept.org-order-invariant": (True, None),
        "identity.principal.reject.raw-token": (False, "invalid_request"),
        "identity.principal.reject.server-session": (False, "invalid_request"),
        "identity.principal.reject.caller-with-user": (False, "invalid_request"),
        "identity.execution.accept.complete": (True, None),
        "identity.execution.reject.missing-reference": (False, "invalid_request"),
        "identity.execution.reject.self-digest": (False, "invalid_request"),
        "identity.external-subject.accept.base": (True, None),
        "identity.external-subject.reject.newline": (False, "invalid_request"),
        "identity.field-projection.accept.sorted-set": (True, None),
        "identity.field-projection.reject.duplicate": (False, "invalid_request"),
        "identity.actor-context.accept.full": (True, None),
        "identity.actor-context.accept.caller-only": (True, None),
        "identity.actor-context.reject.principal-digest": (False, "integrity_error"),
        "identity.actor-assertion.accept.digest": (True, None),
        "identity.actor-assertion.reject.self-digest": (False, "invalid_request"),
        "identity.actor-assertion-verify.accept.base": (True, None),
        "identity.actor-assertion-verify.reject.caller-only": (False, "invalid_request"),
        "identity.actor-assertion-verify.reject.issuer": (False, "integrity_error"),
        "identity.actor-assertion-verify.reject.audience": (False, "integrity_error"),
        "identity.actor-assertion-verify.reject.signature": (False, "integrity_error"),
        "identity.actor-assertion-verify.reject.expired": (False, "invalid_request"),
        "identity.actor-assertion-verify.reject.raw-token": (False, "invalid_request"),
        "identity.delegation.accept.two-hop": (True, None),
        "identity.delegation.accept.unrestricted-to-restricted": (True, None),
        "identity.delegation.accept.same-workload-new-key": (True, None),
        "identity.delegation.reject.audience": (False, "integrity_error"),
        "identity.delegation.reject.action-expansion": (False, "invalid_request"),
        "identity.delegation.reject.resource-expansion": (False, "invalid_request"),
        "identity.delegation.reject.depth-not-decreasing": (False, "invalid_request"),
        "identity.delegation.reject.tenant-change": (False, "invalid_request"),
        "identity.delegation.reject.caller-change": (False, "invalid_request"),
        "identity.delegation.reject.time-extension": (False, "invalid_request"),
        "identity.delegation.reject.expired-window": (False, "invalid_request"),
        "identity.delegation.reject.remove-field-restriction": (False, "invalid_request"),
        "identity.delegation.reject.widen-field-projection": (False, "invalid_request"),
        "identity.delegation.reject.field-projection-digest": (False, "integrity_error"),
        "identity.delegation.reject.broken-chain": (False, "invalid_request"),
        "identity.delegation.reject.proof-tamper": (False, "integrity_error"),
        "identity.delegation.reject.state-order": (False, "invalid_request"),
        "identity.delegation.reject.revoked": (False, "forbidden"),
        "identity.delegation.reject.end-user-substitution": (False, "invalid_request"),
        "identity.delegation.reject.issuer": (False, "unauthenticated"),
        "identity.delegation.reject.signer-workload-mismatch": (False, "integrity_error"),
        "identity.principal.accept.extensions-preserve-array-order": (True, None),
        "identity.field-projection.accept.empty": (True, None),
        "identity.actor-assertion.reject.caller-only": (False, "invalid_request"),
        "identity.delegation.reject.root-end-user-substitution": (False, "invalid_request"),
        "identity.delegation.reject.root-binding-noncanonical": (False, "invalid_request"),
        "identity.delegation.reject.root-binding-missing": (False, "invalid_request"),
        "identity.delegation.reject.expected-audience-non-array": (False, "invalid_request"),
        "identity.delegation.reject.expected-audience-empty": (False, "invalid_request"),
        "identity.delegation.reject.expected-audience-non-string": (False, "invalid_request"),
        "identity.external-subject.reject.raw-bearer": (False, "invalid_request"),
        "identity.external-subject.reject.raw-jwt": (False, "invalid_request"),
        "identity.external-subject.reject.raw-cookie": (False, "invalid_request"),
        "identity.external-subject.reject.raw-private-key": (False, "invalid_request"),
        "identity.external-subject.reject.authorization-header": (False, "invalid_request"),
        "identity.external-subject.reject.authorization-basic": (False, "invalid_request"),
        "identity.external-subject.reject.authorization-raw": (False, "invalid_request"),
        "identity.external-subject.reject.leading-whitespace-jwt": (False, "invalid_request"),
        "identity.field-projection.reject.empty-string": (False, "invalid_request"),
        "identity.field-projection.reject.65-character": (False, "invalid_request"),
    }
    for vector_id, outcome in required_outcomes.items():
        vector = by_id.get(vector_id)
        if vector is None:
            raise ComparisonError(f"IdentityContext semantic vector is missing: {vector_id}")
        actual = (vector["expected"]["accepted"], vector["expected"]["error_code"])
        if actual != outcome:
            raise ComparisonError(f"IdentityContext semantic outcome differs: {vector_id}: {actual}")

    for vector in vectors:
        expected = vector["expected"]
        forbidden = {"business_write", "grant_consumption", "permit_issuance", "success_audit", "external_send"}
        if set(vector.get("forbidden_side_effects", [])) != forbidden:
            raise ComparisonError(f"IdentityContext side-effect boundary differs: {vector['vector_id']}")
        answer_fields = {"canonical_hex", "digest"} & set(expected)
        if expected["accepted"]:
            if vector["operation"] == "actor_assertion_verify":
                if not expected.get("digest"):
                    raise ComparisonError(f"Identity verification lacks assertion digest: {vector['vector_id']}")
            elif answer_fields != {"canonical_hex", "digest"}:
                raise ComparisonError(f"Identity accepted vector lacks canonical/digest: {vector['vector_id']}")
        elif answer_fields:
            raise ComparisonError(f"Identity rejection retains a digest answer: {vector['vector_id']}")

    principals = [
        by_id["identity.principal.accept.end-user"]["expected"]["digest"],
        by_id["identity.principal.accept.org-order-invariant"]["expected"]["digest"],
    ]
    if len(set(principals)) != 1:
        raise ComparisonError("Principal digest changes when session-like context or org-unit order is absent")
    execution = by_id["identity.execution.accept.complete"]["input"]["value"]
    if set(execution) != {
        "schema", "contract_version", "principal_digest", "session", "delegation",
        "assertion_reference", "identity_revision", "identity_epoch", "extensions",
    }:
        raise ComparisonError("Complete ExecutionContext preimage inventory differs")
    if execution["assertion_reference"] is None:
        raise ComparisonError("Complete ExecutionContext lacks assertion reference")

    assertion = by_id["identity.actor-assertion.accept.digest"]
    body = {key: value for key, value in assertion["input"]["value"].items() if key != "signatures"}
    forbidden_assertion_fields = {
        "assertion_digest", "assertion_reference", "execution_context_digest",
        "principal_digest", "session", "delegation", "user_id", "membership_id",
    }
    if forbidden_assertion_fields & set(body):
        raise ComparisonError("ActorAssertion body contains a duplicate identity or self digest")
    if bytes.fromhex(assertion["expected"]["canonical_hex"]) != rfc8785.dumps(_identity_normalize(body)):
        raise ComparisonError("ActorAssertion digest preimage is not the body without signatures")

    assertion_verify = by_id["identity.actor-assertion-verify.accept.base"]
    reference = assertion_verify["expected"]["actor_assertion_reference"]
    trusted = assertion_verify["input"]["test_only_trust"]
    if trusted.get("test_only") is not True or "not a production TrustBundle" not in trusted.get("warning", ""):
        raise ComparisonError("ActorAssertion verification fixture is not explicitly test-only")
    header_segment = assertion_verify["input"]["value"]["signatures"][0].split(".", 1)[0]
    header = json.loads(base64.urlsafe_b64decode(header_segment + "=" * (-len(header_segment) % 4)))
    if header.get("kid") != trusted.get("kid") or header.get("kid") != assertion_verify["expected"]["verified_kid"]:
        raise ComparisonError("ActorAssertion verified kid differs from the actual protected key")
    if reference.get("actor_issuer") != assertion_verify["input"]["value"].get("issuer"):
        raise ComparisonError("ActorAssertion reference issuer differs from the signed issuer")
    if reference.get("assertion_digest") != assertion["expected"]["digest"]:
        raise ComparisonError("ActorAssertion reference digest differs from the body digest")
    if not THUMBPRINT.fullmatch(reference.get("actor_issuer_key_thumbprint", "")):
        raise ComparisonError("ActorAssertion reference key thumbprint is not canonical base64url")

    caller_only = by_id["identity.actor-context.accept.caller-only"]["input"]["value"]
    if caller_only["execution"]["assertion_reference"] is not None or caller_only["execution"]["session"] is not None:
        raise ComparisonError("CALLER_ONLY ActorContext must use a null assertion reference and session")

    for vector_id in (
        "identity.delegation.accept.two-hop",
        "identity.delegation.accept.unrestricted-to-restricted",
        "identity.delegation.accept.same-workload-new-key",
    ):
        vector = by_id[vector_id]
        inputs = vector["input"]
        grants = inputs["grants"]
        if len(grants) != 2 or grants[0]["parent_delegation_id"] is not None:
            raise ComparisonError(f"Delegation accepted vector is not root-to-leaf: {vector_id}")
        if grants[1]["parent_delegation_id"] != grants[0]["delegation_id"]:
            raise ComparisonError(f"Delegation chain is discontinuous: {vector_id}")
        if grants[1]["max_remaining_depth"] >= grants[0]["max_remaining_depth"]:
            raise ComparisonError(f"Delegation depth did not strictly attenuate: {vector_id}")
        if not set(grants[1]["allowed_actions"]).issubset(grants[0]["allowed_actions"]):
            raise ComparisonError(f"Delegation actions expanded: {vector_id}")
        if not set(grants[1]["allowed_resource_types"]).issubset(grants[0]["allowed_resource_types"]):
            raise ComparisonError(f"Delegation resources expanded: {vector_id}")
        expected = vector["expected"]
        if expected["chain_refs"] != inputs["current_states"]:
            raise ComparisonError(f"Delegation expected chain refs differ from current-state input: {vector_id}")
        if expected["chain_digest"] != expected["digest"]:
            raise ComparisonError(f"Delegation chain and canonical digest differ: {vector_id}")
        if any(item["state"] != "ACTIVE" for item in inputs["current_states"]):
            raise ComparisonError(f"Accepted delegation chain has a non-current leaf: {vector_id}")
        trust = inputs["test_only_proof_trust"]
        if trust.get("test_only") is not True or "not a production TrustBundle" not in trust.get("warning", ""):
            raise ComparisonError("Delegation proof fixture is not explicitly test-only")
        for key in trust["keys"].values():
            if not isinstance(key.get("signer_principal_digest"), str) or not isinstance(key.get("signer_workload_id"), str):
                raise ComparisonError("Delegation proof trust entry must bind a principal and workload")
        for index, grant in enumerate(grants):
            signer_workloads = []
            for proof in grant["proofs"]:
                header_segment = proof.split(".", 1)[0]
                header = json.loads(base64.urlsafe_b64decode(header_segment + "=" * (-len(header_segment) % 4)))
                key = trust["keys"].get(header.get("kid"))
                if key is None:
                    raise ComparisonError(f"Delegation proof key is not registered: {vector_id}")
                if key["signer_principal_digest"] != grant["grantor_principal_digest"]:
                    raise ComparisonError(f"Delegation proof signer principal differs from grantor: {vector_id}")
                signer_workloads.append(key["signer_workload_id"])
            if index > 0 and any(workload != grants[index - 1]["delegate_workload_id"] for workload in signer_workloads):
                raise ComparisonError(f"Delegation proof signer workload differs from parent delegate: {vector_id}")

    mismatch = by_id["identity.delegation.reject.signer-workload-mismatch"]["input"]
    mismatch_parent, mismatch_child = mismatch["grants"]
    child_header = mismatch_child["proofs"][0].split(".", 1)[0]
    child_header_value = json.loads(
        base64.urlsafe_b64decode(child_header + "=" * (-len(child_header) % 4))
    )
    child_trust = mismatch["test_only_proof_trust"]["keys"][child_header_value["kid"]]
    if child_trust["signer_workload_id"] == mismatch_parent["delegate_workload_id"]:
        raise ComparisonError("Delegation mismatch vector does not exercise signer workload substitution")


def check_context_envelope_semantics(
    vectors: list[dict[str, Any]], catalog: dict[str, Any] | None = None
) -> None:
    """Independently pin raw-byte, scope, replay and async failure boundaries."""

    if len(vectors) != 58:
        raise ComparisonError(f"ContextEnvelope expected 58 vectors, got {len(vectors)}")
    ids = [vector.get("vector_id") for vector in vectors]
    if any(not isinstance(vector_id, str) or not vector_id for vector_id in ids) or len(ids) != len(set(ids)):
        raise ComparisonError("ContextEnvelope vector IDs must be 58 unique non-empty strings")
    operation_counts = Counter(vector["operation"] for vector in vectors)
    accepted_counts = Counter(
        vector["operation"] for vector in vectors if vector["expected"]["accepted"]
    )
    if dict(operation_counts) != {
        "action_invocation_validate": 3,
        "async_context_restore": 12,
        "async_context_validate": 1,
        "authorization_scope_validate": 4,
        "context_envelope_validate": 9,
        "http_body_digest": 2,
        "nonce_consume": 3,
        "raw_envelope_digest": 1,
        "replay_consume": 5,
        "request_binding_build": 6,
        "request_binding_validate": 1,
        "resource_facts_validate": 3,
        "scope_attenuate": 3,
        "semantic_headers_digest": 5,
    }:
        raise ComparisonError(f"ContextEnvelope operation inventory differs: {dict(operation_counts)}")
    if dict(accepted_counts) != {
        "action_invocation_validate": 1,
        "async_context_restore": 1,
        "async_context_validate": 1,
        "authorization_scope_validate": 1,
        "context_envelope_validate": 1,
        "http_body_digest": 1,
        "nonce_consume": 1,
        "raw_envelope_digest": 1,
        "replay_consume": 2,
        "request_binding_build": 3,
        "resource_facts_validate": 1,
        "scope_attenuate": 1,
        "semantic_headers_digest": 1,
    }:
        raise ComparisonError(f"ContextEnvelope accepted inventory differs: {dict(accepted_counts)}")
    if (sum(accepted_counts.values()), len(vectors) - sum(accepted_counts.values())) != (16, 42):
        raise ComparisonError("ContextEnvelope inventory differs from 58=16/42")

    domains = {
        "async_context_restore": "async_context_record_digest_domain",
        "async_context_validate": "async_context_record_digest_domain",
        "action_invocation_validate": "authorization_scope_digest_domain",
        "authorization_scope_validate": "authorization_scope_digest_domain",
        "request_binding_build": "request_binding_digest_domain",
        "resource_facts_validate": "resource_facts_digest_domain",
        "scope_attenuate": "authorization_scope_digest_domain",
        "semantic_headers_digest": "semantic_headers_digest_domain",
    }
    catalog_domains = {
        "async_context_record_digest_domain": "omni.foundation.async-context-record.v1",
        "authorization_scope_digest_domain": "omni.foundation.authorization-scope.v1",
        "request_binding_digest_domain": "omni.foundation.request-binding.v1",
        "resource_facts_digest_domain": "omni.foundation.resource-facts.v1",
        "semantic_headers_digest_domain": "omni.foundation.semantic-headers.v1",
    }
    if catalog is not None:
        for field, fallback in catalog_domains.items():
            if catalog.get(field) != fallback:
                raise ComparisonError(f"ContextEnvelope digest domain differs: {field}")
    for vector in vectors:
        operation = vector["operation"]
        expected = vector["expected"]
        if expected["accepted"] != (expected.get("error_code") is None):
            raise ComparisonError(f"ContextEnvelope acceptance/error boundary differs: {vector['vector_id']}")
        if set(expected) - set(_projection_fields(operation)) - {"digest_not_equal"}:
            raise ComparisonError(f"ContextEnvelope expected projection is not closed: {vector['vector_id']}")
        if vector.get("forbidden_side_effects") != [
            "business_write",
            "grant_consumption",
            "permit_issuance",
            "success_audit",
            "external_send",
        ]:
            raise ComparisonError(f"ContextEnvelope forbidden side effects differ: {vector['vector_id']}")
        if not expected["accepted"]:
            if not isinstance(expected.get("error_code"), str):
                raise ComparisonError(f"ContextEnvelope rejection lacks an error class: {vector['vector_id']}")
            if set(expected) - {"accepted", "error_code"}:
                raise ComparisonError(f"ContextEnvelope rejection retains a partial answer: {vector['vector_id']}")
            continue
        if operation in domains and "canonical_hex" in expected:
            canonical = bytes.fromhex(expected["canonical_hex"])
            domain = catalog_domains[domains[operation]]
            digest = "sha256:" + hashlib.sha256(
                domain.encode("ascii") + b"\x00" + canonical
            ).hexdigest()
            if expected.get("digest") != digest:
                raise ComparisonError(f"ContextEnvelope domain-separated digest differs: {vector['vector_id']}")

    by_id = {vector["vector_id"]: vector for vector in vectors}
    raw = by_id["context.envelope.raw-digest.accept"]
    if raw["expected"]["digest"] != "sha256:" + hashlib.sha256(
        raw["input"]["jws"].encode("ascii")
    ).hexdigest():
        raise ComparisonError("ContextEnvelope raw digest is not over the exact compact JWS bytes")
    body = by_id["context.http-body.raw-bytes.accept"]
    raw_body = base64.b64decode(body["input"]["raw_base64"], validate=True)
    body_digest = "sha256:" + hashlib.sha256(
        b"omni.foundation.http-body.v1\x00" + raw_body
    ).hexdigest()
    if body["expected"]["digest"] != body_digest:
        raise ComparisonError("HTTPBody does not bind the raw body bytes")

    envelope = by_id["context.envelope.accept"]
    payload_segment = envelope["input"]["jws"].split(".")[1]
    payload = json.loads(
        base64.urlsafe_b64decode(payload_segment + "=" * (-len(payload_segment) % 4))
    )
    if payload.get("jti") != envelope["expected"]["jti"]:
        raise ComparisonError("ContextEnvelope expected jti differs from the signed payload")
    if envelope["expected"]["raw_envelope_digest"] != "sha256:" + hashlib.sha256(
        envelope["input"]["jws"].encode("ascii")
    ).hexdigest():
        raise ComparisonError("ContextEnvelope verified raw digest differs from the exact wire bytes")
    if "actor" not in payload or "identity" in payload or "agent" in payload:
        raise ComparisonError("ContextEnvelope duplicates or omits its verified ActorContext")

    expected_rejections = {
        "context.request-binding.reject.body-tamper": "integrity_error",
        "context.request-binding.reject.query-duplicate": "invalid_request",
        "context.semantic-headers.reject-sensitive": "invalid_request",
        "context.authorization-scope.reject-collection-substitution": "context_mismatch",
        "context.action-invocation.reject-facts": "integrity_error",
        "context.action-invocation.reject-self-reported-write": "context_mismatch",
        "context.envelope.reject-signature-tamper": "integrity_error",
        "context.envelope.reject-credential": "invalid_request",
        "context.envelope.reject-camel-private-key": "invalid_request",
        "context.envelope.reject-extension-structural-credential-key": "invalid_request",
        "context.envelope.reject-numericdate-overflow": "invalid_request",
        "context.http-body.reject-content-type-over-256": "invalid_request",
        "context.replay.local-read.reject-replay": "integrity_error",
        "context.replay.local-read.reject-same-jti-different-binding": "integrity_error",
        "context.nonce.reject-replay": "integrity_error",
        "context.async-context.reject-scope-digest": "invalid_request",
        "context.async-context.reject-credential": "invalid_request",
        "context.async-context.reject-request-binding-tamper": "integrity_error",
        "context.async-context.reject-owner": "unauthenticated",
        "context.async-context.reject-add-delegation": "forbidden",
        "context.async-context.reject-add-assertion": "forbidden",
        "context.async-context.reject-delegation-depth-change": "forbidden",
        "context.async-context.reject-session-revision-change": "forbidden",
        "context.semantic-headers.reject-auth-token-name": "invalid_request",
        "context.semantic-headers.reject-structural-credential-name": "invalid_request",
    }
    for vector_id, error_code in expected_rejections.items():
        vector = by_id.get(vector_id)
        if vector is None or vector["expected"] != {"accepted": False, "error_code": error_code}:
            raise ComparisonError(f"ContextEnvelope critical rejection differs: {vector_id}")

    for vector in vectors:
        if vector["operation"] != "replay_consume":
            continue
        for record in vector["input"].get("records", []):
            if not {"jti", "request_binding_digest", "iss"} <= set(record) or set(record) & {"nonce", "purpose"}:
                raise ComparisonError(f"Replay record owner/binding fields are mixed: {vector['vector_id']}")
    for vector in vectors:
        if vector["operation"] != "nonce_consume":
            continue
        for record in vector["input"].get("records", []):
            if not {"nonce", "purpose"} <= set(record) or set(record) & {"jti", "request_binding_digest"}:
                raise ComparisonError(f"Nonce record owner/binding fields are mixed: {vector['vector_id']}")

    reject_scope = by_id["context.async-context.reject-scope-digest"]["input"]["value"]
    if "scope_digest" not in reject_scope:
        raise ComparisonError("AsyncContextRecord containment vector lacks its forbidden scope_digest")
    credential_keys = {
        "access_token", "api_key", "authorization", "bearer", "bearer_token",
        "cookie", "privateKey", "x-auth-token",
    }
    def contains_credential(value: Any) -> bool:
        if isinstance(value, dict):
            return bool(set(value) & credential_keys) or any(
                contains_credential(child) for child in value.values()
            )
        if isinstance(value, list):
            return any(contains_credential(child) for child in value)
        return False
    for vector_id in ("context.envelope.reject-credential", "context.async-context.reject-credential"):
        vector = by_id[vector_id]
        candidate = vector["input"].get("value")
        if candidate is None:
            segment = vector["input"]["jws"].split(".")[1]
            candidate = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
        if not contains_credential(candidate):
            raise ComparisonError(f"Credential rejection vector lacks a raw credential: {vector_id}")
    tamper = by_id["context.request-binding.reject.body-tamper"]["input"]
    tampered_bytes = base64.b64decode(tamper["raw_base64"], validate=True)
    tampered_digest = "sha256:" + hashlib.sha256(
        b"omni.foundation.http-body.v1\x00" + tampered_bytes
    ).hexdigest()
    if tamper["value"]["body_digest"] == tampered_digest:
        raise ComparisonError("RequestBinding body-tamper vector does not change the exact body bytes")

    verify_accept = by_id["context.async-context.verify.accept"]
    if "current_actor" in verify_accept["input"]:
        raise ComparisonError("AsyncContext pure verification vector must not carry a current actor")
    for vector_id in (
        "context.async-context.accept",
        "context.async-context.reject-add-delegation",
        "context.async-context.reject-add-assertion",
    ):
        vector = by_id[vector_id]
        if vector["operation"] != "async_context_restore" or not isinstance(vector["input"].get("current_actor"), dict):
            raise ComparisonError(f"AsyncContext restore vector lacks its current actor: {vector_id}")
    for vector_id, field in (
        ("context.async-context.reject-add-delegation", "delegation"),
        ("context.async-context.reject-add-assertion", "assertion_reference"),
    ):
        vector = by_id[vector_id]
        recorded = vector["input"]["value"]["actor"]["execution"][field]
        restored = vector["input"]["current_actor"]["execution"][field]
        if recorded is not None or restored is None:
            raise ComparisonError(f"AsyncContext null-to-non-null restore vector is invalid: {vector_id}")

    action_ids = {vector["vector_id"] for vector in vectors if vector["operation"] == "action_invocation_validate"}
    for vector_id in action_ids:
        inputs = by_id[vector_id]["input"]
        if not isinstance(inputs.get("jws"), str) or "expected_scope" in inputs:
            raise ComparisonError(f"ActionInvocation vector bypasses the verified Envelope seal: {vector_id}")
    self_reported = by_id["context.action-invocation.reject-self-reported-write"]
    segment = self_reported["input"]["jws"].split(".")[1]
    signed = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
    if signed["authorization_scope"]["action"] == self_reported["input"]["value"]["action"]:
        raise ComparisonError("ActionInvocation self-reported write vector does not change the action")

    overflow = by_id["context.envelope.reject-numericdate-overflow"]
    overflow_segment = overflow["input"]["jws"].split(".")[1]
    overflow_payload = json.loads(
        base64.urlsafe_b64decode(overflow_segment + "=" * (-len(overflow_segment) % 4))
    )
    if any(not isinstance(overflow_payload.get(field), int) or abs(overflow_payload[field]) > 253402300799 for field in ("iat", "nbf", "exp")):
        pass
    else:
        raise ComparisonError("ContextEnvelope NumericDate overflow vector is not outside the supported range")
    oversized = by_id["context.http-body.reject-content-type-over-256"]
    if not isinstance(oversized["input"].get("content_type"), str) or len(oversized["input"]["content_type"].encode("utf-8")) <= 256:
        raise ComparisonError("HTTPBody contentType vector does not exceed 256 UTF-8 bytes")
    auth_alias = by_id["context.semantic-headers.reject-auth-token-name"]
    if set(auth_alias["input"]["headers"]) != {"x-auth-token"}:
        raise ComparisonError("Semantic header authentication alias vector differs")
    structural_header = by_id["context.semantic-headers.reject-structural-credential-name"]
    if set(structural_header["input"]["headers"]) != {"authorization_scope", "token_id_digest"}:
        raise ComparisonError("Semantic header structural credential vector differs")
    structural_envelope = by_id["context.envelope.reject-extension-structural-credential-key"]
    structural_segment = structural_envelope["input"]["jws"].split(".")[1]
    structural_payload = json.loads(
        base64.urlsafe_b64decode(structural_segment + "=" * (-len(structural_segment) % 4))
    )
    structural_values = structural_payload.get("extensions", {}).get("acme.context.structural", {})
    if set(structural_values) != {"authorization_scope", "token_id_digest"}:
        raise ComparisonError("ContextEnvelope structural credential extension vector differs")

    session_change = by_id["context.async-context.reject-session-revision-change"]["input"]
    recorded_session = session_change["value"]["actor"]["execution"]["session"]
    current_session = session_change["current_actor"]["execution"]["session"]
    if (
        recorded_session["session_id"] != current_session["session_id"]
        or recorded_session["session_epoch"] != current_session["session_epoch"]
        or recorded_session["session_revision"] == current_session["session_revision"]
    ):
        raise ComparisonError("AsyncContext session-revision vector does not isolate revision drift")
    depth_change = by_id["context.async-context.reject-delegation-depth-change"]["input"]
    recorded_delegation = depth_change["value"]["actor"]["execution"]["delegation"]
    current_delegation = depth_change["current_actor"]["execution"]["delegation"]
    if (
        recorded_delegation["root_delegation_id"] != current_delegation["root_delegation_id"]
        or recorded_delegation["leaf_delegation_id"] != current_delegation["leaf_delegation_id"]
        or recorded_delegation["remaining_depth"] == current_delegation["remaining_depth"]
    ):
        raise ComparisonError("AsyncContext delegation-depth vector does not isolate depth drift")

    async_accept = by_id["context.async-context.accept"]["input"]["value"]
    if "scope_digest" in async_accept or contains_credential(async_accept):
        raise ComparisonError("AsyncContextRecord contains a derived scope digest or raw credential")


def _problem_index(values: Any, side: str) -> dict[str, dict[str, Any]]:
    if not isinstance(values, list):
        raise ComparisonError(f"{side} Problem output must be an array")
    result = {}
    for item in values:
        if not isinstance(item, dict) or not isinstance(item.get("vector_id"), str):
            raise ComparisonError(f"invalid {side} Problem item")
        if item["vector_id"] in result:
            raise ComparisonError(f"{side} duplicate Problem ID: {item['vector_id']}")
        if set(item) != {"vector_id", "accepted", "error_code", "response"}:
            raise ComparisonError(f"{side} Problem item has an open field set: {item['vector_id']}")
        result[item["vector_id"]] = item
    return result


def compare_problem_results(vectors: list[dict[str, Any]], python_values: Any, typescript_values: Any) -> dict[str, Any]:
    python = _problem_index(python_values, "python")
    typescript = _problem_index(typescript_values, "typescript")
    expected_ids = [vector["vector_id"] for vector in vectors]
    if len(expected_ids) != len(set(expected_ids)):
        raise ComparisonError("source Problem vectors contain duplicate IDs")
    if set(python) != set(expected_ids) or set(typescript) != set(expected_ids) or len(python) != len(expected_ids) or len(typescript) != len(expected_ids):
        raise ComparisonError("Problem adapter IDs differ from source vectors")
    comparisons = []
    responses: dict[str, dict[str, Any]] = {"python": {}, "typescript": {}}
    positives = 0
    negatives = 0
    for vector in vectors:
        vector_id = vector["vector_id"]
        py, ts = python[vector_id], typescript[vector_id]
        expected_accepted = vector["expected"]["accepted"]
        if py["accepted"] is not expected_accepted or ts["accepted"] is not expected_accepted:
            raise ComparisonError(f"Problem acceptance mismatch: {vector_id}")
        expected_error = vector["expected"].get("error_code")
        if py["error_code"] != expected_error or ts["error_code"] != expected_error:
            raise ComparisonError(f"Problem source error_code mismatch: {vector_id}")
        if py["accepted"]:
            positives += 1
            for side, response in (("python", py["response"]), ("typescript", ts["response"])):
                if not isinstance(response, dict) or set(response) != {"body", "headers"}:
                    raise ComparisonError(f"{side} Problem response is not closed: {vector_id}")
                if not isinstance(response["body"], dict) or not isinstance(response["headers"], dict):
                    raise ComparisonError(f"{side} Problem body/headers must be objects: {vector_id}")
                if set(response["headers"]) != PROBLEM_HEADERS:
                    raise ComparisonError(f"{side} Problem headers differ from required set: {vector_id}")
                expected_status = vector["expected"].get("status")
                if not isinstance(expected_status, int) or isinstance(expected_status, bool):
                    raise ComparisonError(f"source Problem expected.status is invalid: {vector_id}")
                if response["body"].get("status") != expected_status:
                    raise ComparisonError(
                        f"{side} Problem status mismatch: {vector_id}; expected={expected_status}; actual={response['body'].get('status')}"
                    )
                responses[side][vector_id] = response
            matched = py["error_code"] == ts["error_code"] and py["response"] == ts["response"]
            body_matched = py["response"]["body"] == ts["response"]["body"]
            headers_matched = py["response"]["headers"] == ts["response"]["headers"]
            error_code = None
        else:
            negatives += 1
            matched = py["accepted"] == ts["accepted"] and py["error_code"] == ts["error_code"]
            body_matched = headers_matched = None
            error_code = py["error_code"]
            if py["error_code"] != "invalid_request" or ts["error_code"] != "invalid_request" or py["response"] is not None or ts["response"] is not None:
                raise ComparisonError(f"Problem negative must be invalid_request without response: {vector_id}")
        if not matched:
            raise ComparisonError(f"Problem full response mismatch: {vector_id}; python={py!r}; typescript={ts!r}")
        comparisons.append({
            "vector_id": vector_id,
            "operation": "problem",
            "critical": False,
            "source_expected": dict(vector["expected"]),
            "python": py,
            "typescript": ts,
            "expected_matched": {"python": True, "typescript": True},
            "cross_language_matched": matched,
            "matched": matched,
            "body_matched": body_matched,
            "headers_matched": headers_matched,
            "error_code": error_code,
        })
    if negatives != 10:
        raise ComparisonError(f"expected 10 Problem negatives, got {negatives}")
    if positives != 5:
        raise ComparisonError(f"expected 5 Problem positives, got {positives}")
    equivalences = []
    for vector in vectors:
        target = vector["expected"].get("equivalent_to")
        if target is None:
            continue
        vector_id = vector["vector_id"]
        for side in ("python", "typescript"):
            if responses[side][vector_id] != responses[side][target]:
                raise ComparisonError(f"{side} object-level 404 is distinguishable: {vector_id} != {target}")
        equivalences.append({"vector_id": vector_id, "equivalent_to": target, "matched": True})
    return {
        "comparisons": comparisons,
        "positive_count": positives,
        "negative_invalid_request_count": negatives,
        "object_level_equivalences": equivalences,
    }


def _source_digest(paths: list[Path], *, root: Path = REPOSITORY, prefix: str = "") -> dict[str, Any]:
    files = []
    for path in paths:
        if path.is_dir():
            files.extend(item for item in path.rglob("*") if item.is_file())
        else:
            files.append(path)
    entries = []
    aggregate = hashlib.sha256()
    for path in sorted(set(files)):
        relative = prefix + path.relative_to(root).as_posix()
        digest = sha256(path)
        entries.append({"path": relative, "sha256": digest})
        aggregate.update(relative.encode() + b"\0" + digest.encode() + b"\n")
    return {"algorithm": "path-sha256-v1", "digest": aggregate.hexdigest(), "files": entries}


def _strict_json_bytes(raw: bytes, label: str) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ComparisonError(f"{label} contains duplicate JSON key: {key}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise ComparisonError(f"{label} contains non-finite JSON number: {value}")

    def parse_int(token: str) -> int:
        value = int(token)
        if abs(value) > 9_007_199_254_740_991:
            raise ComparisonError(f"{label} contains an unsafe JSON integer")
        return value

    def parse_float(token: str) -> float:
        value = float(token)
        if not (value == value and abs(value) != float("inf")) or abs(value) > 9_007_199_254_740_991:
            raise ComparisonError(f"{label} contains an unsafe JSON number")
        return value

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ComparisonError(f"{label} is not strict UTF-8") from error
    try:
        return json.loads(
            text,
            object_pairs_hook=unique,
            parse_int=parse_int,
            parse_float=parse_float,
            parse_constant=reject_constant,
        )
    except ComparisonError:
        raise
    except (json.JSONDecodeError, ValueError) as error:
        raise ComparisonError(f"{label} is not valid JSON") from error


def _domain_digest(domain: str, value: Any) -> str:
    return "sha256:" + hashlib.sha256(domain.encode("ascii") + b"\x00" + rfc8785.dumps(value)).hexdigest()


def _recompute_wire_identity(repository: Path) -> dict[str, Any]:
    catalog_raw = json.loads((repository / "contract/generated/catalog.json").read_text(encoding="utf-8"))
    source = catalog_raw.get("source")
    if not isinstance(source, dict) or set(source) != {"path"} or not isinstance(source.get("path"), str):
        raise ComparisonError("catalog source must contain only a canonical Wire path")
    source_path = (repository / source["path"]).resolve()
    if not source_path.is_relative_to(repository.resolve()) or not source_path.is_file():
        raise ComparisonError("catalog source escapes repository or is missing")
    raw = source_path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ComparisonError("Wire contains a forbidden UTF-8 BOM")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ComparisonError("Wire is not strict UTF-8") from error
    if "\x00" in text:
        raise ComparisonError("Wire contains a forbidden NUL")
    if "\r" in text.replace("\r\n", ""):
        raise ComparisonError("Wire contains an isolated CR")
    normalized = text.replace("\r\n", "\n")
    ends_newline = normalized.endswith("\n")
    lines = (normalized[:-1] if ends_newline else normalized).split("\n")
    blocks: list[tuple[int, int, dict[str, Any]]] = []
    spans: list[tuple[int, int, str]] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if line == "```foundation-contract":
            start = index
            index += 1
            body: list[str] = []
            while index < len(lines) and lines[index] != "```":
                if lines[index].lstrip().startswith(("```", "~~~")):
                    raise ComparisonError(f"nested fence inside machine block at line {index + 1}")
                body.append(lines[index])
                index += 1
            if index == len(lines):
                raise ComparisonError(f"unclosed foundation-contract fence at line {start + 1}")
            block_raw = "\n".join(body).encode("utf-8")
            block = _strict_json_bytes(block_raw, f"machine block {start + 1}")
            if not isinstance(block, dict) or set(block) != {"source_id", "contract_version", "kind", "payload"}:
                raise ComparisonError(f"machine block {start + 1} has an invalid shape")
            if block.get("contract_version") != "1.0":
                raise ComparisonError(f"machine block {start + 1} has an unsupported contract_version")
            source_id = block.get("source_id")
            if not isinstance(source_id, str) or not source_id or not isinstance(block.get("payload"), dict):
                raise ComparisonError(f"machine block {start + 1} has invalid source metadata")
            blocks.append((start, index, block))
            spans.append((start, index, source_id))
        elif line.lstrip().startswith(("```", "~~~")) and line != "```":
            marker = line.lstrip()[0]
            count = len(line.lstrip()) - len(line.lstrip().lstrip(marker))
            suffix = line.lstrip()[count:]
            if "foundation-contract" in suffix.lower().replace("_", "-"):
                raise ComparisonError(f"ambiguous machine fence at line {index + 1}")
            index += 1
            while index < len(lines):
                candidate = lines[index]
                stripped = candidate.lstrip()
                if stripped.startswith(marker * count) and not stripped[count:].strip():
                    if "foundation-contract" in candidate.lower().replace("_", "-"):
                        raise ComparisonError(f"machine fence inside another fence at line {index + 1}")
                    break
                if "foundation-contract" in candidate.lower().replace("_", "-") and candidate.lstrip().startswith(("```", "~~~")):
                    raise ComparisonError(f"machine fence inside another fence at line {index + 1}")
                index += 1
            if index == len(lines):
                raise ComparisonError("unclosed ordinary fence in Wire")
        index += 1
    ids = [block["source_id"] for _, _, block in blocks]
    if len(ids) != len(set(ids)):
        raise ComparisonError("Wire contains duplicate machine source_id values")
    if len(blocks) != 125:
        raise ComparisonError(f"Wire machine block count differs from 125: {len(blocks)}")
    kinds = Counter(block["kind"] for _, _, block in blocks)
    if kinds.get("catalog") != 1 or kinds.get("policy-operation-registry") != 1 or kinds.get("problem-mapping") != 1:
        raise ComparisonError("Wire catalog, policy registry or problem mapping cardinality is invalid")
    if kinds.get("json-schema") != 109 or kinds.get("vectors") != 12 or kinds.get("inventory-vectors") != 1:
        raise ComparisonError("Wire machine inventory counts differ from 109 schemas and 13 vector blocks")
    sorted_blocks = sorted((block for _, _, block in blocks), key=lambda value: value["source_id"].encode("utf-8"))
    manifest = {"manifest_schema": MACHINE_MANIFEST_SCHEMA, "blocks": sorted_blocks}
    machine_identity = {
        "algorithm": MACHINE_IDENTITY_ALGORITHM,
        "digest": _domain_digest(MACHINE_IDENTITY_ALGORITHM, manifest),
    }
    begins = [i for i, line in enumerate(lines) if line == "<!-- BEGIN GENERATED: foundation-contract -->"]
    ends = [i for i, line in enumerate(lines) if line == "<!-- END GENERATED: foundation-contract -->"]
    if len(begins) != 1 or len(ends) != 1 or begins[0] >= ends[0]:
        raise ComparisonError("Wire must contain exactly one ordered generated-fragment marker pair")
    begin_index, end_index = begins[0], ends[0]
    for start, stop, _ in spans:
        if not (stop < begin_index or start > end_index):
            raise ComparisonError("Wire machine block overlaps the generated fragment")
    edits = [(start, stop, f'<foundation-contract source_id="{source_id}"/>') for start, stop, source_id in spans]
    edits.append((begin_index, end_index, '<generated-fragment source_id="foundation-contract"/>'))
    edits.sort()
    projected: list[str] = []
    cursor = 0
    for start, stop, replacement in edits:
        projected.extend(lines[cursor:start])
        projected.append(replacement)
        cursor = stop + 1
    projected.extend(lines[cursor:])
    prose_text = "\n".join(projected) + ("\n" if ends_newline else "")
    prose_digest = _domain_digest(PROSE_PROJECTION_ALGORITHM, prose_text)
    inventory = sorted(
        (
            {
                "source_id": block["source_id"],
                "kind": block["kind"],
                "contract_version": block["contract_version"],
                "start_line": start + 1,
                "end_line": stop + 1,
                "block_digest": _domain_digest(MACHINE_BLOCK_DOMAIN, block),
            }
            for start, stop, block in blocks
        ),
        key=lambda item: item["source_id"].encode("utf-8"),
    )
    provenance_body = {
        "schema": PROVENANCE_SCHEMA,
        "machine_identity": machine_identity,
        "source": {"path": source["path"], "file_sha256": hashlib.sha256(raw).hexdigest()},
        "prose_projection": {"algorithm": PROSE_PROJECTION_ALGORITHM, "digest": prose_digest},
        "blocks": inventory,
    }
    provenance_digest = _domain_digest(PROVENANCE_DIGEST_DOMAIN, provenance_body)
    provenance = {
        **provenance_body,
        "provenance_digest": provenance_digest,
        "summary": {
            "line_count": len(lines),
            "machine_block_count": len(blocks),
            "prose_projection_bytes": len(prose_text.encode("utf-8")),
        },
    }
    sidecar_path = repository / "contract/provenance/wire-source.json"
    sidecar = _strict_json_bytes(sidecar_path.read_bytes(), "Wire provenance sidecar")
    if rfc8785.dumps(sidecar) != rfc8785.dumps(provenance):
        raise ComparisonError("Wire provenance sidecar differs from the independently recomputed provenance")
    profile_path = repository / "contract/src/foundation_contract/generation-profile.json"
    profile = _strict_json_bytes(profile_path.read_bytes(), "generation profile")
    if not isinstance(profile, dict):
        raise ComparisonError("generation profile must be an object")
    profile_reference = {
        "profile_schema": profile.get("profile_schema"),
        "profile_version": profile.get("profile_version"),
        "digest": _domain_digest(GENERATION_PROFILE_DOMAIN, profile),
    }
    if profile_reference != EXPECTED_GENERATION_PROFILE:
        raise ComparisonError("generation profile is unknown or does not match the locked digest")
    return {
        "source_path": source["path"],
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "machine_identity": machine_identity,
        "generation_profile": profile_reference,
        "prose_projection": {"algorithm": PROSE_PROJECTION_ALGORITHM, "digest": prose_digest},
        "provenance_digest": provenance_digest,
    }


def _machine_identity_values(value: Any, key: str) -> list[Any]:
    values: list[Any] = []
    if isinstance(value, dict):
        if key in value:
            values.append(value[key])
        for item in value.values():
            values.extend(_machine_identity_values(item, key))
    elif isinstance(value, list):
        for item in value:
            values.extend(_machine_identity_values(item, key))
    return values


def _require_identity_bindings(
    document: Any,
    *,
    identity_key: str,
    identity: dict[str, str],
    count: int,
    label: str,
) -> None:
    values = _machine_identity_values(document, identity_key)
    if len(values) != count or any(value != identity for value in values):
        raise ComparisonError(f"{label} {identity_key} bindings mismatch")


def _reject_legacy_identity_fields(value: Any, label: str) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"catalog_digest", "x-catalog-digest"}:
                raise ComparisonError(f"{label} contains retired identity field {key}")
            if key == "source" and isinstance(item, dict) and "sha256" in item:
                raise ComparisonError(f"{label} contains retired source.sha256")
            _reject_legacy_identity_fields(item, label)
    elif isinstance(value, list):
        for item in value:
            _reject_legacy_identity_fields(item, label)


def _safe_generated_path(generated: Path, relative: str) -> Path:
    path = (generated / relative).resolve()
    try:
        path.relative_to(generated.resolve())
    except ValueError as error:
        raise ComparisonError(f"catalog artifact escapes generated directory: {relative}") from error
    return path


def _recursive_schema_ids(value: Any) -> list[str]:
    identifiers = []
    if isinstance(value, dict):
        if isinstance(value.get("$id"), str):
            identifiers.append(value["$id"])
        for item in value.values():
            identifiers.extend(_recursive_schema_ids(item))
    elif isinstance(value, list):
        for item in value:
            identifiers.extend(_recursive_schema_ids(item))
    return identifiers


def _recursive_refs(value: Any) -> list[str]:
    references = []
    if isinstance(value, dict):
        if "$ref" in value:
            reference = value["$ref"]
            if not isinstance(reference, str):
                raise ComparisonError("OpenAPI $ref must be a string")
            references.append(reference)
        for item in value.values():
            references.extend(_recursive_refs(item))
    elif isinstance(value, list):
        for item in value:
            references.extend(_recursive_refs(item))
    return references


def _resolve_document_ref(document: Any, reference: str) -> Any:
    if not reference.startswith("#/"):
        raise ComparisonError(f"OpenAPI $ref must resolve from the document root: {reference}")
    current = document
    for encoded in reference[2:].split("/"):
        part = encoded.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            raise ComparisonError(f"OpenAPI $ref does not resolve from the document root: {reference}")
    return current


def inspect_catalog(repository: Path = REPOSITORY) -> dict[str, Any]:
    catalog_path = repository / "contract/generated/catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    if not isinstance(catalog, dict):
        raise ComparisonError("catalog must be an object")
    _reject_legacy_identity_fields(catalog, "catalog")
    generated = catalog_path.parent.resolve()
    source = catalog.get("source")
    if not isinstance(source, dict) or set(source) != {"path"} or not isinstance(source.get("path"), str):
        raise ComparisonError("catalog source identity is invalid")
    recomputed = _recompute_wire_identity(repository)
    if source != {"path": recomputed["source_path"]}:
        raise ComparisonError("catalog source path differs from the Wire machine catalog")
    actual_source = sha256((repository / recomputed["source_path"]).resolve())
    if recomputed["raw_sha256"] != actual_source:
        raise ComparisonError("Wire provenance file hash differs from the actual Wire bytes")
    machine_identity = recomputed["machine_identity"]
    generation_profile = recomputed["generation_profile"]
    if catalog.get("machine_identity") != machine_identity:
        raise ComparisonError(
            "catalog machine_identity differs from the independently recomputed Wire identity"
        )
    if catalog.get("generation_profile") != generation_profile:
        raise ComparisonError("catalog generation_profile differs from the locked profile")
    artifacts = catalog.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise ComparisonError("catalog artifacts must be a non-empty array")
    by_path = {}
    by_source_id = {}
    artifact_digests = {}
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise ComparisonError("catalog artifact must be an object")
        if set(ARTIFACT_IDENTITY_FIELDS + ("sha256",)) - set(artifact):
            raise ComparisonError(f"catalog artifact lacks required fields: {artifact!r}")
        relative = artifact["path"]
        if not isinstance(relative, str) or not relative:
            raise ComparisonError("catalog artifact path must be non-empty")
        if relative in by_path:
            raise ComparisonError(f"duplicate catalog artifact path: {relative}")
        source_id = artifact["source_id"]
        if source_id in by_source_id:
            raise ComparisonError(f"duplicate catalog artifact source_id: {source_id}")
        path = _safe_generated_path(generated, relative)
        actual = "sha256:" + sha256(path)
        if artifact["sha256"] != actual:
            raise ComparisonError(
                f"catalog artifact digest mismatch: {relative}; expected={artifact['sha256']}; actual={actual}"
            )
        by_path[relative] = artifact
        by_source_id[source_id] = artifact
        artifact_digests[relative] = artifact["sha256"]
    schema_artifacts = [artifact for artifact in artifacts if artifact["kind"] == "json-schema"]
    vector_artifacts = [artifact for artifact in artifacts if artifact["kind"] == "vectors"]
    openapi_artifacts = [artifact for artifact in artifacts if artifact["kind"] == "openapi"]
    known_kinds = {"json-schema", "vectors", "openapi"}
    if {artifact["kind"] for artifact in artifacts} - known_kinds:
        raise ComparisonError("catalog contains an unknown artifact kind")
    if len(openapi_artifacts) != 1:
        raise ComparisonError(f"expected exactly one OpenAPI artifact, got {len(openapi_artifacts)}")
    catalog_inventory = {
        "artifacts": len(artifacts),
        "schemas": len(schema_artifacts),
        "vector_artifacts": len(vector_artifacts),
        "openapi_artifacts": len(openapi_artifacts),
    }
    expected_inventory = {
        key: FINAL_CATALOG_INVENTORY[key]
        for key in catalog_inventory
    }
    if catalog_inventory != expected_inventory:
        raise ComparisonError(
            "catalog inventory differs from the frozen FC/FS-00 baseline: "
            f"expected={expected_inventory}; actual={catalog_inventory}"
        )
    schema_inventory = []
    common_types_document = None
    for artifact in schema_artifacts:
        path = _safe_generated_path(generated, artifact["path"])
        document = json.loads(path.read_text(encoding="utf-8"))
        if artifact["source_id"] == "schema.common-types.v1":
            common_types_document = document
        _reject_legacy_identity_fields(document, f"JSON Schema {artifact['path']}")
        _require_identity_bindings(
            document,
            identity_key="x-machine-identity",
            identity=machine_identity,
            count=1,
            label=f"JSON Schema {artifact['path']}",
        )
        _require_identity_bindings(
            document,
            identity_key="x-generation-profile",
            identity=generation_profile,
            count=1,
            label=f"JSON Schema {artifact['path']}",
        )
        title = document.get("title")
        if not isinstance(title, str) or not title:
            raise ComparisonError(f"JSON Schema lacks title: {artifact['path']}")
        schema_inventory.append({**artifact, "title": title, "object": document.get("type") == "object"})
    if common_types_document is None:
        raise ComparisonError("catalog is missing CommonTypes")
    time_pattern = common_types_document.get("$defs", {}).get("time", {}).get("pattern")
    if not isinstance(time_pattern, str) or "(?!0000)" not in time_pattern or "\\.[0-9]{3}Z" not in time_pattern:
        raise ComparisonError("CommonTypes time pattern must require three milliseconds and exclude year 0000")
    titles = [schema["title"] for schema in schema_inventory]
    if len(titles) != len(set(titles)):
        raise ComparisonError("JSON Schema titles are not unique")
    openapi_artifact = openapi_artifacts[0]
    openapi_document = json.loads(_safe_generated_path(generated, openapi_artifact["path"]).read_text(encoding="utf-8"))
    _reject_legacy_identity_fields(openapi_document, "OpenAPI")
    _require_identity_bindings(
        openapi_document,
        identity_key="x-machine-identity",
        identity=machine_identity,
        count=1 + len(schema_artifacts),
        label="OpenAPI",
    )
    _require_identity_bindings(
        openapi_document,
        identity_key="x-generation-profile",
        identity=generation_profile,
        count=1 + len(schema_artifacts),
        label="OpenAPI",
    )
    paths = openapi_document.get("paths")
    if not isinstance(paths, dict) or "/v1/foundation/manifests" not in paths:
        raise ComparisonError("OpenAPI is missing the delivered Manifest path")
    components = openapi_document.get("components", {}).get("schemas", {})
    if not isinstance(components, dict) or not components or "Manifest" not in components:
        raise ComparisonError("OpenAPI is missing the Manifest component")
    component_id_count = 0
    component_defs_count = 0
    component_ref_count = 0
    for name, component in components.items():
        if not isinstance(component, dict):
            raise ComparisonError(f"OpenAPI component must be an object: {name}")
        for identifier in _recursive_schema_ids(component):
            component_id_count += 1
            if urlsplit(identifier).fragment:
                raise ComparisonError(
                    f"OpenAPI component $id must not contain a non-empty fragment: {name}"
                )
        try:
            Draft202012Validator.check_schema(component)
        except Exception as error:
            raise ComparisonError(f"OpenAPI component is not a valid Draft 2020-12 schema: {name}: {error}") from error
        if isinstance(component.get("$defs"), dict) and component["$defs"]:
            component_defs_count += 1
        for reference in _recursive_refs(component):
            if not reference.startswith("#/components/schemas/"):
                raise ComparisonError(
                    f"OpenAPI component references must resolve from the document root: {name}: {reference}"
                )
            _resolve_document_ref(openapi_document, reference)
            component_ref_count += 1
    for reference in _recursive_refs(openapi_document):
        _resolve_document_ref(openapi_document, reference)
    if component_id_count:
        raise ComparisonError("OpenAPI components must not retain $id")
    return {
        "catalog_path": catalog_path,
        "catalog": catalog,
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
        "artifact_digests": artifact_digests,
        "schemas": schema_inventory,
        "vector_artifacts": sorted(vector_artifacts, key=lambda item: item["path"]),
        "openapi": openapi_artifact,
        "openapi_summary": {
            "component_count": len(components),
            "component_defs_count": component_defs_count,
            "component_id_count": component_id_count,
            "component_ref_count": component_ref_count,
            "draft_2020_12_validated": True,
            "document_root_refs_validated": True,
        },
        "schema_count": len(schema_artifacts),
        "object_schema_count": sum(schema["object"] for schema in schema_inventory),
        "title_count": len(titles),
        "vector_file_count": len(vector_artifacts),
        "catalog_inventory": catalog_inventory,
        "source": {
            "path": recomputed["source_path"],
            "file_sha256": recomputed["raw_sha256"],
            "actual_sha256": actual_source,
        },
        "machine_identity": machine_identity,
        "generation_profile": generation_profile,
        "provenance_digest": recomputed["provenance_digest"],
    }


def _load_vectors(catalog_path: Path, artifact: dict[str, Any], catalog: dict[str, Any]) -> list[dict[str, Any]]:
    document = json.loads((catalog_path.parent / artifact["path"]).read_text(encoding="utf-8"))
    _reject_legacy_identity_fields(document, artifact["path"])
    for field, expected in (
        ("machine_identity", catalog["machine_identity"]),
        ("generation_profile", catalog["generation_profile"]),
        ("contract_version", catalog["contract_version"]),
        ("vector_version", catalog["vector_version"]),
        ("source_id", artifact["source_id"]),
    ):
        if document.get(field) != expected:
            raise ComparisonError(f"{artifact['path']}: {field} differs from catalog")
    vectors = document.get("vectors")
    if not isinstance(vectors, list) or not vectors or not all(isinstance(item, dict) for item in vectors):
        raise ComparisonError(f"{artifact['path']}: vectors must be a non-empty object array")
    if document.get("inventory_only") is True:
        if artifact["source_id"] != POLICY_INVENTORY_SOURCE_ID:
            raise ComparisonError(f"unexpected inventory-only vector source: {artifact['source_id']}")
        if len(vectors) != 92 or document.get("runnable_operations") != []:
            raise ComparisonError("Policy inventory must contain 92 vectors and no runnable operations")
        target_operations = {item["operation"] for item in catalog["policy_operation_inventory"]}
        removed_operations = {
            item["operation"] for item in catalog["policy_operation_registry"]["removed_operations"]
        }
        historical_operations = {item.get("operation") for item in vectors}
        unknown = historical_operations - target_operations - removed_operations
        if unknown:
            raise ComparisonError(f"Policy inventory contains unknown operations: {sorted(unknown)}")
        return vectors
    route = SOURCE_ROUTES.get(artifact["source_id"])
    if route is None:
        raise ComparisonError(f"unknown vector source route: {artifact['source_id']}")
    for vector in vectors:
        if vector.get("operation") not in route["operations"]:
            raise ComparisonError(
                f"operation {vector.get('operation')!r} is not routed for {artifact['source_id']}"
            )
    if artifact["source_id"] == "vectors.workload-registration-jws.v1":
        if document.get("test_only") is not True or document.get("production_trust_bundle") != "UNCOVERED":
            raise ComparisonError("JWS golden must be test-only with production TrustBundle UNCOVERED")
    if artifact["source_id"] == IDENTITY_SOURCE_ID:
        if document.get("test_only") is not True or document.get("production_trust_bundle") != "UNCOVERED":
            raise ComparisonError("Identity vectors must be test-only with production TrustBundle UNCOVERED")
    if artifact["source_id"] == CONTEXT_ENVELOPE_SOURCE_ID:
        if document.get("test_only") is not True or document.get("production_trust_bundle") != "UNCOVERED":
            raise ComparisonError("Context Envelope vectors must be test-only with production TrustBundle UNCOVERED")
    if artifact["source_id"] == SNAPSHOT_SOURCE_ID:
        if document.get("test_only") is not True or document.get("production_trust_bundle") != "UNCOVERED":
            raise ComparisonError("S06 snapshot vectors must be test-only with production TrustBundle UNCOVERED")
    if artifact["source_id"] == FENCE_APPROVAL_SOURCE_ID:
        if document.get("test_only") is not True or document.get("production_trust_bundle") != "UNCOVERED":
            raise ComparisonError("S07 fence/approval vectors must be test-only with production trust UNCOVERED")
    if artifact["source_id"] == HTTP_EVENTS_SOURCE_ID and document.get("test_only") is not True:
        raise ComparisonError("S08 HTTP/event vectors must be explicitly test-only")
    return vectors


def _check_final_policy_stage(
    stage_report: dict[str, Any], *, repository: Path = REPOSITORY
) -> dict[str, Any]:
    from policy.oracle.runner import stage_oracle_cases

    if not isinstance(stage_report, dict) or stage_report.get("status") != "PASS":
        raise ComparisonError("final Policy stage did not return a PASS report")
    if stage_report.get("stage") != FINAL_STAGE:
        raise ComparisonError(
            f"final Policy stage drift: expected={FINAL_STAGE}; actual={stage_report.get('stage')!r}"
        )
    cases = stage_oracle_cases(FINAL_STAGE, repository=repository)
    excluded = [item for item in cases if item["oracle_controls"]]
    public = [item for item in cases if not item["oracle_controls"]]
    actual = {
        "stage": stage_report.get("stage"),
        "implemented_operation_count": stage_report.get("implemented_operation_count"),
        "runnable_operation_count": len(stage_report.get("runnable_operations", ())),
        "future_operation_count": stage_report.get("future_operation_count"),
        "stage_owned_case_count": stage_report.get("stage_owned_case_count"),
        "fixture_count": stage_report.get("fixture_count"),
        "public_case_count": len(public),
        "excluded_control_case_count": len(excluded),
        "side_effect_count": stage_report.get("effects", {}).get("side_effect_count"),
    }
    if actual != FINAL_POLICY_STAGE:
        raise ComparisonError(
            "final Policy stage differs from the FC/FS-00 contract: "
            f"expected={FINAL_POLICY_STAGE}; actual={actual}"
        )
    if stage_report.get("dispatcher_callable_count") != 18:
        raise ComparisonError(
            "final Policy dispatcher callable count differs from 18: "
            f"actual={stage_report.get('dispatcher_callable_count')!r}"
        )
    if len(stage_report.get("cases", ())) != FINAL_POLICY_STAGE["stage_owned_case_count"]:
        raise ComparisonError("final Policy stage case execution count differs from 314")
    case_ids = [item.get("case_id") for item in stage_report.get("cases", ())]
    if len(case_ids) != len(set(case_ids)):
        raise ComparisonError("final Policy stage contains duplicate case IDs")
    return actual


def _full_coverage_mapping_digest(entries: list[dict[str, Any]]) -> str:
    normalized = [
        {
            "id": item["id"],
            "domain": item["domain"],
            "schemas": sorted(item["schemas"]),
            "operations": sorted(item["operations"]),
            "vector_sources": sorted(item["vector_sources"]),
        }
        for item in sorted(entries, key=lambda item: item["id"])
    ]
    encoded = json.dumps(
        normalized,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def validate_full_coverage(
    repository: Path,
    inspected: dict[str, Any],
    vector_documents: dict[str, tuple[dict[str, Any], list[dict[str, Any]]]],
    policy_stage: dict[str, Any],
    *,
    coverage_path: Path | None = None,
) -> dict[str, Any]:
    path = coverage_path or FULL_COVERAGE_PATH
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("schema_version") != "1.0.0":
        raise ComparisonError("full coverage inventory schema_version must be 1.0.0")
    authority = document.get("authority")
    if not isinstance(authority, dict):
        raise ComparisonError("full coverage inventory authority must be an object")
    catalog = inspected["catalog"]
    expected_authority = {
        "source": ".local-run/employees/fc-all-plan/implementation-plan.md",
        "source_section": "2.2",
        "source_sha256": FINAL_IMPLEMENTATION_PLAN_SHA256,
        "baseline_main": FINAL_BASELINE_MAIN,
        "baseline_tree": FINAL_BASELINE_TREE,
        "contract_version": catalog["contract_version"],
        "catalog_version": catalog["catalog_version"],
        "machine_identity": inspected["machine_identity"],
        "generation_profile": inspected["generation_profile"],
        "provenance_digest": inspected["provenance_digest"],
        "wire_file_sha256": inspected["source"]["file_sha256"],
        "catalog_file_sha256": hashlib.sha256(inspected["catalog_path"].read_bytes()).hexdigest(),
        "artifact_hashes": inspected["artifact_digests"],
        "catalog_artifact_count": inspected["catalog_inventory"]["artifacts"],
        "schema_artifact_count": inspected["catalog_inventory"]["schemas"],
        "vector_artifact_count": inspected["catalog_inventory"]["vector_artifacts"],
        "openapi_artifact_count": inspected["catalog_inventory"]["openapi_artifacts"],
        "required_object_count": FINAL_OBJECT_COUNT,
    }
    if authority != expected_authority:
        raise ComparisonError(
            "full coverage authority differs from the frozen baseline: "
            f"expected={expected_authority}; actual={authority}"
        )
    if document.get("scope") != "FC/FS-00 complete object and semantic coverage inventory":
        raise ComparisonError("full coverage inventory scope must be FC/FS-00")
    if document.get("selection_policy") != (
        "Implementation-plan section 2.2 named object and semantic object IDs only: "
        "common scalar keywords, the JWS mechanism, AND/OR/ALL literals, the abstract "
        "Delegation grouping, the Operand union, generic Request and the duplicate "
        "VerificationEvidence alias are covered through parent objects and operations "
        "instead of being double-counted."
    ):
        raise ComparisonError("full coverage selection policy drifted from the frozen inventory")
    if document.get("policy_stage") != FINAL_POLICY_STAGE:
        raise ComparisonError("full coverage Policy stage differs from S05-06 final contract")
    entries = document.get("objects")
    if not isinstance(entries, list) or any(not isinstance(item, dict) for item in entries):
        raise ComparisonError("full coverage objects must be an object array")
    expected_entry_keys = {"id", "domain", "schemas", "operations", "vector_sources"}
    if any(set(item) != expected_entry_keys for item in entries):
        raise ComparisonError("full coverage object entries must use the closed semantic fields")
    ids = [item.get("id") for item in entries]
    if any(not isinstance(identifier, str) or not identifier for identifier in ids):
        raise ComparisonError("full coverage object IDs must be non-empty strings")
    duplicates = len(ids) - len(set(ids))
    actual_ids = set(ids)
    missing_ids = FINAL_OBJECT_IDS - actual_ids
    extra_ids = actual_ids - FINAL_OBJECT_IDS
    if duplicates or missing_ids or extra_ids:
        raise ComparisonError(
            "full coverage authoritative object IDs differ: "
            f"required={FINAL_OBJECT_COUNT}; missing={len(missing_ids)}; "
            f"extra={len(extra_ids)}; duplicate={duplicates}; "
            f"missing_ids={sorted(missing_ids)}; extra_ids={sorted(extra_ids)}"
        )
    if len(entries) != FINAL_OBJECT_COUNT:
        raise ComparisonError(
            f"full coverage object count differs from {FINAL_OBJECT_COUNT}: actual={len(entries)}"
        )
    schema_ids = {item["source_id"] for item in inspected["schemas"]}
    schema_titles = {item["source_id"]: item["title"] for item in inspected["schemas"]}
    runnable_sources = {
        source_id
        for source_id in vector_documents
        if source_id != POLICY_INVENTORY_SOURCE_ID
    }
    operations_by_source = {
        source_id: {vector["operation"] for vector in vectors}
        for source_id, (_, vectors) in vector_documents.items()
        if source_id != POLICY_INVENTORY_SOURCE_ID
    }
    policy_operations = set(policy_stage.get("runnable_operations", ()))
    runnable_ops = {
        vector["operation"]
        for source_id, (_, vectors) in vector_documents.items()
        if source_id != POLICY_INVENTORY_SOURCE_ID
        for vector in vectors
    }
    runnable_ops.update(policy_stage.get("runnable_operations", ()))
    unknown: list[str] = []
    shells: list[str] = []
    used_schemas: set[str] = set()
    used_ops: set[str] = set()
    used_sources: set[str] = set()
    semantic_errors: list[str] = []
    for item in entries:
        identifier = item["id"]
        schemas = item.get("schemas")
        operations = item.get("operations")
        sources = item.get("vector_sources")
        if not all(isinstance(value, list) for value in (schemas, operations, sources)):
            shells.append(identifier)
            continue
        if not all(isinstance(value, str) and value for value in schemas + operations + sources):
            unknown.append(identifier)
            continue
        if any(len(values) != len(set(values)) for values in (schemas, operations, sources)):
            shells.append(f"{identifier}:duplicate_mapping")
            continue
        if not (schemas or operations or sources):
            shells.append(identifier)
            continue
        schema_alias = FINAL_SCHEMA_ALIASES.get(identifier)
        if schema_alias is not None:
            if set(schemas) != set(schema_alias):
                semantic_errors.append(
                    f"{identifier}:schema-alias:{sorted(schemas)}!={list(schema_alias)}"
                )
        elif identifier not in {schema_titles.get(schema_id) for schema_id in schemas}:
            semantic_errors.append(f"{identifier}:schema-title")
        if sources:
            for source in sources:
                if source in operations_by_source and not (
                    operations_by_source[source] & set(operations)
                ):
                    semantic_errors.append(
                        f"{identifier}:vector-source-no-operation-intersection:{source}"
                    )
        elif operations:
            if not set(operations) <= policy_operations:
                semantic_errors.append(
                    f"{identifier}:source-less-operation-not-in-policy-stage"
                )
        elif identifier not in FINAL_SCHEMA_ONLY_OBJECTS:
            semantic_errors.append(f"{identifier}:unregistered-schema-only-object")
        if identifier in FINAL_SCHEMA_ONLY_OBJECTS and (
            operations
            or sources
            or set(schemas) != set(FINAL_SCHEMA_ONLY_OBJECTS[identifier])
        ):
            semantic_errors.append(f"{identifier}:schema-only-relation")
        for value in schemas:
            if value not in schema_ids:
                unknown.append(f"{identifier}:schema:{value}")
            else:
                used_schemas.add(value)
        for value in operations:
            if value not in runnable_ops:
                unknown.append(f"{identifier}:operation:{value}")
            else:
                used_ops.add(value)
        for value in sources:
            if value not in runnable_sources:
                unknown.append(f"{identifier}:vector_source:{value}")
            else:
                used_sources.add(value)
    if unknown or shells or semantic_errors:
        raise ComparisonError(
            "full coverage contains unresolved mappings: "
            f"unknown={unknown}; shells={shells}; semantics={semantic_errors}"
        )
    missing_schemas = sorted(schema_ids - used_schemas)
    missing_ops = sorted(runnable_ops - used_ops)
    missing_sources = sorted(runnable_sources - used_sources)
    if missing_schemas or missing_ops or missing_sources:
        raise ComparisonError(
            "full coverage omits frozen catalog semantics: "
            f"schemas={missing_schemas}; operations={missing_ops}; vector_sources={missing_sources}"
        )
    mapping_digest = _full_coverage_mapping_digest(entries)
    if mapping_digest != FINAL_OBJECT_MAPPING_SHA256:
        raise ComparisonError(
            "full coverage frozen semantic mapping differs from the authoritative digest: "
            f"expected={FINAL_OBJECT_MAPPING_SHA256}; actual={mapping_digest}"
        )
    return {
        "path": str(path),
        "sha256": sha256(path),
        "schema_version": document["schema_version"],
        "minimum_object_count": FINAL_OBJECT_COUNT,
        "registered_object_count": len(entries),
        "missing_count": 0,
        "duplicate_count": 0,
        "unknown_reference_count": 0,
        "shell_mapping_count": 0,
        "schema_reference_count": len(used_schemas),
        "operation_reference_count": len(used_ops),
        "vector_source_count": len(used_sources),
        "objects": entries,
    }


def _commands(
    route: str,
    *,
    catalog_path: Path,
    vector_path: Path,
    artifacts: dict[str, object],
) -> tuple[list[str], list[str]]:
    common = ["--catalog", str(catalog_path), "--vector", str(vector_path)]
    if route == "standard":
        python = [sys.executable, "-m", "foundation_sdk.conformance_probe", *common]
        typescript = ["node", str(artifacts["typescript_probe"]), *common]
    elif route == "registration":
        python = [sys.executable, str(REPOSITORY / "sdks/python/examples/registration-facts.py"), *common]
        typescript = ["node", str(artifacts["typescript_probe"]), *common]
    elif route == "manifest":
        python = [sys.executable, str(REPOSITORY / "sdks/python/examples/manifest.py"), *common]
        typescript = ["node", str(REPOSITORY / "sdks/typescript/examples/manifest.mjs"), *common]
    elif route == "identity":
        python = [sys.executable, str(REPOSITORY / "sdks/python/examples/identity-context.py"), *common]
        typescript = ["node", str(artifacts["typescript_probe"]), *common]
    elif route == "context":
        python = [sys.executable, str(REPOSITORY / "sdks/python/examples/context-envelope.py"), *common]
        typescript = ["node", str(artifacts["typescript_probe"]), *common]
    elif route == "snapshot":
        python = [sys.executable, str(REPOSITORY / "sdks/python/examples/snapshot.py"), *common]
        typescript = ["node", str(artifacts["typescript_probe"]), *common]
    elif route == "fence-approval":
        python = [sys.executable, str(REPOSITORY / "sdks/python/examples/fence-approval.py"), *common]
        typescript = ["node", str(REPOSITORY / "sdks/typescript/examples/fence-approval.mjs"), *common]
    elif route == "http-events":
        python = [sys.executable, str(REPOSITORY / "sdks/python/examples/http-events.py"), *common]
        typescript = ["node", str(REPOSITORY / "sdks/typescript/examples/http-events.mjs"), *common]
    elif route == "problem":
        python = [sys.executable, str(HERE / "problem_probe.py"), "--vector", str(vector_path)]
        typescript = [
            "node",
            str(HERE / "problem_probe.mjs"),
            "--vector",
            str(vector_path),
            "--sdk-entry",
            str(artifacts["typescript_entry"]),
        ]
    else:
        raise ComparisonError(f"unknown adapter route: {route}")
    return python, typescript


POLICY_STAGE_DISPATCHERS = (
    "_dispatch_many_python_observed",
    "_dispatch_many_typescript_observed",
)


def l0_policy_dispatch_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Apply the runner-owned deterministic clock policy to Policy dispatch items.

    The stage runner installs a deterministic clock in Contract, Python and
    TypeScript from ``injected_ms``. The runner owns the default of 0 ms for
    items without a fixture injection, so standalone and L0 runs share one
    policy. Fixtures that inject ``injected_monotonic_elapsed_ms`` keep their
    own value, so deadline limit+1 cases still reject deterministically.
    """
    from policy.oracle.runner import _with_deterministic_policy_clock

    return _with_deterministic_policy_clock(items)


@contextlib.contextmanager
def l0_policy_clock() -> Iterator[None]:
    """Apply the L0 clock policy to the stage runner's observed dispatchers.

    ``run_stage`` builds its dispatch items internally and hands them to the
    module-level dispatchers below, so the L0 kit wraps those two entry points
    for one stage run and restores them afterwards. The wrapper reuses the
    runner-owned deterministic clock policy, and a new or renamed observed
    dispatcher fails closed instead of silently reading the wall clock.
    """
    from policy.oracle import runner

    observed = {
        name
        for name in vars(runner)
        if name.startswith("_dispatch_many_") and name.endswith("_observed")
    }
    if observed != set(POLICY_STAGE_DISPATCHERS):
        raise ComparisonError(f"stage runner observed dispatchers drifted: {sorted(observed)}")
    originals = {name: getattr(runner, name) for name in POLICY_STAGE_DISPATCHERS}

    def with_l0_clock(dispatch):
        @functools.wraps(dispatch)
        def dispatch_with_l0_clock(repository: Path, *args: Any) -> Any:
            return dispatch(repository, *args[:-1], l0_policy_dispatch_items(args[-1]))

        return dispatch_with_l0_clock

    try:
        for name, dispatch in originals.items():
            setattr(runner, name, with_l0_clock(dispatch))
        yield
    finally:
        for name, dispatch in originals.items():
            setattr(runner, name, dispatch)


def run_policy_stage(stage: str, *, repository: Path = REPOSITORY) -> dict[str, Any]:
    """Run one Policy stage on the L0 path under the L0 clock policy."""
    from policy.oracle.runner import run_stage

    with l0_policy_clock():
        return run_stage(stage, repository=repository)


def _versions() -> dict[str, str]:
    return {
        "python": sys.version.split()[0],
        "node": run(["node", "--version"], cwd=REPOSITORY).strip(),
        "uv": run(["uv", "--version"], cwd=REPOSITORY).strip(),
        "npm": run(["npm", "--version"], cwd=REPOSITORY).strip(),
        "platform": platform.platform(),
        "machine": platform.machine(),
    }


def _operation_summary(vectors: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    operations = sorted({vector["operation"] for vector in vectors})
    return {
        operation: {
            "total": sum(vector["operation"] == operation for vector in vectors),
            "accepted": sum(vector["operation"] == operation and vector["expected"]["accepted"] for vector in vectors),
            "rejected": sum(vector["operation"] == operation and not vector["expected"]["accepted"] for vector in vectors),
        }
        for operation in operations
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="FC/FS-00 final catalog-driven cross-language L0")
    parser.add_argument("--output", type=Path, default=HERE / "reports/l0-report.json")
    args = parser.parse_args()
    started = datetime.now(timezone.utc)
    inspected = inspect_catalog(REPOSITORY)
    catalog_path = inspected["catalog_path"]
    catalog = inspected["catalog"]
    vector_documents = {}
    for artifact in inspected["vector_artifacts"]:
        vectors = _load_vectors(catalog_path, artifact, catalog)
        vector_documents[artifact["source_id"]] = (artifact, vectors)
        if artifact["source_id"] == REGISTRATION_SOURCE_ID:
            check_registration_facts_semantics(vectors)
        if artifact["source_id"] == MANIFEST_SOURCE_ID:
            check_manifest_semantics(vectors)
        if artifact["source_id"] == IDENTITY_SOURCE_ID:
            check_identity_context_semantics(vectors)
        if artifact["source_id"] == CONTEXT_ENVELOPE_SOURCE_ID:
            check_context_envelope_semantics(vectors, catalog)
        if artifact["source_id"] == SNAPSHOT_SOURCE_ID:
            check_snapshot_semantics(vectors)
        if artifact["source_id"] == FENCE_APPROVAL_SOURCE_ID:
            check_fence_approval_semantics(vectors)
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    policy_s05_06 = run_policy_stage(FINAL_STAGE)
    policy_stage = _check_final_policy_stage(policy_s05_06)
    runnable_vector_artifact_count = len(vector_documents) - 1
    if runnable_vector_artifact_count != FINAL_CATALOG_INVENTORY["runnable_vector_artifacts"]:
        raise ComparisonError(
            "runnable vector artifact count differs from 12: "
            f"actual={runnable_vector_artifact_count}"
        )
    if POLICY_INVENTORY_SOURCE_ID not in vector_documents:
        raise ComparisonError("catalog is missing the non-runnable Policy inventory")
    full_coverage = validate_full_coverage(
        REPOSITORY, inspected, vector_documents, policy_s05_06
    )
    artifacts = prepare_artifacts(REPOSITORY)
    python_env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(REPOSITORY / "sdks/python/src"))
    comparisons: list[dict[str, Any]] = []
    problem = None
    vector_summaries = []
    all_vectors = []
    domain_summaries = []
    for source_id, (artifact, vectors) in vector_documents.items():
        if source_id == POLICY_INVENTORY_SOURCE_ID:
            continue
        all_vectors.extend(vectors)
        route = SOURCE_ROUTES[source_id]
        vector_path = catalog_path.parent / artifact["path"]
        python_command, typescript_command = _commands(
            route["adapter"],
            catalog_path=catalog_path,
            vector_path=vector_path,
            artifacts=artifacts,
        )
        python_values = _json(python_command, env=python_env)
        typescript_values = _json(typescript_command, env=python_env)
        if route["adapter"] == "problem":
            problem = compare_problem_results(vectors, python_values, typescript_values)
            file_comparisons = problem["comparisons"]
        else:
            try:
                file_comparisons = compare_probe_results(
                    vectors,
                    python_values,
                    typescript_values,
                    source_id=source_id,
                )
            except ComparisonError as error:
                raise ComparisonError(f"{source_id}: {error}") from error
        for comparison in file_comparisons:
            comparison["source_id"] = source_id
        comparisons.extend(file_comparisons)
        accepted = sum(vector["expected"]["accepted"] for vector in vectors)
        vector_summaries.append({
            **artifact,
            "adapter": route["adapter"],
            "vector_count": len(vectors),
            "accepted_count": accepted,
            "rejected_count": len(vectors) - accepted,
            "operation_counts": _operation_summary(vectors),
        })
        domain_summaries.append({
            "source_id": source_id,
            "adapter": route["adapter"],
            "vector_count": len(vectors),
            "accepted_count": accepted,
            "rejected_count": len(vectors) - accepted,
            "operations": sorted(route["operations"]),
        })
    ids = [vector["vector_id"] for vector in all_vectors]
    if len(ids) != len(set(ids)):
        raise ComparisonError("vector IDs are not globally unique")
    accepted_count = sum(vector["expected"]["accepted"] for vector in all_vectors)
    rejected_count = len(all_vectors) - accepted_count
    legacy_vectors = [
        vector
        for source_id, (_, vectors) in vector_documents.items()
        if source_id in HISTORICAL_SOURCE_IDS
        for vector in vectors
    ]
    legacy_accepted = sum(vector["expected"]["accepted"] for vector in legacy_vectors)
    if (len(legacy_vectors), legacy_accepted, len(legacy_vectors) - legacy_accepted) != (170, 41, 129):
        raise ComparisonError(
            f"historical regression differs: {len(legacy_vectors)}={legacy_accepted}/{len(legacy_vectors) - legacy_accepted}"
        )
    manifest_vectors = vector_documents[MANIFEST_SOURCE_ID][1]
    manifest_accepted = sum(vector["expected"]["accepted"] for vector in manifest_vectors)
    registration_vectors = vector_documents[REGISTRATION_SOURCE_ID][1]
    registration_accepted = sum(vector["expected"]["accepted"] for vector in registration_vectors)
    identity_vectors = vector_documents[IDENTITY_SOURCE_ID][1]
    identity_accepted = sum(vector["expected"]["accepted"] for vector in identity_vectors)
    context_vectors = vector_documents[CONTEXT_ENVELOPE_SOURCE_ID][1]
    context_accepted = sum(vector["expected"]["accepted"] for vector in context_vectors)
    if (len(manifest_vectors), manifest_accepted, len(manifest_vectors) - manifest_accepted) != (103, 27, 76):
        raise ComparisonError("Manifest inventory differs from 103=27/76")
    if (len(registration_vectors), registration_accepted, len(registration_vectors) - registration_accepted) != (25, 7, 18):
        raise ComparisonError("RegistrationFacts inventory differs from 25=7/18")
    if (len(context_vectors), context_accepted, len(context_vectors) - context_accepted) != (58, 16, 42):
        raise ComparisonError("ContextEnvelope inventory differs from 58=16/42")
    snapshot_vectors = vector_documents[SNAPSHOT_SOURCE_ID][1]
    snapshot_accepted = sum(vector["expected"]["accepted"] for vector in snapshot_vectors)
    if (len(snapshot_vectors), snapshot_accepted, len(snapshot_vectors) - snapshot_accepted) != (98, 24, 74):
        raise ComparisonError("S06 snapshot inventory differs from 98=24/74")
    fence_vectors = vector_documents[FENCE_APPROVAL_SOURCE_ID][1]
    fence_accepted = sum(vector["expected"]["accepted"] for vector in fence_vectors)
    if (len(fence_vectors), fence_accepted, len(fence_vectors) - fence_accepted) != (46, 18, 28):
        raise ComparisonError("S07 fence/approval inventory differs from 46=18/28")
    http_event_vectors = vector_documents[HTTP_EVENTS_SOURCE_ID][1]
    http_event_accepted = sum(vector["expected"]["accepted"] for vector in http_event_vectors)
    if (len(http_event_vectors), http_event_accepted, len(http_event_vectors) - http_event_accepted) != (80, 26, 54):
        raise ComparisonError("S08 HTTP/event inventory differs from 80=26/54")
    if (len(all_vectors), accepted_count, rejected_count) != (619, 166, 453):
        raise ComparisonError(
            f"catalog vector inventory differs from 619=166/453: {len(all_vectors)}={accepted_count}/{rejected_count}"
        )
    if len(comparisons) != len(all_vectors):
        raise ComparisonError(f"expected {len(all_vectors)} executed comparisons, got {len(comparisons)}")
    jws_summary = _operation_summary(
        [vector for vector in all_vectors if vector["operation"] in JWS_OPERATIONS]
    )
    jws_artifact = vector_documents["vectors.workload-registration-jws.v1"][0]
    jws_path = catalog_path.parent / jws_artifact["path"]
    typescript_root = Path(artifacts["typescript_entry"]).parent.parent
    implementations = {
        "python": _source_digest([
            REPOSITORY / "sdks/python/src",
            REPOSITORY / "sdks/python/pyproject.toml",
            REPOSITORY / "sdks/python/uv.lock",
        ]),
        "typescript": _source_digest(
            [
                typescript_root / "src",
                typescript_root / "dist",
                typescript_root / "package.json",
                typescript_root / "package-lock.json",
                typescript_root / "tsconfig.json",
            ],
            root=typescript_root,
            prefix="sdks/typescript/",
        ),
    }
    samples = []
    sampled_operations = set()
    for comparison in comparisons:
        if comparison["operation"] in sampled_operations:
            continue
        sampled_operations.add(comparison["operation"])
        samples.append({
            "vector_id": comparison["vector_id"],
            "operation": comparison["operation"],
            "source_id": comparison["source_id"],
            "source_expected": comparison["source_expected"],
            "python": comparison["python"],
            "typescript": comparison["typescript"],
        })
    report_schema_path = HERE / "report.schema.json"
    all_operations = sorted({comparison["operation"] for comparison in comparisons})
    closed_projections = {
        operation: ["vector_id", "accepted", "error_code", "response"]
        if operation == "problem"
        else list(_projection_fields(operation))
        for operation in all_operations
    }
    report = {
        "report_schema_version": "7.0.0",
        "status": "PASS",
        "scope": "FC/FS-00 complete catalog-driven Python and TypeScript L0 on recorded S02-S08 artifacts",
        "kit": {
            "name": "FC/FS-00-L0",
            "version": "1.0.0",
            "implementation": _source_digest([
                HERE / "l0.py",
                HERE / "common.py",
                HERE / "full-coverage.json",
                HERE / "isolation.py",
                HERE / "problem_probe.py",
                HERE / "problem_probe.mjs",
                HERE / "run-l0.sh",
                HERE / "policy/oracle/runner.py",
                HERE / "policy/oracle/case.schema.json",
                REPOSITORY / "contract/src/foundation_contract/wire_identity.py",
                REPOSITORY / "contract/src/foundation_contract/generation-profile.json",
                REPOSITORY / "contract/src/foundation_contract/policy.py",
                REPOSITORY / "sdks/python/src/foundation_sdk/policy.py",
                REPOSITORY / "sdks/typescript/src/policy.ts",
                REPOSITORY / "sdks/python/examples/manifest.py",
                REPOSITORY / "sdks/typescript/examples/manifest.mjs",
                REPOSITORY / "sdks/python/examples/identity-context.py",
                REPOSITORY / "sdks/typescript/examples/identity-context.mjs",
                REPOSITORY / "sdks/python/examples/context-envelope.py",
                REPOSITORY / "sdks/python/examples/snapshot.py",
                REPOSITORY / "contract/src/foundation_contract/snapshot.py",
                REPOSITORY / "sdks/python/src/foundation_sdk/snapshot.py",
                REPOSITORY / "sdks/typescript/src/snapshot.ts",
                REPOSITORY / "sdks/typescript/examples/snapshot.mjs",
                REPOSITORY / "sdks/python/examples/fence-approval.py",
                REPOSITORY / "sdks/typescript/examples/fence-approval.mjs",
                REPOSITORY / "contract/src/foundation_contract/fence_approval.py",
                REPOSITORY / "sdks/python/src/foundation_sdk/fence_approval.py",
                REPOSITORY / "sdks/typescript/src/fence-approval.ts",
                report_schema_path,
            ]),
        },
        "contract_version": catalog["contract_version"],
        "schema_version": catalog["schema_version"],
        "vector_version": catalog["vector_version"],
        "machine_identity": inspected["machine_identity"],
        "generation_profile": inspected["generation_profile"],
        "provenance_digest": inspected["provenance_digest"],
        "catalog": {
            "path": str(catalog_path),
            "sha256": sha256(catalog_path),
            "source": inspected["source"],
            "catalog_version": catalog["catalog_version"],
            "machine_identity": inspected["machine_identity"],
            "generation_profile": inspected["generation_profile"],
            "provenance_digest": inspected["provenance_digest"],
            "artifact_count": inspected["artifact_count"],
            "artifact_counts": {
                **inspected["catalog_inventory"],
                "runnable_vector_artifacts": runnable_vector_artifact_count,
            },
            "artifact_digests": inspected["artifact_digests"],
        },
        "report_schema": {"path": str(report_schema_path), "sha256": sha256(report_schema_path)},
        "schema_inventory": {
            "schema_count": inspected["schema_count"],
            "object_schema_count": inspected["object_schema_count"],
            "title_count": inspected["title_count"],
            "artifacts": inspected["schemas"],
        },
        "openapi": inspected["openapi"],
        "openapi_summary": inspected["openapi_summary"],
        "vector_artifacts": vector_summaries,
        "vector_counts": {
            "total": len(all_vectors),
            "accepted": accepted_count,
            "rejected": rejected_count,
            "vector_file_count": inspected["vector_file_count"],
            "runnable_vector_file_count": runnable_vector_artifact_count,
            "policy_inventory_file_count": 1,
            "policy_inventory_vector_count": len(vector_documents[POLICY_INVENTORY_SOURCE_ID][1]),
        },
        "operation_counts": _operation_summary(all_vectors),
        "domain_summaries": domain_summaries,
        "object_coverage": full_coverage,
        "policy_stage": policy_stage,
        "historical_regression": {
            "source_ids": sorted(HISTORICAL_SOURCE_IDS),
            "vector_count": len(legacy_vectors),
            "accepted_count": legacy_accepted,
            "rejected_count": len(legacy_vectors) - legacy_accepted,
        },
        "registration_facts": {
            "vector_count": len(registration_vectors),
            "accepted_count": registration_accepted,
            "rejected_count": len(registration_vectors) - registration_accepted,
        },
        "manifest": {
            "vector_count": len(manifest_vectors),
            "accepted_count": manifest_accepted,
            "rejected_count": len(manifest_vectors) - manifest_accepted,
            "operation_counts": _operation_summary(manifest_vectors),
        },
        "identity_context": {
            "vector_count": len(identity_vectors),
            "accepted_count": identity_accepted,
            "rejected_count": len(identity_vectors) - identity_accepted,
            "operation_counts": _operation_summary(identity_vectors),
        },
        "context_envelope": {
            "path": str(catalog_path.parent / vector_documents[CONTEXT_ENVELOPE_SOURCE_ID][0]["path"]),
            "sha256": sha256(catalog_path.parent / vector_documents[CONTEXT_ENVELOPE_SOURCE_ID][0]["path"]),
            "source_id": CONTEXT_ENVELOPE_SOURCE_ID,
            "machine_identity": inspected["machine_identity"],
            "generation_profile": inspected["generation_profile"],
            "provenance_digest": inspected["provenance_digest"],
            "test_only": True,
            "production_trust_bundle": "UNCOVERED",
            "golden_marker_sha256": _context_golden_marker_digest(context_vectors),
            "vector_count": len(context_vectors),
            "accepted_count": context_accepted,
            "rejected_count": len(context_vectors) - context_accepted,
            "operation_counts": _operation_summary(context_vectors),
        },
        "jws_golden": {
            "path": str(jws_path),
            "sha256": sha256(jws_path),
            "source_id": jws_artifact["source_id"],
            "machine_identity": inspected["machine_identity"],
            "generation_profile": inspected["generation_profile"],
            "provenance_digest": inspected["provenance_digest"],
            "test_only": True,
            "production_trust_bundle": "UNCOVERED",
            "operation_counts": jws_summary,
        },
        "generator": {
            "version": catalog["generator_version"],
            "implementation": _source_digest([
                REPOSITORY / "contract/src/foundation_contract/generator.py",
                REPOSITORY / "sdks/python/generator/src",
                REPOSITORY / "sdks/typescript/scripts/generate.mjs",
            ]),
        },
        "packages": {
            "python_version": "0.1.0",
            "typescript_version": "0.1.0",
            "artifacts": artifact_metadata(artifacts),
            "build": artifacts["build"],
        },
        "implementations": implementations,
        "git_head": run(["git", "rev-parse", "HEAD"], cwd=REPOSITORY).strip(),
        "test_profile": {
            "name": "foundation-fc-fs-00-final-cross-language-l0-v7",
            "requirement": "FC-FS-00/OP306 L0",
            "level": "L0",
            "source_sha256": inspected["source"]["actual_sha256"],
            "vector_count": len(all_vectors),
            "accepted_count": accepted_count,
            "rejected_count": rejected_count,
            "object_count": full_coverage["registered_object_count"],
            "context_vector_count": len(context_vectors),
            "context_accepted_count": context_accepted,
            "context_rejected_count": len(context_vectors) - context_accepted,
            "closed_projections": closed_projections,
        },
        "vectors": comparisons,
        "samples": samples,
        "problem": problem,
        "environment": _versions(),
        "time": {"started_at": started.isoformat(), "finished_at": datetime.now(timezone.utc).isoformat()},
        "UNCOVERED": UNCOVERED,
    }
    schema = json.loads(report_schema_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    errors = sorted(Draft202012Validator(schema).iter_errors(report), key=lambda error: list(error.absolute_path))
    if errors:
        raise RuntimeError("report schema validation failed: " + "; ".join(error.message for error in errors))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": "PASS",
        "scope": "FC/FS-00/OP306-L0",
        "stage": FINAL_STAGE,
        "machine_identity": inspected["machine_identity"],
        "generation_profile": inspected["generation_profile"],
        "provenance_digest": inspected["provenance_digest"],
        "catalog": {
            "schemas": inspected["schema_count"],
            "objects": inspected["object_schema_count"],
            "titles": inspected["title_count"],
            "vector_files": inspected["vector_file_count"],
            "artifacts": inspected["artifact_count"],
        },
        "vectors": len(all_vectors),
        "accepted": accepted_count,
        "rejected": rejected_count,
        "historical": {"vectors": len(legacy_vectors), "accepted": legacy_accepted, "rejected": len(legacy_vectors) - legacy_accepted},
        "registration_facts": {"vectors": len(registration_vectors), "accepted": registration_accepted, "rejected": len(registration_vectors) - registration_accepted},
        "manifest": {"vectors": len(manifest_vectors), "accepted": manifest_accepted, "rejected": len(manifest_vectors) - manifest_accepted},
        "identity_context": {"vectors": len(identity_vectors), "accepted": identity_accepted, "rejected": len(identity_vectors) - identity_accepted},
        "context_envelope": {"vectors": len(context_vectors), "accepted": context_accepted, "rejected": len(context_vectors) - context_accepted},
        "problem": {"positives": problem["positive_count"], "negatives": problem["negative_invalid_request_count"]},
        "object_coverage": {
            "count": full_coverage["registered_object_count"],
            "missing": full_coverage["missing_count"],
            "duplicate": full_coverage["duplicate_count"],
            "unknown_references": full_coverage["unknown_reference_count"],
        },
        "policy_s05_06": {
            "implemented_operation_count": policy_s05_06["implemented_operation_count"],
            "runnable_operation_count": len(policy_s05_06["runnable_operations"]),
            "case_count": policy_s05_06["stage_owned_case_count"],
            "public_case_count": policy_stage["public_case_count"],
            "excluded_control_case_count": policy_stage["excluded_control_case_count"],
            "fixture_count": policy_s05_06["fixture_count"],
            "future_operation_count": policy_s05_06["future_operation_count"],
            "side_effect_count": policy_s05_06["effects"]["side_effect_count"],
        },
        "report": str(args.output),
        "sha256": sha256(args.output),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ComparisonError, RuntimeError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(f"FC/FS-00-L0 FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)
