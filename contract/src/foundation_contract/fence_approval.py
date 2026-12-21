"""Fence, approval and one-use execution-permit semantics for Contract 1.0.

This module is the language-neutral reference implementation for Wire 8-9.
It validates closed machine objects, recomputes every durable digest and
models the authorization state transitions with copy-on-commit state updates.
It does not contact a primary database, Flowable, a provider or a KMS.
"""

from __future__ import annotations

import copy
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

from .errors import ContractError
from .jsonio import canonicalize
from .manifest import derive_approval_request
from .semantics import _schema, domain_separated_digest


APPROVAL_OPERATION_DOMAIN = "omni.foundation.approval-operation.v1"
APPROVAL_CASE_DOMAIN = "omni.foundation.approval-case.v1"
APPROVAL_CALLBACK_DOMAIN = "omni.foundation.approval-callback.v1"
APPROVAL_GRANT_DOMAIN = "omni.foundation.approval-grant.v1"
EXECUTION_PERMIT_REQUEST_DOMAIN = "omni.foundation.execution-permit-request.v1"
EXECUTION_PERMIT_DOMAIN = "omni.foundation.execution-permit.v1"
EXECUTION_PERMIT_RESPONSE_DOMAIN = "omni.foundation.execution-permit-response.v1"
DISCOVERY_RESPONSE_DOMAIN = "omni.foundation.execution-permit-discovery-response.v1"
PERMIT_ISSUE_RECORD_DOMAIN = "omni.foundation.permit-issue-record.v1"
PERMIT_CONSUMPTION_DOMAIN = "omni.foundation.permit-consumption.v1"
FENCE_REQUEST_DOMAIN = "omni.foundation.fence-request.v1"
FENCE_RESPONSE_DOMAIN = "omni.foundation.fence-response.v1"
FENCE_ATTESTATION_DOMAIN = "omni.foundation.fence-attestation.v1"
FENCE_IDENTITY_FACTS_DOMAIN = "omni.foundation.fence-identity-facts.v1"
FENCE_STATE_DOMAIN = "omni.foundation.fence-state.v1"
REGISTRATION_FACTS_DOMAIN = "omni.foundation.registration-facts.v1"
VERIFICATION_EVIDENCE_DOMAIN = "omni.foundation.verification-evidence.v1"
AUTHORIZATION_SCOPE_DOMAIN = "omni.foundation.authorization-scope.v1"
FIELD_PROJECTION_DOMAIN = "omni.foundation.field-projection.v1"
RESULT_DOMAIN = "omni.foundation.fence-approval-reference-result.v1"

CASE_CREATE_OPERATION = "APPROVAL_CASE_CREATE"
ACTIVE_GRANT = "ACTIVE"
EXHAUSTED_GRANT = "EXHAUSTED"
REGISTERED = "REGISTERED"
SEND_STARTED = "SEND_STARTED"
SENT = "SENT"
OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"
MAX_SEND_ATTEMPTS = 3

FENCE_OPERATIONS = {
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


@dataclass(frozen=True)
class FenceApprovalMaterial:
    canonical: bytes
    digest: str
    value: Any


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _without(value: Mapping[str, Any], *keys: str) -> dict[str, Any]:
    return {key: item for key, item in value.items() if key not in keys}


def _validate(value: Any, name: str, *, catalog_path: Any = None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _invalid(f"{name} must be an object")
    schema = _schema(name, catalog_path)
    from jsonschema import Draft202012Validator, FormatChecker

    errors = sorted(
        Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(value),
        key=lambda error: list(error.absolute_path),
    )
    if errors:
        path = ".".join(str(part) for part in errors[0].absolute_path) or "<root>"
        raise _invalid(f"{name} validation failed at {path}")
    return value


def _digest(domain: str, value: Any) -> str:
    return domain_separated_digest(domain, value)


def _recompute_digest(value: dict[str, Any], domain: str, field: str) -> str:
    actual = _digest(domain, _without(value, field, "signatures", "content_signatures"))
    if value.get(field) != actual:
        raise _invalid(f"{field} does not match the closed digest preimage", "integrity_error")
    return actual


def _parse_time(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not re.fullmatch(
        r"(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",
        value,
        re.ASCII,
    ):
        raise _invalid(f"{label} must be a canonical UTC time")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise _invalid(f"{label} is outside the supported calendar") from error


def _revision(value: Any, label: str) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]{0,19}", value, re.ASCII):
        raise _invalid(f"{label} is not a canonical revision")
    number = int(value)
    if number > 18446744073709551615:
        raise _invalid(f"{label} exceeds uint64")
    return number


def _nonce_bytes(value: Any, label: str = "nonce") -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value, re.ASCII):
        raise _invalid(f"{label} is not canonical base64url")
    try:
        raw = __import__("base64").urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, UnicodeError) as error:
        raise _invalid(f"{label} is invalid base64url") from error
    if 16 <= len(raw) <= 32:
        return raw
    raise _invalid(f"{label} must contain 16..32 bytes")


def _same(left: Any, right: Any) -> bool:
    return canonicalize(copy.deepcopy(left)) == canonicalize(copy.deepcopy(right))


def _seal(value: dict[str, Any], domain: str, digest_field: str, signer: Callable[[bytes, str], str] | None) -> dict[str, Any]:
    if signer is None:
        raise _invalid("a signer is required to re-sign a mutated signed object", "unauthenticated")
    result = copy.deepcopy(value)
    result.pop(digest_field, None)
    result.pop("signatures", None)
    result[digest_field] = _digest(domain, result)
    result["signatures"] = [signer(canonicalize(result), domain)]
    return result


def _state_digest(state: Mapping[str, Any]) -> str:
    return _digest(RESULT_DOMAIN, state)


def _material(value: Any) -> FenceApprovalMaterial:
    canonical = canonicalize(copy.deepcopy(value))
    digest = "sha256:" + hashlib.sha256(canonical).hexdigest()
    return FenceApprovalMaterial(canonical, digest, copy.deepcopy(value))


def approval_operation_digest(value: Any, *, catalog_path: Any = None) -> str:
    parsed = _validate(value, "ApprovalOperation", catalog_path=catalog_path)
    for field in ("policy_revision", "trust_revision", "identity_revision", "identity_epoch"):
        _revision(parsed[field], field)
    return _digest(APPROVAL_OPERATION_DOMAIN, parsed)


def derive_approval_request_scope(
    *,
    target_scope: Any,
    target_effective_action: Any,
    approval_request_effective_action: Any,
    approval_operation: Any,
    case_deadline: str,
    catalog_path: Any = None,
) -> tuple[dict[str, Any], str]:
    """Derive Wire 2.3 application scope without rewriting the target scope."""

    target = copy.deepcopy(_validate(target_scope, "AuthorizationScope", catalog_path=catalog_path))
    target_action = _validate(target_effective_action, "EffectiveActionDescriptor", catalog_path=catalog_path)
    request_action = _validate(approval_request_effective_action, "EffectiveActionDescriptor", catalog_path=catalog_path)
    operation = _validate(approval_operation, "ApprovalOperation", catalog_path=catalog_path)
    for action in (target_action, request_action):
        body = _without(action, "action_descriptor_digest")
        expected = _digest("omni.foundation.effective-action-descriptor.v1", body)
        if action["action_descriptor_digest"] != expected:
            raise _invalid("effective action descriptor digest mismatch", "integrity_error")
    if target_action["effective_category"] != "CRITICAL_APPROVAL":
        raise _invalid("approval request scope requires a CRITICAL_APPROVAL target")
    if request_action["effective_category"] != "FRESH_SENSITIVE":
        raise _invalid("approval request action must be effective FRESH_SENSITIVE")
    if target_action["approval_request_action"] != request_action["action"]:
        raise _invalid("approval request action does not match the target descriptor")
    if target["action"] != target_action["action"]:
        raise _invalid("target scope does not select the target critical action")
    if target_action["resource_type"] != request_action["resource_type"]:
        raise _invalid("approval request action changes the resource type")
    target_projection = target["field_projection"]
    target_fields = None if target_projection is None else target_projection["fields"]
    requested_projection = target_action["approval_request_field_projection"]
    if not isinstance(requested_projection, dict) or set(requested_projection) != {"fields"}:
        raise _invalid("approval_request_field_projection must be a closed {fields} object")
    target_scope_digest = _digest(AUTHORIZATION_SCOPE_DOMAIN, target)
    derived = derive_approval_request(
        target_scope_digest=target_scope_digest,
        approval_request_action=request_action["action"],
        approval_operation=operation,
        target_field_projection=target_fields,
        approval_request_field_projection=requested_projection["fields"],
        catalog_path=catalog_path,
    )
    target_deadline = _parse_time(target["not_after"], "target.not_after")
    request_deadline = _parse_time(case_deadline, "case_deadline")
    minimum_deadline = min(target_deadline, request_deadline)
    result = copy.deepcopy(target)
    result["action"] = request_action["action"]
    result["field_projection"] = {"fields": list(derived.field_projection)}
    result["field_projection_digest"] = _digest(FIELD_PROJECTION_DOMAIN, result["field_projection"])
    result["effective_freshness_class"] = "FRESH_SENSITIVE"
    result["approval_required"] = False
    result["not_after"] = minimum_deadline.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    result["operation_digest"] = derived.operation_digest
    result["request_payload_digest"] = derived.payload_digest
    _validate(result, "AuthorizationScope", catalog_path=catalog_path)
    return result, _digest(AUTHORIZATION_SCOPE_DOMAIN, result)


def verification_evidence_digest(
    value: Any,
    *,
    mode: str,
    raw_format: str | None,
    principal_digest: str,
    execution_context_digest: str,
    assertion_reference: dict[str, Any] | None,
    raw_body_digest: str | None,
    request_id: str,
) -> str:
    preimage = {
        "mode": mode,
        "raw_format": raw_format,
        "principal_digest": principal_digest,
        "execution_context_digest": execution_context_digest,
        "assertion_reference": assertion_reference,
        "raw_body_digest": raw_body_digest,
        "request_id": request_id,
    }
    evidence = _validate(value, "FenceEvidence")
    if evidence["mode"] != mode:
        raise _invalid("FenceEvidence mode differs from the verification preimage")
    expected = _digest(VERIFICATION_EVIDENCE_DOMAIN, preimage)
    if evidence["verification_evidence_digest"] != expected:
        raise _invalid("verification_evidence_digest mismatch", "integrity_error")
    return expected


def validate_fence_request(value: Any, *, catalog_path: Any = None) -> dict[str, Any]:
    request = copy.deepcopy(_validate(value, "FenceRequest", catalog_path=catalog_path))
    _nonce_bytes(request["nonce"])
    observed = request["observed"]
    if (observed["fence_epoch"] is None) != (observed["fence_state_digest"] is None):
        raise _invalid("observed fence_epoch and fence_state_digest must be paired")
    if observed["fence_epoch"] is not None:
        _revision(observed["fence_epoch"], "observed.fence_epoch")
    if request["mode"] == "APPROVAL_REQUEST":
        if request["approval_operation"] is None or request["approval_request_scope_digest"] is None:
            raise _invalid("APPROVAL_REQUEST requires approval_operation and approval_request_scope_digest")
        if request["approval"] is not None:
            raise _invalid("APPROVAL_REQUEST must not carry Grant or Permit")
        approval_operation_digest(request["approval_operation"], catalog_path=catalog_path)
    else:
        if request["approval_operation"] is not None or request["approval_request_scope_digest"] is not None:
            raise _invalid("EXECUTE must not carry application-only approval fields")
    approval = request["approval"]
    if approval is not None and (("permit_id" in approval) != ("permit_digest" in approval)):
        raise _invalid("permit_id and permit_digest must be paired")
    if request["evidence"]["mode"] == "DIGEST_ONLY":
        if request["evidence"]["raw_format"] is not None or request["evidence"]["raw_bytes"] is not None:
            raise _invalid("DIGEST_ONLY evidence must omit raw fields")
    else:
        if request["evidence"]["raw_format"] is None or request["evidence"]["raw_bytes"] is None:
            raise _invalid("RAW_TLS_EPHEMERAL evidence requires raw_format and raw_bytes")
        raw = request["evidence"]["raw_bytes"]
        try:
            decoded = __import__("base64").urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        except (ValueError, UnicodeError) as error:
            raise _invalid("raw_bytes is not canonical base64url") from error
        if len(decoded) > 16384:
            raise _invalid("raw_bytes exceeds 16384 bytes")
    return request


def fence_request_digest(value: Any, *, catalog_path: Any = None) -> str:
    return _digest(FENCE_REQUEST_DOMAIN, validate_fence_request(value, catalog_path=catalog_path))


def fence_state_digest(response: Any, *, catalog_path: Any = None) -> str:
    parsed = _validate(response, "FenceResponse", catalog_path=catalog_path)
    facts_digest = _digest(FENCE_IDENTITY_FACTS_DOMAIN, parsed["identity_facts"])
    registration_digest = _digest(REGISTRATION_FACTS_DOMAIN, parsed["registration_facts"])
    grant = parsed["approval_grant"]
    permit = parsed["execution_permit"]
    head = parsed["snapshot_head"]
    preimage = {
        "snapshot_id": parsed["snapshot_id"],
        "snapshot_head_digest": head["head_digest"],
        "policy_bundle_digest": parsed["policy_bundle"]["content_digest"],
        "trust_bundle_digest": parsed["trust_bundle"]["content_digest"],
        "identity_facts_digest": facts_digest,
        "registration_facts_digest": registration_digest,
        "revocation_cursor": head["revocation_cursor"],
        "revocation_page_digest": parsed["revocation_page"]["page_digest"],
        "grant_digest": None if grant is None else grant["grant_digest"],
        "permit_digest": None if permit is None else permit["permit_digest"],
        "fence_epoch": parsed["fence_epoch"],
    }
    return _digest(FENCE_STATE_DOMAIN, preimage)


def _validate_current_grant(grant: Any, *, effective_now: str, allowed_states: set[str], catalog_path: Any = None) -> dict[str, Any]:
    parsed = validate_approval_grant(grant, catalog_path=catalog_path)
    now = _parse_time(effective_now, "effective_now")
    if parsed["state"] not in allowed_states:
        raise _invalid(f"Grant state {parsed['state']} is not allowed", "grant_invalid")
    if now < _parse_time(parsed["not_before"], "grant.not_before") or now >= _parse_time(parsed["expires_at"], "grant.expires_at"):
        raise _invalid("Grant is not current at effective_now", "grant_invalid")
    return parsed


def _validate_permit_fence_progression(proof: Mapping[str, Any], permit: Mapping[str, Any]) -> None:
    proof_epoch = _revision(proof["fence_epoch"], "proof.fence_epoch")
    permit_epoch = _revision(permit["fence_epoch"], "permit.fence_epoch")
    if proof_epoch < permit_epoch or (proof_epoch == permit_epoch and proof["fence_state_digest"] != permit["fence_state_digest"]):
        raise _invalid("fence proof regresses or conflicts with the Permit fence", "integrity_error")


def _validate_permit_fence_proof(
    proof: Any,
    *,
    request: Mapping[str, Any],
    effective_now: str,
    catalog_path: Any = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    parsed = copy.deepcopy(_validate(proof, "FenceResponse", catalog_path=catalog_path))
    forbidden = {"effect", "deny_code", "matched_rule_ids", "policy_attestation"}
    if forbidden & set(parsed):
        raise _invalid("fence proof contains forbidden decision fields", "integrity_error")
    now = _parse_time(effective_now, "effective_now")
    issued = _parse_time(parsed["issued_at"], "proof.issued_at")
    valid_until = _parse_time(parsed["valid_until"], "proof.valid_until")
    if issued > now or now >= valid_until or valid_until - issued > timedelta(seconds=5):
        raise _invalid("Permit fence proof is not current", "snapshot_stale")
    _recompute_digest(parsed, FENCE_RESPONSE_DOMAIN, "response_digest")
    attestation = parsed["fence_attestation"]
    _recompute_digest(attestation, FENCE_ATTESTATION_DOMAIN, "attestation_digest")
    expected_state = fence_state_digest(parsed, catalog_path=catalog_path)
    if parsed["fence_state_digest"] != expected_state:
        raise _invalid("fence proof state digest mismatch", "integrity_error")
    components = attestation["component_digests"]
    facts_digest = _digest(FENCE_IDENTITY_FACTS_DOMAIN, parsed["identity_facts"])
    registration_digest = _digest(REGISTRATION_FACTS_DOMAIN, parsed["registration_facts"])
    if (
        components["policy_bundle_digest"] != parsed["policy_bundle"]["content_digest"]
        or components["trust_bundle_digest"] != parsed["trust_bundle"]["content_digest"]
        or components["identity_facts_digest"] != facts_digest
        or components["revocation_page_digest"] != parsed["revocation_page"]["page_digest"]
        or components["registration_facts_digest"] != registration_digest
    ):
        raise _invalid("fence proof component digest mismatch", "integrity_error")
    registration = parsed["registration_facts"]
    if registration["manifest"]["state"] != "ACTIVE" or registration["workload"]["state"] != "ACTIVE":
        raise _invalid("fence proof registration facts are not active", "forbidden")
    grant = parsed["approval_grant"]
    if grant is None:
        raise _invalid("Permit fence proof requires a current Grant", "grant_invalid")
    grant = _validate_current_grant(
        grant,
        effective_now=effective_now,
        allowed_states={ACTIVE_GRANT, EXHAUSTED_GRANT},
        catalog_path=catalog_path,
    )
    if request["grant_id"] != grant["grant_id"] or request["grant_digest"] != grant["grant_digest"]:
        raise _invalid("Permit request does not bind the proof Grant", "context_mismatch")
    if grant["binding"]["authorization_scope"] != request["authorization_scope"] or grant["binding"]["principal_digest"] != request["principal_digest"]:
        raise _invalid("fence Grant is bound to a different operation", "context_mismatch")
    permit = parsed["execution_permit"]
    if permit is not None:
        permit = validate_execution_permit(permit, catalog_path=catalog_path)
        if now < _parse_time(permit["not_before"], "permit.not_before") or now >= _parse_time(permit["expires_at"], "permit.expires_at"):
            raise _invalid("fence proof Permit is expired or not yet active", "snapshot_stale")
        if (
            permit["grant_id"] != grant["grant_id"]
            or permit["grant_digest"] != grant["grant_digest"]
            or permit["binding"] != grant["binding"]
        ):
            raise _invalid("fence proof Permit binding mismatch", "integrity_error")
        _validate_permit_fence_progression(parsed, permit)
    return parsed, grant


def validate_fence_response(
    value: Any,
    *,
    request: Any,
    effective_now: str,
    catalog_path: Any = None,
) -> FenceApprovalMaterial:
    if not isinstance(value, dict):
        raise _invalid("FenceResponse must be an object")
    forbidden = {"effect", "deny_code", "matched_rule_ids", "policy_attestation"}
    if forbidden & set(value):
        raise _invalid("FenceResponse contains forbidden decision fields", "integrity_error")
    response = copy.deepcopy(_validate(value, "FenceResponse", catalog_path=catalog_path))
    req = validate_fence_request(request, catalog_path=catalog_path)
    required = {
        "schema", "contract_version", "request_id", "workload_id", "nonce", "request_digest",
        "issued_at", "valid_until", "snapshot_id", "snapshot_head", "policy_bundle", "fence_attestation",
        "trust_bundle", "identity_facts", "registration_facts", "revocation_page", "approval_grant",
        "execution_permit", "fence_epoch", "fence_state_digest", "response_digest", "signatures",
    }
    if set(response) != required:
        raise _invalid("FenceResponse is not the exact closed object", "integrity_error")
    issued = _parse_time(response["issued_at"], "issued_at")
    until = _parse_time(response["valid_until"], "valid_until")
    now = _parse_time(effective_now, "effective_now")
    if issued > now + timedelta(seconds=5) or now >= until:
        raise _invalid("FenceResponse is not current", "snapshot_stale")
    if until - issued > timedelta(seconds=5):
        raise _invalid("FenceResponse window exceeds five seconds", "integrity_error")
    for name in ("request_id", "workload_id", "nonce"):
        if response[name] != req[name]:
            raise _invalid(f"FenceResponse {name} does not echo the request", "context_mismatch")
    request_digest = fence_request_digest(req, catalog_path=catalog_path)
    if response["request_digest"] != request_digest:
        raise _invalid("FenceResponse request_digest mismatch", "integrity_error")
    attestation = response["fence_attestation"]
    if (
        attestation["request_id"] != req["request_id"]
        or attestation["workload_id"] != req["workload_id"]
        or attestation["nonce"] != req["nonce"]
        or attestation["request_digest"] != request_digest
        or attestation["head"] != response["snapshot_head"]
        or attestation["fence_epoch"] != response["fence_epoch"]
        or attestation["fence_state_digest"] != response["fence_state_digest"]
    ):
        raise _invalid("FenceAttestation does not bind the response", "integrity_error")
    components = attestation["component_digests"]
    facts_digest = _digest(FENCE_IDENTITY_FACTS_DOMAIN, response["identity_facts"])
    registration_digest = _digest(REGISTRATION_FACTS_DOMAIN, response["registration_facts"])
    if (
        components["policy_bundle_digest"] != response["policy_bundle"]["content_digest"]
        or components["trust_bundle_digest"] != response["trust_bundle"]["content_digest"]
        or components["identity_facts_digest"] != facts_digest
        or components["revocation_page_digest"] != response["revocation_page"]["page_digest"]
        or components["registration_facts_digest"] != registration_digest
    ):
        raise _invalid("FenceAttestation component digest mismatch", "integrity_error")
    if response["fence_state_digest"] != fence_state_digest(response, catalog_path=catalog_path):
        raise _invalid("fence_state_digest mismatch", "integrity_error")
    _recompute_digest(attestation, FENCE_ATTESTATION_DOMAIN, "attestation_digest")
    _recompute_digest(response, FENCE_RESPONSE_DOMAIN, "response_digest")
    observed_epoch = req["observed"]["fence_epoch"]
    if observed_epoch is not None:
        if _revision(response["fence_epoch"], "fence_epoch") < _revision(observed_epoch, "observed.fence_epoch"):
            raise _invalid("fence epoch regressed", "revision_conflict")
        if response["fence_epoch"] == observed_epoch and response["fence_state_digest"] != req["observed"]["fence_state_digest"]:
            raise _invalid("same fence epoch has a different state digest", "integrity_error")
    if req["mode"] == "APPROVAL_REQUEST":
        if response["approval_grant"] is not None or response["execution_permit"] is not None:
            raise _invalid("APPROVAL_REQUEST response cannot carry Grant or Permit", "forbidden")
    registration = response["registration_facts"]
    if req["mode"] == "EXECUTE":
        if registration["manifest"]["state"] != "ACTIVE" or registration["workload"]["state"] != "ACTIVE":
            raise _invalid("current registration facts do not permit execution", "forbidden")
    return FenceApprovalMaterial(canonicalize(response), response["response_digest"], response)


def validate_approval_case(value: Any, *, catalog_path: Any = None) -> dict[str, Any]:
    case = copy.deepcopy(_validate(value, "ApprovalCase", catalog_path=catalog_path))
    if case["binding"]["tenant_id"] is None or case["binding"]["caller_id"] is None:
        raise _invalid("ApprovalCase requires tenant_id and caller_id")
    if case["approval_operation_digest"] != approval_operation_digest(case["binding"], catalog_path=catalog_path):
        raise _invalid("case approval_operation_digest mismatch", "integrity_error")
    if case["created_at"] > case["updated_at"]:
        raise _invalid("updated_at precedes created_at")
    created = _parse_time(case["created_at"], "created_at")
    updated = _parse_time(case["updated_at"], "updated_at")
    expires = _parse_time(case["expires_at"], "expires_at")
    if updated < created or expires < updated or expires > created + timedelta(days=30):
        raise _invalid("ApprovalCase time window is invalid")
    if len(case["approvals"]) > case["required_approvals"]:
        raise _invalid("ApprovalCase carries more decisions than required")
    _recompute_digest(case, APPROVAL_CASE_DOMAIN, "case_digest")
    return case


def validate_approval_grant(value: Any, *, catalog_path: Any = None) -> dict[str, Any]:
    grant = copy.deepcopy(_validate(value, "ApprovalGrant", catalog_path=catalog_path))
    if grant["binding"]["tenant_id"] is None or grant["binding"]["caller_id"] is None:
        raise _invalid("ApprovalGrant requires tenant_id and caller_id")
    if len(grant["approver_principal_digests"]) != len(set(grant["approver_principal_digests"])):
        raise _invalid("approver principal digests must be distinct")
    if grant["remaining_uses"] != 1 - grant["issued_permit_count"]:
        raise _invalid("Grant remaining_uses disagrees with issued_permit_count")
    if grant["state"] == "ACTIVE" and (grant["issued_permit_count"], grant["remaining_uses"]) != (0, 1):
        raise _invalid("ACTIVE Grant must have one unused Permit", "grant_invalid")
    if grant["state"] == "EXHAUSTED" and (grant["issued_permit_count"], grant["remaining_uses"]) != (1, 0):
        raise _invalid("EXHAUSTED Grant must name its consumed single Permit", "grant_invalid")
    if (grant["state"] == "REVOKED") != (grant["revoked_at"] is not None):
        raise _invalid("revoked_at must be present only for REVOKED")
    if (grant["state"] == "REVOKED") != (grant["revocation_revision"] is not None):
        raise _invalid("revocation_revision must be present only for REVOKED")
    if _parse_time(grant["expires_at"], "expires_at") < _parse_time(grant["not_before"], "not_before"):
        raise _invalid("Grant expires before not_before")
    _recompute_digest(grant, APPROVAL_GRANT_DOMAIN, "grant_digest")
    return grant


def validate_execution_permit(value: Any, *, catalog_path: Any = None) -> dict[str, Any]:
    permit = copy.deepcopy(_validate(value, "ExecutionPermit", catalog_path=catalog_path))
    if "scope_digest" in permit:
        raise _invalid("ExecutionPermit must not serialize scope_digest", "integrity_error")
    _nonce_bytes(permit["use_nonce"], "use_nonce")
    issued = _parse_time(permit["issued_at"], "issued_at")
    expires = _parse_time(permit["expires_at"], "expires_at")
    if expires <= issued or expires - issued > timedelta(seconds=5):
        raise _invalid("ExecutionPermit expiry exceeds five seconds")
    _recompute_digest(permit, EXECUTION_PERMIT_DOMAIN, "permit_digest")
    return permit


def validate_permit_consumption(value: Any, *, catalog_path: Any = None) -> dict[str, Any]:
    consumption = copy.deepcopy(_validate(value, "PermitConsumption", catalog_path=catalog_path))
    state = consumption["consumption_state"]
    outcome = consumption["business_outcome"]
    expected_outcome = {
        "REGISTERED": None,
        "SEND_STARTED": None,
        "SENT": ("SUCCEEDED", "FAILED"),
        "OUTCOME_UNKNOWN": ("UNKNOWN",),
    }[state]
    valid_outcome = outcome is None if expected_outcome is None else outcome in expected_outcome
    if not valid_outcome:
        raise _invalid("consumption_state and business_outcome disagree")
    if (consumption["send_owner_id"] is None) != (state == "REGISTERED"):
        raise _invalid("send_owner_id must be null exactly in REGISTERED")
    timestamps_required = {
        "REGISTERED": (True, False, False),
        "SEND_STARTED": (True, True, False),
        "SENT": (True, True, True),
        "OUTCOME_UNKNOWN": (True, True, True),
    }[state]
    actual = (
        consumption["registered_at"] is not None,
        consumption["send_started_at"] is not None,
        consumption["outcome_recorded_at"] is not None,
    )
    if actual != timestamps_required:
        raise _invalid("PermitConsumption timestamps disagree with its state")
    return consumption


def _empty_state(state: Any) -> dict[str, Any]:
    if state is None:
        state = {}
    if not isinstance(state, dict):
        raise _invalid("kernel state must be an object")
    result = copy.deepcopy(state)
    for key in ("cases", "grants", "permits", "responses"):
        result.setdefault(key, {})
        if not isinstance(result[key], dict):
            raise _invalid(f"state.{key} must be an object")
    for key in (
        "case_idempotency", "permit_issue_records", "permit_operation_index", "callbacks",
        "callback_sequences", "used_fence_nonces", "current_fences", "permit_revocations",
    ):
        result.setdefault(key, {})
        if not isinstance(result[key], dict):
            raise _invalid(f"state.{key} must be an object")
    result.setdefault("consumptions", {})
    if not isinstance(result["consumptions"], dict):
        raise _invalid("state.consumptions must be an object")
    return result


def _commit(original: Any, candidate: dict[str, Any]) -> FenceApprovalMaterial:
    state = _empty_state(original)
    state.clear()
    state.update(candidate)
    return _material({"status": "ACCEPTED", "state_digest": _state_digest(state)})


def _run_transaction(original: Any, operation: Callable[[dict[str, Any]], Any]) -> FenceApprovalMaterial:
    state = _empty_state(original)
    staged = copy.deepcopy(state)
    result = operation(staged)
    if isinstance(result, dict) and "state" in result:
        return _material(result)
    return _material({**result, "state": staged, "state_digest": _state_digest(staged)})


def create_approval_case(
    state: Any,
    *,
    case: Any,
    application_digest: str,
    application_authorized: bool,
    application_mode: str = "APPROVAL_REQUEST",
    application_grant: Any = None,
    application_permit: Any = None,
    catalog_path: Any = None,
) -> FenceApprovalMaterial:
    parsed = validate_approval_case(case, catalog_path=catalog_path)
    if not isinstance(application_authorized, bool):
        raise _invalid("application_authorized must be boolean")
    if application_mode != "APPROVAL_REQUEST":
        raise _invalid("Case creation must use APPROVAL_REQUEST")
    if not application_authorized:
        raise _invalid("caller lacks permission to request this approval", "forbidden")
    if application_grant is not None or application_permit is not None:
        raise _invalid("application mode cannot carry Grant or Permit", "forbidden")
    binding = parsed["binding"]
    if parsed["state"] != "PENDING" or parsed["approvals"]:
        raise _invalid("new ApprovalCase must be PENDING with no decisions", "integrity_error")
    tenant, caller = binding["tenant_id"], binding["caller_id"]
    key = parsed["idempotency_key"]
    owner = f"{tenant}\u0000{caller}\u0000{CASE_CREATE_OPERATION}\u0000{key}"

    def apply(staged: dict[str, Any]) -> dict[str, Any]:
        previous = staged["case_idempotency"].get(owner)
        if previous is not None:
            if previous["application_digest"] == application_digest and previous["approval_operation_digest"] == parsed["approval_operation_digest"]:
                return {"status": "REPLAY", "case": staged["cases"][previous["case_id"]], "state_digest": _state_digest(staged)}
            raise _invalid("case idempotency key was used for a different application", "idempotency_conflict")
        if parsed["case_id"] in staged["cases"]:
            raise _invalid("case_id already exists", "integrity_error")
        staged["cases"][parsed["case_id"]] = parsed
        staged["case_idempotency"][owner] = {
            "application_digest": application_digest,
            "approval_operation_digest": parsed["approval_operation_digest"],
            "case_id": parsed["case_id"],
        }
        return {"status": "CREATED", "case": parsed, "state_digest": _state_digest(staged)}

    return _run_transaction(state, apply)


def append_approval_decision(
    case: Any,
    decision: Any,
    *,
    applicant_user_id: str,
    applicant_membership_id: str,
    effective_now: str,
    signer: Callable[[bytes, str], str] | None = None,
    catalog_path: Any = None,
) -> dict[str, Any]:
    current = validate_approval_case(case, catalog_path=catalog_path)
    parsed = _validate(decision, "ApprovalDecision", catalog_path=catalog_path)
    if current["state"] not in {"PENDING", "PARTIALLY_APPROVED"}:
        raise _invalid("terminal or approved Case cannot accept another decision", "forbidden")
    now = _parse_time(effective_now, "effective_now")
    expires = _parse_time(current["expires_at"], "expires_at")
    decided = _parse_time(parsed["decided_at"], "decided_at")
    if now >= expires or decided >= expires:
        raise _invalid("Case is expired", "forbidden")
    binding = current["binding"]
    if parsed["approver_principal_digest"] == binding["principal_digest"]:
        raise _invalid("applicant cannot approve their own request", "forbidden")
    if parsed["approver_user_id"] == applicant_user_id or parsed["approver_membership_id"] == applicant_membership_id:
        raise _invalid("applicant cannot approve their own request", "forbidden")
    for old in current["approvals"]:
        if parsed["decision_id"] == old["decision_id"]:
            raise _invalid("decision_id was replayed", "integrity_error")
        if (
            parsed["approver_principal_digest"] == old["approver_principal_digest"]
            or parsed["approver_user_id"] == old["approver_user_id"]
            or parsed["approver_membership_id"] == old["approver_membership_id"]
        ):
            raise _invalid("the same approver cannot satisfy two approvals", "forbidden")
    approvals = current["approvals"] + [parsed]
    if parsed["decision"] == "REJECT":
        state = "REJECTED"
    elif len([item for item in approvals if item["decision"] == "APPROVE"]) >= current["required_approvals"]:
        state = "APPROVED"
    else:
        state = "PARTIALLY_APPROVED"
    updated = copy.deepcopy(current)
    updated["approvals"] = approvals
    updated["state"] = state
    updated["case_revision"] = str(_revision(current["case_revision"], "case_revision") + 1)
    updated["updated_at"] = effective_now
    updated = _seal(updated, APPROVAL_CASE_DOMAIN, "case_digest", signer)
    validate_approval_case(updated, catalog_path=catalog_path)
    return updated


def _callback_key(callback: Mapping[str, Any]) -> str:
    return f"{callback['source']}\u0000{callback['flowable_execution_id']}\u0000{callback['callback_id']}"


def _callback_sequence_key(callback: Mapping[str, Any]) -> str:
    return f"{callback['source']}\u0000{callback['flowable_execution_id']}"


def apply_approval_callback(
    state: Any,
    *,
    callback: Any,
    case: Any,
    applicant_user_id: str,
    applicant_membership_id: str,
    effective_now: str,
    decision_id: str,
    signer: Callable[[bytes, str], str] | None = None,
    catalog_path: Any = None,
) -> FenceApprovalMaterial:
    parsed_callback = copy.deepcopy(_validate(callback, "ApprovalCallback", catalog_path=catalog_path))
    _recompute_digest(parsed_callback, APPROVAL_CALLBACK_DOMAIN, "callback_digest")
    current = validate_approval_case(case, catalog_path=catalog_path)
    if parsed_callback["case_id"] != current["case_id"] or parsed_callback["flowable_execution_id"] != current["flowable_execution_id"]:
        raise _invalid("callback does not bind the Case execution", "context_mismatch")
    if parsed_callback["case_revision"] != current["case_revision"]:
        raise _invalid("callback case_revision is not current", "revision_conflict")
    callback_key = _callback_key(parsed_callback)
    sequence_key = _callback_sequence_key(parsed_callback)

    def apply(staged: dict[str, Any]) -> dict[str, Any]:
        seen = staged["callbacks"].get(callback_key)
        if seen is not None:
            if seen["callback_digest"] == parsed_callback["callback_digest"]:
                return {"status": "REPLAY", "case": staged["cases"].get(current["case_id"], current), "state_digest": _state_digest(staged)}
            staged["cases"][current["case_id"]] = {**current, "state": "QUARANTINED"}
            return {"status": "QUARANTINED", "case": staged["cases"][current["case_id"]], "state_digest": _state_digest(staged)}
        high = staged["callback_sequences"].get(sequence_key, 0)
        sequence = _revision(parsed_callback["sequence"], "sequence")
        if sequence <= high:
            raise _invalid("callback sequence is stale or replayed", "revision_conflict")
        command = parsed_callback["command"]
        updated = current
        if command in {"APPROVE", "REJECT"}:
            decision = {
                "decision_id": decision_id,
                "approver_principal_digest": parsed_callback["approver_principal_digest"],
                "approver_user_id": parsed_callback["approver_user_id"],
                "approver_membership_id": parsed_callback["approver_membership_id"],
                "decision": command,
                "decided_at": parsed_callback["occurred_at"],
                "identity_revision": current["binding"]["identity_revision"],
                "reason_code": parsed_callback["reason_code"],
            }
            if decision["approver_user_id"] is None or decision["approver_membership_id"] is None:
                raise _invalid("human approval callback requires approver user and membership")
            updated = append_approval_decision(
                current,
                decision,
                applicant_user_id=applicant_user_id,
                applicant_membership_id=applicant_membership_id,
                effective_now=effective_now,
                signer=signer,
                catalog_path=catalog_path,
            )
        elif command in {"CANCEL", "EXPIRE"}:
            if current["state"] not in {"PENDING", "PARTIALLY_APPROVED"}:
                raise _invalid("the Case is already terminal", "forbidden")
            updated = copy.deepcopy(current)
            updated["state"] = "CANCELLED" if command == "CANCEL" else "EXPIRED"
            updated["case_revision"] = str(_revision(current["case_revision"], "case_revision") + 1)
            updated["updated_at"] = effective_now
            updated = _seal(updated, APPROVAL_CASE_DOMAIN, "case_digest", signer)
        staged["cases"][current["case_id"]] = updated
        staged["callbacks"][callback_key] = {"callback_digest": parsed_callback["callback_digest"], "case_revision": updated["case_revision"]}
        staged["callback_sequences"][sequence_key] = sequence
        return {"status": "ACCEPTED", "case": updated, "state_digest": _state_digest(staged)}

    return _run_transaction(state, apply)


def revoke_approval_grant(
    grant: Any,
    *,
    effective_now: str,
    signer: Callable[[bytes, str], str] | None = None,
    catalog_path: Any = None,
) -> dict[str, Any]:
    current = validate_approval_grant(grant, catalog_path=catalog_path)
    if current["state"] in {"REVOKED", "EXPIRED"}:
        return current
    updated = copy.deepcopy(current)
    updated["state"] = "REVOKED"
    updated["revoked_at"] = effective_now
    updated["revocation_revision"] = str(_revision(current["approval_revision"], "approval_revision") + 1)
    updated["approval_revision"] = updated["revocation_revision"]
    updated = _seal(updated, APPROVAL_GRANT_DOMAIN, "grant_digest", signer)
    return validate_approval_grant(updated, catalog_path=catalog_path)


def execution_permit_logical_digest(
    request: Any,
    *,
    tenant_id: str,
    caller_id: str,
    workload_id: str,
    idempotency_key: str,
    catalog_path: Any = None,
) -> str:
    parsed = _validate(request, "ExecutionPermitRequest", catalog_path=catalog_path)
    if not isinstance(idempotency_key, str) or not re.fullmatch(r"[A-Za-z0-9._~-]{16,128}", idempotency_key, re.ASCII):
        raise _invalid("idempotency_key is invalid")
    logical = {
        "schema": "omni.foundation.execution-permit-request.v1",
        "contract_version": "1.0",
        "tenant_id": tenant_id,
        "caller_id": caller_id,
        "workload_id": workload_id,
        "grant_id": parsed["grant_id"],
        "principal_digest": parsed["principal_digest"],
        "authorization_scope": parsed["authorization_scope"],
        "idempotency_key": idempotency_key,
    }
    actual = _digest(EXECUTION_PERMIT_REQUEST_DOMAIN, logical)
    if parsed["logical_operation_digest"] != actual:
        raise _invalid("logical_operation_digest uses physical fields or does not match the fixed preimage", "integrity_error")
    return actual


def validate_execution_permit_request(
    request: Any,
    *,
    tenant_id: str,
    caller_id: str,
    workload_id: str,
    idempotency_key: str,
    effective_now: str | None = None,
    catalog_path: Any = None,
) -> dict[str, Any]:
    parsed = copy.deepcopy(_validate(request, "ExecutionPermitRequest", catalog_path=catalog_path))
    _nonce_bytes(parsed["nonce"])
    execution_permit_logical_digest(
        parsed,
        tenant_id=tenant_id,
        caller_id=caller_id,
        workload_id=workload_id,
        idempotency_key=idempotency_key,
        catalog_path=catalog_path,
    )
    now = effective_now if effective_now is not None else parsed["fence_proof"]["issued_at"]
    _validate_permit_fence_proof(
        parsed["fence_proof"],
        request=parsed,
        effective_now=now,
        catalog_path=catalog_path,
    )
    return parsed


def _sign_digest(domain: str, value: dict[str, Any]) -> str:
    return _digest(domain, value)


def _seal_reference(
    value: dict[str, Any],
    domain: str,
    digest_field: str,
    *,
    signer: Callable[[bytes, str], str] | None = None,
) -> dict[str, Any]:
    if signer is None:
        raise _invalid("a signer is required", "unauthenticated")
    result = _without(value, digest_field, "signatures")
    result[digest_field] = _digest(domain, result)
    result["signatures"] = [signer(canonicalize(result), domain)]
    return result


def _remember_current_fence(
    staged: dict[str, Any],
    proof: Mapping[str, Any],
    *,
    permit_id: str,
    permit_digest: str,
    grant_digest: str,
    operation_digest: str,
) -> None:
    staged["current_fences"][permit_id] = {
        "response_digest": proof["response_digest"],
        "fence_epoch": proof["fence_epoch"],
        "fence_state_digest": proof["fence_state_digest"],
        "issued_at": proof["issued_at"],
        "valid_until": proof["valid_until"],
        "operation_digest": operation_digest,
        "grant_digest": grant_digest,
        "permit_digest": permit_digest,
        "revoked": False,
    }


def issue_or_recover_execution_permit(
    state: Any,
    *,
    request: Any,
    tenant_id: str,
    caller_id: str,
    workload_id: str,
    idempotency_key: str,
    second_fence_verified: bool,
    effective_now: str,
    signer: Callable[[bytes, str], str] | None = None,
    permit_id: str,
    use_nonce: str,
    issued_at: str,
    expires_at: str,
    second_fence_verified_for_scope: bool,
    catalog_path: Any = None,
) -> FenceApprovalMaterial:
    if signer is None:
        raise _invalid("Permit issuance requires an approval signer", "unauthenticated")
    # The caller must have validated and stored a second fresh fence under the
    # same logical operation before this transaction. The booleans are produced
    # by the trusted fence adapter; the reference kernel still enforces both.
    if second_fence_verified is not True or second_fence_verified_for_scope is not True:
        raise _invalid("Permit issuance requires the second fresh fence for this operation", "snapshot_stale")
    parsed = validate_execution_permit_request(
        request,
        tenant_id=tenant_id,
        caller_id=caller_id,
        workload_id=workload_id,
        idempotency_key=idempotency_key,
        effective_now=effective_now,
        catalog_path=catalog_path,
    )
    logical = execution_permit_logical_digest(
        parsed,
        tenant_id=tenant_id,
        caller_id=caller_id,
        workload_id=workload_id,
        idempotency_key=idempotency_key,
        catalog_path=catalog_path,
    )
    bound_grant = parsed["fence_proof"]["approval_grant"]
    assert bound_grant is not None
    grant_id = parsed["grant_id"]
    now = _parse_time(effective_now, "effective_now")
    permit_not_before = _parse_time(issued_at, "permit.not_before")
    permit_expires_at = _parse_time(expires_at, "permit.expires_at")
    if now < permit_not_before or now >= permit_expires_at:
        raise _invalid("Permit is not current at issuance", "snapshot_stale")
    owner_key = f"{tenant_id}\u0000{caller_id}\u0000{grant_id}\u0000{idempotency_key}"
    operation_key = f"{tenant_id}\u0000{caller_id}\u0000{grant_id}\u0000{parsed['authorization_scope']['operation_digest']}"

    def apply(staged: dict[str, Any]) -> dict[str, Any]:
        grant = staged["grants"].get(grant_id)
        if grant is None:
            raise _invalid("Grant not found", "not_found")
        grant = _validate_current_grant(
            grant,
            effective_now=effective_now,
            allowed_states={ACTIVE_GRANT, EXHAUSTED_GRANT},
            catalog_path=catalog_path,
        )
        if grant["binding"] != bound_grant["binding"]:
            raise _invalid("Grant binding changed", "grant_invalid")
        previous = staged["permit_issue_records"].get(owner_key)
        if previous is not None:
            if previous["logical_operation_digest"] == logical:
                original = staged["responses"].get(owner_key)
                if original is None:
                    raise _invalid("PermitIssueRecord has no original response", "integrity_error")
                if previous["permit_id"] in staged["permit_revocations"]:
                    raise _invalid("Permit is revoked", "grant_invalid")
                original_permit = validate_execution_permit(original["execution_permit"], catalog_path=catalog_path)
                if now < _parse_time(original_permit["not_before"], "permit.not_before") or now >= _parse_time(original_permit["expires_at"], "permit.expires_at"):
                    raise _invalid("Permit is expired or not yet active", "snapshot_stale")
                if parsed["fence_proof"]["execution_permit"] is not None:
                    embedded_permit = validate_execution_permit(parsed["fence_proof"]["execution_permit"], catalog_path=catalog_path)
                    if embedded_permit["permit_id"] != original_permit["permit_id"] or embedded_permit["permit_digest"] != original_permit["permit_digest"]:
                        raise _invalid("recovery proof names a different Permit", "integrity_error")
                _validate_permit_fence_progression(parsed["fence_proof"], original_permit)
                _remember_current_fence(
                    staged,
                    parsed["fence_proof"],
                    permit_id=previous["permit_id"],
                    permit_digest=original["execution_permit"]["permit_digest"],
                    grant_digest=original["approval_grant"]["grant_digest"],
                    operation_digest=parsed["authorization_scope"]["operation_digest"],
                )
                return {"status": "RECOVERED", "response": original, "state_digest": _state_digest(staged)}
            raise _invalid("same idempotency key has a different logical operation", "idempotency_conflict")
        if operation_key in staged["permit_operation_index"]:
            raise _invalid("a Permit already exists for this Grant and operation", "idempotency_conflict")
        if grant["state"] != ACTIVE_GRANT or grant["remaining_uses"] != 1:
            raise _invalid("Grant is not ACTIVE with one remaining use", "grant_invalid")
        if permit_not_before < _parse_time(grant["not_before"], "grant.not_before") or permit_expires_at > _parse_time(grant["expires_at"], "grant.expires_at"):
            raise _invalid("Permit time window is not contained by its Grant", "grant_invalid")
        consumed = copy.deepcopy(grant)
        consumed["issued_permit_count"] = 1
        consumed["remaining_uses"] = 0
        consumed["state"] = EXHAUSTED_GRANT
        consumed["approval_revision"] = str(_revision(grant["approval_revision"], "approval_revision") + 1)
        consumed = _seal_reference(consumed, APPROVAL_GRANT_DOMAIN, "grant_digest", signer=signer)
        permit = {
            "schema": "omni.foundation.execution-permit.v1", "contract_version": "1.0",
            "permit_id": permit_id, "grant_id": grant_id, "grant_digest": consumed["grant_digest"],
            "binding": grant["binding"], "permit_use_index": 1, "max_uses": 1, "use_nonce": use_nonce,
            "issued_at": issued_at, "not_before": issued_at, "expires_at": expires_at,
            "fence_epoch": parsed["fence_proof"]["fence_epoch"],
            "fence_state_digest": parsed["fence_proof"]["fence_state_digest"],
            "fence_response_digest": parsed["fence_proof"]["response_digest"],
            "permit_digest": "sha256:" + "0" * 64, "signatures": [],
        }
        permit = _seal_reference(permit, EXECUTION_PERMIT_DOMAIN, "permit_digest", signer=signer)
        permit = validate_execution_permit(permit, catalog_path=catalog_path)
        response = {
            "schema": "omni.foundation.execution-permit-response.v1", "contract_version": "1.0",
            "execution_permit": permit, "approval_grant": consumed, "logical_operation_digest": logical,
            "idempotency_key": idempotency_key, "response_digest": "sha256:" + "0" * 64,
            "signatures": [],
        }
        response = _seal_reference(response, EXECUTION_PERMIT_RESPONSE_DOMAIN, "response_digest", signer=signer)
        response = validate_execution_permit_response(response, catalog_path=catalog_path)
        staged["grants"][grant_id] = consumed
        staged["permits"][permit_id] = permit
        staged["responses"][owner_key] = response
        staged["permit_issue_records"][owner_key] = {
            "logical_operation_digest": logical, "permit_id": permit_id, "permit_digest": permit["permit_digest"],
            "consumed_grant_digest": consumed["grant_digest"], "response_digest": response["response_digest"],
        }
        staged["permit_operation_index"][operation_key] = permit_id
        _remember_current_fence(
            staged,
            parsed["fence_proof"],
            permit_id=permit_id,
            permit_digest=permit["permit_digest"],
            grant_digest=consumed["grant_digest"],
            operation_digest=parsed["authorization_scope"]["operation_digest"],
        )
        return {"status": "ISSUED", "response": response, "state_digest": _state_digest(staged)}

    return _run_transaction(state, apply)


def validate_execution_permit_response(value: Any, *, catalog_path: Any = None) -> dict[str, Any]:
    response = copy.deepcopy(_validate(value, "ExecutionPermitResponse", catalog_path=catalog_path))
    permit = validate_execution_permit(response["execution_permit"], catalog_path=catalog_path)
    grant = validate_approval_grant(response["approval_grant"], catalog_path=catalog_path)
    if grant["state"] != EXHAUSTED_GRANT or permit["grant_digest"] != grant["grant_digest"]:
        raise _invalid("Permit response must bind the consumed EXHAUSTED Grant", "integrity_error")
    _recompute_digest(response, EXECUTION_PERMIT_RESPONSE_DOMAIN, "response_digest")
    return response


def discover_execution_permit(
    state: Any,
    *,
    tenant_id: str,
    caller_id: str,
    grant_id: str,
    idempotency_key: str,
    operation_digest: str,
) -> FenceApprovalMaterial:
    base = _empty_state(state)
    grant = base["grants"].get(grant_id)
    if grant is None:
        raise _invalid("Grant not found", "not_found")
    key = f"{tenant_id}\u0000{caller_id}\u0000{grant_id}\u0000{idempotency_key}"
    record = base["permit_issue_records"].get(key)
    permit = None if record is None else base["permits"].get(record["permit_id"])
    if record is not None and base["permit_operation_index"].get(f"{tenant_id}\u0000{caller_id}\u0000{grant_id}\u0000{operation_digest}") != record["permit_id"]:
        raise _invalid("discovery key and operation disagree", "idempotency_conflict")
    return _material({"status": "DISCOVERED", "approval_grant": grant, "execution_permit": permit, "read_only": True, "state_digest": _state_digest(base)})


def register_permit_consumption(
    state: Any,
    *,
    permit: Any,
    consumption: Any,
    catalog_path: Any = None,
) -> FenceApprovalMaterial:
    parsed_permit = validate_execution_permit(permit, catalog_path=catalog_path)
    parsed = validate_permit_consumption(consumption, catalog_path=catalog_path)
    if parsed["consumption_state"] != REGISTERED:
        raise _invalid("new consumption must start in REGISTERED")
    if parsed["send_attempt_count"] != 0:
        raise _invalid("new consumption must start with zero send attempts")
    if parsed["permit_id"] != parsed_permit["permit_id"] or parsed["permit_digest"] != parsed_permit["permit_digest"]:
        raise _invalid("PermitConsumption does not bind the exact Permit", "integrity_error")
    if parsed["operation_digest"] != parsed_permit["binding"]["authorization_scope"]["operation_digest"]:
        raise _invalid("PermitConsumption changes operation_digest", "integrity_error")
    if parsed["tenant_id"] != parsed_permit["binding"]["tenant_id"] or parsed["caller_id"] != parsed_permit["binding"]["caller_id"]:
        raise _invalid("PermitConsumption changes tenant or caller", "context_mismatch")
    registered_at = _parse_time(parsed["registered_at"], "registered_at")
    if registered_at < _parse_time(parsed_permit["not_before"], "permit.not_before") or registered_at >= _parse_time(parsed_permit["expires_at"], "permit.expires_at"):
        raise _invalid("Permit is not current at registration", "snapshot_stale")

    def apply(staged: dict[str, Any]) -> dict[str, Any]:
        known = staged["permits"].get(parsed["permit_id"])
        if known is None or validate_execution_permit(known, catalog_path=catalog_path) != parsed_permit:
            raise _invalid("PermitConsumption refers to an unknown or changed Permit", "integrity_error")
        grant = staged["grants"].get(parsed_permit["grant_id"])
        if grant is None:
            raise _invalid("Permit Grant is not managed by this state", "grant_invalid")
        if parsed["permit_id"] in staged["permit_revocations"]:
            raise _invalid("Permit is revoked", "grant_invalid")
        grant = _validate_current_grant(
            grant,
            effective_now=parsed["registered_at"],
            allowed_states={EXHAUSTED_GRANT},
            catalog_path=catalog_path,
        )
        if grant["grant_digest"] != parsed_permit["grant_digest"] or grant["binding"] != parsed_permit["binding"]:
            raise _invalid("Permit does not bind the current consumed Grant", "grant_invalid")
        if parsed["permit_id"] in staged["consumptions"]:
            raise _invalid("Permit was already registered", "forbidden")
        staged["consumptions"][parsed["permit_id"]] = parsed
        return {"status": "REGISTERED", "consumption": parsed, "state_digest": _state_digest(staged)}

    return _run_transaction(state, apply)


def start_permit_send(
    state: Any,
    *,
    permit_id: str,
    owner_id: str,
    effective_now: str,
) -> FenceApprovalMaterial:
    return _start_permit_send(state, permit_id, owner_id, effective_now)


def _validate_send_authorization(state: Mapping[str, Any], permit_id: str, effective_now: str, *, catalog_path: Any = None) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    permit = state["permits"].get(permit_id)
    if permit is None:
        raise _invalid("Permit is not managed by this state", "grant_invalid")
    permit = validate_execution_permit(permit, catalog_path=catalog_path)
    now = _parse_time(effective_now, "effective_now")
    if now < _parse_time(permit["not_before"], "permit.not_before") or now >= _parse_time(permit["expires_at"], "permit.expires_at"):
        raise _invalid("Permit is expired or not yet active", "snapshot_stale")
    if permit_id in state["permit_revocations"]:
        raise _invalid("Permit is revoked", "grant_invalid")
    grant = state["grants"].get(permit["grant_id"])
    if grant is None:
        raise _invalid("Permit Grant is missing", "grant_invalid")
    grant = _validate_current_grant(
        grant,
        effective_now=effective_now,
        allowed_states={EXHAUSTED_GRANT},
        catalog_path=catalog_path,
    )
    if grant["grant_digest"] != permit["grant_digest"] or grant["binding"] != permit["binding"]:
        raise _invalid("Permit no longer binds the current consumed Grant", "grant_invalid")
    fence = state["current_fences"].get(permit_id)
    if not isinstance(fence, dict):
        raise _invalid("send requires a current verified fence", "snapshot_stale")
    if fence.get("revoked") is not False:
        raise _invalid("current fence is revoked", "snapshot_stale")
    if now < _parse_time(fence.get("issued_at"), "fence.issued_at") or now >= _parse_time(fence.get("valid_until"), "fence.valid_until"):
        raise _invalid("current fence is not valid at send", "snapshot_stale")
    fence_epoch = _revision(fence.get("fence_epoch"), "fence.fence_epoch")
    permit_epoch = _revision(permit["fence_epoch"], "permit.fence_epoch")
    if (
        fence.get("operation_digest") != permit["binding"]["authorization_scope"]["operation_digest"]
        or fence.get("grant_digest") != grant["grant_digest"]
        or fence.get("permit_digest") != permit["permit_digest"]
        or fence_epoch < permit_epoch
        or (fence_epoch == permit_epoch and fence.get("fence_state_digest") != permit["fence_state_digest"])
    ):
        raise _invalid("current fence does not bind this Permit and Grant", "integrity_error")
    return permit, grant, fence


def _start_permit_send(state: Any, permit_id: str, owner_id: str, effective_now: str) -> FenceApprovalMaterial:
    base = _empty_state(state)
    current = base["consumptions"][permit_id]
    current = validate_permit_consumption(current)
    if current["consumption_state"] != REGISTERED:
        raise _invalid("only REGISTERED consumption can win SEND_STARTED CAS", "forbidden")
    _validate_send_authorization(base, permit_id, effective_now)
    owner = owner_id.strip()
    if not owner:
        raise _invalid("send owner must be a stable id")
    now = _parse_time(effective_now, "effective_now")
    if now < _parse_time(current["registered_at"], "registered_at") or current["send_started_at"] is not None:
        raise _invalid("send start time precedes registration", "integrity_error")
    updated = copy.deepcopy(current)
    updated["consumption_state"] = SEND_STARTED
    updated["send_owner_id"] = owner
    updated["send_started_at"] = effective_now
    updated["send_attempt_count"] = 1
    updated = validate_permit_consumption(updated)
    return _run_transaction(state, lambda staged: (staged["consumptions"].__setitem__(permit_id, updated), {"status": "OWNER", "consumption": updated, "state_digest": _state_digest(staged)})[1])


def record_permit_outcome(
    state: Any,
    *,
    permit_id: str,
    owner_id: str,
    outcome: str,
    effective_now: str,
    provider_idempotent: bool = False,
    attempt: bool = False,
) -> FenceApprovalMaterial:
    base = _empty_state(state)
    current = validate_permit_consumption(base["consumptions"][permit_id])
    if current["consumption_state"] != SEND_STARTED:
        raise _invalid("only SEND_STARTED can record an outcome", "forbidden")
    if current["send_owner_id"] != owner_id:
        raise _invalid("only the bound send owner can record outcomes or retry", "forbidden")
    updated = copy.deepcopy(current)
    if attempt:
        if not provider_idempotent:
            raise _invalid("non-idempotent provider cannot retry after SEND_STARTED", "forbidden")
        if updated["send_attempt_count"] >= MAX_SEND_ATTEMPTS:
            raise _invalid("idempotent provider retry budget is exhausted", "forbidden")
        _validate_send_authorization(base, permit_id, effective_now)
        now = _parse_time(effective_now, "effective_now")
        send_started_at = _parse_time(current.get("send_started_at"), "send_started_at")
        if now < send_started_at:
            raise _invalid("retry time precedes SEND_STARTED", "integrity_error")
        updated["send_attempt_count"] += 1
        return _run_transaction(state, lambda staged: (staged["consumptions"].__setitem__(permit_id, validate_permit_consumption(updated)), {"status": "ATTEMPT", "consumption": updated, "state_digest": _state_digest(staged)})[1])
    updated["outcome_recorded_at"] = effective_now
    if outcome in {"SUCCEEDED", "FAILED"}:
        updated["consumption_state"] = SENT
        updated["business_outcome"] = outcome
    elif outcome == "UNKNOWN":
        updated["consumption_state"] = OUTCOME_UNKNOWN
        updated["business_outcome"] = "UNKNOWN"
    else:
        raise _invalid("provider outcome must be SUCCEEDED, FAILED or UNKNOWN")
    updated = validate_permit_consumption(updated)
    return _run_transaction(state, lambda staged: (staged["consumptions"].__setitem__(permit_id, updated), {"status": "COMPLETED", "consumption": updated, "state_digest": _state_digest(staged)})[1])


def execute_fence_approval_operation(
    operation: str,
    inputs: Mapping[str, Any],
    *,
    signer: Callable[[bytes, str], str] | None = None,
    catalog_path: Any = None,
) -> FenceApprovalMaterial:
    if operation not in FENCE_OPERATIONS:
        raise _invalid(f"unsupported fence/approval operation: {operation}")
    if not isinstance(inputs, dict):
        raise _invalid("fence/approval operation input must be an object")
    if operation == "approval_operation_digest":
        value = inputs.get("approval_operation")
        digest = approval_operation_digest(value, catalog_path=catalog_path)
        return FenceApprovalMaterial(canonicalize(copy.deepcopy(value)), digest, value)
    if operation == "approval_request_scope_derive":
        scope, digest = derive_approval_request_scope(**inputs, catalog_path=catalog_path)
        return FenceApprovalMaterial(canonicalize(scope), digest, scope)
    if operation == "approval_case_create":
        return create_approval_case(inputs.get("state"), **{key: value for key, value in inputs.items() if key != "state"}, catalog_path=catalog_path)
    if operation == "approval_case_decide":
        updated = append_approval_decision(inputs["case"], inputs["decision"], applicant_user_id=inputs["applicant_user_id"], applicant_membership_id=inputs["applicant_membership_id"], effective_now=inputs["effective_now"], signer=signer, catalog_path=catalog_path)
        return _material(updated)
    if operation == "approval_callback_apply":
        callback_inputs = {key: value for key, value in inputs.items() if key != "state"}
        return apply_approval_callback(inputs.get("state"), **callback_inputs, signer=signer, catalog_path=catalog_path)
    if operation == "approval_grant_revoke":
        updated = revoke_approval_grant(inputs["grant"], effective_now=inputs["effective_now"], signer=signer, catalog_path=catalog_path)
        return _material(updated)
    if operation == "execution_permit_logical_digest":
        digest = execution_permit_logical_digest(inputs["request"], tenant_id=inputs["tenant_id"], caller_id=inputs["caller_id"], workload_id=inputs["workload_id"], idempotency_key=inputs["idempotency_key"], catalog_path=catalog_path)
        return FenceApprovalMaterial(canonicalize({"logical_operation_digest": digest}), digest, digest)
    if operation == "execution_permit_digest":
        permit = validate_execution_permit(inputs["permit"], catalog_path=catalog_path)
        return FenceApprovalMaterial(canonicalize(permit), permit["permit_digest"], permit)
    if operation == "execution_permit_issue_or_recover":
        return issue_or_recover_execution_permit(inputs.get("state"), **{key: value for key, value in inputs.items() if key != "state"}, signer=signer, catalog_path=catalog_path)
    if operation == "execution_permit_discover":
        return discover_execution_permit(inputs.get("state"), tenant_id=inputs["tenant_id"], caller_id=inputs["caller_id"], grant_id=inputs["grant_id"], idempotency_key=inputs["idempotency_key"], operation_digest=inputs["operation_digest"])
    if operation == "permit_consumption_register":
        return register_permit_consumption(inputs.get("state"), permit=inputs["permit"], consumption=inputs["consumption"], catalog_path=catalog_path)
    if operation == "permit_send_start":
        return _start_permit_send(inputs.get("state"), inputs["permit_id"], inputs["owner_id"], inputs["effective_now"])
    if operation == "permit_send_outcome":
        return record_permit_outcome(
            inputs.get("state"),
            permit_id=inputs["permit_id"],
            owner_id=inputs["owner_id"],
            outcome=inputs["outcome"],
            effective_now=inputs["effective_now"],
            provider_idempotent=inputs.get("provider_idempotent", False),
            attempt=inputs.get("attempt", False),
        )
    if operation == "fence_state_digest":
        digest = fence_state_digest(inputs["response"], catalog_path=catalog_path)
        return FenceApprovalMaterial(canonicalize({"fence_state_digest": digest}), digest, digest)
    raise AssertionError(operation)
