from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from foundation_contract.errors import ContractError
from foundation_contract.fence_approval import (
    APPROVAL_CASE_DOMAIN,
    APPROVAL_GRANT_DOMAIN,
    EXECUTION_PERMIT_DOMAIN,
    append_approval_decision,
    approval_operation_digest,
    create_approval_case,
    derive_approval_request_scope,
    discover_execution_permit,
    fence_state_digest,
    issue_or_recover_execution_permit,
    record_permit_outcome,
    register_permit_consumption,
    revoke_approval_grant,
    start_permit_send,
    validate_fence_response,
    validate_execution_permit_request,
)
from foundation_contract.identity_context import (
    execution_context_digest,
    field_projection_digest,
    principal_context_digest,
)
from foundation_contract.manifest import effective_action_digest
from foundation_contract.semantics import domain_separated_digest


ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / "contract/generated/catalog.json"
SNAPSHOT_DOC = json.loads((ROOT / "contract/generated/vectors/snapshot.json").read_text())
SNAPSHOT_INPUT = next(
    item["input"] for item in SNAPSHOT_DOC["vectors"]
    if item["vector_id"] == "snapshot.load.accept.first-start-ready"
)


def D(char: str = "1") -> str:
    return "sha256:" + char * 64


def _without(value: dict, *keys: str) -> dict:
    return {key: item for key, item in value.items() if key not in keys}


def signed(value: dict, domain: str, field: str) -> dict:
    result = copy.deepcopy(value)
    result[field] = domain_separated_digest(domain, _without(result, field, "signatures"))
    result["signatures"] = ["test_only.signature.part"]
    return result


TARGET_ACTION = "urn:omni:action:documents:approve"
REQUEST_ACTION = "urn:omni:action:documents:approve-request"
RESOURCE_TYPE = "urn:omni:resource:documents:document"


def effective(action: str, category: str) -> dict:
    target = category == "CRITICAL_APPROVAL"
    value = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": action,
        "resource_type": RESOURCE_TYPE,
        "declared_category": category,
        "effective_category": category,
        "effective_max_stale_ms": 0,
        "approval_template_id": "approval-template-1" if target else None,
        "approval_template_revision": "1" if target else None,
        "oa_capability": "urn:omni:capability:foundation:approval.grant" if target else None,
        "approval_request_action": REQUEST_ACTION if target else None,
        "approval_request_field_projection": {"fields": ["title"]} if target else None,
        "action_descriptor_digest": D("0"),
        "manifest_digest": D("1"),
        "effective_revision": "1",
    }
    value["action_descriptor_digest"] = effective_action_digest(value, catalog_path=CATALOG)
    return value


def target_scope() -> dict:
    projection = {"fields": ["title"]}
    return {
        "schema": "omni.foundation.authorization-scope.v1",
        "contract_version": "1.0",
        "action": TARGET_ACTION,
        "resource": {"resource_type": RESOURCE_TYPE, "selector": {"kind": "INSTANCE", "resource_instance_digest": D("2")}},
        "data_scope": None,
        "data_scope_digest": None,
        "field_projection": projection,
        "field_projection_digest": field_projection_digest(projection, catalog_path=CATALOG),
        "effective_freshness_class": "CRITICAL_APPROVAL",
        "approval_required": True,
        "not_after": "2026-12-21T01:00:00.000Z",
        "operation_digest": D("3"),
        "request_payload_digest": D("4"),
        "resource_attribute_digest": D("5"),
        "parent_scope_digest": None,
    }


def approval_operation(*, caller: str = "portal") -> dict:
    return {
        "tenant_id": "acme",
        "caller_id": caller,
        "principal_digest": D("6"),
        "execution_context_digest": D("7"),
        "authorization_scope": target_scope(),
        "policy_revision": "1",
        "trust_revision": "2",
        "identity_revision": "3",
        "identity_epoch": "4",
    }


def approval_case(*, case_id: str = "case-1", key: str = "case-key-00000001", caller: str = "portal") -> dict:
    operation = approval_operation(caller=caller)
    value = {
        "schema": "omni.foundation.approval-case.v1",
        "contract_version": "1.0",
        "case_id": case_id,
        "approval_operation_digest": approval_operation_digest(operation, catalog_path=CATALOG),
        "binding": operation,
        "approval_template_id": "approval-template-1",
        "approval_template_revision": "1",
        "required_approvals": 1,
        "approvals": [],
        "max_uses": 1,
        "state": "PENDING",
        "created_at": "2026-12-21T00:00:00.000Z",
        "updated_at": "2026-12-21T00:00:00.000Z",
        "expires_at": "2026-12-21T00:30:00.000Z",
        "case_revision": "1",
        "idempotency_key": key,
        "flowable_execution_id": "flowable-1",
        "case_digest": D("0"),
        "signatures": ["test_only.signature.part"],
    }
    return signed(value, APPROVAL_CASE_DOMAIN, "case_digest")


def decision() -> dict:
    return {
        "decision_id": "decision-1",
        "approver_principal_digest": D("8"),
        "approver_user_id": "user-reviewer",
        "approver_membership_id": "membership-reviewer",
        "decision": "APPROVE",
        "decided_at": "2026-12-21T00:01:00.000Z",
        "identity_revision": "3",
        "reason_code": "reviewed",
    }


def active_grant(binding: dict) -> dict:
    value = {
        "schema": "omni.foundation.approval-grant.v1",
        "contract_version": "1.0",
        "grant_id": "grant-1",
        "case_id": "case-1",
        "case_revision": "2",
        "binding": binding,
        "approver_principal_digests": [D("8")],
        "issued_at": "2026-12-10T00:00:00.000Z",
        "not_before": "2026-12-10T00:00:00.000Z",
        "expires_at": "2026-12-10T00:00:10.000Z",
        "max_uses": 1,
        "issued_permit_count": 0,
        "remaining_uses": 1,
        "state": "ACTIVE",
        "policy_revision": "1",
        "trust_revision": "2",
        "identity_revision": "3",
        "identity_epoch": "4",
        "approval_revision": "1",
        "revoked_at": None,
        "revocation_revision": None,
        "grant_digest": D("0"),
        "signatures": ["test_only.signature.part"],
    }
    return signed(value, APPROVAL_GRANT_DOMAIN, "grant_digest")


def fence_response(
    grant: dict,
    *,
    permit: dict | None = None,
    nonce: str = "MDEyMzQ1Njc4OWFiY2RlZg",
    request_id: str = "request-fence-1",
    fence_epoch: str = "1",
    issued_at: str = "2026-12-10T00:00:00.000Z",
    valid_until: str = "2026-12-10T00:00:05.000Z",
) -> dict:
    content = SNAPSHOT_INPUT["snapshot_content"]
    head = SNAPSHOT_INPUT["snapshot_head"]
    identity = {
        "identity_revision": "12", "identity_epoch": "3",
        "client": {"client_id": "client-doc", "mapping_id": "mapping-doc", "state": "ACTIVE", "mapping_revision": "1"},
        "workload": {"workload_id": "wl-api", "issuer": "https://issuer.workload.example.test", "key_thumbprint": "A" * 43, "key_state": "ACTIVE", "key_revision": "1"},
        "actor_issuer": None, "user": None, "membership": None, "org_units": [], "session": None, "delegation": None,
    }
    registration = {
        "manifest": {"publisher_id": "acme", "module_id": "documents", "manifest_revision": "1", "manifest_digest": D("1"), "state": "ACTIVE"},
        "workload": {"workload_id": "wl-api", "state": "ACTIVE", "revision": "1"},
    }
    attestation = {
        "schema": "omni.foundation.fence-attestation.v1", "contract_version": "1.0", "attestation_id": "fence-att-1",
        "snapshot_id": head["snapshot_id"], "scope": head["scope"],
        "issued_at": issued_at, "not_before": issued_at, "valid_until": valid_until,
        "request_id": request_id, "workload_id": "wl-api", "nonce": nonce, "request_digest": D("a"),
        "head": head, "fence_epoch": fence_epoch, "fence_state_digest": D("b"),
        "component_digests": {
            "policy_bundle_digest": content["policy_bundle"]["content_digest"],
            "trust_bundle_digest": content["trust_bundle"]["content_digest"],
            "identity_facts_digest": domain_separated_digest("omni.foundation.fence-identity-facts.v1", identity),
            "revocation_page_digest": content["revocation_page"]["page_digest"],
            "registration_facts_digest": domain_separated_digest("omni.foundation.registration-facts.v1", registration),
        },
        "attestation_digest": D("e"), "signatures": ["test_only.signature.part"],
    }
    response = {
        "schema": "omni.foundation.fence-response.v1", "contract_version": "1.0",
        "request_id": request_id, "workload_id": "wl-api", "nonce": nonce, "request_digest": D("a"),
        "issued_at": issued_at, "valid_until": valid_until,
        "snapshot_id": head["snapshot_id"], "snapshot_head": head, "policy_bundle": content["policy_bundle"],
        "fence_attestation": attestation, "trust_bundle": content["trust_bundle"], "identity_facts": identity,
        "registration_facts": registration, "revocation_page": content["revocation_page"], "approval_grant": grant,
        "execution_permit": permit, "fence_epoch": fence_epoch, "fence_state_digest": D("b"), "response_digest": D("f"),
        "signatures": ["test_only.signature.part"],
    }
    state_digest = fence_state_digest(response, catalog_path=CATALOG)
    attestation["fence_state_digest"] = state_digest
    attestation = signed(attestation, "omni.foundation.fence-attestation.v1", "attestation_digest")
    response["fence_attestation"] = attestation
    response["fence_state_digest"] = state_digest
    return signed(response, "omni.foundation.fence-response.v1", "response_digest")


def permit_request(proof: dict, key: str, nonce: str) -> dict:
    scope = target_scope()
    value = {
        "schema": "omni.foundation.execution-permit-request.v1", "contract_version": "1.0",
        "grant_id": "grant-1", "grant_digest": proof["approval_grant"]["grant_digest"],
        "principal_digest": D("6"), "execution_context_digest": D("7"), "authorization_scope": scope,
        "logical_operation_digest": D("0"), "fence_proof": proof, "request_id": "request-permit-1", "nonce": nonce,
    }
    value["logical_operation_digest"] = domain_separated_digest(
        "omni.foundation.execution-permit-request.v1",
        {"schema": value["schema"], "contract_version": "1.0", "tenant_id": "acme", "caller_id": "portal",
         "workload_id": "wl-api", "grant_id": "grant-1", "principal_digest": D("6"), "authorization_scope": scope, "idempotency_key": key},
    )
    return value


def test_schema_inventory_and_closed_response_decision_fields() -> None:
    catalog = json.loads(CATALOG.read_text())
    assert len([item for item in catalog["artifacts"] if item["kind"] == "json-schema"]) == 109
    with pytest.raises(ContractError) as error:
        validate_fence_response({"effect": "ALLOW"}, request={}, effective_now="2026-12-10T00:00:01.000Z", catalog_path=CATALOG)
    assert error.value.error_code == "integrity_error"


def test_scope_is_derived_without_replacing_the_target() -> None:
    original = target_scope()
    operation = approval_operation()
    derived, digest_value = derive_approval_request_scope(
        target_scope=original,
        target_effective_action=effective(TARGET_ACTION, "CRITICAL_APPROVAL"),
        approval_request_effective_action=effective(REQUEST_ACTION, "FRESH_SENSITIVE"),
        approval_operation=operation,
        case_deadline="2026-12-21T00:30:00.000Z",
        catalog_path=CATALOG,
    )
    assert original == target_scope()
    assert derived["action"] == REQUEST_ACTION
    assert derived["effective_freshness_class"] == "FRESH_SENSITIVE"
    assert derived["approval_required"] is False
    assert digest_value == domain_separated_digest("omni.foundation.authorization-scope.v1", derived)


def test_case_idempotency_is_caller_scoped_and_replays_only_the_same_application() -> None:
    case = approval_case()
    first = create_approval_case({}, case=case, application_digest=D("9"), application_authorized=True, catalog_path=CATALOG)
    replay = create_approval_case(first.value["state"], case=case, application_digest=D("9"), application_authorized=True, catalog_path=CATALOG)
    assert first.value["status"] == "CREATED"
    assert replay.value["status"] == "REPLAY"
    other = create_approval_case(
        first.value["state"], case=approval_case(case_id="case-2", key="case-key-00000002", caller="other"),
        application_digest=D("a"), application_authorized=True, catalog_path=CATALOG,
    )
    assert other.value["status"] == "CREATED"
    with pytest.raises(ContractError) as conflict:
        create_approval_case(first.value["state"], case=case, application_digest=D("b"), application_authorized=True, catalog_path=CATALOG)
    assert conflict.value.error_code == "idempotency_conflict"


def test_self_approval_is_rejected_even_when_session_or_delegation_changes() -> None:
    case = approval_case()
    self_decision = decision()
    self_decision["approver_principal_digest"] = case["binding"]["principal_digest"]
    with pytest.raises(ContractError) as error:
        append_approval_decision(
            case, self_decision, applicant_user_id="user-reviewer", applicant_membership_id="membership-reviewer",
            effective_now="2026-12-21T00:02:00.000Z", catalog_path=CATALOG,
        )
    assert error.value.error_code == "forbidden"


def test_permit_consumption_recovery_discovery_and_owner_cas() -> None:
    grant = active_grant(approval_operation())
    proof = fence_response(grant)
    key = "permit-key-00000001"
    first = permit_request(proof, key, "MDEyMzQ1Njc4OWFiY2RlZg")
    issued = issue_or_recover_execution_permit(
        {"grants": {"grant-1": grant}}, request=first, tenant_id="acme", caller_id="portal", workload_id="wl-api",
        idempotency_key=key, second_fence_verified=True, second_fence_verified_for_scope=True,
        signer=lambda _payload, _domain: "fixture.signature.part",
        effective_now="2026-12-10T00:00:01.000Z", permit_id="permit-1", use_nonce="YWJjZGVmZ2hpamtsbW5vcA",
        issued_at="2026-12-10T00:00:01.000Z", expires_at="2026-12-10T00:00:04.000Z", catalog_path=CATALOG,
    )
    assert issued.value["status"] == "ISSUED"
    permit = issued.value["response"]["execution_permit"]
    recovery_proof = fence_response(
        issued.value["response"]["approval_grant"],
        permit=permit,
        nonce="YWJjZGVmZ2hpamtsbW5vcA",
        request_id="request-fence-recovery",
        fence_epoch="2",
    )
    validate_execution_permit_request(
        permit_request(recovery_proof, key, "YWJjZGVmZ2hpamtsbW5vcA"),
        tenant_id="acme",
        caller_id="portal",
        workload_id="wl-api",
        idempotency_key=key,
        effective_now="2026-12-10T00:00:01.500Z",
        catalog_path=CATALOG,
    )
    recovered = issue_or_recover_execution_permit(
        issued.value["state"], request=permit_request(recovery_proof, key, "YWJjZGVmZ2hpamtsbW5vcA"), tenant_id="acme", caller_id="portal",
        workload_id="wl-api", idempotency_key=key, second_fence_verified=True, second_fence_verified_for_scope=True,
        signer=lambda _payload, _domain: "fixture.signature.part",
        effective_now="2026-12-10T00:00:01.000Z", permit_id="permit-2", use_nonce="MDEyMzQ1Njc4OWFiY2RlZg",
        issued_at="2026-12-10T00:00:01.000Z", expires_at="2026-12-10T00:00:04.000Z", catalog_path=CATALOG,
    )
    assert recovered.value["response"] == issued.value["response"]
    discovered = discover_execution_permit(
        issued.value["state"], tenant_id="acme", caller_id="portal", grant_id="grant-1", idempotency_key=key,
        operation_digest=target_scope()["operation_digest"],
    )
    assert discovered.value["read_only"] is True
    consumption = {
        "permit_id": "permit-1", "permit_digest": permit["permit_digest"], "tenant_id": "acme", "caller_id": "portal",
        "operation_digest": target_scope()["operation_digest"], "consumption_state": "REGISTERED", "business_outcome": None,
        "outbox_event_id": "outbox-1", "send_owner_id": None, "send_attempt_count": 0,
        "registered_at": "2026-12-10T00:00:01.500Z", "send_started_at": None, "outcome_recorded_at": None,
    }
    registered = register_permit_consumption(issued.value["state"], permit=permit, consumption=consumption, catalog_path=CATALOG)
    started = start_permit_send(
        registered.value["state"],
        permit_id="permit-1",
        owner_id="pod-a",
        effective_now="2026-12-10T00:00:02.000Z",
    )
    assert started.value["consumption"]["send_owner_id"] == "pod-a"
    assert started.value["consumption"]["send_attempt_count"] == 1
    with pytest.raises(ContractError) as loser:
        start_permit_send(
            started.value["state"],
            permit_id="permit-1",
            owner_id="pod-b",
            effective_now="2026-12-10T00:00:02.100Z",
        )
    assert loser.value.error_code == "forbidden"
    with pytest.raises(ContractError) as retry:
        record_permit_outcome(started.value["state"], permit_id="permit-1", owner_id="pod-a", outcome="UNKNOWN", effective_now="2026-12-10T00:00:02.200Z", provider_idempotent=False, attempt=True)
    assert retry.value.error_code == "forbidden"


def test_revocation_preserves_consumption_history() -> None:
    grant = active_grant(approval_operation())
    revoked = revoke_approval_grant(
        grant,
        effective_now="2026-12-21T00:03:00.000Z",
        signer=lambda _payload, _domain: "fixture.signature.part",
        catalog_path=CATALOG,
    )
    assert revoked["state"] == "REVOKED"
    assert revoked["issued_permit_count"] == grant["issued_permit_count"]
    assert revoked["revocation_revision"] == "2"


def _issued_and_registered():
    grant = active_grant(approval_operation())
    proof = fence_response(grant)
    key = "permit-key-00000001"
    request = permit_request(proof, key, "MDEyMzQ1Njc4OWFiY2RlZg")
    validate_execution_permit_request(
        request,
        tenant_id="acme",
        caller_id="portal",
        workload_id="wl-api",
        idempotency_key=key,
        effective_now="2026-12-10T00:00:01.000Z",
        catalog_path=CATALOG,
    )
    issued = issue_or_recover_execution_permit(
        {"grants": {"grant-1": grant}},
        request=request,
        tenant_id="acme",
        caller_id="portal",
        workload_id="wl-api",
        idempotency_key=key,
        second_fence_verified=True,
        second_fence_verified_for_scope=True,
        signer=lambda _payload, _domain: "fixture.signature.part",
        effective_now="2026-12-10T00:00:01.000Z",
        permit_id="permit-1",
        use_nonce="YWJjZGVmZ2hpamtsbW5vcA",
        issued_at="2026-12-10T00:00:01.000Z",
        expires_at="2026-12-10T00:00:04.000Z",
        catalog_path=CATALOG,
    )
    permit = issued.value["response"]["execution_permit"]
    consumption = {
        "permit_id": "permit-1",
        "permit_digest": permit["permit_digest"],
        "tenant_id": "acme",
        "caller_id": "portal",
        "operation_digest": target_scope()["operation_digest"],
        "consumption_state": "REGISTERED",
        "business_outcome": None,
        "outbox_event_id": "outbox-1",
        "send_owner_id": None,
        "send_attempt_count": 0,
        "registered_at": "2026-12-10T00:00:01.500Z",
        "send_started_at": None,
        "outcome_recorded_at": None,
    }
    registered = register_permit_consumption(issued.value["state"], permit=permit, consumption=consumption, catalog_path=CATALOG)
    return grant, issued, registered


def test_issue_requires_real_proof_digests_and_current_grant_window() -> None:
    grant = active_grant(approval_operation())
    proof = fence_response(grant)
    request = permit_request(proof, "permit-key-00000001", "MDEyMzQ1Njc4OWFiY2RlZg")
    invalid = copy.deepcopy(request)
    invalid["fence_proof"]["response_digest"] = D("0")
    with pytest.raises(ContractError) as bad_digest:
        issue_or_recover_execution_permit(
            {"grants": {"grant-1": grant}}, request=invalid, tenant_id="acme", caller_id="portal", workload_id="wl-api",
            idempotency_key="permit-key-00000001", second_fence_verified=True, second_fence_verified_for_scope=True,
            signer=lambda _payload, _domain: "fixture.signature.part", effective_now="2026-12-10T00:00:01.000Z",
            permit_id="permit-1", use_nonce="YWJjZGVmZ2hpamtsbW5vcA", issued_at="2026-12-10T00:00:01.000Z",
            expires_at="2026-12-10T00:00:04.000Z", catalog_path=CATALOG,
        )
    assert bad_digest.value.error_code == "integrity_error"

    for not_before, expires_at in (
        ("2026-12-10T00:00:02.000Z", "2026-12-10T00:00:10.000Z"),
        ("2026-12-10T00:00:00.000Z", "2026-12-10T00:00:01.000Z"),
    ):
        unavailable = copy.deepcopy(grant)
        unavailable["not_before"] = not_before
        unavailable["expires_at"] = expires_at
        unavailable = signed(unavailable, APPROVAL_GRANT_DOMAIN, "grant_digest")
        unavailable_proof = fence_response(unavailable)
        with pytest.raises(ContractError) as not_current:
            issue_or_recover_execution_permit(
                {"grants": {"grant-1": unavailable}},
                request=permit_request(unavailable_proof, "permit-key-00000001", "MDEyMzQ1Njc4OWFiY2RlZg"),
                tenant_id="acme", caller_id="portal", workload_id="wl-api", idempotency_key="permit-key-00000001",
                second_fence_verified=True, second_fence_verified_for_scope=True,
                signer=lambda _payload, _domain: "fixture.signature.part", effective_now="2026-12-10T00:00:01.000Z",
                permit_id="permit-1", use_nonce="YWJjZGVmZ2hpamtsbW5vcA", issued_at="2026-12-10T00:00:01.000Z",
                expires_at="2026-12-10T00:00:04.000Z", catalog_path=CATALOG,
            )
        assert not_current.value.error_code == "grant_invalid"


def test_send_rejects_revoked_expired_and_before_registration() -> None:
    _, _, registered = _issued_and_registered()
    state = registered.value["state"]
    revoked_grant = revoke_approval_grant(
        state["grants"]["grant-1"],
        effective_now="2026-12-10T00:00:01.600Z",
        signer=lambda _payload, _domain: "fixture.signature.part",
        catalog_path=CATALOG,
    )
    revoked_state = copy.deepcopy(state)
    revoked_state["grants"]["grant-1"] = revoked_grant
    with pytest.raises(ContractError) as revoked:
        start_permit_send(revoked_state, permit_id="permit-1", owner_id="pod-a", effective_now="2026-12-10T00:00:02.000Z")
    assert revoked.value.error_code == "grant_invalid"
    with pytest.raises(ContractError) as expired:
        start_permit_send(state, permit_id="permit-1", owner_id="pod-a", effective_now="2026-12-10T00:00:04.000Z")
    assert expired.value.error_code == "snapshot_stale"
    revoked_permit_state = copy.deepcopy(state)
    revoked_permit_state["permit_revocations"]["permit-1"] = {"revocation_revision": "1"}
    with pytest.raises(ContractError) as permit_revoked:
        start_permit_send(revoked_permit_state, permit_id="permit-1", owner_id="pod-a", effective_now="2026-12-10T00:00:02.000Z")
    assert permit_revoked.value.error_code == "grant_invalid"
    with pytest.raises(ContractError) as early:
        start_permit_send(state, permit_id="permit-1", owner_id="pod-a", effective_now="2026-12-10T00:00:01.000Z")
    assert early.value.error_code == "integrity_error"


def test_send_owner_retry_budget_and_terminal_outcome_are_bound() -> None:
    _, _, registered = _issued_and_registered()
    started = start_permit_send(registered.value["state"], permit_id="permit-1", owner_id="pod-a", effective_now="2026-12-10T00:00:02.000Z")
    assert started.value["consumption"]["send_attempt_count"] == 1
    for wrong_owner in ("pod-b",):
        before = copy.deepcopy(started.value["state"])
        with pytest.raises(ContractError) as second:
            start_permit_send(started.value["state"], permit_id="permit-1", owner_id=wrong_owner, effective_now="2026-12-10T00:00:02.100Z")
        assert second.value.error_code == "forbidden"
        assert started.value["state"] == before
    retried = record_permit_outcome(
        started.value["state"], permit_id="permit-1", owner_id="pod-a", outcome="UNKNOWN",
        effective_now="2026-12-10T00:00:02.200Z", provider_idempotent=True, attempt=True,
    )
    assert retried.value["status"] == "ATTEMPT"
    assert retried.value["consumption"]["send_attempt_count"] == 2
    assert retried.value["consumption"]["outcome_recorded_at"] is None
    retried_again = record_permit_outcome(
        retried.value["state"], permit_id="permit-1", owner_id="pod-a", outcome="UNKNOWN",
        effective_now="2026-12-10T00:00:02.300Z", provider_idempotent=True, attempt=True,
    )
    assert retried_again.value["consumption"]["send_attempt_count"] == 3
    with pytest.raises(ContractError) as exhausted:
        record_permit_outcome(
            retried_again.value["state"], permit_id="permit-1", owner_id="pod-a", outcome="UNKNOWN",
            effective_now="2026-12-10T00:00:02.400Z", provider_idempotent=True, attempt=True,
        )
    assert exhausted.value.error_code == "forbidden"
    with pytest.raises(ContractError) as wrong_owner:
        record_permit_outcome(
            started.value["state"], permit_id="permit-1", owner_id="pod-b", outcome="SUCCEEDED",
            effective_now="2026-12-10T00:00:02.500Z",
        )
    assert wrong_owner.value.error_code == "forbidden"
    terminal = record_permit_outcome(
        started.value["state"], permit_id="permit-1", owner_id="pod-a", outcome="UNKNOWN",
        effective_now="2026-12-10T00:00:02.600Z",
    )
    with pytest.raises(ContractError) as after_terminal:
        record_permit_outcome(
            terminal.value["state"], permit_id="permit-1", owner_id="pod-a", outcome="SUCCEEDED",
            effective_now="2026-12-10T00:00:02.700Z",
        )
    assert after_terminal.value.error_code == "forbidden"


def test_retry_revalidates_current_authorization_without_side_effects() -> None:
    _, _, registered = _issued_and_registered()
    started = start_permit_send(
        registered.value["state"], permit_id="permit-1", owner_id="pod-a",
        effective_now="2026-12-10T00:00:02.000Z",
    )
    base = started.value["state"]
    revoked_grant_state = copy.deepcopy(base)
    revoked_grant_state["grants"]["grant-1"] = revoke_approval_grant(
        revoked_grant_state["grants"]["grant-1"],
        effective_now="2026-12-10T00:00:02.100Z",
        signer=lambda _payload, _domain: "fixture.signature.part",
        catalog_path=CATALOG,
    )
    revoked_permit_state = copy.deepcopy(base)
    revoked_permit_state["permit_revocations"]["permit-1"] = {"revocation_revision": "1"}
    revoked_fence_state = copy.deepcopy(base)
    revoked_fence_state["current_fences"]["permit-1"]["revoked"] = True
    cases = (
        (base, "2026-12-10T00:00:04.001Z", "snapshot_stale"),
        (revoked_grant_state, "2026-12-10T00:00:02.200Z", "grant_invalid"),
        (revoked_permit_state, "2026-12-10T00:00:02.200Z", "grant_invalid"),
        (revoked_fence_state, "2026-12-10T00:00:02.200Z", "snapshot_stale"),
        (base, "not-a-time", "invalid_request"),
        (base, "2026-12-10T00:00:01.900Z", "integrity_error"),
    )
    for state, effective_now, error_code in cases:
        before = copy.deepcopy(state)
        with pytest.raises(ContractError) as rejected:
            record_permit_outcome(
                state, permit_id="permit-1", owner_id="pod-a", outcome="UNKNOWN",
                effective_now=effective_now, provider_idempotent=True, attempt=True,
            )
        assert rejected.value.error_code == error_code
        assert state == before


def test_recovery_and_send_bind_the_same_epoch_to_the_exact_fence_state() -> None:
    initial_grant, issued, registered = _issued_and_registered()
    response = issued.value["response"]
    permit = response["execution_permit"]
    consumed_grant = response["approval_grant"]
    key = "permit-key-00000001"

    same_proof = fence_response(initial_grant)
    assert same_proof["fence_epoch"] == permit["fence_epoch"]
    assert same_proof["fence_state_digest"] == permit["fence_state_digest"]
    recovered = issue_or_recover_execution_permit(
        issued.value["state"], request=permit_request(same_proof, key, "MDEyMzQ1Njc4OWFiY2RlZg"),
        tenant_id="acme", caller_id="portal", workload_id="wl-api", idempotency_key=key,
        second_fence_verified=True, second_fence_verified_for_scope=True,
        signer=lambda _payload, _domain: "fixture.signature.part",
        effective_now="2026-12-10T00:00:01.000Z", permit_id="permit-2",
        use_nonce="MDEyMzQ1Njc4OWFiY2RlZg", issued_at="2026-12-10T00:00:01.000Z",
        expires_at="2026-12-10T00:00:04.000Z", catalog_path=CATALOG,
    )
    assert recovered.value["status"] == "RECOVERED"

    conflict_proof = fence_response(
        consumed_grant, permit=None, nonce="YWJjZGVmZ2hpamtsbW5vcA",
        request_id="request-fence-conflict", fence_epoch=permit["fence_epoch"],
    )
    assert conflict_proof["fence_state_digest"] != permit["fence_state_digest"]
    before_recovery = copy.deepcopy(issued.value["state"])
    with pytest.raises(ContractError) as conflict_recovery:
        issue_or_recover_execution_permit(
            issued.value["state"], request=permit_request(conflict_proof, key, "YWJjZGVmZ2hpamtsbW5vcA"),
            tenant_id="acme", caller_id="portal", workload_id="wl-api", idempotency_key=key,
            second_fence_verified=True, second_fence_verified_for_scope=True,
            signer=lambda _payload, _domain: "fixture.signature.part",
            effective_now="2026-12-10T00:00:01.500Z", permit_id="permit-2",
            use_nonce="MDEyMzQ1Njc4OWFiY2RlZg", issued_at="2026-12-10T00:00:01.000Z",
            expires_at="2026-12-10T00:00:04.000Z", catalog_path=CATALOG,
        )
    assert conflict_recovery.value.error_code == "integrity_error"
    assert issued.value["state"] == before_recovery

    conflict_send_state = copy.deepcopy(registered.value["state"])
    conflict_send_state["current_fences"]["permit-1"]["fence_state_digest"] = D("f")
    before_send = copy.deepcopy(conflict_send_state)
    with pytest.raises(ContractError) as conflict_send:
        start_permit_send(
            conflict_send_state, permit_id="permit-1", owner_id="pod-a",
            effective_now="2026-12-10T00:00:02.000Z",
        )
    assert conflict_send.value.error_code == "integrity_error"
    assert conflict_send_state == before_send

    higher_proof = fence_response(
        consumed_grant, permit=permit, nonce="YWJjZGVmZ2hpamtsbW5vcA",
        request_id="request-fence-recovery", fence_epoch="2",
    )
    higher = issue_or_recover_execution_permit(
        issued.value["state"], request=permit_request(higher_proof, key, "YWJjZGVmZ2hpamtsbW5vcA"),
        tenant_id="acme", caller_id="portal", workload_id="wl-api", idempotency_key=key,
        second_fence_verified=True, second_fence_verified_for_scope=True,
        signer=lambda _payload, _domain: "fixture.signature.part",
        effective_now="2026-12-10T00:00:01.000Z", permit_id="permit-2",
        use_nonce="MDEyMzQ1Njc4OWFiY2RlZg", issued_at="2026-12-10T00:00:01.000Z",
        expires_at="2026-12-10T00:00:04.000Z", catalog_path=CATALOG,
    )
    consumption = copy.deepcopy(registered.value["state"]["consumptions"]["permit-1"])
    higher_registered = register_permit_consumption(
        higher.value["state"], permit=permit, consumption=consumption, catalog_path=CATALOG,
    )
    higher_started = start_permit_send(
        higher_registered.value["state"], permit_id="permit-1", owner_id="pod-a",
        effective_now="2026-12-10T00:00:02.000Z",
    )
    assert higher_started.value["status"] == "OWNER"


def test_discover_rejects_wrong_operation_binding() -> None:
    _, issued, _ = _issued_and_registered()
    with pytest.raises(ContractError) as mismatch:
        discover_execution_permit(
            issued.value["state"], tenant_id="acme", caller_id="portal", grant_id="grant-1",
            idempotency_key="permit-key-00000001", operation_digest=D("f"),
        )
    assert mismatch.value.error_code == "idempotency_conflict"
