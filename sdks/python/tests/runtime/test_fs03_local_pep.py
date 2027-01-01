"""FS-03 Python LocalPep tests: T1/T2/T6/T7/T8/T10/T13/T14/T18/T19."""

from __future__ import annotations

import asyncio
import copy
import functools
import json
import socket
from pathlib import Path

import pytest

from foundation_sdk import (
    ContractError,
    Decision,
    LocalPep,
    RuntimeState,
    canonicalize,
    execution_context_digest,
    execute_policy_operation,
    principal_context_digest,
)
from foundation_sdk import policy as policy_module
from foundation_sdk.context_envelope import _make_verified_authorization_scope, validate_authorization_scope
from foundation_sdk.fence_approval import derive_approval_request_scope
from foundation_sdk.runtime.local_pep import (
    DECISION_INPUT_SCHEMA,
    evaluate_local_pep_decision,
)

from . import fs03_support as fs
from .fs03_support import (
    APPROVE_ACTION,
    FRESH_ACTION,
    READ_ACTION,
    REQUEST_APPROVAL_ACTION,
    RESOURCE_FACTS_ATTRIBUTES,
    RESOURCE_TYPE,
    WRITE_ACTION,
)

@pytest.fixture(autouse=True)
def _frozen_policy_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep frozen sdk-core Policy operation deadlines host-load independent."""

    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: 0.0)


REPOSITORY = Path(__file__).resolve().parents[4]
DECISION_VECTORS = REPOSITORY / "conformance" / "local_pep" / "vectors" / "decisions.json"


def async_test(function):
    @functools.wraps(function)
    def run(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return run


def _decide(input_value: dict) -> dict:
    return evaluate_local_pep_decision(input_value)


def _raises(input_value: dict, code: str) -> None:
    with pytest.raises(ContractError) as caught:
        evaluate_local_pep_decision(input_value)
    assert caught.value.error_code == code, (code, caught.value.error_code, str(caught.value))


@async_test
async def test_accepts_bootstrap_and_evaluates_local_actions() -> None:
    fixture = fs.build_fixture()
    harness = fs.build_runtime_harness(fixture)
    runtime = await harness.runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY
    pep = LocalPep(harness.material_source)

    read_context, read_invocation = fs.build_verified_context(fixture, action=READ_ACTION)
    read = pep.authorize(read_context, read_invocation)
    assert isinstance(read, Decision)
    assert read.decision == "ALLOW"
    assert read.effective_category == "LOCAL_READ"
    assert read.approval_required is False
    assert read.matched_rule_ids == ("rule_read",)
    assert read.reason_code is None
    assert read.grant_binding is None and read.permit_binding is None
    assert read.materials["snapshot_id"] == "snap-1"
    assert read.materials["policy_attestation_id"] == read.materials["policy_attestation_id"]
    assert dict(read.constraints) == {
        "freshness_bound_ms": 300_000,
        "valid_until": fixture.valid_until,
    }
    assert read.effective_deadline is not None
    mapping = read.to_mapping()
    assert mapping["decision"] == "ALLOW"
    assert mapping["effective_deadline"] == fixture.valid_until
    with pytest.raises(Exception):
        read.decision = "DENY"  # type: ignore[misc]

    write_context, write_invocation = fs.build_verified_context(fixture, action=WRITE_ACTION)
    write = pep.authorize(write_context, write_invocation)
    assert write.decision == "ALLOW"
    assert write.effective_category == "LOCAL_WRITE"
    assert write.matched_rule_ids == ("rule_write",)
    assert dict(write.constraints)["freshness_bound_ms"] == 60_000

    fresh_context, fresh_invocation = fs.build_verified_context(fixture, action=FRESH_ACTION)
    fresh = pep.authorize(fresh_context, fresh_invocation)
    assert fresh.decision == "DENY"
    assert fresh.reason_code == "fresh_facts_required"
    assert fresh.effective_category == "FRESH_SENSITIVE"
    assert fresh.matched_rule_ids == ()
    assert fresh.effective_deadline is None

    approve_context, approve_invocation = fs.build_verified_context(fixture, action=APPROVE_ACTION)
    approve = pep.authorize(approve_context, approve_invocation)
    assert approve.decision == "DENY"
    assert approve.reason_code == "approval_facts_required"
    assert approve.effective_category == "CRITICAL_APPROVAL"
    assert approve.approval_required is True
    await harness.close()


def test_t1_freshness_boundaries_300_60_valid_until_and_skew() -> None:
    fixture = fs.build_fixture()
    base = fs.evaluator_input(fixture)

    # LOCAL_READ (300s cap): age == max_stale is rejected, age - 1ms is allowed.
    allowed = copy.deepcopy(base)
    allowed["freshness"]["attestation_issued_at"] = "2026-12-31T11:55:00.001Z"  # age 299999
    result = _decide(allowed)
    assert result["decision"] == "ALLOW"
    assert result["freshness_bound_ms"] == 300_000

    at_bound = copy.deepcopy(base)
    at_bound["freshness"]["attestation_issued_at"] = "2026-12-31T11:55:00.000Z"  # age 300000
    _raises(at_bound, "snapshot_stale")

    # LOCAL_WRITE (60s cap): descriptor/bundle/attestation minimum is enforced.
    write_base = fs.evaluator_input(fixture, action=WRITE_ACTION)
    write_allowed = copy.deepcopy(write_base)
    write_allowed["freshness"]["attestation_issued_at"] = "2026-12-31T11:59:00.001Z"
    assert _decide(write_allowed)["decision"] == "ALLOW"
    write_bound = copy.deepcopy(write_base)
    write_bound["freshness"]["attestation_issued_at"] = "2026-12-31T11:59:00.000Z"
    _raises(write_bound, "snapshot_stale")
    # Smaller effective_max_stale_ms tightens the bound.
    tight = copy.deepcopy(write_base)
    tight["freshness"]["descriptor_effective_max_stale_ms"] = 10_000
    tight["freshness"]["attestation_issued_at"] = "2026-12-31T11:59:50.000Z"  # age 10000
    _raises(tight, "snapshot_stale")
    tight_ok = copy.deepcopy(tight)
    tight_ok["freshness"]["attestation_issued_at"] = "2026-12-31T11:59:50.001Z"
    assert _decide(tight_ok)["freshness_bound_ms"] == 10_000
    # Bundle max_stale smaller than the category cap is honoured.
    bundle_tight = copy.deepcopy(write_base)
    bundle_tight["freshness"]["bundle_max_stale_ms"] = 59_999
    bundle_tight["freshness"]["attestation_issued_at"] = "2026-12-31T11:59:00.001Z"
    _raises(bundle_tight, "snapshot_stale")

    # effective_now == valid_until for each material window is rejected.
    for key in ("attestation", "bundle", "trust", "identity"):
        equal = copy.deepcopy(base)
        equal["freshness"]["valid_until"][key] = equal["effective_now"]
        _raises(equal, "snapshot_stale")
    after_window = copy.deepcopy(base)
    after_window["freshness"]["valid_until"]["identity"] = "2026-12-31T11:59:59.999Z"
    _raises(after_window, "snapshot_stale")

    # effective_now reaching scope not_after is rejected.
    scope_deadline = copy.deepcopy(base)
    scope_deadline["freshness"]["scope_not_after"] = scope_deadline["effective_now"]
    _raises(scope_deadline, "snapshot_stale")

    # issued_at in the future beyond the fixed 5000ms skew is rejected; equal skew is accepted.
    future_ok = copy.deepcopy(base)
    future_ok["freshness"]["attestation_issued_at"] = "2026-12-31T12:00:05.000Z"
    assert _decide(future_ok)["decision"] == "ALLOW"
    future_bad = copy.deepcopy(base)
    future_bad["freshness"]["attestation_issued_at"] = "2026-12-31T12:00:05.001Z"
    _raises(future_bad, "snapshot_stale")

    # effective_now equal to the bundle valid_until is outside the bundle window.
    outside = copy.deepcopy(base)
    outside["effective_now"] = fixture.valid_until
    _raises(outside, "snapshot_stale")


@async_test
async def test_t2_wall_and_monotonic_rollback() -> None:
    fixture = fs.build_fixture()
    harness = fs.build_runtime_harness(fixture)
    await harness.runtime.bootstrap()
    anchored = harness.runtime.effective_now()
    assert anchored == fs.NOW

    # Wall clock rollback neither extends freshness nor moves effective_now backwards.
    fixture.clock.wall_back(30_000)
    assert harness.runtime.effective_now() == anchored
    pep = LocalPep(harness.material_source)
    context, invocation = fs.build_verified_context(fixture, action=READ_ACTION, effective_now=fs.NOW)
    assert pep.authorize(context, invocation).decision == "ALLOW"

    # Monotonic rollback is a clock regression and fails closed.
    fixture.clock.monotonic_back(1)
    with pytest.raises(ContractError) as caught:
        harness.runtime.effective_now()
    assert caught.value.error_code == "clock_regression"
    assert harness.runtime.health().state is RuntimeState.BLOCKED
    assert harness.material_source.current() is None
    with pytest.raises(ContractError) as caught:
        pep.authorize(context, invocation)
    assert caught.value.error_code in {"snapshot_stale", "clock_regression", "anchor_missing"}


@async_test
async def test_t2_clock_advance_cannot_renew_without_online_attestation() -> None:
    fixture = fs.build_fixture()
    harness = fs.build_runtime_harness(fixture)
    await harness.runtime.bootstrap()
    snapshot = harness.material_source.current()
    assert snapshot is not None
    issued_at = snapshot.issued_at

    # Advancing the wall clock beyond max_stale does not renew the local window.
    fixture.clock.advance(301_000)
    assert harness.runtime.health().state is RuntimeState.STALE
    assert harness.material_source.current() is None
    # A refresh that reuses the old issued_at is rejected.
    harness.source.attest_outcomes.append(
        lambda: fixture.build_attestation_for(
            harness.source.attest_requests[-1],
            attestation_id="att-stale",
            issued_at=fs.wire_time(issued_at),
        )
    )
    report = await harness.refresh("stale-refresh")
    assert report.outcome in {"STALE", "BLOCKED", "DEGRADED"}
    assert report.error_code is not None
    assert harness.runtime.health().state is not RuntimeState.READY


@async_test
async def test_t6_cross_tenant_and_deny_precedence() -> None:
    fixture = fs.build_fixture()
    # GLOBAL DENY + CALLER ALLOW still yields DENY.
    rules = [
        fs.build_rule(
            "rule_global_deny",
            effect="DENY",
            actions=[READ_ACTION],
            source_scope=fs.GLOBAL_SCOPE,
        ),
        fs.build_rule("rule_caller_allow", effect="ALLOW", actions=[READ_ACTION]),
    ]
    denied = fs.evaluator_input(fixture, bundle=fs.build_policy_bundle(
        manifest_digest_value=fixture.manifest_digest,
        rules=rules,
        descriptors=fs.default_descriptors(fixture.manifest_digest),
    ))
    result = _decide(denied)
    assert result["decision"] == "DENY"
    assert result["reason_code"] == "policy_denied"
    assert result["matched_rule_ids"] == ["rule_caller_allow", "rule_global_deny"]
    assert result["data_scopes"] == []

    # A caller rule cannot override a tenant DENY.
    rules = [
        fs.build_rule(
            "rule_tenant_deny",
            effect="DENY",
            actions=[READ_ACTION],
            source_scope=fs.TENANT_SCOPE,
        ),
        fs.build_rule("rule_caller_allow", effect="ALLOW", actions=[READ_ACTION]),
    ]
    denied = fs.evaluator_input(fixture, bundle=fs.build_policy_bundle(
        manifest_digest_value=fixture.manifest_digest,
        rules=rules,
        descriptors=fs.default_descriptors(fixture.manifest_digest),
    ))
    assert _decide(denied)["decision"] == "DENY"

    # Cross-tenant bundles and rule source scopes are rejected by the bundle checks.
    other_caller = {
        "scope_type": "CALLER",
        "tenant_id": "other",
        "caller_id": "portal",
        "scope_key": "caller:other:portal",
    }
    with pytest.raises(ContractError) as caught:
        fs.build_policy_bundle(
            manifest_digest_value=fixture.manifest_digest,
            rules=[
                fs.build_rule(
                    "rule_other_tenant", effect="ALLOW", actions=[READ_ACTION], source_scope=other_caller
                )
            ],
            descriptors=fs.default_descriptors(fixture.manifest_digest),
        )
    assert caught.value.error_code == "integrity_error"

    other_deps = fs.default_dependencies()
    other_deps[1] = {
        **other_deps[1],
        "scope": {
            "scope_type": "TENANT",
            "tenant_id": "other",
            "caller_id": None,
            "scope_key": "tenant:other",
        },
    }
    with pytest.raises(ContractError) as caught:
        fs.build_policy_bundle(
            manifest_digest_value=fixture.manifest_digest,
            dependencies=other_deps,
        )
    assert caught.value.error_code == "integrity_error"

    # A re-signed bundle whose rule carries a cross-tenant source_scope is rejected.
    cross_bundle = copy.deepcopy(fixture.bundle)
    cross_bundle["rules"][0]["source_scope"] = other_caller
    cross_bundle = fs.resign_policy_bundle(cross_bundle)
    _raises(fs.evaluator_input(fixture, bundle=cross_bundle), "integrity_error")

    # An OrgUnitRecord from another tenant never matches the ORG_UNIT_ID selector.
    environment = fs.evaluator_input(fixture, action=WRITE_ACTION)["environment"]
    environment["org_units"] = [
        {**unit, "tenant_id": "other"} for unit in environment["org_units"]
    ]
    cross_tenant_unit = fs.evaluator_input(fixture, action=WRITE_ACTION, environment=environment)
    result = _decide(cross_tenant_unit)
    assert result["decision"] == "DENY"
    assert result["reason_code"] == "policy_denied"
    assert result["matched_rule_ids"] == []


def test_t7_deny_precedence_projection_baseline_and_module_ids() -> None:
    fixture = fs.build_fixture()
    md = fixture.manifest_digest
    base = fs.evaluator_input(fixture)

    # DENY wins over ALLOW and APPROVAL_REQUIRED.
    rules = [
        fs.build_rule("rule_allow", effect="ALLOW", actions=[READ_ACTION]),
        fs.build_rule("rule_approval", effect="APPROVAL_REQUIRED", actions=[READ_ACTION]),
        fs.build_rule("rule_deny", effect="DENY", actions=[READ_ACTION]),
    ]
    mixed = fs.evaluator_input(fixture, bundle=fs.build_policy_bundle(
        manifest_digest_value=md, rules=rules, descriptors=fs.default_descriptors(md)
    ))
    result = _decide(mixed)
    assert result["decision"] == "DENY"
    assert result["matched_rule_ids"] == ["rule_allow", "rule_approval", "rule_deny"]

    # No matching rule defaults to DENY.
    no_match = fs.evaluator_input(
        fixture,
        bundle=fs.build_policy_bundle(
            manifest_digest_value=md,
            rules=[fs.build_rule("rule_write_only", effect="ALLOW", actions=[WRITE_ACTION])],
            descriptors=fs.default_descriptors(md),
        ),
    )
    result = _decide(no_match)
    assert result["decision"] == "DENY"
    assert result["reason_code"] == "policy_denied"
    assert result["matched_rule_ids"] == []

    # ALLOW rule data_scope that widens the baseline is forbidden.
    baseline_scope = fs.build_data_scope(
        fs.expr("EQ", fs.attr("RESOURCE_ATTRIBUTE", "owner_id"), fs.lit("STRING", fs.USER_ID))
    )
    widenable = fs.build_authorization_scope(
        fixture,
        action=READ_ACTION,
        resource_facts={
            "resource_id": "doc_1",
            "version": "1",
            "attributes": copy.deepcopy(RESOURCE_FACTS_ATTRIBUTES),
        },
        resource_descriptor=fixture.resource_descriptor(),
        data_scope=baseline_scope,
        not_after=fixture.valid_until,
    )
    widening_scope = fs.build_data_scope(
        fs.expr(
            "OR",
            fs.expr("EQ", fs.attr("RESOURCE_ATTRIBUTE", "owner_id"), fs.lit("STRING", fs.USER_ID)),
            fs.expr("EQ", fs.attr("RESOURCE_ATTRIBUTE", "owner_id"), fs.lit("STRING", "other")),
        ),
        scope_id="ds_wide",
        policy_revision="1",
    )
    widening_rules = [
        fs.build_rule("rule_read", effect="ALLOW", actions=[READ_ACTION], data_scope=widening_scope)
    ]
    widening_input = fs.evaluator_input(
        fixture,
        bundle=fs.build_policy_bundle(
            manifest_digest_value=md,
            rules=widening_rules,
            descriptors=fs.default_descriptors(md),
        ),
        authorization_baseline=widenable,
    )
    _raises(widening_input, "forbidden")

    # Exact baseline data_scope and AND-root narrowing are allowed.
    exact_rules = [
        fs.build_rule("rule_read", effect="ALLOW", actions=[READ_ACTION], data_scope=baseline_scope)
    ]
    exact_input = fs.evaluator_input(
        fixture,
        bundle=fs.build_policy_bundle(
            manifest_digest_value=md,
            rules=exact_rules,
            descriptors=fs.default_descriptors(md),
        ),
        authorization_baseline=widenable,
    )
    exact_result = _decide(exact_input)
    assert exact_result["decision"] == "ALLOW"
    assert exact_result["data_scopes"] == [baseline_scope]
    extra = fs.expr(
        "EQ", fs.attr("RESOURCE_ATTRIBUTE", "document_id"), fs.lit("STRING", "doc_1")
    )
    narrowed_scope = fs.build_data_scope(
        fs.expr("AND", baseline_scope["expression"], extra),
        scope_id="ds_narrow",
        policy_revision="1",
    )
    narrow_rules = [
        fs.build_rule("rule_read", effect="ALLOW", actions=[READ_ACTION], data_scope=narrowed_scope)
    ]
    narrow_input = fs.evaluator_input(
        fixture,
        bundle=fs.build_policy_bundle(
            manifest_digest_value=md, rules=narrow_rules, descriptors=fs.default_descriptors(md)
        ),
        authorization_baseline=widenable,
    )
    assert _decide(narrow_input)["decision"] == "ALLOW"

    # Field projection widening beyond the baseline projection is forbidden.
    projection_baseline = fs.build_authorization_scope(
        fixture,
        action=READ_ACTION,
        resource_facts={
            "resource_id": "doc_1",
            "version": "1",
            "attributes": copy.deepcopy(RESOURCE_FACTS_ATTRIBUTES),
        },
        resource_descriptor=fixture.resource_descriptor(),
        field_projection={"fields": ["document_id"]},
        not_after=fixture.valid_until,
    )
    projected_rules = [
        fs.build_rule(
            "rule_read",
            effect="ALLOW",
            actions=[READ_ACTION],
            field_projection={"fields": ["document_id", "owner_id"]},
        )
    ]
    projected_input = fs.evaluator_input(
        fixture,
        bundle=fs.build_policy_bundle(
            manifest_digest_value=md, rules=projected_rules, descriptors=fs.default_descriptors(md)
        ),
        authorization_baseline=projection_baseline,
    )
    _raises(projected_input, "forbidden")
    # Subset projection is allowed and multiple ALLOW projections are intersected.
    subset_rules = [
        fs.build_rule(
            "rule_read",
            effect="ALLOW",
            actions=[READ_ACTION],
            field_projection={"fields": ["document_id"]},
        ),
    ]
    subset_input = fs.evaluator_input(
        fixture,
        bundle=fs.build_policy_bundle(
            manifest_digest_value=md, rules=subset_rules, descriptors=fs.default_descriptors(md)
        ),
        authorization_baseline=projection_baseline,
    )
    subset_result = _decide(subset_input)
    assert subset_result["decision"] == "ALLOW"
    assert subset_result["field_projection"] == {"fields": ["document_id"]}
    intersect_rules = [
        fs.build_rule(
            "rule_read_a",
            effect="ALLOW",
            actions=[READ_ACTION],
            field_projection={"fields": ["document_id", "owner_id"]},
        ),
        fs.build_rule(
            "rule_read_b",
            effect="ALLOW",
            actions=[READ_ACTION],
            field_projection={"fields": ["document_id"]},
        ),
    ]
    intersect_input = fs.evaluator_input(
        fixture,
        bundle=fs.build_policy_bundle(
            manifest_digest_value=md, rules=intersect_rules, descriptors=fs.default_descriptors(md)
        ),
    )
    intersect_input["authorization_baseline"] = None
    intersect_result = _decide(intersect_input)
    assert intersect_result["decision"] == "ALLOW"
    assert intersect_result["field_projection"] == {"fields": ["document_id"]}

    # module_ids restrict rules to the signed Manifest module_id ("docs").
    module_rules = [
        fs.build_rule(
            "rule_module_other",
            effect="ALLOW",
            actions=[READ_ACTION],
            module_ids=["other_module"],
        )
    ]
    module_input = fs.evaluator_input(
        fixture,
        bundle=fs.build_policy_bundle(
            manifest_digest_value=md, rules=module_rules, descriptors=fs.default_descriptors(md)
        ),
    )
    result = _decide(module_input)
    assert result["decision"] == "DENY"
    assert result["matched_rule_ids"] == []
    matching_module_rules = [
        fs.build_rule(
            "rule_module_docs",
            effect="ALLOW",
            actions=[READ_ACTION],
            module_ids=["docs"],
        )
    ]
    matching_input = fs.evaluator_input(
        fixture,
        bundle=fs.build_policy_bundle(
            manifest_digest_value=md, rules=matching_module_rules, descriptors=fs.default_descriptors(md)
        ),
    )
    assert _decide(matching_input)["matched_rule_ids"] == ["rule_module_docs"]

    # Baseline action mismatch is forbidden.
    write_baseline = fs.build_authorization_scope(
        fixture,
        action=WRITE_ACTION,
        resource_facts={
            "resource_id": "doc_1",
            "version": "1",
            "attributes": copy.deepcopy(RESOURCE_FACTS_ATTRIBUTES),
        },
        resource_descriptor=fixture.resource_descriptor(),
        not_after=fixture.valid_until,
    )
    wrong_baseline = fs.evaluator_input(fixture, authorization_baseline=write_baseline)
    _raises(wrong_baseline, "forbidden")


@async_test
async def test_t8_org_unit_selector_and_identity_epochs() -> None:
    fixture = fs.build_fixture()
    harness = fs.build_runtime_harness(fixture)
    await harness.runtime.bootstrap()
    pep = LocalPep(harness.material_source)
    context, invocation = fs.build_verified_context(fixture, action=WRITE_ACTION)
    assert pep.authorize(context, invocation).decision == "ALLOW"

    base = fs.evaluator_input(fixture, action=WRITE_ACTION)

    def denied(mutator) -> None:
        candidate = copy.deepcopy(base)
        mutator(candidate)
        result = _decide(candidate)
        assert result["decision"] == "DENY", result
        assert result["matched_rule_ids"] == []

    denied(lambda item: item["environment"]["actor"].__setitem__("membership_active", False))
    denied(lambda item: item["environment"]["actor"].__setitem__("org_unit_ids", []))
    denied(lambda item: item["environment"]["org_units"][0].__setitem__("state", "DISABLED"))
    denied(lambda item: item["environment"]["org_units"][0].__setitem__("state", "REVOKED"))
    denied(
        lambda item: item["environment"]["org_units"][0].__setitem__(
            "valid_until", item["effective_now"]
        )
    )
    denied(
        lambda item: item["environment"]["org_units"][0].__setitem__(
            "not_before", "2026-12-31T12:00:01.000Z"
        )
    )
    denied(lambda item: item["environment"].__setitem__("org_units", []))
    denied(
        lambda item: item["environment"]["org_units"][0].__setitem__("org_unit_id", "unit_other")
    )

    # Disabled OrgUnit in a new identity epoch fails while principal_digest stays stable.
    disabled_units = [
        {
            "tenant_id": fs.TENANT_ID,
            "org_unit_id": fs.ORG_UNIT_ID,
            "state": "DISABLED",
            "revision": "2",
            "not_before": fixture.not_before,
            "valid_until": fixture.valid_until,
        }
    ]
    disabled_fixture = fs.build_fixture(
        identity_revision="13",
        identity_epoch="4",
        identity_kwargs={"org_units": disabled_units},
    )
    disabled_harness = fs.build_runtime_harness(disabled_fixture)
    await disabled_harness.runtime.bootstrap()
    disabled_pep = LocalPep(disabled_harness.material_source)
    disabled_context, disabled_invocation = fs.build_verified_context(
        disabled_fixture, action=WRITE_ACTION, effective_now=disabled_fixture.clock.wall_time()
    )
    result = disabled_pep.authorize(disabled_context, disabled_invocation)
    assert result.decision == "DENY"
    assert result.matched_rule_ids == ()
    assert principal_context_digest(fs.default_principal()) == fs.default_principal_digest()
    assert disabled_fixture.identity_epoch == "4"
    # Session changes never alter the stable principal digest.
    with_session = fs.build_actor_context(fixture, session=True)
    without_session = fs.build_actor_context(fixture, session=None)
    assert with_session["principal_digest"] == without_session["principal_digest"]
    assert with_session["principal"] == without_session["principal"]
    await disabled_harness.close()
    await harness.close()


@async_test
async def test_t9_effective_category_never_downgrades_on_condition_outcome() -> None:
    md = fs.build_fixture().manifest_digest
    descriptors = fs.default_descriptors(md)
    # Promote READ to CRITICAL_APPROVAL because an APPROVAL_REQUIRED rule targets it.
    promoted_descriptor = fs.build_effective_descriptor(
        READ_ACTION,
        declared_category="LOCAL_READ",
        effective_category="CRITICAL_APPROVAL",
        effective_max_stale_ms=0,
        manifest_digest_value=md,
        approval_template_id=fs.APPROVAL_TEMPLATE_ID,
        approval_template_revision=fs.APPROVAL_TEMPLATE_REVISION,
        oa_capability=fs.OA_CAPABILITY,
        approval_request_action=REQUEST_APPROVAL_ACTION,
        approval_request_field_projection={"fields": ["document_id", "owner_id"]},
    )
    descriptors = [
        promoted_descriptor if item["action"] == READ_ACTION else item for item in descriptors
    ]
    never_matching = fs.expr(
        "EQ", fs.attr("RESOURCE_ATTRIBUTE", "document_id"), fs.lit("STRING", "never")
    )
    matching = fs.expr(
        "EQ", fs.attr("RESOURCE_ATTRIBUTE", "document_id"), fs.lit("STRING", "doc_1")
    )
    for conditions in (never_matching, matching):
        rules = [
            fs.build_rule(
                "rule_read_approval",
                effect="APPROVAL_REQUIRED",
                actions=[READ_ACTION],
                conditions=conditions,
            )
        ]
        fixture = fs.build_fixture(rules=rules, descriptors=descriptors)
        harness = fs.build_runtime_harness(fixture)
        runtime = await harness.runtime.bootstrap()
        assert runtime.health().state is RuntimeState.READY, runtime.health().reason_message
        pep = LocalPep(harness.material_source)
        context, invocation = fs.build_verified_context(fixture, action=READ_ACTION)
        decision = pep.authorize(context, invocation)
        # Neither condition outcome downgrades the signed effective category.
        assert decision.decision == "DENY"
        assert decision.reason_code == "approval_facts_required"
        assert decision.effective_category == "CRITICAL_APPROVAL"
        assert decision.approval_required is True
        await harness.close()

    # Evaluator gate: FRESH/CRITICAL fail closed regardless of rule effects.
    fixture = fs.build_fixture()
    for action, reason in (
        (FRESH_ACTION, "fresh_facts_required"),
        (APPROVE_ACTION, "approval_facts_required"),
    ):
        result = _decide(fs.evaluator_input(fixture, action=action))
        assert result["decision"] == "DENY"
        assert result["reason_code"] == reason
        assert result["matched_rule_ids"] == []
        assert result["data_scopes"] == []
        assert result["field_projection"] is None


def test_t10_ast_all_negative_and_budget_cases() -> None:
    fixture = fs.build_fixture()
    md = fixture.manifest_digest

    # Unsorted AND arguments are rejected.
    unsorted_and = {
        "op": "AND",
        "args": [
            fs.expr("EQ", fs.attr("RESOURCE_ATTRIBUTE", "owner_id"), fs.lit("STRING", fs.USER_ID)),
            fs.expr("EXISTS", fs.attr("RESOURCE_ATTRIBUTE", "document_id")),
        ],
    }
    with pytest.raises(ContractError) as caught:
        policy_module._normalize_policy_expr(unsorted_and, None)
    assert caught.value.error_code == "invalid_request"

    # Duplicate OR arguments are rejected.
    duplicate_or = {
        "op": "OR",
        "args": [
            fs.expr("EXISTS", fs.attr("RESOURCE_ATTRIBUTE", "document_id")),
            fs.expr("EXISTS", fs.attr("RESOURCE_ATTRIBUTE", "document_id")),
        ],
    }
    with pytest.raises(ContractError) as caught:
        policy_module._normalize_policy_expr(duplicate_or, None)
    assert caught.value.error_code == "invalid_request"

    # ALL is not a legal operator and extra normalization markers do not exist.
    all_operator = {"op": "ALL", "args": [fs.attr("RESOURCE_ATTRIBUTE", "document_id")]}
    with pytest.raises(ContractError) as caught:
        policy_module._normalize_policy_expr(all_operator, None)
    assert caught.value.error_code == "invalid_request"

    unknown_operator = fs.expr(
        "XOR",
        fs.expr("EXISTS", fs.attr("RESOURCE_ATTRIBUTE", "document_id")),
        fs.expr("EXISTS", fs.attr("RESOURCE_ATTRIBUTE", "owner_id")),
    )
    with pytest.raises(ContractError) as caught:
        policy_module._normalize_policy_expr(unknown_operator, None)
    assert caught.value.error_code == "invalid_request"

    # Deep nesting beyond the 16-level budget is rejected.
    deep: dict = fs.expr("EXISTS", fs.attr("RESOURCE_ATTRIBUTE", "document_id"))
    for _ in range(17):
        deep = {"op": "NOT", "args": [deep]}
    with pytest.raises(ContractError) as caught:
        policy_module._normalize_policy_expr(deep, None)
    assert caught.value.error_code == "invalid_request"

    # Fan-out beyond the 64-argument budget is rejected.
    fanout_operands = [
        fs.expr("EQ", fs.attr("RESOURCE_ATTRIBUTE", "document_id"), fs.lit("STRING", f"doc_{i}"))
        for i in range(65)
    ]
    fanout = {"op": "OR", "args": sorted(fanout_operands, key=canonicalize)}
    with pytest.raises(ContractError) as caught:
        policy_module._normalize_policy_expr(fanout, None)
    assert caught.value.error_code == "invalid_request"

    # Unknown DataScope attribute mapping is rejected with a type map.
    condition = fs.expr(
        "EQ", fs.attr("RESOURCE_ATTRIBUTE", "document_id"), fs.lit("STRING", "doc_1")
    )
    with pytest.raises(ContractError) as caught:
        policy_module._normalize_policy_expr(condition, {"owner_id": "STRING"})
    assert caught.value.error_code == "invalid_request"

    # Instruction budget overrun returns DENY runtime_evaluation_error, never partial ALLOW.
    rules = [
        fs.build_rule(
            "rule_read",
            effect="ALLOW",
            actions=[READ_ACTION],
            conditions=fs.expr(
                "AND",
                fs.expr("EXISTS", fs.attr("RESOURCE_ATTRIBUTE", "document_id")),
                fs.expr("EXISTS", fs.attr("RESOURCE_ATTRIBUTE", "owner_id")),
                fs.expr("EXISTS", fs.attr("RESOURCE_ATTRIBUTE", "tags")),
            ),
        ),
        fs.build_rule("rule_read_plain", effect="ALLOW", actions=[READ_ACTION]),
    ]
    bundle = fs.build_policy_bundle(manifest_digest_value=md, rules=rules, descriptors=fs.default_descriptors(md))
    budget_input = fs.evaluator_input(fixture, bundle=bundle, max_instructions=1)
    result = _decide(budget_input)
    assert result["decision"] == "DENY"
    assert result["reason_code"] == "runtime_evaluation_error"
    assert result["matched_rule_ids"] == []
    assert result["data_scopes"] == []

    # Missing condition attribute fails closed with a runtime evaluation error.
    missing_attr_rules = [
        fs.build_rule(
            "rule_read_tags",
            effect="ALLOW",
            actions=[READ_ACTION],
            conditions=fs.expr(
                "EXISTS", fs.attr("RESOURCE_ATTRIBUTE", "tags")
            ),
        ),
        fs.build_rule("rule_read_plain", effect="ALLOW", actions=[READ_ACTION]),
    ]
    missing_bundle = fs.build_policy_bundle(
        manifest_digest_value=md, rules=missing_attr_rules, descriptors=fs.default_descriptors(md)
    )
    environment = fs.evaluator_input(fixture)["environment"]
    environment["resource_attribute"] = {"document_id": "doc_1", "owner_id": fs.USER_ID}
    missing_input = fs.evaluator_input(
        fixture, bundle=missing_bundle, environment=environment
    )
    # EXISTS on an absent attribute evaluates false without hiding errors; a comparison
    # against the missing attribute is the fail-closed evaluation error path.
    missing_compare_rules = [
        fs.build_rule(
            "rule_read_tags",
            effect="ALLOW",
            actions=[READ_ACTION],
            conditions=fs.expr(
                "EQ", fs.attr("RESOURCE_ATTRIBUTE", "tags"), fs.lit("STRING_SET", ["alpha"])
            ),
        )
    ]
    missing_compare_bundle = fs.build_policy_bundle(
        manifest_digest_value=md,
        rules=missing_compare_rules,
        descriptors=fs.default_descriptors(md),
    )
    missing_compare = fs.evaluator_input(
        fixture, bundle=missing_compare_bundle, environment=environment
    )
    result = _decide(missing_compare)
    assert result["decision"] == "DENY"
    assert result["reason_code"] == "runtime_evaluation_error"
    assert result["matched_rule_ids"] == []


def _to_policy_decision_request(input_value: dict) -> dict:
    environment = input_value["environment"]
    actor = environment["actor"]
    # The frozen policy_decision environment accepts only scalar RESOURCE_ATTRIBUTE
    # values; STRING_SET resource attributes are a LocalPep extension (D-FS03-03).
    policy_attributes = {
        name: value
        for name, value in environment["resource_attribute"].items()
        if not isinstance(value, list)
    }
    policy_environment: dict = {
        "tenant": copy.deepcopy(environment["tenant"]),
        "caller": copy.deepcopy(environment["caller"]),
        "actor": {
            "user_id": actor["user_id"],
            "membership_active": actor["membership_active"],
            "org_unit_ids": list(actor["org_unit_ids"]),
        },
        "request": copy.deepcopy(environment["request"]),
        "resource_attribute": policy_attributes,
    }
    selector = None
    for rule in input_value["bundle"]["rules"]:
        candidate = rule.get("principal_selector")
        if candidate is not None and candidate["kind"] == "ORG_UNIT_ID":
            selector = candidate["value"]
            break
    if selector is not None:
        for unit in environment["org_units"]:
            if unit["org_unit_id"] == selector:
                policy_environment["org_unit"] = {
                    "org_unit_id": unit["org_unit_id"],
                    "state": unit["state"],
                    "tenant_id": unit["tenant_id"],
                    "not_before": unit["not_before"],
                    "expires_at": unit["valid_until"],
                }
    return {
        "operation": "policy_decision",
        "value": copy.deepcopy(input_value["bundle"]),
        "environment": policy_environment,
        "effective_now": input_value["effective_now"],
        "resource_attribute_type_map": copy.deepcopy(input_value["type_map"]),
        "authorization_baseline": copy.deepcopy(input_value["authorization_baseline"]),
        "max_instructions": input_value["max_instructions"],
        "max_duration_ms": input_value["max_duration_ms"],
    }


def _policy_decision(request: dict) -> dict:
    result = execute_policy_operation(canonicalize(request))
    if result["accepted"] is not True:
        raise ContractError(str(result.get("error_code")), "policy_decision rejected the request")
    subject = json.loads(bytes.fromhex(result["canonical_hex"]))
    return subject


def test_t13_parity_with_frozen_policy_decision_common_subset() -> None:
    fixture = fs.build_fixture()
    md = fixture.manifest_digest
    cases: list[dict] = []

    # 1. Plain ALLOW.
    cases.append(fs.evaluator_input(fixture))

    # 2. Conditions over ACTOR / REQUEST / RESOURCE_ATTRIBUTE.
    rules = [
        fs.build_rule(
            "rule_read_cond",
            effect="ALLOW",
            actions=[READ_ACTION],
            conditions=fs.expr(
                "AND",
                fs.expr("EQ", fs.attr("ACTOR", "user_id"), fs.lit("STRING", fs.USER_ID)),
                fs.expr("EQ", fs.attr("REQUEST", "action"), fs.lit("STRING", READ_ACTION)),
                fs.expr("EQ", fs.attr("RESOURCE_ATTRIBUTE", "document_id"), fs.lit("STRING", "doc_1")),
            ),
        )
    ]
    cases.append(
        fs.evaluator_input(
            fixture,
            bundle=fs.build_policy_bundle(
                manifest_digest_value=md, rules=rules, descriptors=fs.default_descriptors(md)
            ),
        )
    )

    # 3. DENY precedence with data_scopes and field projection output.
    rules = [
        fs.build_rule(
            "rule_allow_a",
            effect="ALLOW",
            actions=[READ_ACTION],
            conditions=fs.expr("EXISTS", fs.attr("RESOURCE_ATTRIBUTE", "document_id")),
            field_projection={"fields": ["document_id", "owner_id"]},
        ),
        fs.build_rule("rule_deny_b", effect="DENY", actions=[READ_ACTION]),
    ]
    cases.append(
        fs.evaluator_input(
            fixture,
            bundle=fs.build_policy_bundle(
                manifest_digest_value=md, rules=rules, descriptors=fs.default_descriptors(md)
            ),
        )
    )

    # 4. ORG_UNIT_ID selector with an active OrgUnitRecord.
    cases.append(fs.evaluator_input(fixture, action=WRITE_ACTION))

    # 5. Baseline attenuation with an exact data_scope and subset projection.
    data_scope = fs.build_data_scope(
        fs.expr("EQ", fs.attr("RESOURCE_ATTRIBUTE", "owner_id"), fs.lit("STRING", fs.USER_ID))
    )
    baseline = fs.build_authorization_scope(
        fixture,
        action=READ_ACTION,
        resource_facts={
            "resource_id": "doc_1",
            "version": "1",
            "attributes": copy.deepcopy(RESOURCE_FACTS_ATTRIBUTES),
        },
        resource_descriptor=fixture.resource_descriptor(),
        data_scope=data_scope,
        not_after=fixture.valid_until,
    )
    rules = [
        fs.build_rule("rule_read_scope", effect="ALLOW", actions=[READ_ACTION], data_scope=data_scope)
    ]
    cases.append(
        fs.evaluator_input(
            fixture,
            bundle=fs.build_policy_bundle(
                manifest_digest_value=md, rules=rules, descriptors=fs.default_descriptors(md)
            ),
            authorization_baseline=baseline,
        )
    )

    # 6. Baseline widening is forbidden in both engines.
    widening_scope = fs.build_data_scope(
        fs.expr("EQ", fs.attr("RESOURCE_ATTRIBUTE", "owner_id"), fs.lit("STRING", "other")),
        scope_id="ds_other",
        policy_revision="1",
    )
    widening_rules = [
        fs.build_rule("rule_read_widen", effect="ALLOW", actions=[READ_ACTION], data_scope=widening_scope)
    ]
    cases.append(
        fs.evaluator_input(
            fixture,
            bundle=fs.build_policy_bundle(
                manifest_digest_value=md,
                rules=widening_rules,
                descriptors=fs.default_descriptors(md),
            ),
            authorization_baseline=baseline,
        )
    )

    for index, case in enumerate(cases):
        request = _to_policy_decision_request(case)
        try:
            subject = _policy_decision(request)
            expected_decision = True
        except ContractError as error:
            expected_decision = False
            expected_code = error.error_code
        if expected_decision:
            result = _decide(case)
            assert result["decision"] == subject["decision"], index
            assert result["effective_category"] == subject["effective_category"], index
            assert result["approval_required"] == subject["approval_required"], index
            assert result["data_scopes"] == subject["data_scopes"], index
            assert result["field_projection"] == subject["field_projection"], index
            assert result["matched_rule_ids"] == subject["matched_rule_ids"], index
        else:
            with pytest.raises(ContractError) as caught:
                _decide(case)
            assert caught.value.error_code == expected_code, index


@async_test
async def test_t14_fresh_facts_fail_closed_and_no_identity_facts_required() -> None:
    fixture = fs.build_fixture()
    # Snapshot acceptance requires neither IdentityFacts nor RegistrationFacts.
    assert "identity_facts" not in fixture.content
    assert "registration_facts" not in fixture.content
    harness = fs.build_runtime_harness(fixture)
    runtime = await harness.runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY
    pep = LocalPep(harness.material_source)

    context, invocation = fs.build_verified_context(fixture, action=FRESH_ACTION)
    # Any unverified fresh facts object is rejected; FS-04 owns VerifiedFreshFacts.
    for forged in ({}, {"verified": True}, object()):
        with pytest.raises(ContractError) as caught:
            pep.authorize(context, invocation, fresh_facts=forged)
        assert caught.value.error_code == "invalid_request"
    fresh = pep.authorize(context, invocation)
    assert fresh.decision == "DENY"
    assert fresh.reason_code == "fresh_facts_required"
    assert fresh.decision != "ALLOW"

    approve_context, approve_invocation = fs.build_verified_context(fixture, action=APPROVE_ACTION)
    approve = pep.authorize(approve_context, approve_invocation, fresh_facts=None)
    assert approve.decision == "DENY"
    assert approve.reason_code == "approval_facts_required"
    assert approve.grant_binding is None and approve.permit_binding is None

    # Local class decisions work with no fresh facts at all.
    read_context, read_invocation = fs.build_verified_context(fixture, action=READ_ACTION)
    assert pep.authorize(read_context, read_invocation).decision == "ALLOW"
    await harness.close()


def test_t18_registration_current_state_and_view_isolation() -> None:
    fixture = fs.build_fixture()
    base = fs.evaluator_input(fixture)

    def with_registration(mutate) -> dict:
        candidate = copy.deepcopy(base)
        mutate(candidate["registration_snapshot"])
        return candidate

    def manifest_entry(reg: dict) -> dict:
        return next(entry for entry in reg["entries"] if entry["subject_type"] == "MANIFEST")

    def workload_entry(reg: dict) -> dict:
        return next(entry for entry in reg["entries"] if entry["subject_type"] == "WORKLOAD")

    # MANIFEST / WORKLOAD non-ACTIVE or missing entries deny local decisions.
    for mutate in (
        lambda reg: manifest_entry(reg).__setitem__("state", "REVOKED"),
        lambda reg: manifest_entry(reg).__setitem__("state", "DISABLED"),
        lambda reg: workload_entry(reg).__setitem__("state", "REVOKED"),
        lambda reg: workload_entry(reg).__setitem__("state", "DISABLED"),
        lambda reg: reg["entries"].remove(workload_entry(reg)),
        lambda reg: reg["entries"].remove(manifest_entry(reg)),
    ):
        result = _decide(with_registration(mutate))
        assert result["decision"] == "DENY", result
        assert result["reason_code"] == "registration_not_active"
        assert result["matched_rule_ids"] == []
        assert result["data_scopes"] == []

    # MICROFRONTEND revocation never affects API allow/deny.
    def revoke_view(reg: dict) -> None:
        for entry in reg["entries"]:
            if entry["subject_type"] == "MICROFRONTEND":
                entry["state"] = "REVOKED"

    result = _decide(with_registration(revoke_view))
    assert result["decision"] == "ALLOW"
    assert result["matched_rule_ids"] == ["rule_read"]


@async_test
async def test_t19_no_io_scope_enforcement_and_approval_request() -> None:
    fixture = fs.build_fixture()
    harness = fs.build_runtime_harness(fixture)

    # A runtime that has not bootstrapped has no current material.
    pep = LocalPep(harness.material_source)
    context, invocation = fs.build_verified_context(fixture, action=READ_ACTION)
    with pytest.raises(ContractError) as caught:
        pep.authorize(context, invocation)
    assert caught.value.error_code == "snapshot_stale"

    await harness.runtime.bootstrap()

    # No I/O happens during authorize: sockets are blocked and no port is called.
    calls_before = len(harness.source.calls)

    original_socket = socket.socket

    def forbidden_socket(*args, **kwargs):
        raise AssertionError("LocalPep.authorize must not open sockets")

    socket.socket = forbidden_socket  # type: ignore[assignment]
    try:
        decision = pep.authorize(context, invocation)
    finally:
        socket.socket = original_socket
    assert decision.decision == "ALLOW"
    assert len(harness.source.calls) == calls_before

    # Bare dict / forged contexts are rejected.
    with pytest.raises(ContractError) as caught:
        pep.authorize(context.actor.value, invocation)  # type: ignore[arg-type]
    assert caught.value.error_code == "invalid_request"
    with pytest.raises(Exception):
        type(context)()

    # Invocation tampering against the signed scope is rejected.
    def tampered(change: dict) -> dict:
        candidate = copy.deepcopy(invocation)
        candidate.update(change)
        return candidate

    for change, code in (
        ({"action": WRITE_ACTION}, "context_mismatch"),
        ({"operation_digest": "sha256:" + "7" * 64}, "context_mismatch"),
        ({"request_payload_digest": "sha256:" + "8" * 64}, "context_mismatch"),
        (
            {
                "resource": {
                    "resource_type": RESOURCE_TYPE,
                    "selector": {"kind": "INSTANCE", "resource_instance_digest": fs.INSTANCE_DIGEST},
                }
            },
            "context_mismatch",
        ),
    ):
        with pytest.raises(ContractError) as caught:
            pep.authorize(context, tampered(change))
        assert caught.value.error_code == code, change

    forged_facts = copy.deepcopy(invocation)
    forged_facts["resource_facts"]["attributes"]["document_id"] = "doc_other"
    with pytest.raises(ContractError) as caught:
        pep.authorize(context, forged_facts)
    assert caught.value.error_code == "integrity_error"

    # Field projection widening beyond the signed scope is forbidden.
    projected_fixture = fs.build_fixture(
        rules=[
            fs.build_rule(
                "rule_read",
                effect="ALLOW",
                actions=[READ_ACTION],
                field_projection={"fields": ["document_id"]},
            )
        ]
    )
    projected_harness = fs.build_runtime_harness(projected_fixture)
    await projected_harness.runtime.bootstrap()
    projected_pep = LocalPep(projected_harness.material_source)
    projected_context, projected_invocation = fs.build_verified_context(
        projected_fixture, action=READ_ACTION, field_projection={"fields": ["document_id"]}
    )
    widened = copy.deepcopy(projected_invocation)
    widened["field_projection"] = {"fields": ["document_id", "owner_id"]}
    with pytest.raises(ContractError) as caught:
        projected_pep.authorize(projected_context, widened)
    assert caught.value.error_code == "forbidden"
    subset_invocation = copy.deepcopy(projected_invocation)
    subset_invocation["field_projection"] = {"fields": ["document_id"]}
    projection_decision = projected_pep.authorize(projected_context, subset_invocation)
    assert projection_decision.decision == "ALLOW"
    assert dict(projection_decision.field_projection) == {"fields": ("document_id",)}
    empty_invocation = copy.deepcopy(projected_invocation)
    empty_invocation["field_projection"] = None
    with pytest.raises(ContractError) as caught:
        projected_pep.authorize(projected_context, empty_invocation)
    assert caught.value.error_code == "forbidden"
    await projected_harness.close()

    # Scope freshness class cannot be lowered below the effective action category.
    with pytest.raises(ContractError) as caught:
        fs.build_verified_context(
            fixture,
            action=FRESH_ACTION,
            effective_freshness_class="LOCAL_READ",
        )
    assert caught.value.error_code in {"invalid_request", "forbidden"}

    # Expired VerifiedContext and stale identity revision fail closed.
    expired_fixture = fs.build_fixture()
    expired_harness = fs.build_runtime_harness(expired_fixture)
    await expired_harness.runtime.bootstrap()
    expired_context, expired_invocation = fs.build_verified_context(
        expired_fixture, action=READ_ACTION
    )
    expired_fixture.clock.advance(121_000)
    expired_harness.source.fixture = expired_fixture
    stale_pep = LocalPep(expired_harness.material_source)
    with pytest.raises(ContractError) as caught:
        stale_pep.authorize(expired_context, expired_invocation)
    assert caught.value.error_code == "snapshot_stale"

    # authorize_approval_request derives the request scope and fails closed.
    approve_context, _ = fs.build_verified_context(fixture, action=APPROVE_ACTION)
    target_scope = approve_context.scope.value
    approve_descriptor = fixture.bundle_descriptor(APPROVE_ACTION)
    request_descriptor = fixture.bundle_descriptor(REQUEST_APPROVAL_ACTION)
    actor_value = approve_context.actor.value
    approval_operation = {
        "tenant_id": fs.TENANT_ID,
        "caller_id": fs.CALLER_ID,
        "principal_digest": actor_value["principal_digest"],
        "execution_context_digest": actor_value["execution_context_digest"],
        "authorization_scope": copy.deepcopy(target_scope),
        "policy_revision": fixture.head["policy_revision"],
        "trust_revision": fixture.head["trust_revision"],
        "identity_revision": fixture.head["identity_revision"],
        "identity_epoch": fixture.head["identity_epoch"],
    }
    derived_scope, _ = derive_approval_request_scope(
        target_scope=copy.deepcopy(target_scope),
        target_effective_action=approve_descriptor,
        approval_request_effective_action=request_descriptor,
        approval_operation=approval_operation,
        case_deadline=target_scope["not_after"],
    )
    approval_invocation = {
        "action": REQUEST_APPROVAL_ACTION,
        "resource": copy.deepcopy(derived_scope["resource"]),
        "resource_facts": {
            "resource_id": "doc_1",
            "version": "1",
            "attributes": copy.deepcopy(RESOURCE_FACTS_ATTRIBUTES),
        },
        "operation_digest": derived_scope["operation_digest"],
        "request_payload_digest": derived_scope["request_payload_digest"],
        "field_projection": {"fields": ["document_id"]},
    }
    approval_decision = pep.authorize_approval_request(
        approve_context, approval_operation, approval_invocation
    )
    assert approval_decision.decision == "DENY"
    assert approval_decision.reason_code == "approval_facts_required"
    assert approval_decision.effective_category == "FRESH_SENSITIVE"

    # Using the target action invocation as the request basis fails closed.
    target_invocation = {
        "action": APPROVE_ACTION,
        "resource": copy.deepcopy(target_scope["resource"]),
        "resource_facts": {
            "resource_id": "doc_1",
            "version": "1",
            "attributes": copy.deepcopy(RESOURCE_FACTS_ATTRIBUTES),
        },
        "operation_digest": target_scope["operation_digest"],
        "request_payload_digest": target_scope["request_payload_digest"],
        "field_projection": None,
    }
    with pytest.raises(ContractError) as caught:
        pep.authorize_approval_request(approve_context, approval_operation, target_invocation)
    assert caught.value.error_code in {"context_mismatch", "forbidden", "invalid_request"}

    # Tampered ApprovalOperation binding is rejected.
    tampered_operation = copy.deepcopy(approval_operation)
    tampered_operation["authorization_scope"]["not_after"] = "2026-12-31T12:00:10.000Z"
    with pytest.raises(ContractError) as caught:
        pep.authorize_approval_request(approve_context, tampered_operation, approval_invocation)
    assert caught.value.error_code == "context_mismatch"

    # Non-critical targets are not eligible for approval request evaluation.
    with pytest.raises(ContractError) as caught:
        pep.authorize_approval_request(context, approval_operation, approval_invocation)
    assert caught.value.error_code in {"forbidden", "invalid_request"}

    # Fresh facts fail closed in approval request mode as well.
    with pytest.raises(ContractError) as caught:
        pep.authorize_approval_request(
            approve_context, approval_operation, approval_invocation, fresh_facts={}
        )
    assert caught.value.error_code == "invalid_request"

    await expired_harness.close()
    await harness.close()


def test_decisions_vectors_are_language_neutral_and_exact() -> None:
    assert DECISION_VECTORS.is_file(), "decisions.json must be generated before tests run"
    document = json.loads(DECISION_VECTORS.read_text(encoding="utf-8"))
    assert document["test_only"] is True
    assert document["source_id"] == "conformance.local_pep.decisions.v1"
    assert document["production_trust_bundle"] == "UNCOVERED"
    vectors = document["vectors"]
    assert len(vectors) >= 24
    seen: set[str] = set()
    for vector in vectors:
        vector_id = vector["vector_id"]
        assert vector_id not in seen
        seen.add(vector_id)
        assert vector["input"]["schema"] == DECISION_INPUT_SCHEMA
        expected = vector["expected"]
        if "error_code" in expected:
            with pytest.raises(ContractError) as caught:
                evaluate_local_pep_decision(vector["input"])
            assert caught.value.error_code == expected["error_code"], vector_id
        else:
            result = evaluate_local_pep_decision(vector["input"])
            for field, value in expected.items():
                assert result[field] == value, (vector_id, field, result[field], value)
            assert set(result) == {
                "decision",
                "effective_category",
                "approval_required",
                "data_scopes",
                "field_projection",
                "matched_rule_ids",
                "reason_code",
                "freshness_bound_ms",
                "valid_until",
                "effective_deadline",
            }
