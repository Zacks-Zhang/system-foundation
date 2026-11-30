from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
import subprocess
import sys
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import policy.semantic_oracle.jsonio as oracle_jsonio
import pytest
import rfc8785
import tomllib
from jsonschema import Draft202012Validator
from policy.semantic_oracle.canonical import decode_base64, domain_digest, sha256_bytes
from policy.semantic_oracle.errors import FixtureError, OracleError
from policy.semantic_oracle.jsonio import (
    JSON_SAFE_INTEGER_MAX,
    MAX_FLOAT_TOKEN_CHARS,
    MAX_INTEGER_TOKEN_CHARS,
    StrictJsonError,
    strict_json_loads,
)
from policy.semantic_oracle.loader import load_documents
from policy.semantic_oracle.loader import load_json as load_fixture_json
from policy.semantic_oracle.rbac import (
    RBAC_MAX_ROLE_PERMISSIONS,
    RBAC_STRUCTURE_CONTAINER_BUDGET,
    RBAC_STRUCTURE_DEPTH_BUDGET,
)
from policy.semantic_oracle.reference import (
    DATA_SCOPE_DOMAIN,
    DATA_SCOPE_EXPRESSION_CONTAINER_BUDGET,
    DATA_SCOPE_EXPRESSION_DEPTH_BUDGET,
    DATA_SCOPE_MAX_INSTRUCTIONS,
    DATA_SCOPE_OPERATOR_FEATURES,
    DATA_SCOPE_OPERATORS,
    DATA_SCOPE_PLAN_DOMAIN,
    DEFAULT_CATALOG,
    POLICY_EXPR_DOMAIN,
    POLICY_EXPR_MAX_INSTRUCTIONS,
    POLICY_SCOPE_DOMAIN,
    ReferenceResult,
    _preflight_expression_structure,
    derive_feature_trace,
    derive_policy_expr_feature_trace,
    evaluate,
    evaluate_data_scope,
    evaluate_policy_expr,
    load_feature_catalog,
    validate_policy_expr,
)
from policy.semantic_oracle.runner import RunFailure, run_document, run_fixture

REPOSITORY = Path(__file__).resolve().parents[2]
CONFORMANCE = REPOSITORY / "conformance"
ORACLE = CONFORMANCE / "policy/semantic_oracle"
CASE_PATH = ORACLE / "cases.json"
MATRIX_PATH = ORACLE / "matrix.json"
CASE_SCHEMA_PATH = ORACLE / "case.schema.json"
MATRIX_SCHEMA_PATH = ORACLE / "matrix.schema.json"
DOMAINS = {
    "policy_scope_validate": POLICY_SCOPE_DOMAIN,
    "policy_expr_validate": POLICY_EXPR_DOMAIN,
    "data_scope_validate": DATA_SCOPE_DOMAIN,
    "data_scope_compile": DATA_SCOPE_PLAN_DOMAIN,
}
RESULT_KINDS = {
    "policy_scope_validate": "POLICY_SCOPE",
    "policy_expr_validate": "POLICY_EXPR",
    "data_scope_validate": "DATA_SCOPE_VALUE",
    "data_scope_digest": "DATA_SCOPE_DIGEST",
    "data_scope_compile": "DATA_SCOPE_PLAN",
    "rbac_compile": "RBAC_COMPILATION",
}
INDEPENDENT_RBAC_DOMAINS = {
    "fragment": "omni.foundation.policy-fragment.v1",
    "source": "omni.foundation.policy-source.v1",
    "input": "omni.foundation.rbac-input.v1",
    "rule_id": "omni.foundation.rbac-rule-id.v1",
}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def fresh_documents() -> tuple[dict, dict]:
    return load_json(CASE_PATH), load_json(MATRIX_PATH)


def case_by_id(document: dict, case_id: str) -> dict:
    return next(case for case in document["cases"] if case["case_id"] == case_id)


def evaluate_case(case: dict):
    try:
        payload = strict_json_loads(decode_base64(case["input_base64"]))
    except StrictJsonError:
        return ReferenceResult(
            accepted=False,
            canonical=None,
            digest=None,
            error_code="invalid_request",
        )
    return evaluate(case["operation"], payload)


def _canonical_order(values: list[str]) -> list[str]:
    return sorted(values, key=rfc8785.dumps)


def independent_domain_digest(domain: str, value) -> str:
    digest = hashlib.sha256(
        domain.encode("ascii") + b"\x00" + rfc8785.dumps(value)
    ).hexdigest()
    return "sha256:" + digest


def independent_rbac_rule_id(value) -> str:
    digest = hashlib.sha256(
        INDEPENDENT_RBAC_DOMAINS["rule_id"].encode("ascii")
        + b"\x00"
        + rfc8785.dumps(value)
    ).hexdigest()
    return "rb-" + digest


def independent_condition_features(value) -> set[str]:
    features: set[str] = set()
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            if item.get("kind") == "ATTR":
                source = item.get("source")
                if source == "RESOURCE_INSTANCE" and item.get("name") == "digest":
                    features.add("resource-instance-digest-v1")
                elif source == "RESOURCE_ATTRIBUTE":
                    features.add("resource-attributes-v1")
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return features


def normalize_rbac_input(payload: dict) -> dict:
    normalized = deepcopy(payload)
    for role in normalized["role_definitions"]:
        for permission in role["permissions"]:
            permission["actions"] = _canonical_order(permission["actions"])
            permission["resource_types"] = _canonical_order(permission["resource_types"])
            if permission["field_projection"] is not None:
                permission["field_projection"]["fields"] = _canonical_order(
                    permission["field_projection"]["fields"]
                )
    normalized["role_definitions"] = sorted(
        normalized["role_definitions"], key=rfc8785.dumps
    )
    normalized["role_bindings"] = sorted(
        normalized["role_bindings"], key=rfc8785.dumps
    )
    return normalized


def rbac_projection(case: dict) -> tuple[dict, dict]:
    payload = json.loads(decode_base64(case["input_base64"]))
    result = evaluate_case(case)
    assert result.accepted is True
    assert result.canonical is not None
    return payload, json.loads(result.canonical)


def test_case_and_matrix_schemas_are_closed_and_current() -> None:
    cases = load_json(CASE_PATH)
    matrix = load_json(MATRIX_PATH)
    case_validator = Draft202012Validator(load_json(CASE_SCHEMA_PATH))
    case_validator.validate(cases)
    Draft202012Validator(load_json(MATRIX_SCHEMA_PATH)).validate(matrix)
    assert len(cases["cases"]) == 91
    assert sum(case["expected"]["accepted"] for case in cases["cases"]) == 28
    assert sum(not case["expected"]["accepted"] for case in cases["cases"]) == 63
    assert len({case["input_sha256"] for case in cases["cases"]}) == 91
    for case in cases["cases"]:
        assert case["result_kind"] == RESULT_KINDS[case["operation"]]
    assert set(load_json(CASE_SCHEMA_PATH)["$defs"]["case"]["properties"]["result_kind"]["enum"]) == {
        "POLICY_SCOPE",
        "POLICY_EXPR",
        "DATA_SCOPE_VALUE",
        "DATA_SCOPE_DIGEST",
        "DATA_SCOPE_PLAN",
        "RBAC_COMPILATION",
    }
    wrong_discriminant = deepcopy(cases)
    wrong_discriminant["cases"][0]["result_kind"] = "RBAC"
    assert not case_validator.is_valid(wrong_discriminant)
    for item in matrix["matrices"]:
        assert set(item["coverage"]) == {
            "ACCEPTED_CONTROL",
            "SINGLE_FIELD_MUTATION",
            "OBJECT_RELATION_MUTATION",
            "BUDGET_BOUNDARY",
            "PERMUTATION_PROPERTY",
        }


def test_semantic_oracle_runner_executes_every_case_without_side_effects() -> None:
    report = run_fixture(CASE_PATH, MATRIX_PATH)
    assert report == {
        "status": "PASS",
        "cases": 91,
        "accepted": 28,
        "rejected": 63,
        "by_family": {
            "policy_scope": {"accepted": 4, "rejected": 3, "total": 7},
            "policy_expr": {"accepted": 6, "rejected": 19, "total": 25},
            "data_scope": {"accepted": 6, "rejected": 13, "total": 19},
            "rbac_compilation": {"accepted": 12, "rejected": 28, "total": 40},
        },
        "side_effect_count": 0,
        "feature_catalog": {
            "contract_version": "1.0",
            "sha256": "sha256:434fa7c6c841b3bd73b6356857b93f01611a544c1df4ccbea9ce08061c77c394",
            "supported_features": ["approval-grant-v1", "resource-instance-digest-v1"],
        },
    }


def test_accepted_goldens_are_canonical_and_domain_digests_recompute_independently() -> None:
    cases, _ = load_documents(CASE_PATH, MATRIX_PATH)
    for case in cases["cases"]:
        expected = case["expected"]
        if not expected["accepted"]:
            assert expected["canonical_base64"] is None
            assert expected["digest"] is None
            assert expected["side_effects"] == []
            continue
        canonical = decode_base64(expected["canonical_base64"])
        assert rfc8785.dumps(json.loads(canonical)) == canonical
        if case["operation"] in {"data_scope_validate", "data_scope_digest"}:
            value = json.loads(canonical)
            body = {key: item for key, item in value.items() if key != "scope_digest"}
            assert value["scope_digest"] == expected["digest"]
            assert domain_digest(DATA_SCOPE_DOMAIN, body) == expected["digest"]
        elif case["operation"] == "rbac_compile":
            value = json.loads(canonical)
            assert set(value) == {"fragment", "rbac_input_digest"}
            assert set(value["fragment"]) == {
                "scope",
                "policy_revision",
                "rules",
                "effective_actions",
            }
            assert value["fragment"]["effective_actions"] == []
            assert independent_domain_digest(
                INDEPENDENT_RBAC_DOMAINS["fragment"], value["fragment"]
            ) == expected["digest"]
        else:
            domain = DOMAINS[case["operation"]]
            recomputed = "sha256:" + hashlib.sha256(
                domain.encode("ascii") + b"\x00" + canonical
            ).hexdigest()
            assert recomputed == expected["digest"]


def test_accepted_inputs_include_noncanonical_raw_bytes() -> None:
    cases, _ = load_documents(CASE_PATH, MATRIX_PATH)
    for case in cases["cases"]:
        if case["expected"]["accepted"]:
            assert case["input_base64"] != case["expected"]["canonical_base64"]


def test_data_scope_digest_operation_returns_the_embedded_scope_digest() -> None:
    cases, _ = fresh_documents()
    validate_case = case_by_id(cases, "data-scope.validate.accepted-control")
    digest_case = case_by_id(cases, "data-scope.digest.accepted-control")
    validated = evaluate_case(validate_case)
    digested = evaluate_case(digest_case)
    assert validated.accepted is True
    assert digested.accepted is True
    assert validate_case["input_sha256"] != digest_case["input_sha256"]
    assert digested.digest == digested.material["scope_digest"]
    assert validated.digest == validated.material["scope_digest"]


@pytest.mark.parametrize(
    "case_id",
    [
        "data-scope.validate.embedded-digest-tamper",
        "data-scope.digest.embedded-digest-tamper",
    ],
)
def test_committed_embedded_digest_tamper_fixtures_reject_with_empty_output(case_id) -> None:
    cases, _ = fresh_documents()
    case = case_by_id(cases, case_id)
    result = evaluate_case(case)
    assert case["expected"]["accepted"] is False
    assert case["expected"]["error_code"] == "integrity_error"
    assert case["expected"]["canonical_base64"] is None
    assert case["expected"]["digest"] is None
    assert case["expected"]["side_effects"] == []
    assert result.accepted is False
    assert result.error_code == "integrity_error"
    assert result.canonical is None
    assert result.digest is None
    assert result.material is None
    assert result.side_effect_count == 0


def test_duplicate_json_members_fail_before_last_wins_typed_construction() -> None:
    cases, _ = fresh_documents()
    case = case_by_id(cases, "scope.duplicate-member.rejected")
    raw = decode_base64(case["input_base64"])
    with pytest.raises(StrictJsonError, match="duplicate JSON object member: scope_type"):
        strict_json_loads(raw)

    last_wins = json.loads(raw)
    assert evaluate("policy_scope_validate", last_wins).accepted is True
    assert case["expected"] == {
        "accepted": False,
        "canonical_base64": None,
        "digest": None,
        "error_code": "invalid_request",
        "side_effects": [],
    }
    assert run_fixture(CASE_PATH, MATRIX_PATH)["status"] == "PASS"


def test_duplicate_json_member_cannot_be_disguised_as_accepted() -> None:
    cases, matrix = fresh_documents()
    duplicate = case_by_id(cases, "scope.duplicate-member.rejected")
    target = case_by_id(cases, "scope.global.accepted")
    target["input_base64"] = duplicate["input_base64"]
    target["input_sha256"] = duplicate["input_sha256"]
    cases["cases"].remove(duplicate)
    matrix_item = next(item for item in matrix["matrices"] if item["matrix_id"] == "matrix.policy_scope")
    matrix_item["case_ids"].remove(duplicate["case_id"])
    with pytest.raises(RunFailure, match="expected mismatch"):
        run_document(cases, matrix)


@pytest.mark.parametrize(
    ("filename", "raw"),
    [
        ("cases.json", b'{"cases":[],"cases":[]}'),
        ("matrix.json", b'{"matrices":[],"matrices":[]}'),
    ],
)
def test_duplicate_json_members_are_rejected_by_shared_file_loader(tmp_path, filename, raw) -> None:
    path = tmp_path / filename
    path.write_bytes(raw)
    with pytest.raises(FixtureError, match="cannot load JSON fixture"):
        load_fixture_json(path)


def test_duplicate_json_members_are_rejected_by_catalog_loader(tmp_path) -> None:
    catalog = tmp_path / "catalog.json"
    catalog.write_bytes(b'{"features":[],"features":[]}')
    with pytest.raises(OracleError, match="cannot load authoritative feature catalog"):
        load_feature_catalog(catalog)


@pytest.mark.parametrize(
    "case_id",
    [
        "expr.string.unpaired-surrogate.rejected",
        "expr.string-set.unpaired-surrogate.rejected",
        "data-scope.required-features-container.rejected",
        "data-scope.expression-depth.rejected",
        "data-scope.full-container-depth-nine.rejected",
        "data-scope.literal-container-depth.rejected",
        "data-scope.revision-over-boundary.rejected",
    ],
)
def test_f08_committed_malformed_inputs_fail_closed_without_partial_output(case_id) -> None:
    cases, _ = fresh_documents()
    case = case_by_id(cases, case_id)
    result = evaluate_case(case)
    assert result.accepted is False
    assert result.error_code == "invalid_request"
    assert result.canonical is None
    assert result.digest is None
    assert result.material is None
    assert result.side_effect_count == 0


def test_f08_full_container_depth_eight_is_accepted_and_budgets_are_frozen() -> None:
    cases, _ = fresh_documents()
    case = case_by_id(cases, "data-scope.full-container-depth-eight.accepted")
    result = evaluate_case(case)
    assert result.accepted is True
    assert result.canonical is not None and result.digest is not None
    assert DATA_SCOPE_EXPRESSION_DEPTH_BUDGET == 8
    assert DATA_SCOPE_EXPRESSION_CONTAINER_BUDGET == 512

    at_limit = [{} for _ in range(DATA_SCOPE_EXPRESSION_CONTAINER_BUDGET - 1)]
    _preflight_expression_structure(
        at_limit,
        DATA_SCOPE_EXPRESSION_DEPTH_BUDGET,
        DATA_SCOPE_EXPRESSION_CONTAINER_BUDGET,
    )
    over_limit = [{} for _ in range(DATA_SCOPE_EXPRESSION_CONTAINER_BUDGET)]
    with pytest.raises(OracleError, match="raw container node budget"):
        _preflight_expression_structure(
            over_limit,
            DATA_SCOPE_EXPRESSION_DEPTH_BUDGET,
            DATA_SCOPE_EXPRESSION_CONTAINER_BUDGET,
        )


def test_strict_decoder_maps_parser_recursion_error_to_closed_failure(monkeypatch) -> None:
    def recurse(*args, **kwargs):
        raise RecursionError("parser stack exhausted")

    monkeypatch.setattr(oracle_jsonio.json, "loads", recurse)
    with pytest.raises(StrictJsonError, match="JSON nesting exceeds the parser budget"):
        strict_json_loads(b"[]")


@pytest.mark.parametrize(
    "case_id",
    [
        "expr.number.safe-max-plus-one.rejected",
        "expr.number.safe-min-minus-one.rejected",
        "expr.number.integer-400-digits.rejected",
        "expr.number.integer-5000-digits.rejected",
        "expr.number.nan.rejected",
        "expr.number.infinity.rejected",
        "expr.number.negative-infinity.rejected",
        "expr.number.long-decimal.rejected",
        "expr.number.long-exponent.rejected",
        "expr.number.underflow.rejected",
        "expr.number.overflow.rejected",
    ],
)
def test_f09_committed_number_inputs_fail_closed_without_partial_output(case_id) -> None:
    cases, _ = fresh_documents()
    case = case_by_id(cases, case_id)
    result = evaluate_case(case)
    assert result.accepted is False
    assert result.error_code == "invalid_request"
    assert result.canonical is None
    assert result.digest is None
    assert result.material is None
    assert result.side_effect_count == 0


def test_f09_safe_integer_boundaries_and_decoder_limits() -> None:
    cases, _ = fresh_documents()
    for case_id in ("expr.number.safe-max.accepted", "expr.number.safe-min.accepted"):
        result = evaluate_case(case_by_id(cases, case_id))
        assert result.accepted is True
    assert JSON_SAFE_INTEGER_MAX == 9_007_199_254_740_991
    assert MAX_INTEGER_TOKEN_CHARS == 17
    assert MAX_FLOAT_TOKEN_CHARS == 128
    assert strict_json_loads(str(JSON_SAFE_INTEGER_MAX)) == JSON_SAFE_INTEGER_MAX
    assert strict_json_loads(str(-JSON_SAFE_INTEGER_MAX)) == -JSON_SAFE_INTEGER_MAX
    for token in (
        str(JSON_SAFE_INTEGER_MAX + 1),
        str(-JSON_SAFE_INTEGER_MAX - 1),
        "1" + "0" * 399,
        "1" + "0" * 4999,
        "NaN",
        "Infinity",
        "-Infinity",
        "1." + "1" * 200,
        "1e" + "1" * 200,
        "1e-9999",
        "1e9999",
    ):
        with pytest.raises(StrictJsonError):
            strict_json_loads(token)
    parsed = strict_json_loads("1e-323")
    assert isinstance(parsed, float) and parsed > 0


def test_direct_unbounded_python_integer_is_rejected_without_math_overflow() -> None:
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "LITERAL", "type": "NUMBER", "value": 10**400},
            {"kind": "LITERAL", "type": "NUMBER", "value": 0},
        ],
    }
    result = evaluate("policy_expr_validate", {"value": expression, "resource_attribute_types": {}})
    assert result.accepted is False
    assert result.error_code == "invalid_request"
    assert result.canonical is None and result.digest is None


def test_string_set_orders_by_complete_element_jcs_bytes_and_preserves_balance() -> None:
    cases, _ = fresh_documents()
    noncanonical_case = case_by_id(cases, "expr.string-set.noncanonical-input")
    permutation_case = case_by_id(cases, "expr.string-set.canonical-permutation")
    assert noncanonical_case["input_sha256"] != permutation_case["input_sha256"]
    canonical = evaluate_case(noncanonical_case)
    permuted = evaluate_case(permutation_case)
    assert canonical.canonical == permuted.canonical
    assert canonical.digest == permuted.digest
    assert canonical.material["args"][1]["value"] == ["Z", "\n"]

    noncanonical_case = case_by_id(cases, "data-scope.validate.string-set-noncanonical-input")
    permutation_case = case_by_id(cases, "data-scope.validate.string-set-canonical-permutation")
    assert noncanonical_case["input_sha256"] != permutation_case["input_sha256"]
    canonical = evaluate_case(noncanonical_case)
    permuted = evaluate_case(permutation_case)
    assert canonical.canonical == permuted.canonical
    assert canonical.digest == permuted.digest


def test_and_order_scope_relations_and_data_features_fail_at_the_precise_boundary() -> None:
    cases, _ = fresh_documents()
    assert evaluate_case(case_by_id(cases, "expr.and.relation-order-mutation")).error_code == "invalid_request"
    assert evaluate_case(case_by_id(cases, "scope.tenant.scope-key-mutation")).error_code == "invalid_request"
    assert evaluate_case(case_by_id(cases, "scope.caller.cross-scope-mapping")).error_code == "invalid_request"
    assert evaluate_case(case_by_id(cases, "data-scope.validate.required-feature-mutation")).error_code == "integrity_error"
    assert evaluate_case(case_by_id(cases, "data-scope.compile.mapping-extra-mutation")).error_code == "integrity_error"
    assert evaluate_case(case_by_id(cases, "expr.or.fanout-plus-one")).error_code == "invalid_request"
    assert evaluate_case(case_by_id(cases, "data-scope.validate.fanout-plus-one")).error_code == "invalid_request"
    for suffix in ("hyphen-mutation", "dot-mutation", "over-boundary"):
        assert evaluate_case(case_by_id(cases, f"expr.resource-attribute.{suffix}")).error_code == "invalid_request"
    for suffix in ("hyphen", "dot", "over-boundary"):
        assert evaluate_case(case_by_id(cases, f"data-scope.validate.resource-attribute-{suffix}")).error_code == "invalid_request"


def test_data_scope_available_features_use_the_catalog_without_changing_derived_requirements() -> None:
    cases, _ = fresh_documents()
    case = case_by_id(cases, "data-scope.compile.accepted-plan")
    payload = json.loads(decode_base64(case["input_base64"]))
    assert payload["available_features"] == ["approval-grant-v1"]
    accepted = evaluate("data_scope_compile", payload)
    assert accepted.accepted is True
    assert accepted.material["scope_digest"]

    payload["available_features"] = ["unknown-feature-v1"]
    rejected = evaluate("data_scope_compile", payload)
    assert rejected.accepted is False
    assert rejected.error_code == "invalid_request"


def test_data_scope_duplicate_conflicting_and_missing_feature_sets_fail_closed() -> None:
    cases, _ = fresh_documents()
    case = case_by_id(cases, "data-scope.compile.accepted-plan")
    payload = json.loads(decode_base64(case["input_base64"]))

    duplicate = deepcopy(payload)
    duplicate["available_features"].append("approval-grant-v1")
    assert evaluate("data_scope_compile", duplicate).error_code == "invalid_request"

    instance_case = case_by_id(cases, "data-scope.validate.accepted-control")
    instance_payload = json.loads(decode_base64(instance_case["input_base64"]))
    missing = {
        "value": instance_payload["value"],
        "resource_attribute_types": {},
        "field_mapping": {
            "digest": instance_payload["value"]["attribute_schema_digest"],
            "fields": {},
        },
        "available_features": [],
        "expected_resource_type": instance_payload["value"]["resource_type"],
        "expected_policy_revision": instance_payload["value"]["policy_revision"],
        "operations": ["list"],
    }
    assert evaluate("data_scope_compile", missing).error_code == "invalid_request"

    duplicate_required = deepcopy(payload)
    duplicate_required["value"]["required_features"].extend([
        "approval-grant-v1",
        "approval-grant-v1",
    ])
    assert evaluate("data_scope_compile", duplicate_required).error_code == "invalid_request"

    extra_mapping = deepcopy(payload)
    extra_mapping["field_mapping"]["fields"]["owner_name"] = "STRING"
    assert evaluate("data_scope_compile", extra_mapping).error_code == "integrity_error"


def test_feature_catalog_is_dynamic_and_derivation_tracks_sources_and_operators(tmp_path) -> None:
    current = load_feature_catalog()
    assert current.path == str(DEFAULT_CATALOG.resolve())
    assert current.sha256 == sha256_bytes(DEFAULT_CATALOG.read_bytes())
    assert current.supported_features == frozenset(
        {"approval-grant-v1", "resource-instance-digest-v1"}
    )
    assert set(DATA_SCOPE_OPERATOR_FEATURES) == DATA_SCOPE_OPERATORS

    expression = {
        "op": "AND",
        "args": [
            {
                "op": "EQ",
                "args": [
                    {"kind": "ATTR", "source": "RESOURCE_INSTANCE", "name": "digest"},
                    {"kind": "LITERAL", "type": "STRING", "value": "sha256:" + "2" * 64},
                ],
            },
            {
                "op": "IN",
                "args": [
                    {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
                    {"kind": "LITERAL", "type": "STRING_SET", "value": ["Z", "\n"]},
                ],
            },
        ],
    }
    trace = derive_feature_trace(expression, current)
    assert trace.required == frozenset({"resource-instance-digest-v1"})
    assert trace.operators == frozenset({"AND", "EQ", "IN"})
    assert trace.sources == frozenset({"RESOURCE_INSTANCE", "TENANT"})

    changed = load_json(DEFAULT_CATALOG)
    changed["features"].remove("resource-instance-digest-v1")
    changed_path = tmp_path / "catalog.json"
    changed_path.write_text(json.dumps(changed), encoding="utf-8")
    changed_catalog = load_feature_catalog(changed_path)
    cases = load_json(CASE_PATH)
    instance_case = case_by_id(cases, "data-scope.validate.accepted-control")
    payload = json.loads(decode_base64(instance_case["input_base64"]))
    rejected = evaluate("data_scope_validate", payload, feature_catalog=changed_catalog)
    assert rejected.error_code == "invalid_request"


def test_general_policy_expr_feature_trace_covers_all_authoritative_sources() -> None:
    current = load_feature_catalog()
    attribute_catalog = replace(
        current,
        supported_features=current.supported_features | {"resource-attributes-v1"},
    )
    sources = {
        "ACTOR": ("user_id", "STRING", "user-1", frozenset()),
        "DELEGATION": ("remaining_depth", "NUMBER", 2, frozenset()),
        "TENANT": ("tenant_id", "STRING", "acme", frozenset()),
        "CALLER": ("caller_id", "STRING", "caller-1", frozenset()),
        "REQUEST": ("action", "STRING", "urn:omni:action:foundation:read", frozenset()),
        "RESOURCE_INSTANCE": (
            "digest",
            "STRING",
            "sha256:" + "2" * 64,
            frozenset({"resource-instance-digest-v1"}),
        ),
        "RESOURCE_ATTRIBUTE": (
            "owner_id",
            "STRING",
            "user-1",
            frozenset({"resource-attributes-v1"}),
        ),
    }
    assert set(sources) == {
        "ACTOR",
        "DELEGATION",
        "TENANT",
        "CALLER",
        "REQUEST",
        "RESOURCE_INSTANCE",
        "RESOURCE_ATTRIBUTE",
    }
    for source, (name, value_type, value, expected_features) in sources.items():
        expression = {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": source, "name": name},
                {"kind": "LITERAL", "type": value_type, "value": value},
            ],
        }
        attribute_types = {"owner_id": "STRING"} if source == "RESOURCE_ATTRIBUTE" else {}
        normalized = validate_policy_expr(
            expression,
            resource_attribute_types=attribute_types,
        )
        catalog = attribute_catalog if source == "RESOURCE_ATTRIBUTE" else current
        trace = derive_policy_expr_feature_trace(normalized, catalog)
        assert trace.required == expected_features, source
        assert trace.sources == frozenset({source}), source
        assert trace.operators == frozenset({"EQ"}), source


def test_general_policy_expr_feature_trace_covers_all_authoritative_operators() -> None:
    literal_string = {"kind": "LITERAL", "type": "STRING", "value": "value"}
    literal_number = {"kind": "LITERAL", "type": "NUMBER", "value": 2}
    literal_time_a = {
        "kind": "LITERAL",
        "type": "TIME",
        "value": "2026-11-30T09:00:00.000Z",
    }
    literal_time_b = {
        "kind": "LITERAL",
        "type": "TIME",
        "value": "2026-11-30T10:00:00.000Z",
    }
    def pair(value):
        return [deepcopy(value), deepcopy(value)]

    expressions = {
        "AND": {
            "op": "AND",
            "args": [
                {"kind": "LITERAL", "type": "BOOLEAN", "value": False},
                {"kind": "LITERAL", "type": "BOOLEAN", "value": True},
            ],
        },
        "OR": {
            "op": "OR",
            "args": [
                {"kind": "LITERAL", "type": "BOOLEAN", "value": False},
                {"kind": "LITERAL", "type": "BOOLEAN", "value": True},
            ],
        },
        "NOT": {
            "op": "NOT",
            "args": [{"kind": "LITERAL", "type": "BOOLEAN", "value": True}],
        },
        "EXISTS": {
            "op": "EXISTS",
            "args": [{"kind": "ATTR", "source": "ACTOR", "name": "user_id"}],
        },
        "EQ": {"op": "EQ", "args": pair(literal_string)},
        "NE": {"op": "NE", "args": pair(literal_string)},
        "IN": {
            "op": "IN",
            "args": [
                literal_string,
                {"kind": "LITERAL", "type": "STRING_SET", "value": ["value"]},
            ],
        },
        "NOT_IN": {
            "op": "NOT_IN",
            "args": [
                literal_string,
                {"kind": "LITERAL", "type": "STRING_SET", "value": ["value"]},
            ],
        },
        "LT": {"op": "LT", "args": pair(literal_number)},
        "LE": {"op": "LE", "args": pair(literal_number)},
        "GT": {"op": "GT", "args": pair(literal_number)},
        "GE": {"op": "GE", "args": pair(literal_number)},
        "STARTS_WITH": {"op": "STARTS_WITH", "args": pair(literal_string)},
        "ENDS_WITH": {"op": "ENDS_WITH", "args": pair(literal_string)},
        "CONTAINS": {"op": "CONTAINS", "args": pair(literal_string)},
        "TIME_BEFORE": {"op": "TIME_BEFORE", "args": pair(literal_time_a)},
        "TIME_AFTER": {"op": "TIME_AFTER", "args": pair(literal_time_b)},
    }
    assert set(expressions) == {
        "AND",
        "OR",
        "NOT",
        "EXISTS",
        "EQ",
        "NE",
        "IN",
        "NOT_IN",
        "LT",
        "LE",
        "GT",
        "GE",
        "STARTS_WITH",
        "ENDS_WITH",
        "CONTAINS",
        "TIME_BEFORE",
        "TIME_AFTER",
    }
    current = load_feature_catalog()
    for operator, expression in expressions.items():
        trace = derive_policy_expr_feature_trace(
            validate_policy_expr(expression),
            current,
        )
        assert trace.required == frozenset(), operator
        assert trace.operators == frozenset({operator}), operator
        expected_sources = frozenset({"ACTOR"}) if operator == "EXISTS" else frozenset()
        assert trace.sources == expected_sources, operator


@pytest.mark.parametrize("operator", ["AND", "OR"])
def test_general_policy_expr_fanout_matches_wire_64(operator) -> None:
    def children(count):
        values = []
        for value in range(count):
            values.append(
                {
                    "op": "EQ",
                    "args": [
                        {"kind": "LITERAL", "type": "NUMBER", "value": value},
                        {"kind": "LITERAL", "type": "NUMBER", "value": value},
                    ],
                }
            )
        return sorted(values, key=rfc8785.dumps)

    expression = {"op": operator, "args": children(64)}
    normalized = validate_policy_expr(expression)
    trace = derive_policy_expr_feature_trace(normalized, load_feature_catalog())
    assert trace.required == frozenset()
    assert trace.operators == frozenset({operator, "EQ"})
    assert trace.sources == frozenset()
    assert len({rfc8785.dumps(child) for child in expression["args"]}) == 64

    overflow = {"op": operator, "args": children(65)}
    with pytest.raises(OracleError, match="invalid argument count") as error:
        validate_policy_expr(overflow)
    assert error.value.code == "invalid_request"


def test_general_policy_expr_feature_trace_rejects_unknown_or_unavailable_inputs() -> None:
    current = load_feature_catalog()
    invalid_expressions = [
        {"op": "UNKNOWN", "args": []},
        {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "UNKNOWN", "name": "value"},
                {"kind": "LITERAL", "type": "STRING", "value": "value"},
            ],
        },
        {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "TENANT", "name": "unknown_tenant_field"},
                {"kind": "LITERAL", "type": "STRING", "value": "value"},
            ],
        },
        {"op": "AND", "args": ["invalid"]},
        {
            "op": "AND",
            "args": [
                {"kind": "LITERAL", "type": "BOOLEAN", "value": True, "extra": 1},
                {"kind": "LITERAL", "type": "BOOLEAN", "value": False},
            ],
        },
    ]
    for expression in invalid_expressions:
        with pytest.raises(OracleError) as error:
            derive_policy_expr_feature_trace(expression, current)
        assert error.value.code == "invalid_request"

    resource_attribute = validate_policy_expr(
        {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
                {"kind": "LITERAL", "type": "STRING", "value": "user-1"},
            ],
        },
        resource_attribute_types={"owner_id": "STRING"},
    )
    with pytest.raises(OracleError, match="resource-attributes-v1") as error:
        derive_policy_expr_feature_trace(resource_attribute, current)
    assert error.value.code == "invalid_request"

    cases, _ = fresh_documents()
    case = case_by_id(cases, "rbac.compile.permutation-original")
    payload = json.loads(decode_base64(case["input_base64"]))
    for expression in invalid_expressions:
        rejected_payload = deepcopy(payload)
        rejected_payload["role_definitions"][0]["permissions"][0]["conditions"] = expression
        result = evaluate("rbac_compile", rejected_payload)
        assert result.accepted is False
        assert result.error_code == "invalid_request"
        assert result.canonical is None and result.digest is None
        assert result.side_effect_count == 0


def test_all_data_scope_entrypoints_require_exact_referenced_attribute_mapping(tmp_path) -> None:
    catalog_document = load_json(DEFAULT_CATALOG)
    catalog_document["features"].append("resource-attributes-v1")
    catalog_path = tmp_path / "catalog.json"
    catalog_path.write_text(json.dumps(catalog_document), encoding="utf-8")
    catalog = load_feature_catalog(catalog_path)

    mapping_digest = sha256_bytes(b"owner_id:STRING")
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "user-1"},
        ],
    }
    body = {
        "scope_id": "orders-reader",
        "resource_type": "urn:omni:resource:omni.foundation:order",
        "expression": expression,
        "required_features": ["resource-attributes-v1"],
        "attribute_schema_digest": mapping_digest,
        "policy_revision": "7",
    }
    scope = {**body, "scope_digest": domain_digest(DATA_SCOPE_DOMAIN, body)}
    validate_payload = {
        "value": scope,
        "resource_attribute_types": {"owner_id": "STRING"},
    }
    compile_payload = {
        **validate_payload,
        "field_mapping": {"digest": mapping_digest, "fields": {"owner_id": "STRING"}},
        "available_features": ["resource-attributes-v1"],
        "expected_resource_type": body["resource_type"],
        "expected_policy_revision": "7",
        "operations": ["list"],
    }
    payloads = {
        "data_scope_validate": validate_payload,
        "data_scope_digest": validate_payload,
        "data_scope_compile": compile_payload,
    }
    for operation, payload in payloads.items():
        accepted = evaluate(operation, payload, feature_catalog=catalog)
        assert accepted.accepted is True, operation

        extra = deepcopy(payload)
        extra["resource_attribute_types"]["unused_id"] = "STRING"
        if operation == "data_scope_compile":
            extra["field_mapping"]["fields"]["unused_id"] = "STRING"
        rejected_extra = evaluate(operation, extra, feature_catalog=catalog)
        assert rejected_extra.error_code == "integrity_error", operation
        assert rejected_extra.canonical is None and rejected_extra.digest is None

        missing = deepcopy(payload)
        missing["resource_attribute_types"] = {}
        if operation == "data_scope_compile":
            missing["field_mapping"]["fields"] = {}
        rejected_missing = evaluate(operation, missing, feature_catalog=catalog)
        assert rejected_missing.error_code == "integrity_error", operation
        assert rejected_missing.canonical is None and rejected_missing.digest is None


def test_policy_and_data_scope_runtime_instruction_and_time_budgets() -> None:
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "acme"},
        ],
    }
    environment = {"tenant": {"tenant_id": "acme"}}
    assert POLICY_EXPR_MAX_INSTRUCTIONS == 4096
    assert DATA_SCOPE_MAX_INSTRUCTIONS == 2048

    policy_result = evaluate_policy_expr(expression, environment)
    assert policy_result.value is True
    assert policy_result.instructions == 3
    with pytest.raises(OracleError, match="instruction budget"):
        evaluate_policy_expr(expression, environment, max_instructions=2)
    with pytest.raises(OracleError, match="max_instructions"):
        evaluate_policy_expr(
            expression,
            environment,
            max_instructions=POLICY_EXPR_MAX_INSTRUCTIONS + 1,
        )

    class SteppedClock:
        def __init__(self) -> None:
            self.value = 0

        def __call__(self) -> int:
            self.value += 6_000_000
            return self.value

    with pytest.raises(OracleError, match="runtime time budget"):
        evaluate_policy_expr(expression, environment, clock=SteppedClock())

    body = {
        "scope_id": "orders-reader",
        "resource_type": "urn:omni:resource:omni.foundation:order",
        "expression": expression,
        "required_features": [],
        "attribute_schema_digest": sha256_bytes(b"empty"),
        "policy_revision": "7",
    }
    scope = {**body, "scope_digest": domain_digest(DATA_SCOPE_DOMAIN, body)}
    data_scope_result = evaluate_data_scope(scope, environment)
    assert data_scope_result.value is True
    assert data_scope_result.instructions == 3
    with pytest.raises(OracleError, match="instruction budget"):
        evaluate_data_scope(scope, environment, max_instructions=2)
    with pytest.raises(OracleError, match="max_instructions"):
        evaluate_data_scope(
            scope,
            environment,
            max_instructions=DATA_SCOPE_MAX_INSTRUCTIONS + 1,
        )
    with pytest.raises(OracleError, match="runtime time budget"):
        evaluate_data_scope(scope, environment, clock=SteppedClock())


def test_rbac_accepted_projection_recomputes_every_digest_and_source() -> None:
    cases, _ = fresh_documents()
    rbac_cases = [
        case
        for case in cases["cases"]
        if case["operation"] == "rbac_compile" and case["expected"]["accepted"]
    ]
    assert len(rbac_cases) == 12
    for case in rbac_cases:
        payload, projection = rbac_projection(case)
        fragment = projection["fragment"]
        normalized = normalize_rbac_input(payload)
        assert projection["rbac_input_digest"] == independent_domain_digest(
            INDEPENDENT_RBAC_DOMAINS["input"],
            [
                {
                    "scope": normalized["scope"],
                    "role_definitions": normalized["role_definitions"],
                    "role_bindings": normalized["role_bindings"],
                }
            ],
        )
        assert case["expected"]["digest"] == independent_domain_digest(
            INDEPENDENT_RBAC_DOMAINS["fragment"], fragment
        )
        roles = {role["role_id"]: role for role in normalized["role_definitions"]}
        bindings = {
            binding["role_binding_id"]: binding
            for binding in normalized["role_bindings"]
        }
        for rule in fragment["rules"]:
            assert set(rule) == {
                "rule_id",
                "rule_revision",
                "rule_origin",
                "effect",
                "principal_selector",
                "actions",
                "resource_types",
                "conditions",
                "data_scope",
                "field_projection",
                "approval_template_id",
                "approval_template_revision",
                "source_role_binding_id",
                "source_role_binding_revision",
                "source_role_definition_revision",
                "source_permission_id",
                "source_scope",
                "source_revision",
                "source_digest",
                "not_before",
                "expires_at",
                "required_features",
            }
            binding = bindings[rule["source_role_binding_id"]]
            role = roles[binding["role_id"]]
            permission = next(
                item
                for item in role["permissions"]
                if item["permission_id"] == rule["source_permission_id"]
            )
            rule_preimage = {
                "scope_key": normalized["scope"]["scope_key"],
                "role_binding_id": binding["role_binding_id"],
                "role_binding_revision": binding["role_binding_revision"],
                "role_id": role["role_id"],
                "role_definition_revision": role["role_revision"],
                "permission_id": permission["permission_id"],
            }
            expected_rule_id = independent_rbac_rule_id(rule_preimage)
            assert rule["rule_id"] == expected_rule_id
            assert rule["rule_revision"] == binding["role_binding_revision"]
            assert rule["rule_origin"] == "ROLE_BINDING"
            assert rule["effect"] == "ALLOW"
            assert rule["principal_selector"] == binding["principal_selector"]
            assert rule["actions"] == permission["actions"]
            assert rule["resource_types"] == permission["resource_types"]
            assert rule["conditions"] == permission["conditions"]
            assert rule["data_scope"] == permission["data_scope"]
            assert rule["field_projection"] == permission["field_projection"]
            required_features = set(
                []
                if permission["data_scope"] is None
                else permission["data_scope"]["required_features"]
            )
            required_features.update(
                independent_condition_features(permission["conditions"])
            )
            assert rule["required_features"] == sorted(
                required_features, key=rfc8785.dumps
            )
            assert rule["source_role_binding_revision"] == binding["role_binding_revision"]
            assert rule["source_role_definition_revision"] == role["role_revision"]
            assert rule["source_scope"] == normalized["scope"]
            assert rule["source_revision"] == binding["role_binding_revision"]
            source = {
                "scope": normalized["scope"],
                "role_definition": role,
                "role_binding": binding,
                "permission": permission,
            }
            assert rule["source_digest"] == independent_domain_digest(
                INDEPENDENT_RBAC_DOMAINS["source"], source
            )


@pytest.mark.parametrize(
    "case_id",
    [
        "rbac.compile.condition-actor-source",
        "rbac.compile.condition-delegation-source",
        "rbac.compile.condition-time-before",
    ],
)
def test_rbac_general_conditions_are_preserved_without_data_scope_features(case_id) -> None:
    cases, _ = fresh_documents()
    case = case_by_id(cases, case_id)
    payload, projection = rbac_projection(case)
    permission = payload["role_definitions"][0]["permissions"][0]
    rules = projection["fragment"]["rules"]
    assert len(rules) == 1
    rule = rules[0]
    assert rule["rule_origin"] == "ROLE_BINDING"
    assert rule["effect"] == "ALLOW"
    assert rule["conditions"] == permission["conditions"]
    assert rfc8785.dumps(rule["conditions"]) == rfc8785.dumps(permission["conditions"])
    assert rule["required_features"] == []


def test_rbac_cardinality_stability_and_inactive_input_effects() -> None:
    cases, _ = fresh_documents()
    control = case_by_id(cases, "rbac.compile.accepted-control")
    _, projection = rbac_projection(control)
    rules = projection["fragment"]["rules"]
    assert rules == sorted(rules, key=rfc8785.dumps)
    pairs = {
        (rule["source_role_binding_id"], rule["source_permission_id"])
        for rule in rules
    }
    assert pairs == {
        ("orders-binding", "read-orders"),
        ("orders-binding", "list-orders"),
        ("audit-binding", "read-reports"),
    }
    assert len(rules) == len(pairs)

    control_payload, control_projection = rbac_projection(control)
    assert evaluate("rbac_compile", control_payload) == evaluate_case(control)
    list_permission = next(
        permission
        for role in control_payload["role_definitions"]
        for permission in role["permissions"]
        if permission["permission_id"] == "list-orders"
    )
    list_rule = next(
        rule for rule in rules if rule["source_permission_id"] == "list-orders"
    )
    assert list_permission["data_scope"] is not None
    assert list_rule["data_scope"] == list_permission["data_scope"]
    expected_features = set(list_permission["data_scope"]["required_features"])
    expected_features.update(
        independent_condition_features(list_permission["conditions"])
    )
    assert list_rule["required_features"] == sorted(
        expected_features, key=rfc8785.dumps
    )

    mutated = case_by_id(cases, "rbac.compile.inactive-input-digest-mutation")
    mutated_payload, mutated_projection = rbac_projection(mutated)
    assert mutated_projection["fragment"] == control_projection["fragment"]
    assert mutated_projection["rbac_input_digest"] != control_projection["rbac_input_digest"]
    assert mutated_payload["role_definitions"] != control_payload["role_definitions"]

    original = case_by_id(cases, "rbac.compile.permutation-original")
    reordered = case_by_id(cases, "rbac.compile.permutation-reordered")
    assert original["input_base64"] != reordered["input_base64"]
    assert evaluate_case(original).canonical == evaluate_case(reordered).canonical

    no_rules = case_by_id(cases, "rbac.compile.disabled-revoked-inactive")
    no_rules_payload, no_rules_projection = rbac_projection(no_rules)
    assert no_rules_projection["fragment"]["rules"] == []
    future_role = next(
        role
        for role in no_rules_payload["role_definitions"]
        if role["role_id"] == "future-reader"
    )
    future_binding = next(
        binding
        for binding in no_rules_payload["role_bindings"]
        if binding["role_binding_id"] == "future-binding"
    )
    assert future_role["state"] == "ACTIVE"
    assert future_role["permissions"]
    assert future_binding["state"] == "ACTIVE"
    assert future_role["not_before"] > no_rules_payload["evaluated_at"]
    assert future_binding["not_before"] > no_rules_payload["evaluated_at"]
    normalized_rules = normalize_rbac_input(no_rules_payload)
    without_future = deepcopy(normalized_rules)
    without_future["role_definitions"] = [
        role
        for role in without_future["role_definitions"]
        if role["role_id"] != "future-reader"
    ]
    without_future["role_bindings"] = [
        binding
        for binding in without_future["role_bindings"]
        if binding["role_binding_id"] != "future-binding"
    ]
    digest_without_future = independent_domain_digest(
        INDEPENDENT_RBAC_DOMAINS["input"],
        [
            {
                "scope": without_future["scope"],
                "role_definitions": without_future["role_definitions"],
                "role_bindings": without_future["role_bindings"],
            }
        ],
    )
    assert no_rules_projection["rbac_input_digest"] != digest_without_future

    second_scope = rbac_projection(
        case_by_id(cases, "rbac.compile.second-scope-rule-id")
    )[1]
    first_scope = rbac_projection(original)[1]
    assert first_scope["fragment"]["rules"][0]["source_role_binding_id"] == "document-binding"
    assert second_scope["fragment"]["rules"][0]["source_role_binding_id"] == "document-binding"
    assert (
        first_scope["fragment"]["rules"][0]["rule_id"]
        != second_scope["fragment"]["rules"][0]["rule_id"]
    )


def test_rbac_inactive_binding_relationships_are_validated_before_filtering() -> None:
    cases, _ = fresh_documents()
    defects = {
        "missing-role": "OBJECT_RELATION_MUTATION",
        "revision-drift": "OBJECT_RELATION_MUTATION",
        "cross-scope": "OBJECT_RELATION_MUTATION",
        "outside-role-validity": "BUDGET_BOUNDARY",
    }
    expected_ids = {
        f"rbac.compile.reject.{state}-{defect}"
        for state in ("disabled", "revoked", "expired", "future")
        for defect in defects
    }
    actual_ids = {
        case["case_id"]
        for case in cases["cases"]
        if case["case_id"].startswith("rbac.compile.reject.")
    }
    assert actual_ids == expected_ids
    for case_id in sorted(expected_ids):
        case = case_by_id(cases, case_id)
        assert case["expected"]["accepted"] is False
        result = evaluate_case(case)
        assert result.accepted is False
        assert result.error_code == "invalid_request"
        assert result.canonical is None and result.digest is None
        assert result.side_effect_count == 0


def test_rbac_valid_inactive_or_not_effective_bindings_produce_no_rules() -> None:
    scope = {
        "scope_type": "TENANT",
        "tenant_id": "acme",
        "caller_id": None,
        "scope_key": "tenant:acme",
    }
    permission = {
        "permission_id": "read-orders",
        "actions": ["urn:omni:action:foundation:read"],
        "resource_types": ["urn:omni:resource:foundation:order"],
        "conditions": None,
        "data_scope": None,
        "field_projection": None,
    }
    states = {
        "DISABLED": ("2026-01-01T00:00:00.000Z", "2026-12-15T00:00:00.000Z"),
        "REVOKED": ("2026-01-01T00:00:00.000Z", "2026-12-15T00:00:00.000Z"),
        "expired": ("2026-01-01T00:00:00.000Z", "2026-11-01T00:00:00.000Z"),
        "future": ("2026-12-01T00:00:00.000Z", "2026-12-15T00:00:00.000Z"),
    }
    for label, (not_before, expires_at) in states.items():
        state = label if label in {"DISABLED", "REVOKED"} else "ACTIVE"
        payload = {
            "scope": deepcopy(scope),
            "policy_revision": "9",
            "evaluated_at": "2026-11-30T10:00:00.000Z",
            "role_definitions": [
                {
                    "role_id": "relation-reader",
                    "role_revision": "3",
                    "scope": deepcopy(scope),
                    "state": "ACTIVE",
                    "permissions": [deepcopy(permission)],
                    "not_before": "2026-01-01T00:00:00.000Z",
                    "expires_at": "2026-12-15T00:00:00.000Z",
                }
            ],
            "role_bindings": [
                {
                    "role_binding_id": "relation-binding",
                    "role_binding_revision": "4",
                    "role_id": "relation-reader",
                    "role_definition_revision": "3",
                    "scope": deepcopy(scope),
                    "state": state,
                    "principal_selector": {"kind": "USER_ID", "value": "user-1"},
                    "not_before": not_before,
                    "expires_at": expires_at,
                }
            ],
        }
        result = evaluate("rbac_compile", payload)
        assert result.accepted is True, label
        assert result.material["fragment"]["rules"] == []
        normalized = normalize_rbac_input(payload)
        assert result.material["rbac_input_digest"] == independent_domain_digest(
            INDEPENDENT_RBAC_DOMAINS["input"],
            [
                {
                    "scope": normalized["scope"],
                    "role_definitions": normalized["role_definitions"],
                    "role_bindings": normalized["role_bindings"],
                }
            ],
        )

    cases, _ = fresh_documents()
    fixture = case_by_id(cases, "rbac.compile.disabled-revoked-inactive")
    fixture_payload = json.loads(decode_base64(fixture["input_base64"]))
    revoked_binding = next(
        binding
        for binding in fixture_payload["role_bindings"]
        if binding["role_binding_id"] == "revoked-binding"
    )
    revoked_role = next(
        role
        for role in fixture_payload["role_definitions"]
        if role["role_id"] == revoked_binding["role_id"]
    )
    assert revoked_binding["state"] == "REVOKED"
    assert revoked_role["state"] == "REVOKED"
    assert revoked_role["role_revision"] == revoked_binding["role_definition_revision"]


def test_rbac_permission_declaration_order_changes_digests_but_not_rule_order() -> None:
    cases, _ = fresh_documents()
    original_case = case_by_id(cases, "rbac.compile.permission-order-original")
    reversed_case = case_by_id(cases, "rbac.compile.permission-order-reversed")
    assert original_case["input_sha256"] != reversed_case["input_sha256"]
    original_payload, original_projection = rbac_projection(original_case)
    reversed_payload, reversed_projection = rbac_projection(reversed_case)
    original_permissions = original_payload["role_definitions"][0]["permissions"]
    reversed_permissions = reversed_payload["role_definitions"][0]["permissions"]
    assert [item["permission_id"] for item in original_permissions] == [
        "edit-document",
        "read-document",
    ]
    assert [item["permission_id"] for item in reversed_permissions] == [
        "read-document",
        "edit-document",
    ]
    assert normalize_rbac_input(original_payload)["role_definitions"][0]["permissions"] == original_permissions
    assert normalize_rbac_input(reversed_payload)["role_definitions"][0]["permissions"] == reversed_permissions

    original_rules = original_projection["fragment"]["rules"]
    reversed_rules = reversed_projection["fragment"]["rules"]
    assert original_rules == sorted(original_rules, key=rfc8785.dumps)
    assert reversed_rules == sorted(reversed_rules, key=rfc8785.dumps)
    original_sources = {
        rule["source_permission_id"]: rule["source_digest"] for rule in original_rules
    }
    reversed_sources = {
        rule["source_permission_id"]: rule["source_digest"] for rule in reversed_rules
    }
    assert set(original_sources) == {"edit-document", "read-document"}
    assert set(reversed_sources) == set(original_sources)
    assert all(
        original_sources[permission_id] != reversed_sources[permission_id]
        for permission_id in original_sources
    )
    assert original_projection["rbac_input_digest"] != reversed_projection["rbac_input_digest"]
    assert original_case["expected"]["digest"] != reversed_case["expected"]["digest"]
    assert original_case["expected"]["canonical_base64"] != reversed_case["expected"]["canonical_base64"]


def test_rbac_rejections_are_closed_without_outputs_or_effects() -> None:
    cases, _ = fresh_documents()
    rejected = [
        case
        for case in cases["cases"]
        if case["operation"] == "rbac_compile" and not case["expected"]["accepted"]
    ]
    assert len(rejected) == 28
    for case in rejected:
        result = evaluate_case(case)
        assert result.accepted is False
        assert result.error_code == "invalid_request"
        assert result.canonical is None
        assert result.digest is None
        assert result.side_effect_count == 0


def test_rbac_structure_and_permission_budgets_fail_closed() -> None:
    assert RBAC_STRUCTURE_DEPTH_BUDGET == 24
    assert RBAC_STRUCTURE_CONTAINER_BUDGET == 16384
    assert RBAC_MAX_ROLE_PERMISSIONS == 1024
    cases, _ = fresh_documents()
    overflow = case_by_id(cases, "rbac.compile.permissions-over-boundary")
    payload = json.loads(decode_base64(overflow["input_base64"]))
    assert len(payload["role_definitions"][0]["permissions"]) == 1025
    assert evaluate("rbac_compile", payload).error_code == "invalid_request"

    control = case_by_id(cases, "rbac.compile.accepted-control")
    deep = rbac_projection(control)[0]
    nested: dict = {}
    cursor = nested
    for _ in range(RBAC_STRUCTURE_DEPTH_BUDGET + 1):
        cursor["nested"] = {}
        cursor = cursor["nested"]
    deep["role_definitions"][1]["permissions"][0]["conditions"] = nested
    assert evaluate("rbac_compile", deep).error_code == "invalid_request"


def _replace_rbac_canonical(case: dict, mutator) -> None:
    value = json.loads(decode_base64(case["expected"]["canonical_base64"]))
    mutator(value)
    case["expected"]["canonical_base64"] = base64.b64encode(
        rfc8785.dumps(value)
    ).decode("ascii")


@pytest.mark.parametrize(
    "mutator",
    [
        lambda case: case.__setitem__("input_sha256", "sha256:" + "0" * 64),
        lambda case: _replace_rbac_canonical(
            case,
            lambda value: value["fragment"]["rules"][0].__setitem__(
                "rule_id", "rb-" + "0" * 64
            ),
        ),
        lambda case: _replace_rbac_canonical(
            case,
            lambda value: value["fragment"]["rules"][0].__setitem__(
                "source_digest", "sha256:" + "0" * 64
            ),
        ),
        lambda case: case["expected"].__setitem__("digest", "sha256:" + "0" * 64),
        lambda case: case["expected"].update(
            accepted=False, canonical_base64=None, digest=None, error_code="invalid_request"
        ),
        lambda case: case["expected"].__setitem__("error_code", "integrity_error"),
        lambda case: case["expected"]["side_effects"].append("business_write"),
    ],
)
def test_rbac_self_consistent_fields_cannot_be_tampered(mutator) -> None:
    cases, matrix = fresh_documents()
    case = case_by_id(cases, "rbac.compile.accepted-control")
    mutator(case)
    with pytest.raises((FixtureError, RunFailure)):
        run_document(cases, matrix)


def test_rbac_raw_byte_tampering_fails_even_when_the_input_hash_is_updated(tmp_path) -> None:
    cases, _ = fresh_documents()
    case = case_by_id(cases, "rbac.compile.accepted-control")
    raw = decode_base64(case["input_base64"]) + b" "
    case["input_base64"] = base64.b64encode(raw).decode("ascii")
    case["input_sha256"] = sha256_bytes(raw)
    mutated = tmp_path / "cases.json"
    mutated.write_text(json.dumps(cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(FixtureError, match="case document digest"):
        run_fixture(mutated, MATRIX_PATH)


@pytest.mark.parametrize(
    "mutator",
    [
        lambda cases: cases["cases"][0].__setitem__("input_sha256", "sha256:" + "0" * 64),
        lambda cases: cases["cases"][0]["expected"].__setitem__("canonical_base64", "e30="),
        lambda cases: cases["cases"][0]["expected"].__setitem__("digest", "sha256:" + "0" * 64),
        lambda cases: cases["cases"][0]["expected"].__setitem__("accepted", False),
        lambda cases: cases["cases"][0]["expected"].__setitem__("error_code", "integrity_error"),
        lambda cases: cases["cases"][0]["expected"]["side_effects"].append("business_write"),
        lambda cases: cases["cases"][0].__setitem__("zero_side_effects", False),
        lambda cases: cases["cases"][0].__setitem__("result_kind", "RBAC"),
    ],
)
def test_self_consistent_fields_cannot_be_tampered_in_isolation(mutator) -> None:
    cases, matrix = fresh_documents()
    mutator(cases)
    with pytest.raises((FixtureError, RuntimeError)):
        run_document(cases, matrix)


def test_data_scope_secondary_hash_golden_is_rejected() -> None:
    cases, matrix = fresh_documents()
    target = case_by_id(cases, "data-scope.digest.accepted-control")
    full_value = json.loads(decode_base64(target["expected"]["canonical_base64"]))
    target["expected"]["digest"] = domain_digest(DATA_SCOPE_DOMAIN, full_value)
    with pytest.raises(RuntimeError, match="expected mismatch"):
        run_document(cases, matrix)


def test_permutation_cases_cannot_share_the_same_input() -> None:
    cases, matrix = fresh_documents()
    first = case_by_id(cases, "data-scope.validate.string-set-noncanonical-input")
    duplicate = case_by_id(cases, "data-scope.validate.string-set-canonical-permutation")
    duplicate["input_base64"] = first["input_base64"]
    duplicate["input_sha256"] = first["input_sha256"]
    with pytest.raises(FixtureError, match="duplicates an earlier operation/input pair"):
        run_document(cases, matrix)


def test_raw_byte_tampering_fails_the_file_anchor_even_when_input_hash_is_updated(tmp_path) -> None:
    cases, _ = fresh_documents()
    target = cases["cases"][0]
    raw = decode_base64(target["input_base64"]) + b" "
    target["input_base64"] = base64.b64encode(raw).decode("ascii")
    target["input_sha256"] = sha256_bytes(raw)
    mutated = tmp_path / "cases.json"
    mutated.write_text(json.dumps(cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(FixtureError, match="case document digest"):
        run_fixture(mutated, MATRIX_PATH)


def test_case_and_matrix_anchor_cannot_be_rewritten_together(tmp_path) -> None:
    cases, matrix = fresh_documents()
    target = cases["cases"][0]
    raw = decode_base64(target["input_base64"]) + b" "
    target["input_base64"] = base64.b64encode(raw).decode("ascii")
    target["input_sha256"] = sha256_bytes(raw)
    mutated_cases = tmp_path / "cases.json"
    mutated_cases.write_text(json.dumps(cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    matrix["cases"]["sha256"] = sha256_bytes(mutated_cases.read_bytes())
    mutated_matrix = tmp_path / "matrix.json"
    mutated_matrix.write_text(json.dumps(matrix, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(FixtureError, match="source-frozen oracle anchor"):
        run_fixture(mutated_cases, mutated_matrix)


def test_semantic_import_graph_excludes_every_production_package() -> None:
    forbidden = ("foundation_contract", "foundation_sdk", "foundation-sdk", "@foundation/sdk-core")
    for path in sorted(ORACLE.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
        assert not any(name == item or name.startswith(item + ".") for name in imported for item in forbidden), path


def test_runtime_import_guard_allows_the_full_oracle_run() -> None:
    script = """
import importlib.abc
import sys

class ProductionImportGuard(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'foundation_contract' or fullname.startswith('foundation_contract.') or fullname == 'foundation_sdk' or fullname.startswith('foundation_sdk.'):
            raise RuntimeError('oracle attempted to import production code: ' + fullname)
        return None

sys.meta_path.insert(0, ProductionImportGuard())
from pathlib import Path
from policy.semantic_oracle.runner import run_fixture
report = run_fixture(Path('conformance/policy/semantic_oracle/cases.json'), Path('conformance/policy/semantic_oracle/matrix.json'))
assert report['status'] == 'PASS'
assert report['side_effect_count'] == 0
"""
    environment = dict(os.environ, PYTHONPATH=str(CONFORMANCE), PYTHONDONTWRITEBYTECODE="1")
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=REPOSITORY,
        env=environment,
        text=True,
        capture_output=True,
    )
    assert completed.returncode == 0, completed.stderr


def test_oracle_is_outside_both_python_and_npm_distribution_roots() -> None:
    for root in (
        REPOSITORY / "sdks/python/src",
        REPOSITORY / "sdks/typescript/src",
        REPOSITORY / "contract/src",
    ):
        with pytest.raises(ValueError):
            ORACLE.relative_to(root)
    pyproject = tomllib.loads((REPOSITORY / "sdks/python/pyproject.toml").read_text(encoding="utf-8"))
    wheel_packages = pyproject["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"]
    sdist_include = pyproject["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
    assert wheel_packages == ["src/foundation_sdk"]
    assert all(item.startswith(("/pyproject.toml", "/src/foundation_sdk")) for item in sdist_include)
    package = load_json(REPOSITORY / "sdks/typescript/package.json")
    assert all(item in {"README.md"} or item.startswith("dist/") for item in package["files"])
    assert "semantic_oracle" not in "\n".join(wheel_packages + sdist_include + package["files"])
