from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

import policy.semantic_oracle.jsonio as oracle_jsonio
import policy.semantic_oracle.rbac as oracle_rbac
import pytest
import rfc8785
import tomllib
from jsonschema import Draft202012Validator
from policy.oracle.reference_evaluator import (
    EvaluationError,
    evaluate_s05_04,
    evaluate_s05_04_outcome,
    evaluate_s05_05,
    evaluate_s05_05_outcome,
)
from policy.semantic_oracle.canonical import canonical_bytes, decode_base64, domain_digest, encode_base64, sha256_bytes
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
    EFFECTIVE_ACTION_DESCRIPTOR_DOMAIN,
    MANIFEST_SET_DOMAIN,
    POLICY_BUNDLE_DOMAIN,
    POLICY_COMPOSITION_DOMAIN,
    POLICY_FRAGMENT_DOMAIN,
    RBAC_STRUCTURE_CONTAINER_BUDGET,
    RBAC_STRUCTURE_DEPTH_BUDGET,
    ArrayObservation,
    compile_rbac,
    load_array_order_contract,
    normalize_array,
    normalize_array_path,
    normalize_effective_action_descriptor,
    normalize_policy_bundle,
    normalize_policy_fragment,
    normalize_policy_rbac_input,
    normalize_policy_rbac_inputs,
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
    POLICY_EXPR_MAX_FANOUT,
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
    validate_data_scope,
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
    "rbac_compile": POLICY_FRAGMENT_DOMAIN,
}
RESULT_KINDS = {
    "policy_scope_validate": "POLICY_SCOPE",
    "policy_expr_validate": "POLICY_EXPR",
    "data_scope_validate": "DATA_SCOPE_VALUE",
    "data_scope_digest": "DATA_SCOPE_DIGEST",
    "data_scope_compile": "DATA_SCOPE_PLAN",
    "rbac_compile": "RBAC_COMPILATION",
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


def test_case_and_matrix_schemas_are_closed_and_current() -> None:
    cases = load_json(CASE_PATH)
    matrix = load_json(MATRIX_PATH)
    case_validator = Draft202012Validator(load_json(CASE_SCHEMA_PATH))
    case_validator.validate(cases)
    Draft202012Validator(load_json(MATRIX_SCHEMA_PATH)).validate(matrix)
    assert len(cases["cases"]) == 62
    assert sum(case["expected"]["accepted"] for case in cases["cases"]) == 19
    assert sum(not case["expected"]["accepted"] for case in cases["cases"]) == 43
    assert len({case["input_sha256"] for case in cases["cases"]}) == 62
    for case in cases["cases"]:
        assert case["result_kind"] == RESULT_KINDS[case["operation"]]
    assert set(
        load_json(CASE_SCHEMA_PATH)["$defs"]["case"]["properties"]["result_kind"][
            "enum"
        ]
    ) == {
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
        "cases": 62,
        "accepted": 19,
        "rejected": 43,
        "by_family": {
            "policy_scope": {"accepted": 4, "rejected": 3, "total": 7},
            "policy_expr": {"accepted": 6, "rejected": 19, "total": 25},
            "data_scope": {"accepted": 6, "rejected": 13, "total": 19},
            "rbac_compilation": {
                "accepted": 3,
                "rejected": 8,
                "total": 11,
            },
        },
        "side_effect_count": 0,
        "feature_catalog": {
            "contract_version": "1.0",
            "sha256": "sha256:f46f2483944267e63d5a074e6941e576f4aafdbbe19b61e30a5d73ed8b8411ff",
            "supported_features": [
                "approval-grant-v1",
                "policy-ast-v1",
                "policy-rbac-v1",
                "resource-attributes-v1",
                "resource-instance-digest-v1",
            ],
        },
    }


def test_accepted_goldens_are_canonical_and_domain_digests_recompute_independently() -> (
    None
):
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
            assert (
                domain_digest(POLICY_FRAGMENT_DOMAIN, json.loads(canonical)["fragment"])
                == expected["digest"]
            )
        else:
            domain = DOMAINS[case["operation"]]
            recomputed = (
                "sha256:"
                + hashlib.sha256(
                    domain.encode("ascii") + b"\x00" + canonical
                ).hexdigest()
            )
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
def test_committed_embedded_digest_tamper_fixtures_reject_with_empty_output(
    case_id,
) -> None:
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
    with pytest.raises(
        StrictJsonError, match="duplicate JSON object member: scope_type"
    ):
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
    matrix_item = next(
        item
        for item in matrix["matrices"]
        if item["matrix_id"] == "matrix.policy_scope"
    )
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
def test_duplicate_json_members_are_rejected_by_shared_file_loader(
    tmp_path, filename, raw
) -> None:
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
def test_f08_committed_malformed_inputs_fail_closed_without_partial_output(
    case_id,
) -> None:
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


def test_strict_decoder_maps_parser_recursion_error_to_closed_failure(
    monkeypatch,
) -> None:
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
def test_f09_committed_number_inputs_fail_closed_without_partial_output(
    case_id,
) -> None:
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
    result = evaluate(
        "policy_expr_validate", {"value": expression, "resource_attribute_types": {}}
    )
    assert result.accepted is False
    assert result.error_code == "invalid_request"
    assert result.canonical is None and result.digest is None


def test_string_set_orders_by_complete_element_jcs_bytes_and_preserves_balance() -> (
    None
):
    cases, _ = fresh_documents()
    noncanonical_case = case_by_id(cases, "expr.string-set.noncanonical-input")
    permutation_case = case_by_id(cases, "expr.string-set.canonical-permutation")
    assert noncanonical_case["input_sha256"] != permutation_case["input_sha256"]
    canonical = evaluate_case(noncanonical_case)
    permuted = evaluate_case(permutation_case)
    assert canonical.canonical == permuted.canonical
    assert canonical.digest == permuted.digest
    assert canonical.material["args"][1]["value"] == ["Z", "\n"]

    noncanonical_case = case_by_id(
        cases, "data-scope.validate.string-set-noncanonical-input"
    )
    permutation_case = case_by_id(
        cases, "data-scope.validate.string-set-canonical-permutation"
    )
    assert noncanonical_case["input_sha256"] != permutation_case["input_sha256"]
    canonical = evaluate_case(noncanonical_case)
    permuted = evaluate_case(permutation_case)
    assert canonical.canonical == permuted.canonical
    assert canonical.digest == permuted.digest


def test_and_order_scope_relations_and_data_features_fail_at_the_precise_boundary() -> (
    None
):
    cases, _ = fresh_documents()
    assert (
        evaluate_case(case_by_id(cases, "expr.and.relation-order-mutation")).error_code
        == "invalid_request"
    )
    assert (
        evaluate_case(case_by_id(cases, "scope.tenant.scope-key-mutation")).error_code
        == "invalid_request"
    )
    assert (
        evaluate_case(case_by_id(cases, "scope.caller.cross-scope-mapping")).error_code
        == "invalid_request"
    )
    assert (
        evaluate_case(
            case_by_id(cases, "data-scope.validate.required-feature-mutation")
        ).error_code
        == "integrity_error"
    )
    assert (
        evaluate_case(
            case_by_id(cases, "data-scope.compile.mapping-extra-mutation")
        ).error_code
        == "integrity_error"
    )
    assert (
        evaluate_case(case_by_id(cases, "expr.or.fanout-plus-one")).error_code
        == "invalid_request"
    )
    assert (
        evaluate_case(
            case_by_id(cases, "data-scope.validate.fanout-plus-one")
        ).error_code
        == "invalid_request"
    )
    for suffix in ("hyphen-mutation", "dot-mutation", "over-boundary"):
        assert (
            evaluate_case(
                case_by_id(cases, f"expr.resource-attribute.{suffix}")
            ).error_code
            == "invalid_request"
        )
    for suffix in ("hyphen", "dot", "over-boundary"):
        assert (
            evaluate_case(
                case_by_id(cases, f"data-scope.validate.resource-attribute-{suffix}")
            ).error_code
            == "invalid_request"
        )


def test_data_scope_available_features_use_the_catalog_without_changing_derived_requirements() -> (
    None
):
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


def test_data_scope_duplicate_conflicting_and_missing_feature_sets_fail_closed() -> (
    None
):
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
    duplicate_required["value"]["required_features"].extend(
        [
            "approval-grant-v1",
            "approval-grant-v1",
        ]
    )
    assert (
        evaluate("data_scope_compile", duplicate_required).error_code
        == "invalid_request"
    )

    extra_mapping = deepcopy(payload)
    extra_mapping["field_mapping"]["fields"]["owner_name"] = "STRING"
    assert evaluate("data_scope_compile", extra_mapping).error_code == "integrity_error"


def test_feature_catalog_is_dynamic_and_derivation_tracks_sources_and_operators(
    tmp_path,
) -> None:
    current = load_feature_catalog()
    assert current.path == str(DEFAULT_CATALOG.resolve())
    assert current.sha256 == sha256_bytes(DEFAULT_CATALOG.read_bytes())
    assert current.supported_features == frozenset(
        {
            "approval-grant-v1",
            "policy-ast-v1",
            "policy-rbac-v1",
            "resource-attributes-v1",
            "resource-instance-digest-v1",
        }
    )
    assert set(DATA_SCOPE_OPERATOR_FEATURES) == DATA_SCOPE_OPERATORS

    expression = {
        "op": "AND",
        "args": [
            {
                "op": "EQ",
                "args": [
                    {"kind": "ATTR", "source": "RESOURCE_INSTANCE", "name": "digest"},
                    {
                        "kind": "LITERAL",
                        "type": "STRING",
                        "value": "sha256:" + "2" * 64,
                    },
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


def test_all_data_scope_entrypoints_require_exact_referenced_attribute_mapping(
    tmp_path,
) -> None:
    catalog_document = load_json(DEFAULT_CATALOG)
    if "resource-attributes-v1" not in catalog_document["features"]:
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


@pytest.mark.parametrize(
    "mutator",
    [
        lambda cases: cases["cases"][0].__setitem__(
            "input_sha256", "sha256:" + "0" * 64
        ),
        lambda cases: cases["cases"][0]["expected"].__setitem__(
            "canonical_base64", "e30="
        ),
        lambda cases: cases["cases"][0]["expected"].__setitem__(
            "digest", "sha256:" + "0" * 64
        ),
        lambda cases: cases["cases"][0]["expected"].__setitem__("accepted", False),
        lambda cases: cases["cases"][0]["expected"].__setitem__(
            "error_code", "integrity_error"
        ),
        lambda cases: cases["cases"][0]["expected"]["side_effects"].append(
            "business_write"
        ),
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
    duplicate = case_by_id(
        cases, "data-scope.validate.string-set-canonical-permutation"
    )
    duplicate["input_base64"] = first["input_base64"]
    duplicate["input_sha256"] = first["input_sha256"]
    with pytest.raises(
        FixtureError, match="duplicates an earlier operation/input pair"
    ):
        run_document(cases, matrix)


def test_raw_byte_tampering_fails_the_file_anchor_even_when_input_hash_is_updated(
    tmp_path,
) -> None:
    cases, _ = fresh_documents()
    target = cases["cases"][0]
    raw = decode_base64(target["input_base64"]) + b" "
    target["input_base64"] = base64.b64encode(raw).decode("ascii")
    target["input_sha256"] = sha256_bytes(raw)
    mutated = tmp_path / "cases.json"
    mutated.write_text(
        json.dumps(cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(FixtureError, match="case document digest"):
        run_fixture(mutated, MATRIX_PATH)


def test_case_and_matrix_anchor_cannot_be_rewritten_together(tmp_path) -> None:
    cases, matrix = fresh_documents()
    target = cases["cases"][0]
    raw = decode_base64(target["input_base64"]) + b" "
    target["input_base64"] = base64.b64encode(raw).decode("ascii")
    target["input_sha256"] = sha256_bytes(raw)
    mutated_cases = tmp_path / "cases.json"
    mutated_cases.write_text(
        json.dumps(cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    matrix["cases"]["sha256"] = sha256_bytes(mutated_cases.read_bytes())
    mutated_matrix = tmp_path / "matrix.json"
    mutated_matrix.write_text(
        json.dumps(matrix, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    with pytest.raises(FixtureError, match="source-frozen oracle anchor"):
        run_fixture(mutated_cases, mutated_matrix)


def _rbac_scope() -> dict:
    return {
        "scope_type": "TENANT",
        "tenant_id": "acme",
        "caller_id": None,
        "scope_key": "tenant:acme",
    }


def _rbac_permission(permission_id: str = "read-orders") -> dict:
    return {
        "permission_id": permission_id,
        "actions": [
            "urn:omni:action:foundation:update",
            "urn:omni:action:foundation:read",
        ],
        "resource_types": [
            "urn:omni:resource:foundation:order",
            "urn:omni:resource:foundation:document",
        ],
        "conditions": None,
        "data_scope": None,
        "field_projection": {"fields": ["zeta", "alpha"]},
    }


def _rbac_payload() -> dict:
    scope = _rbac_scope()
    return {
        "scope": deepcopy(scope),
        "policy_revision": "9",
        "evaluated_at": "2026-11-30T10:00:00.000Z",
        "role_definitions": [
            {
                "role_id": "zeta-reader",
                "role_revision": "2",
                "scope": deepcopy(scope),
                "state": "ACTIVE",
                "permissions": [
                    _rbac_permission("second"),
                    _rbac_permission("first"),
                ],
                "not_before": None,
                "expires_at": None,
            },
            {
                "role_id": "alpha-reader",
                "role_revision": "1",
                "scope": deepcopy(scope),
                "state": "DISABLED",
                "permissions": [_rbac_permission("disabled")],
                "not_before": None,
                "expires_at": None,
            },
        ],
        "role_bindings": [
            {
                "role_binding_id": "zeta-binding",
                "role_binding_revision": "4",
                "role_id": "zeta-reader",
                "role_definition_revision": "2",
                "scope": deepcopy(scope),
                "state": "ACTIVE",
                "principal_selector": {"kind": "USER_ID", "value": "user-1"},
                "not_before": None,
                "expires_at": None,
            },
            {
                "role_binding_id": "alpha-binding",
                "role_binding_revision": "3",
                "role_id": "alpha-reader",
                "role_definition_revision": "1",
                "scope": deepcopy(scope),
                "state": "ACTIVE",
                "principal_selector": {"kind": "USER_ID", "value": "user-1"},
                "not_before": None,
                "expires_at": None,
            },
        ],
    }


def _rbac_nested_payload() -> dict:
    payload = _rbac_payload()
    permission = payload["role_definitions"][0]["permissions"][0]
    equality = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_INSTANCE", "name": "digest"},
            {
                "kind": "LITERAL",
                "type": "STRING",
                "value": "sha256:" + "2" * 64,
            },
        ],
    }
    membership = {
        "op": "IN",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {
                "kind": "LITERAL",
                "type": "STRING_SET",
                "value": ["tenant-a", "tenant-z"],
            },
        ],
    }
    canonical_condition = {
        "op": "AND",
        "args": sorted([equality, membership], key=rfc8785.dumps),
    }
    # AND/OR operands must already be canonical, so the raw input keeps their order and
    # only declares the nested unordered sets out of order.
    raw_condition = deepcopy(canonical_condition)
    for operand in raw_condition["args"]:
        if operand["op"] == "IN":
            operand["args"][1]["value"] = ["tenant-z", "tenant-a"]

    data_scope_body = {
        "scope_id": "orders-reader",
        "resource_type": "urn:omni:resource:foundation:order",
        "expression": canonical_condition,
        "required_features": ["resource-instance-digest-v1"],
        "attribute_schema_digest": sha256_bytes(b"owner_id:STRING"),
        "policy_revision": "9",
    }
    permission["conditions"] = raw_condition
    permission["data_scope"] = {
        **deepcopy(data_scope_body),
        "expression": deepcopy(raw_condition),
        "required_features": ["resource-instance-digest-v1"],
        "scope_digest": domain_digest(DATA_SCOPE_DOMAIN, data_scope_body),
    }
    return payload


def _effective_action_descriptor(
    action: str = "urn:omni:action:foundation:read",
    resource_type: str = "urn:omni:resource:foundation:order",
) -> dict:
    canonical_projection = {"fields": ["alpha", "zeta"]}
    body = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": action,
        "resource_type": resource_type,
        "declared_category": "CRITICAL_APPROVAL",
        "effective_category": "CRITICAL_APPROVAL",
        "effective_max_stale_ms": 0,
        "approval_template_id": "orders-approval",
        "approval_template_revision": "1",
        "oa_capability": "urn:omni:capability:foundation:approval.grant",
        "approval_request_action": "urn:omni:action:foundation:approval",
        "approval_request_field_projection": canonical_projection,
        "manifest_digest": "sha256:" + "3" * 64,
        "effective_revision": "1",
    }
    return {
        **body,
        "approval_request_field_projection": {"fields": ["zeta", "alpha"]},
        "action_descriptor_digest": domain_digest(
            EFFECTIVE_ACTION_DESCRIPTOR_DOMAIN, body
        ),
    }


def _local_action_descriptor(
    action: str,
    resource_type: str,
    manifest_digest: str = "sha256:" + "3" * 64,
) -> dict:
    body = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": action,
        "resource_type": resource_type,
        "declared_category": "LOCAL_READ",
        "effective_category": "LOCAL_READ",
        "effective_max_stale_ms": 5000,
        "approval_template_id": None,
        "approval_template_revision": None,
        "oa_capability": None,
        "approval_request_action": None,
        "approval_request_field_projection": None,
        "manifest_digest": manifest_digest,
        "effective_revision": "1",
    }
    return {
        **body,
        "action_descriptor_digest": domain_digest(
            EFFECTIVE_ACTION_DESCRIPTOR_DOMAIN, body
        ),
    }


def _fresh_action_descriptor(
    action: str,
    resource_type: str,
    manifest_digest: str,
) -> dict:
    body = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": action,
        "resource_type": resource_type,
        "declared_category": "LOCAL_WRITE",
        "effective_category": "FRESH_SENSITIVE",
        "effective_max_stale_ms": 0,
        "approval_template_id": None,
        "approval_template_revision": None,
        "oa_capability": None,
        "approval_request_action": None,
        "approval_request_field_projection": None,
        "manifest_digest": manifest_digest,
        "effective_revision": "1",
    }
    return {
        **body,
        "action_descriptor_digest": domain_digest(
            EFFECTIVE_ACTION_DESCRIPTOR_DOMAIN, body
        ),
    }


def _direct_rule(
    base_rule: dict,
    *,
    rule_id: str,
    action: str,
    resource_type: str,
    effect: str,
    approval_template: tuple[str, str] | None = None,
) -> dict:
    rule = deepcopy(base_rule)
    rule["rule_id"] = rule_id
    rule["rule_origin"] = "DIRECT"
    rule["rule_revision"] = "7"
    rule["effect"] = effect
    rule["actions"] = [action]
    rule["resource_types"] = [resource_type]
    rule["conditions"] = None
    rule["data_scope"] = None
    rule["field_projection"] = None
    rule["approval_template_id"] = (
        approval_template[0] if approval_template is not None else None
    )
    rule["approval_template_revision"] = (
        approval_template[1] if approval_template is not None else None
    )
    rule["source_role_binding_id"] = None
    rule["source_role_binding_revision"] = None
    rule["source_role_definition_revision"] = None
    rule["source_permission_id"] = None
    rule["source_revision"] = "7"
    rule["source_digest"] = "sha256:" + "c" * 64
    rule["required_features"] = (
        ["approval-grant-v1"] if effect == "APPROVAL_REQUIRED" else []
    )
    return rule


def _raw_nested_rule(rule: dict) -> dict:
    raw = deepcopy(rule)
    if raw["conditions"] is not None:
        for operand in raw["conditions"]["args"]:
            if operand["op"] == "IN":
                operand["args"][1]["value"].reverse()
    if raw["data_scope"] is not None:
        for operand in raw["data_scope"]["expression"]["args"]:
            if operand["op"] == "IN":
                operand["args"][1]["value"].reverse()
    if raw["field_projection"] is not None:
        raw["field_projection"]["fields"] = ["zeta", "alpha"]
    return raw


def _raw_policy_bundle(
    compilation,
    descriptors: list[dict] | None = None,
    rules: list[dict] | None = None,
) -> dict:
    scope = _rbac_scope()
    global_scope = {
        "scope_type": "GLOBAL",
        "tenant_id": None,
        "caller_id": None,
        "scope_key": "global",
    }
    dependencies = [
        {
            "scope": deepcopy(global_scope),
            "revision": "1",
            "digest": "sha256:" + "4" * 64,
            "rbac_input_digest": "sha256:" + "5" * 64,
        },
        {
            "scope": deepcopy(scope),
            "revision": "9",
            "digest": "sha256:" + "6" * 64,
            "rbac_input_digest": compilation.rbac_input_digest,
        },
    ]
    rule_inputs = (
        deepcopy(rules)
        if rules is not None
        else deepcopy(compilation.fragment["rules"])
    )
    descriptor_inputs = deepcopy(descriptors) if descriptors is not None else []
    if descriptors is None:
        seen_actions: set[str] = set()
        for rule in rule_inputs:
            for action in rule["actions"]:
                if action in seen_actions:
                    continue
                seen_actions.add(action)
                descriptor_inputs.append(
                    _local_action_descriptor(action, rule["resource_types"][0])
                )
    contract = load_array_order_contract()
    catalog = load_feature_catalog()
    normalized_rules = [
        oracle_rbac._normalize_policy_rule(rule, contract, catalog)
        for rule in rule_inputs
    ]
    normalized_rules = normalize_array_path(
        contract, "policy_bundle.rules", normalized_rules
    )
    normalized_descriptors = [
        normalize_effective_action_descriptor(descriptor, contract)
        for descriptor in descriptor_inputs
    ]
    normalized_descriptors = normalize_array_path(
        contract, "policy_bundle.effective_actions", normalized_descriptors
    )
    manifest_items = [
        {
            "manifest_digest": descriptor["manifest_digest"],
            "action": descriptor["action"],
        }
        for descriptor in normalized_descriptors
    ]
    manifest_items = sorted(
        manifest_items,
        key=lambda item: (item["manifest_digest"], item["action"]),
    )
    required_features = sorted(
        {feature for rule in rule_inputs for feature in rule["required_features"]},
        key=rfc8785.dumps,
    )
    normalized_body = {
        "schema": "omni.foundation.policy-bundle.v1",
        "contract_version": "1.0",
        "bundle_id": "orders-bundle",
        "scope": scope,
        "policy_revision": "9",
        "created_at": "2026-11-29T00:00:00.000Z",
        "not_before": "2026-11-30T00:00:00.000Z",
        "valid_until": "2026-12-31T00:00:00.000Z",
        "max_stale_ms": 5000,
        "default_effect": "DENY",
        "rbac_compiler_owner": "foundation",
        "rbac_compiler_version": "rbac-to-policy.v1",
        "rbac_compiler_revision": "1",
        "rbac_input_digest": compilation.rbac_input_digest,
        "policy_dependencies": dependencies,
        "rules": normalized_rules,
        "effective_actions": normalized_descriptors,
        "required_features": required_features,
        "manifest_set_digest": domain_digest(MANIFEST_SET_DOMAIN, manifest_items),
    }
    composition_body = {
        "scope": scope,
        "rbac_compiler_owner": normalized_body["rbac_compiler_owner"],
        "rbac_compiler_revision": normalized_body["rbac_compiler_revision"],
        "rbac_compiler_version": normalized_body["rbac_compiler_version"],
        "policy_dependencies": dependencies,
    }
    composition_digest = domain_digest(POLICY_COMPOSITION_DOMAIN, composition_body)
    body_with_composition = {
        **normalized_body,
        "composition_digest": composition_digest,
    }
    content_digest = domain_digest(POLICY_BUNDLE_DOMAIN, body_with_composition)
    raw = {
        **deepcopy(body_with_composition),
        "rules": [_raw_nested_rule(rule) for rule in reversed(rule_inputs)],
        "effective_actions": deepcopy(descriptor_inputs),
        # Current RBAC fixtures derive zero or one feature, so reversing is an
        # identity transform here. Multi-element ordering is asserted at the
        # manifest path boundary; public PolicyBundle vectors cover the product
        # feature closure.
        "required_features": list(reversed(required_features)),
        "content_digest": content_digest,
        "content_signatures": ["a.b.c"],
    }
    return raw


def test_rbac_manifest_preserves_ordered_members_and_normalizes_sets() -> None:
    payload = _rbac_payload()
    permission = payload["role_definitions"][0]["permissions"][0]
    declared_actions = list(permission["actions"])
    declared_resource_types = list(permission["resource_types"])
    declared_operands = [
        {
            "op": "EQ",
            "args": [
                {"kind": "LITERAL", "type": "STRING", "value": "right"},
                {"kind": "LITERAL", "type": "STRING", "value": "left"},
            ],
        },
        {
            "op": "EXISTS",
            "args": [{"kind": "ATTR", "source": "TENANT", "name": "tenant_id"}],
        },
    ]
    declared_conditions = {
        "op": "AND",
        "args": sorted(declared_operands, key=rfc8785.dumps),
    }
    assert declared_conditions["args"] == [
        declared_operands[1],
        declared_operands[0],
    ]
    permission["conditions"] = {
        "op": "AND",
        "args": deepcopy(declared_conditions["args"]),
    }
    compilation = compile_rbac(payload)
    role = next(
        item
        for item in compilation.normalized_input["role_definitions"]
        if item["role_id"] == "zeta-reader"
    )
    assert [item["permission_id"] for item in role["permissions"]] == [
        "second",
        "first",
    ]
    sorted_actions = sorted(declared_actions, key=rfc8785.dumps)
    sorted_resource_types = sorted(declared_resource_types, key=rfc8785.dumps)
    assert sorted_actions != declared_actions
    assert sorted_resource_types != declared_resource_types
    assert role["permissions"][0]["actions"] == sorted_actions
    assert role["permissions"][0]["resource_types"] == sorted_resource_types
    assert role["permissions"][0]["field_projection"] == {"fields": ["alpha", "zeta"]}
    rule = next(
        item
        for item in compilation.fragment["rules"]
        if item["source_permission_id"] == "second"
    )
    assert rule["actions"] == sorted_actions
    assert rule["resource_types"] == sorted_resource_types
    assert rule["field_projection"] == {"fields": ["alpha", "zeta"]}
    # Canonical AND/OR operands are returned exactly as declared, including positions.
    assert rule["conditions"] == declared_conditions
    normalized_eq = next(
        item for item in rule["conditions"]["args"] if item["op"] == "EQ"
    )
    assert normalized_eq["args"] == [
        {"kind": "LITERAL", "type": "STRING", "value": "right"},
        {"kind": "LITERAL", "type": "STRING", "value": "left"},
    ]
    assert permission["conditions"] == declared_conditions
    assert compilation.fragment["rules"] == sorted(
        compilation.fragment["rules"], key=rfc8785.dumps
    )


def test_rbac_container_and_binding_permutations_are_order_invariant() -> None:
    original = _rbac_payload()
    reordered = deepcopy(original)
    reordered["role_definitions"].reverse()
    reordered["role_bindings"].reverse()
    first = compile_rbac(original)
    second = compile_rbac(reordered)
    assert first.projection == second.projection
    assert first.fragment_digest == second.fragment_digest
    assert first.rbac_input_digest == second.rbac_input_digest


def test_rbac_unordered_action_digest_invariance_and_source_provenance() -> None:
    original = _rbac_payload()
    reversed_actions = deepcopy(original)
    reversed_actions["role_definitions"][0]["permissions"][0]["actions"].reverse()
    reversed_resources = deepcopy(original)
    reversed_resources["role_definitions"][0]["permissions"][0][
        "resource_types"
    ].reverse()
    mutated_actions = deepcopy(original)
    mutated_actions["role_definitions"][0]["permissions"][0]["actions"][0] = (
        "urn:omni:action:foundation:delete"
    )
    duplicated_actions = deepcopy(original)
    duplicated_actions["role_definitions"][0]["permissions"][0]["actions"].append(
        duplicated_actions["role_definitions"][0]["permissions"][0]["actions"][0]
    )
    baseline = compile_rbac(original)
    action_reordered = compile_rbac(reversed_actions)
    resource_reordered = compile_rbac(reversed_resources)
    action_changed = compile_rbac(mutated_actions)
    # Declaration order of an explicitly unordered array never affects a digest.
    assert baseline.projection == action_reordered.projection
    assert baseline.projection == resource_reordered.projection
    assert baseline.rbac_input_digest == action_reordered.rbac_input_digest
    assert baseline.rbac_input_digest == resource_reordered.rbac_input_digest
    assert baseline.fragment_digest == action_reordered.fragment_digest
    assert baseline.fragment_digest == resource_reordered.fragment_digest
    # A different action value stays digest sensitive and keeps rule provenance.
    assert baseline.rbac_input_digest != action_changed.rbac_input_digest
    assert baseline.fragment_digest != action_changed.fragment_digest
    base_rule = next(
        rule
        for rule in baseline.fragment["rules"]
        if rule["source_permission_id"] == "second"
    )
    reordered_rule = next(
        rule
        for rule in action_reordered.fragment["rules"]
        if rule["source_permission_id"] == "second"
    )
    action_rule = next(
        rule
        for rule in action_changed.fragment["rules"]
        if rule["source_permission_id"] == "second"
    )
    assert base_rule["rule_id"] == reordered_rule["rule_id"]
    assert base_rule["rule_id"] == action_rule["rule_id"]
    assert base_rule["source_digest"] == reordered_rule["source_digest"]
    assert base_rule["source_digest"] != action_rule["source_digest"]
    # Duplicate unordered values are rejected instead of being deduplicated.
    rejected = evaluate("rbac_compile", duplicated_actions)
    assert rejected.accepted is False
    assert rejected.error_code == "invalid_request"
    assert rejected.canonical is None and rejected.digest is None


def test_rbac_state_and_time_filters_do_not_mutate_input_digest_evidence() -> None:
    payload = _rbac_payload()
    compilation = compile_rbac(payload)
    assert {
        rule["source_role_binding_id"] for rule in compilation.fragment["rules"]
    } == {"zeta-binding"}
    assert len(compilation.fragment["rules"]) == 2
    without_disabled = deepcopy(compilation.normalized_input)
    without_disabled["role_definitions"] = [
        role
        for role in without_disabled["role_definitions"]
        if role["role_id"] != "alpha-reader"
    ]
    without_disabled["role_bindings"] = [
        binding
        for binding in without_disabled["role_bindings"]
        if binding["role_binding_id"] != "alpha-binding"
    ]
    filtered_digest = domain_digest("omni.foundation.rbac-input.v1", [without_disabled])
    assert compilation.rbac_input_digest != filtered_digest


@pytest.mark.parametrize(
    "mutator",
    [
        lambda payload: payload["role_definitions"][0]["permissions"].append(
            deepcopy(payload["role_definitions"][0]["permissions"][0])
        ),
        lambda payload: payload["role_bindings"][0].__setitem__(
            "role_definition_revision", "99"
        ),
        lambda payload: payload["role_bindings"][0]["scope"].__setitem__(
            "tenant_id", "other"
        ),
        lambda payload: payload["role_bindings"][0].__setitem__("role_id", "missing"),
        lambda payload: payload["role_definitions"][0]["permissions"][0].__setitem__(
            "unexpected", True
        ),
        lambda payload: payload["role_definitions"][0]["permissions"][0].__setitem__(
            "actions", ["not-an-action-urn"]
        ),
    ],
)
def test_rbac_rejections_are_structured_and_output_free(mutator) -> None:
    payload = _rbac_payload()
    mutator(payload)
    result = evaluate("rbac_compile", payload)
    assert result.accepted is False
    assert result.error_code == "invalid_request"
    assert result.canonical is None
    assert result.digest is None
    assert result.material is None
    assert result.side_effect_count == 0


def test_rbac_data_scope_digest_drift_is_integrity_failure() -> None:
    payload = _rbac_payload()
    permission = payload["role_definitions"][0]["permissions"][0]
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "acme"},
        ],
    }
    body = {
        "scope_id": "orders-reader",
        "resource_type": "urn:omni:resource:foundation:order",
        "expression": expression,
        "required_features": [],
        "attribute_schema_digest": sha256_bytes(b"empty"),
        "policy_revision": "9",
    }
    permission["data_scope"] = {
        **body,
        "scope_digest": "sha256:" + "0" * 64,
    }
    result = evaluate("rbac_compile", payload)
    assert result.accepted is False
    assert result.error_code == "integrity_error"
    assert result.canonical is None and result.digest is None


def test_array_normalizer_consumes_every_manifest_path_without_parallel_taxonomy() -> (
    None
):
    contract = load_array_order_contract()
    assert len(contract.arrays) == 26
    assert (
        sum(rule["classification"] == "ORDERED_PRESERVE" for rule in contract.arrays)
        == 4
    )
    assert (
        sum(rule["classification"] == "UNORDERED_SORT" for rule in contract.arrays)
        == 22
    )

    def identity_value(paths: list[str], index: int) -> dict:
        value: dict = {}
        for path in paths:
            cursor = value
            parts = path.split(".")
            for part in parts[:-1]:
                cursor = cursor.setdefault(part, {})
            cursor[parts[-1]] = f"item-{path}-{index}"
        return value

    for rule in contract.arrays:
        constraints = rule["constraints"]
        count = max(1, constraints["min_items"])
        identity = constraints["unique_by"]
        if identity is not None:
            values = [
                identity_value(identity.split(","), index) for index in range(count)
            ]
            if (
                rule["sort_key"] == "SCOPE_PRECEDENCE"
                or rule["guard"] == "SCOPE_PRECEDENCE"
            ):
                for value in values:
                    value["scope"]["scope_type"] = "GLOBAL"
        elif rule["path_id"] == "policy_expr.and_or.args":
            values = [
                {"kind": "LITERAL", "type": "BOOLEAN", "value": False},
                {"kind": "LITERAL", "type": "BOOLEAN", "value": True},
            ]
        elif rule["path_id"] in {
            "policy_expr.ordered.args",
            "policy_expr.string_set.value",
        }:
            values = ["value"]
        else:
            values = [f"item-{index}" for index in range(count)]
        parent = {"op": "EQ"}
        if rule["path_id"] == "policy_expr.and_or.args":
            parent = {"op": "AND"}
        elif rule["path_id"] == "policy_expr.string_set.value":
            parent = {"kind": "LITERAL", "type": "STRING_SET"}
        normalize_array(
            contract,
            ArrayObservation(rule["semantic_owner"], rule["json_path"], parent),
            values,
        )


@pytest.mark.parametrize(
    "mutator",
    [
        lambda manifest: manifest["arrays"][0].__setitem__(
            "canonical_action", "SORT_AND_DEDUPE"
        ),
        lambda manifest: manifest["digest_projections"][0]["included_path_ids"].pop(),
        lambda manifest: manifest["arrays"][0]["digest_domains"].pop(),
        lambda manifest: manifest["machine_identity"].__setitem__("digest", "sha256:" + "0" * 64),
    ],
)
def test_rbac_runtime_contract_drift_fails_closed(tmp_path, mutator) -> None:
    manifest = load_json(ORACLE / "array-order.json")
    mutator(manifest)
    path = tmp_path / "array-order.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(OracleError) as error:
        load_array_order_contract(path, ORACLE / "array-order.schema.json")
    assert error.value.code == "integrity_error"


@pytest.mark.parametrize(
    "mutator",
    [
        lambda value: value["machine_identity"].__setitem__("digest", "sha256:" + "0" * 64),
        lambda value: value["source"].__setitem__("file_sha256", "0" * 64),
        lambda value: value["anchors"][0]["source_refs"][0].__setitem__("quote", "not in Wire"),
        lambda value: value["anchors"][0]["source_refs"][0].__setitem__("lines", "1-951"),
        lambda value: value.__setitem__("provenance_digest", "sha256:" + "0" * 64),
    ],
)
def test_rbac_provenance_drift_fails_closed(tmp_path, mutator) -> None:
    provenance = load_json(ORACLE / "array-order-provenance.json")
    mutator(provenance)
    path = tmp_path / "array-order-provenance.json"
    path.write_text(json.dumps(provenance), encoding="utf-8")
    with pytest.raises(OracleError) as error:
        load_array_order_contract(provenance_path=path)
    assert error.value.code == "integrity_error"


def test_rbac_duplicate_identity_and_policy_dependency_scope_are_generic() -> None:
    contract = load_array_order_contract()
    scope = _rbac_scope()
    dependencies = [
        {"scope": deepcopy(scope), "revision": "1", "digest": "sha256:" + "1" * 64},
        {"scope": deepcopy(scope), "revision": "2", "digest": "sha256:" + "2" * 64},
    ]
    with pytest.raises(OracleError, match="duplicate_array_value"):
        normalize_array_path(
            contract, "policy_bundle.policy_dependencies", dependencies
        )
    tenant = {
        "scope": deepcopy(scope),
        "revision": "1",
        "digest": "sha256:" + "3" * 64,
    }
    global_entry = {
        "scope": {
            "scope_type": "GLOBAL",
            "tenant_id": None,
            "caller_id": None,
            "scope_key": "global",
        },
        "revision": "1",
        "digest": "sha256:" + "4" * 64,
    }
    with pytest.raises(OracleError, match="GLOBAL -> TENANT -> CALLER"):
        normalize_array_path(
            contract,
            "policy_bundle.policy_dependencies",
            [tenant, global_entry],
        )
    with pytest.raises(OracleError, match="duplicate_array_value"):
        normalize_array_path(
            contract, "role_permission.actions", ["urn:omni:action:a:read"] * 2
        )


@pytest.mark.parametrize(
    "poison",
    ["input_hash", "source_digest", "result_digest", "acceptance", "side_effect"],
)
def test_rbac_committed_fixture_poison_cases_fail_independent_recomputation(
    poison,
) -> None:
    cases, matrix = fresh_documents()
    case = case_by_id(cases, "rbac.compile.accepted-control")
    if poison == "input_hash":
        case["input_sha256"] = "sha256:" + "0" * 64
    elif poison == "source_digest":
        canonical = json.loads(decode_base64(case["expected"]["canonical_base64"]))
        canonical["fragment"]["rules"][0]["source_digest"] = "sha256:" + "0" * 64
        case["expected"]["canonical_base64"] = base64.b64encode(
            rfc8785.dumps(canonical)
        ).decode("ascii")
    elif poison == "result_digest":
        case["expected"]["digest"] = "sha256:" + "0" * 64
    elif poison == "acceptance":
        case["expected"].update(
            accepted=False,
            canonical_base64=None,
            digest=None,
            error_code="invalid_request",
        )
    else:
        case["expected"]["side_effects"].append("business_write")
    with pytest.raises((FixtureError, RunFailure)):
        run_document(cases, matrix)


def test_policy_expr_feature_trace_distinguishes_sources_and_catalog_features(
    tmp_path,
) -> None:
    catalog = load_feature_catalog()
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_INSTANCE", "name": "digest"},
            {"kind": "LITERAL", "type": "STRING", "value": "value"},
        ],
    }
    trace = derive_policy_expr_feature_trace(expression, catalog)
    assert trace.required == frozenset({"resource-instance-digest-v1"})
    assert trace.sources == frozenset({"RESOURCE_INSTANCE"})
    expression["args"][0] = {
        "kind": "ATTR",
        "source": "RESOURCE_ATTRIBUTE",
        "name": "owner_id",
    }
    trace = derive_policy_expr_feature_trace(expression, catalog)
    assert trace.required == frozenset({"resource-attributes-v1"})
    assert trace.sources == frozenset({"RESOURCE_ATTRIBUTE"})

    # A derived source feature that the authoritative catalog does not list is
    # still rejected. The catalog now carries resource-attributes-v1, so the
    # probe removes it from a copy instead of relying on a private allowlist.
    changed = load_json(DEFAULT_CATALOG)
    changed["features"].remove("resource-attributes-v1")
    changed_path = tmp_path / "catalog-without-resource-attributes.json"
    changed_path.write_text(json.dumps(changed), encoding="utf-8")
    with pytest.raises(OracleError, match="resource-attributes-v1"):
        derive_policy_expr_feature_trace(expression, load_feature_catalog(changed_path))

    # A truly unknown feature name is rejected before any digest or mapping work.
    unknown_body = {
        "scope_id": "unknown-feature",
        "resource_type": "urn:omni:resource:omni.foundation:order",
        "expression": {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
                {"kind": "LITERAL", "type": "STRING", "value": "acme"},
            ],
        },
        "required_features": ["not-a-catalog-feature-v1"],
        "attribute_schema_digest": "sha256:" + "0" * 64,
        "policy_revision": "1",
    }
    rejected = evaluate(
        "data_scope_validate",
        {
            "value": {
                **unknown_body,
                "scope_digest": domain_digest(DATA_SCOPE_DOMAIN, unknown_body),
            },
            "resource_attribute_types": {},
        },
    )
    assert rejected.error_code == "invalid_request"


def test_rbac_raw_containers_recursively_normalize_closed_nested_members() -> None:
    contract = load_array_order_contract()
    payload = _rbac_nested_payload()
    compilation = compile_rbac(payload)
    descriptor = normalize_effective_action_descriptor(
        _effective_action_descriptor(), contract
    )

    raw_fragment = {
        "scope": deepcopy(compilation.fragment["scope"]),
        "policy_revision": "9",
        "rules": [
            _raw_nested_rule(rule) for rule in reversed(compilation.fragment["rules"])
        ],
        "effective_actions": [_effective_action_descriptor()],
    }
    normalized_fragment = normalize_policy_fragment(raw_fragment, contract)
    assert normalized_fragment["rules"] == compilation.fragment["rules"]
    assert normalized_fragment["effective_actions"] == [descriptor]
    canonical_fragment = {
        **deepcopy(compilation.fragment),
        "effective_actions": [descriptor],
    }
    assert domain_digest(POLICY_FRAGMENT_DOMAIN, normalized_fragment) == domain_digest(
        POLICY_FRAGMENT_DOMAIN, canonical_fragment
    )

    raw_rbac_input = {
        "scope": deepcopy(payload["scope"]),
        "role_definitions": deepcopy(payload["role_definitions"]),
        "role_bindings": deepcopy(payload["role_bindings"]),
    }
    assert (
        normalize_policy_rbac_input(raw_rbac_input, contract)
        == compilation.normalized_input
    )
    assert normalize_policy_rbac_inputs([deepcopy(raw_rbac_input)], contract) == [
        compilation.normalized_input
    ]

    raw_bundle = _raw_policy_bundle(compilation)
    normalized_bundle = normalize_policy_bundle(raw_bundle, contract)
    assert normalized_bundle["rules"] == compilation.fragment["rules"]
    assert {item["action"] for item in normalized_bundle["effective_actions"]} == {
        action for rule in compilation.fragment["rules"] for action in rule["actions"]
    }
    assert normalized_bundle["required_features"] == [
        "policy-ast-v1",
        "policy-rbac-v1",
        "resource-instance-digest-v1",
    ]
    assert [
        item["scope"]["scope_type"] for item in normalized_bundle["policy_dependencies"]
    ] == [
        "GLOBAL",
        "TENANT",
    ]


def test_rbac_raw_containers_reject_missing_unknown_and_malformed_fields() -> None:
    contract = load_array_order_contract()
    compilation = compile_rbac(_rbac_nested_payload())
    raw_fragment = {
        "scope": deepcopy(compilation.fragment["scope"]),
        "policy_revision": "9",
        "rules": deepcopy(compilation.fragment["rules"]),
        "effective_actions": [],
    }
    malformed_dependency = _raw_policy_bundle(compilation)
    malformed_dependency["policy_dependencies"] = [
        {"scope": deepcopy(compilation.fragment["scope"])}
    ]
    cases = [
        lambda: normalize_policy_fragment(
            {"rules": [], "effective_actions": []}, contract
        ),
        lambda: normalize_policy_fragment(
            {**deepcopy(raw_fragment), "unexpected": True}, contract
        ),
        lambda: normalize_policy_fragment(
            {
                **deepcopy(raw_fragment),
                "rules": [{**deepcopy(raw_fragment["rules"][0]), "unexpected": True}],
            },
            contract,
        ),
        lambda: normalize_policy_bundle(malformed_dependency, contract),
        lambda: normalize_policy_bundle(
            {**_raw_policy_bundle(compilation), "unexpected": True}, contract
        ),
        lambda: normalize_effective_action_descriptor({}, contract),
        lambda: normalize_policy_rbac_input(
            {
                "role_definitions": [],
                "role_bindings": [],
                "unexpected": True,
            },
            contract,
        ),
        lambda: normalize_policy_rbac_input(
            {
                "scope": deepcopy(compilation.normalized_input["scope"]),
                "role_definitions": deepcopy(
                    compilation.normalized_input["role_definitions"]
                ),
                "role_bindings": "not-an-array",
            },
            contract,
        ),
    ]
    for call in cases:
        with pytest.raises(OracleError) as error:
            call()
        assert error.value.code == "invalid_request"


def test_rbac_raw_root_arrays_reject_null_and_integer_before_iteration() -> None:
    contract = load_array_order_contract()
    compilation = compile_rbac(_rbac_nested_payload())
    canonical_fragment = {**deepcopy(compilation.fragment), "effective_actions": []}
    valid_bundle = _raw_policy_bundle(compilation)
    valid_rbac_input = {
        "scope": deepcopy(compilation.normalized_input["scope"]),
        "role_definitions": deepcopy(compilation.normalized_input["role_definitions"]),
        "role_bindings": deepcopy(compilation.normalized_input["role_bindings"]),
    }
    cases = []
    for field in ("rules", "effective_actions"):
        for wrong in (None, 0):
            value = deepcopy(canonical_fragment)
            value[field] = wrong
            cases.append(lambda value=value: normalize_policy_fragment(value, contract))
    for field in ("policy_dependencies", "rules", "effective_actions"):
        for wrong in (None, 0):
            value = deepcopy(valid_bundle)
            value[field] = wrong
            cases.append(lambda value=value: normalize_policy_bundle(value, contract))
    for field in ("role_definitions", "role_bindings"):
        for wrong in (None, 0):
            value = deepcopy(valid_rbac_input)
            value[field] = wrong
            cases.append(
                lambda value=value: normalize_policy_rbac_input(value, contract)
            )
    for call in cases:
        with pytest.raises(OracleError) as error:
            call()
        assert error.value.code == "invalid_request"


def test_rbac_raw_rule_origin_effect_and_revision_relationships_are_closed() -> None:
    contract = load_array_order_contract()
    compilation = compile_rbac(_rbac_nested_payload())

    rbac_deny = deepcopy(compilation.fragment)
    rbac_deny["rules"][0]["effect"] = "DENY"
    with pytest.raises(OracleError, match="effect must be ALLOW"):
        normalize_policy_fragment(rbac_deny, contract)

    direct_mismatch = deepcopy(compilation.fragment)
    direct_rule = direct_mismatch["rules"][0]
    direct_rule["rule_origin"] = "DIRECT"
    direct_rule["rule_revision"] = "4"
    direct_rule["source_revision"] = "3"
    direct_rule["source_role_binding_id"] = None
    direct_rule["source_role_binding_revision"] = None
    direct_rule["source_role_definition_revision"] = None
    direct_rule["source_permission_id"] = None
    direct_rule["required_features"] = sorted(
        oracle_rbac._rule_required_features(direct_rule, load_feature_catalog()),
        key=rfc8785.dumps,
    )
    with pytest.raises(OracleError, match="source_revision must equal"):
        normalize_policy_fragment(direct_mismatch, contract)

    direct_valid = deepcopy(direct_mismatch)
    direct_valid["rules"][0]["source_revision"] = "4"
    direct_valid["rules"][0]["effect"] = "DENY"
    normalized = normalize_policy_fragment(direct_valid, contract)
    assert normalized["rules"][0]["rule_origin"] == "DIRECT"
    assert normalized["rules"][0]["source_revision"] == "4"


def test_rbac_policy_bundle_window_descriptor_and_manifest_set_graph() -> None:
    contract = load_array_order_contract()
    compilation = compile_rbac(_rbac_nested_payload())
    base = _raw_policy_bundle(compilation)

    interval = deepcopy(base)
    interval["rules"][0]["not_before"] = "2026-11-01T00:00:00.000Z"
    with pytest.raises(OracleError, match="starts outside"):
        normalize_policy_bundle(interval, contract)

    missing = deepcopy(base)
    missing_action = missing["rules"][0]["actions"][0]
    missing["effective_actions"] = [
        item
        for item in missing["effective_actions"]
        if item["action"] != missing_action
    ]
    with pytest.raises(OracleError, match="has no descriptor"):
        normalize_policy_bundle(missing, contract)

    drift = deepcopy(base)
    drift["manifest_set_digest"] = "sha256:" + "0" * 64
    with pytest.raises(OracleError) as error:
        normalize_policy_bundle(drift, contract)
    assert error.value.code == "integrity_error"


def test_manifest_set_orders_distinct_manifest_action_tuple() -> None:
    contract = load_array_order_contract()
    compilation = compile_rbac(_rbac_nested_payload())
    read = "urn:omni:action:foundation:read"
    update = "urn:omni:action:foundation:update"
    order = "urn:omni:resource:foundation:order"
    document = "urn:omni:resource:foundation:document"
    descriptors = [
        _local_action_descriptor(read, order, "sha256:" + "9" * 64),
        _local_action_descriptor(update, document, "sha256:" + "1" * 64),
    ]
    bundle = _raw_policy_bundle(compilation, descriptors)
    assert normalize_policy_bundle(bundle, contract)

    contract_order = sorted(
        [
            {"manifest_digest": "sha256:" + "1" * 64, "action": update},
            {"manifest_digest": "sha256:" + "9" * 64, "action": read},
        ],
        key=lambda item: (item["manifest_digest"], item["action"]),
    )
    canonical_object_order = sorted(contract_order, key=rfc8785.dumps)
    assert canonical_object_order != contract_order

    wrong = deepcopy(bundle)
    wrong["manifest_set_digest"] = domain_digest(
        MANIFEST_SET_DOMAIN, canonical_object_order
    )
    with pytest.raises(OracleError) as error:
        normalize_policy_bundle(wrong, contract)
    assert error.value.code == "integrity_error"


def test_policy_bundle_approval_graph_closes_promotion_and_request_action() -> None:
    contract = load_array_order_contract()
    compilation = compile_rbac(_rbac_nested_payload())
    update = "urn:omni:action:foundation:update"
    approve = "urn:omni:action:foundation:approval"
    document = "urn:omni:resource:foundation:document"
    base_rule = compilation.fragment["rules"][0]
    target_rule = _direct_rule(
        base_rule,
        rule_id="approval-target",
        action=update,
        resource_type=document,
        effect="APPROVAL_REQUIRED",
        approval_template=("orders-approval", "1"),
    )
    request_rule = _direct_rule(
        base_rule,
        rule_id="approval-request",
        action=approve,
        resource_type=document,
        effect="ALLOW",
    )
    target_descriptor = _effective_action_descriptor(update, document)
    request_descriptor = _fresh_action_descriptor(
        approve, document, "sha256:" + "6" * 64
    )

    valid = _raw_policy_bundle(
        compilation,
        [target_descriptor, request_descriptor],
        [target_rule, request_rule],
    )
    assert normalize_policy_bundle(valid, contract)

    not_promoted = _raw_policy_bundle(
        compilation,
        [
            _local_action_descriptor(update, document),
            request_descriptor,
        ],
        [target_rule, request_rule],
    )
    with pytest.raises(OracleError, match="requires critical descriptor"):
        normalize_policy_bundle(not_promoted, contract)
    graph_before_digest = deepcopy(not_promoted)
    graph_before_digest["manifest_set_digest"] = "sha256:" + "0" * 64
    graph_before_digest["content_digest"] = "sha256:" + "0" * 64
    with pytest.raises(OracleError) as error:
        normalize_policy_bundle(graph_before_digest, contract)
    assert error.value.code == "invalid_request"

    missing_request_descriptor = _raw_policy_bundle(
        compilation,
        [target_descriptor],
        [target_rule, request_rule],
    )
    with pytest.raises(OracleError, match="has no descriptor"):
        normalize_policy_bundle(missing_request_descriptor, contract)

    missing_request_rule = _raw_policy_bundle(
        compilation,
        [target_descriptor, request_descriptor],
        [target_rule],
    )
    with pytest.raises(OracleError, match="no independent ALLOW rule"):
        normalize_policy_bundle(missing_request_rule, contract)

    local_request_descriptor = _local_action_descriptor(
        approve, document, "sha256:" + "6" * 64
    )
    request_not_fresh = _raw_policy_bundle(
        compilation,
        [target_descriptor, local_request_descriptor],
        [target_rule, request_rule],
    )
    with pytest.raises(OracleError, match="is not fresh"):
        normalize_policy_bundle(request_not_fresh, contract)

    wrong_resource = _fresh_action_descriptor(
        approve, "urn:omni:resource:foundation:order", "sha256:" + "6" * 64
    )
    request_rule_order = deepcopy(request_rule)
    request_rule_order["resource_types"] = ["urn:omni:resource:foundation:order"]
    resource_mismatch = _raw_policy_bundle(
        compilation,
        [target_descriptor, wrong_resource],
        [target_rule, request_rule_order],
    )
    with pytest.raises(OracleError, match="resource type differs"):
        normalize_policy_bundle(resource_mismatch, contract)

    conflicting_target = _direct_rule(
        base_rule,
        rule_id="approval-target-conflict",
        action=update,
        resource_type=document,
        effect="APPROVAL_REQUIRED",
        approval_template=("orders-approval-conflict", "1"),
    )
    conflicting_templates = _raw_policy_bundle(
        compilation,
        [target_descriptor, request_descriptor],
        [target_rule, conflicting_target, request_rule],
    )
    with pytest.raises(OracleError, match="conflicting templates"):
        normalize_policy_bundle(conflicting_templates, contract)


def test_approval_request_rule_independence_uses_full_wire_identity() -> None:
    contract = load_array_order_contract()
    compilation = compile_rbac(_rbac_nested_payload())
    update = "urn:omni:action:foundation:update"
    approve = "urn:omni:action:foundation:approval"
    document = "urn:omni:resource:foundation:document"
    global_scope = {
        "scope_type": "GLOBAL",
        "tenant_id": None,
        "caller_id": None,
        "scope_key": "global",
    }
    base_rule = compilation.fragment["rules"][0]
    target_rule = _direct_rule(
        base_rule,
        rule_id="shared-approval-rule",
        action=update,
        resource_type=document,
        effect="APPROVAL_REQUIRED",
        approval_template=("orders-approval", "1"),
    )
    request_rule = _direct_rule(
        base_rule,
        rule_id="shared-approval-rule",
        action=approve,
        resource_type=document,
        effect="ALLOW",
    )
    request_rule["source_scope"] = deepcopy(global_scope)
    descriptors = [
        _effective_action_descriptor(update, document),
        _fresh_action_descriptor(approve, document, "sha256:" + "6" * 64),
    ]

    cross_scope = _raw_policy_bundle(
        compilation,
        descriptors,
        [target_rule, request_rule],
    )
    assert normalize_policy_bundle(cross_scope, contract)

    same_rule = _direct_rule(
        base_rule,
        rule_id="shared-approval-rule",
        action=update,
        resource_type=document,
        effect="ALLOW",
    )
    same_rule["actions"] = [update, approve]
    one_rule = _raw_policy_bundle(compilation, descriptors, [same_rule])
    with pytest.raises(OracleError, match="no independent ALLOW rule"):
        normalize_policy_bundle(one_rule, contract)


def test_rbac_raw_containers_preflight_depth_before_deepcopy() -> None:
    contract = load_array_order_contract()
    compilation = compile_rbac(_rbac_nested_payload())

    def deep_value() -> dict:
        value: dict = {"nested": {}}
        cursor = value["nested"]
        for _ in range(1200):
            cursor["nested"] = {}
            cursor = cursor["nested"]
        return value

    fragment = {
        "scope": deepcopy(compilation.fragment["scope"]),
        "policy_revision": "9",
        "rules": deepcopy(compilation.fragment["rules"]),
        "effective_actions": [],
    }
    fragment["rules"][0]["field_projection"] = deep_value()
    rbac_input = {
        "scope": deepcopy(compilation.normalized_input["scope"]),
        "role_definitions": deepcopy(compilation.normalized_input["role_definitions"]),
        "role_bindings": deepcopy(compilation.normalized_input["role_bindings"]),
    }
    rbac_input["role_definitions"][0]["permissions"][0]["field_projection"] = (
        deep_value()
    )
    descriptor = _effective_action_descriptor()
    descriptor["approval_request_field_projection"] = deep_value()
    bundle = _raw_policy_bundle(compilation)
    bundle["rules"][0]["conditions"] = deep_value()
    for call in (
        lambda: normalize_policy_fragment(fragment, contract),
        lambda: normalize_policy_bundle(bundle, contract),
        lambda: normalize_policy_rbac_input(rbac_input, contract),
        lambda: normalize_effective_action_descriptor(descriptor, contract),
    ):
        with pytest.raises(OracleError, match="depth budget") as error:
            call()
        assert error.value.code == "invalid_request"


def test_rbac_raw_container_digest_drift_is_structured_integrity_failure() -> None:
    contract = load_array_order_contract()
    compilation = compile_rbac(_rbac_nested_payload())
    bundle_content_drift = _raw_policy_bundle(compilation)
    bundle_content_drift["content_digest"] = "sha256:" + "0" * 64
    bundle_composition_drift = _raw_policy_bundle(compilation)
    bundle_composition_drift["composition_digest"] = "sha256:" + "0" * 64
    descriptor_drift = _effective_action_descriptor()
    descriptor_drift["action_descriptor_digest"] = "sha256:" + "0" * 64
    for call in (
        lambda: normalize_policy_bundle(bundle_content_drift, contract),
        lambda: normalize_policy_bundle(bundle_composition_drift, contract),
        lambda: normalize_effective_action_descriptor(descriptor_drift, contract),
    ):
        with pytest.raises(OracleError) as error:
            call()
        assert error.value.code == "integrity_error"


def test_rbac_raw_ordered_nested_members_change_fragment_digest() -> None:
    contract = load_array_order_contract()
    catalog = load_feature_catalog()
    compilation = compile_rbac(_rbac_nested_payload())
    fragment = deepcopy(compilation.fragment)
    unordered_changed = deepcopy(fragment)
    unordered_rule = next(
        rule for rule in unordered_changed["rules"] if rule["conditions"] is not None
    )
    unordered_rule["actions"].reverse()
    duplicated = deepcopy(fragment)
    duplicated_rule = next(
        rule for rule in duplicated["rules"] if rule["conditions"] is not None
    )
    duplicated_rule["module_ids"] = ["module-a", "module-a"]
    duplicated_rule["required_features"] = ["feature-a", "feature-a"]
    normalized = normalize_policy_fragment(fragment, contract)

    def rule_of(document: dict, rule_id: str) -> dict:
        return next(rule for rule in document["rules"] if rule["rule_id"] == rule_id)

    unordered_rule_id = unordered_rule["rule_id"]
    normalized_unordered = normalize_policy_fragment(unordered_changed, contract)
    assert rule_of(normalized_unordered, unordered_rule_id)["actions"] == rule_of(
        normalized, unordered_rule_id
    )["actions"]
    assert domain_digest(
        POLICY_FRAGMENT_DOMAIN, normalized_unordered
    ) == domain_digest(POLICY_FRAGMENT_DOMAIN, normalized)

    # Positional operands stay order-significant. The probe keeps the AND operands in
    # canonical order and only reverses the positional args of a same-type comparison.
    left_right = [
        {"kind": "LITERAL", "type": "STRING", "value": "right"},
        {"kind": "LITERAL", "type": "STRING", "value": "left"},
    ]

    def with_positional_comparison(operands: list[dict]) -> dict:
        changed = deepcopy(fragment)
        target = next(
            rule for rule in changed["rules"] if rule["conditions"] is not None
        )
        membership = next(
            operand
            for operand in target["conditions"]["args"]
            if operand["op"] == "IN"
        )
        target["conditions"] = {
            "op": "AND",
            "args": sorted(
                [deepcopy(membership), {"op": "EQ", "args": deepcopy(operands)}],
                key=rfc8785.dumps,
            ),
        }
        target["required_features"] = sorted(
            oracle_rbac._rule_required_features(target, catalog),
            key=rfc8785.dumps,
        )
        return changed

    positional_id = unordered_rule_id
    positional = normalize_policy_fragment(
        with_positional_comparison(left_right), contract
    )
    reordered = normalize_policy_fragment(
        with_positional_comparison(list(reversed(left_right))), contract
    )
    assert rule_of(reordered, positional_id)["conditions"] != rule_of(
        positional, positional_id
    )["conditions"]
    assert domain_digest(POLICY_FRAGMENT_DOMAIN, reordered) != domain_digest(
        POLICY_FRAGMENT_DOMAIN, positional
    )

    # A positional reversal that changes an AND operand's canonical rank is rejected;
    # the fragment is never re-sorted to hide it.
    rank_breaking = deepcopy(fragment)
    rank_rule = next(
        rule for rule in rank_breaking["rules"] if rule["conditions"] is not None
    )
    equality = next(
        operand for operand in rank_rule["conditions"]["args"] if operand["op"] == "EQ"
    )
    equality["args"].reverse()
    with pytest.raises(OracleError, match="array_not_canonically_sorted"):
        normalize_policy_fragment(rank_breaking, contract)
    with pytest.raises(OracleError, match="duplicate_array_value"):
        normalize_policy_fragment(duplicated, contract)


def test_rbac_budgets_are_frozen_and_structured() -> None:
    assert RBAC_STRUCTURE_DEPTH_BUDGET == 24
    assert RBAC_STRUCTURE_CONTAINER_BUDGET == 16384
    assert POLICY_EXPR_MAX_FANOUT == 64
    payload = _rbac_payload()
    nested: dict = {}
    cursor = nested
    for _ in range(RBAC_STRUCTURE_DEPTH_BUDGET + 1):
        cursor["nested"] = {}
        cursor = cursor["nested"]
    payload["role_definitions"][0]["permissions"][0]["conditions"] = nested
    result = evaluate("rbac_compile", payload)
    assert result.error_code == "invalid_request"
    assert result.canonical is None and result.digest is None


def test_semantic_import_graph_excludes_every_production_package() -> None:
    forbidden = (
        "foundation_contract",
        "foundation_sdk",
        "foundation-sdk",
        "@foundation/sdk-core",
    )
    for path in sorted(ORACLE.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
        assert not any(
            name == item or name.startswith(item + ".")
            for name in imported
            for item in forbidden
        ), path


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
    environment = dict(
        os.environ, PYTHONPATH=str(CONFORMANCE), PYTHONDONTWRITEBYTECODE="1"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=REPOSITORY,
        env=environment,
        text=True,
        capture_output=True,
        check=False,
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
    pyproject = tomllib.loads(
        (REPOSITORY / "sdks/python/pyproject.toml").read_text(encoding="utf-8")
    )
    wheel_packages = pyproject["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"]
    sdist_include = pyproject["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
    assert wheel_packages == ["src/foundation_sdk"]
    assert all(
        item.startswith(("/pyproject.toml", "/src/foundation_sdk"))
        for item in sdist_include
    )
    package = load_json(REPOSITORY / "sdks/typescript/package.json")
    assert all(
        item in {"README.md"} or item.startswith("dist/") for item in package["files"]
    )
    assert "semantic_oracle" not in "\n".join(
        wheel_packages + sdist_include + package["files"]
    )


# ---------------------------------------------------------------------------
# The runtime enforces the reviewed array-order contract.
# ---------------------------------------------------------------------------

RUNTIME_VALUE_SET_PATHS = (
    "policy_expr.string_set.value",
    "role_permission.field_projection.fields",
    "policy_rule.field_projection.fields",
    "data_scope.required_features",
    "effective_action.approval_request_field_projection.fields",
    "policy_bundle.required_features",
)
RUNTIME_ALIGNED_MAXIMUMS = (
    ("policy_bundle.content_signatures", 16, None),
    ("role_permission.actions", 256, None),
    ("role_permission.resource_types", 256, None),
    ("policy_rule.actions", 256, None),
    ("policy_rule.resource_types", 256, None),
    ("policy_rule.module_ids", 64, None),
    ("rbac_compile.role_definitions", 4096, "role_id"),
    ("rbac_compile.role_bindings", 4096, "role_binding_id"),
    ("policy_rbac_input.role_definitions", 4096, "role_id"),
    ("policy_rbac_input.role_bindings", 4096, "role_binding_id"),
    ("policy_expr.ordered.args", 64, None),
)


def _comparison(right: str) -> dict:
    return {
        "op": "EQ",
        "args": [
            {"kind": "LITERAL", "type": "STRING", "value": "left"},
            {"kind": "LITERAL", "type": "STRING", "value": right},
        ],
    }


def _signature(index: int) -> str:
    return f"header-{index}.payload.signature-{index:02d}"


def test_and_or_canonical_order_is_enforced_through_rbac_entrypoints_without_repair() -> (
    None
):
    contract = load_array_order_contract()
    payload = _rbac_payload()
    permission = payload["role_definitions"][0]["permissions"][0]
    canonical = sorted([_comparison("b"), _comparison("c")], key=rfc8785.dumps)
    assert canonical == [_comparison("b"), _comparison("c")]
    permission["conditions"] = {"op": "AND", "args": deepcopy(canonical)}
    declared = deepcopy(payload)
    compilation = compile_rbac(payload)
    rule = next(
        item
        for item in compilation.fragment["rules"]
        if item["source_permission_id"] == "second"
    )
    # A canonical AND is returned exactly as declared and the input is left untouched.
    assert rule["conditions"] == {"op": "AND", "args": canonical}
    assert payload == declared

    def with_conditions(operands: list[dict]) -> dict:
        changed = deepcopy(declared)
        changed["role_definitions"][0]["permissions"][0]["conditions"][
            "args"
        ] = operands
        return changed

    def fragment_with(operands: list[dict]) -> dict:
        fragment = deepcopy(compilation.fragment)
        target = next(
            item
            for item in fragment["rules"]
            if item["source_permission_id"] == "second"
        )
        target["conditions"]["args"] = deepcopy(operands)
        return fragment

    def bundle_with(operands: list[dict]) -> dict:
        bundle = _raw_policy_bundle(compilation)
        target = next(
            item
            for item in bundle["rules"]
            if item["source_permission_id"] == "second"
        )
        target["conditions"]["args"] = deepcopy(operands)
        return bundle

    for operands, code in (
        (list(reversed(canonical)), "array_not_canonically_sorted"),
        ([canonical[0], deepcopy(canonical[0])], "duplicate_array_value"),
    ):
        changed = with_conditions(operands)
        rbac_input = {
            key: deepcopy(changed[key])
            for key in ("scope", "role_definitions", "role_bindings")
        }
        for call in (
            lambda: compile_rbac(deepcopy(changed)),
            lambda: normalize_policy_rbac_input(deepcopy(rbac_input), contract),
            lambda: normalize_policy_fragment(fragment_with(operands), contract),
            lambda: normalize_policy_bundle(bundle_with(operands), contract),
        ):
            with pytest.raises(OracleError) as error:
                call()
            assert error.value.code == "invalid_request"
            assert str(error.value).startswith(code)
        result = evaluate("rbac_compile", deepcopy(changed))
        assert result.accepted is False
        assert result.error_code == "invalid_request"
        assert result.canonical is None and result.digest is None

    # The rank is decided by the ATTR/LITERAL kind prefix of each operand's first argument,
    # so sorting the nested STRING_SET changes the membership operand's bytes without
    # changing its rank here. All four ends share one ranking rule: the Contract Python
    # implementation, the Python SDK, the TypeScript SDK and this oracle rank an operand by
    # the complete canonical bytes of its recursively normalized copy (nested STRING_SET
    # values sorted, nested expressions normalized recursively), so a nested unordered
    # member can never change a rank. That rank computation does not itself verify a nested
    # AND/OR in the TypeScript SDK: its outer key uses the recursively normalized copy, and a
    # nested AND/OR's order and uniqueness are checked by the subsequent recursive walk. No
    # layer sorts, deduplicates or rewrites the declared operands.
    def operand_key(operand: dict) -> bytes:
        normalized = deepcopy(operand)
        if normalized.get("type") == "STRING_SET":
            normalized["value"] = sorted(normalized["value"], key=rfc8785.dumps)
        return rfc8785.dumps(normalized)

    membership = {
        "op": "IN",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING_SET", "value": ["z", "a"]},
        ],
    }
    nested = sorted([_comparison("b"), membership], key=operand_key)
    assert nested == [membership, _comparison("b")]
    nested_rule = next(
        item
        for item in compile_rbac(with_conditions(deepcopy(nested))).fragment["rules"]
        if item["source_permission_id"] == "second"
    )
    assert nested_rule["conditions"]["args"][0]["args"][1]["value"] == ["a", "z"]
    with pytest.raises(OracleError, match="array_not_canonically_sorted"):
        compile_rbac(with_conditions(list(reversed(nested))))


@pytest.mark.parametrize("path_id", RUNTIME_VALUE_SET_PATHS)
def test_duplicate_values_in_value_set_paths_are_rejected_through_entry_points(
    path_id: str,
) -> None:
    contract = load_array_order_contract()
    rule = contract.by_id(path_id)
    assert rule["canonical_action"] == "SORT_AND_REJECT_DUPLICATE_VALUES"
    parent = (
        {"kind": "LITERAL", "type": "STRING_SET"}
        if path_id == "policy_expr.string_set.value"
        else None
    )
    forward = normalize_array_path(contract, path_id, ["zeta", "alpha"], parent=parent)
    assert forward == ["alpha", "zeta"]
    assert forward == normalize_array_path(
        contract, path_id, ["alpha", "zeta"], parent=parent
    )
    for domain in rule["digest_domains"]:
        assert domain_digest(domain, forward) == domain_digest(
            domain,
            normalize_array_path(contract, path_id, ["alpha", "zeta"], parent=parent),
        )
    with pytest.raises(OracleError) as error:
        normalize_array_path(
            contract, path_id, ["alpha", "zeta", "alpha"], parent=parent
        )
    assert error.value.code == "invalid_request"
    assert str(error.value) == "duplicate_array_value: complete element"

    string_set = _rbac_payload()
    string_set["role_definitions"][0]["permissions"][0]["conditions"] = {
        "op": "IN",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING_SET", "value": ["tenant-a", "tenant-a"]},
        ],
    }
    projection = _rbac_payload()
    projection["role_definitions"][0]["permissions"][0]["field_projection"][
        "fields"
    ].append("zeta")
    scope = _rbac_nested_payload()
    scope["role_definitions"][0]["permissions"][0]["data_scope"][
        "required_features"
    ].append("resource-instance-digest-v1")
    fragment = deepcopy(compile_rbac(_rbac_nested_payload()).fragment)
    fragment_rule = next(
        item for item in fragment["rules"] if item["field_projection"] is not None
    )
    fragment_rule["field_projection"]["fields"].append("zeta")
    descriptor = _effective_action_descriptor()
    descriptor["approval_request_field_projection"]["fields"] = [
        "alpha",
        "zeta",
        "alpha",
    ]
    bundle = _raw_policy_bundle(compile_rbac(_rbac_nested_payload()))
    bundle["required_features"] = bundle["required_features"] * 2
    requests = {
        "policy_expr.string_set.value": lambda: compile_rbac(string_set),
        "role_permission.field_projection.fields": lambda: compile_rbac(projection),
        "data_scope.required_features": lambda: compile_rbac(scope),
        "policy_rule.field_projection.fields": lambda: normalize_policy_fragment(
            fragment, contract
        ),
        "effective_action.approval_request_field_projection.fields": (
            lambda: normalize_effective_action_descriptor(descriptor, contract)
        ),
        "policy_bundle.required_features": lambda: normalize_policy_bundle(
            bundle, contract
        ),
    }
    with pytest.raises(OracleError) as error:
        requests[path_id]()
    assert error.value.code == "invalid_request"
    assert str(error.value) == "duplicate_array_value: complete element"


def test_policy_bundle_required_features_rejects_duplicates_and_sorts_unique_values() -> (
    None
):
    contract = load_array_order_contract()
    path_id = "policy_bundle.required_features"
    compilation = compile_rbac(_rbac_nested_payload())
    accepted = normalize_policy_bundle(_raw_policy_bundle(compilation), contract)
    assert accepted["required_features"] == [
        "policy-ast-v1",
        "policy-rbac-v1",
        "resource-instance-digest-v1",
    ]

    # A repeated feature used to be deduplicated into an accepted bundle. The repeated
    # set still equals the rule-derived set, so only the duplicate can cause rejection.
    duplicated = _raw_policy_bundle(compilation)
    duplicated["required_features"] = accepted["required_features"] * 2
    assert set(duplicated["required_features"]) == {
        feature for rule in accepted["rules"] for feature in rule["required_features"]
    }
    with pytest.raises(OracleError) as error:
        normalize_policy_bundle(duplicated, contract)
    assert error.value.code == "invalid_request"
    assert "duplicate_array_value" in str(error.value)

    # Existing RBAC fixtures reach the bundle entry with one feature. The manifest
    # boundary still proves that multiple unique values are sorted before a digest and
    # that already sorted input is returned unchanged.
    declared = ["resource-instance-digest-v1", "approval-grant-v1"]
    canonical = ["approval-grant-v1", "resource-instance-digest-v1"]
    assert declared != canonical
    assert normalize_array_path(contract, path_id, declared) == canonical
    assert normalize_array_path(contract, path_id, canonical) == canonical
    assert domain_digest(POLICY_BUNDLE_DOMAIN, canonical) == domain_digest(
        POLICY_BUNDLE_DOMAIN,
        normalize_array_path(contract, path_id, list(reversed(canonical))),
    )


def test_current_manifest_has_no_values_only_sort_and_dedupe_path() -> None:
    contract = load_array_order_contract()
    dedupe = [
        rule
        for rule in contract.arrays
        if rule["canonical_action"] == "SORT_AND_DEDUPE"
    ]
    assert len(dedupe) == 4
    assert all(
        isinstance(rule["constraints"]["unique_by"], str)
        and rule["constraints"]["unique_by"]
        for rule in dedupe
    )
    # The unique_by-is-None branch in _normalize_selected_array is reserved for a
    # values-only SORT_AND_DEDUPE manifest entry. None exists today; this guard keeps
    # that coverage boundary visible if the manifest changes.
    assert [
        rule["path_id"]
        for rule in dedupe
        if rule["constraints"]["unique_by"] is None
    ] == []


@pytest.mark.parametrize(("path_id", "limit", "identity"), RUNTIME_ALIGNED_MAXIMUMS)
def test_runtime_enforces_the_generated_schema_array_maximums(
    path_id: str,
    limit: int,
    identity: str | None,
) -> None:
    contract = load_array_order_contract()
    assert contract.by_id(path_id)["constraints"]["max_items"] == limit
    parent = {"op": "EQ"} if path_id == "policy_expr.ordered.args" else None

    def values(count: int) -> list:
        if identity is None:
            return [f"item-{index:05d}" for index in range(count)]
        return [{identity: f"item-{index:05d}"} for index in range(count)]

    assert (
        len(normalize_array_path(contract, path_id, values(limit), parent=parent))
        == limit
    )
    with pytest.raises(OracleError) as error:
        normalize_array_path(contract, path_id, values(limit + 1), parent=parent)
    assert error.value.code == "invalid_request"
    assert str(error.value) == f"array_above_maximum: {path_id}"


def test_runtime_content_signatures_keep_order_reject_duplicates_and_cap_at_sixteen() -> (
    None
):
    contract = load_array_order_contract()
    raw = _raw_policy_bundle(compile_rbac(_rbac_payload()))
    signatures = [_signature(index) for index in range(15, -1, -1)]
    assert len(signatures) == 16 and signatures != sorted(signatures)
    raw["content_signatures"] = signatures
    assert normalize_policy_bundle(raw, contract)["content_signatures"] == signatures
    for invalid, message in (
        (signatures + [_signature(16)], "array_above_maximum"),
        (signatures + [signatures[0]], "duplicate_array_value"),
        ([], "array_below_minimum"),
    ):
        raw["content_signatures"] = invalid
        with pytest.raises(OracleError) as error:
            normalize_policy_bundle(raw, contract)
        assert error.value.code == "invalid_request"
        assert str(error.value).startswith(message)


def test_runtime_normalizer_matches_the_focused_independent_normalizer() -> None:
    import importlib.util

    specification = importlib.util.spec_from_file_location(
        "focused_rbac_array_order_contract",
        CONFORMANCE / "tests" / "test_rbac_array_order_contract.py",
    )
    assert specification is not None and specification.loader is not None
    focused = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = focused
    specification.loader.exec_module(focused)
    contract = load_array_order_contract()
    probes = [
        ("policy_expr.and_or.args", {"op": "AND"}, [_comparison("b"), _comparison("c")]),
        ("policy_expr.and_or.args", {"op": "OR"}, [_comparison("c"), _comparison("b")]),
        (
            "policy_expr.and_or.args",
            {"op": "AND"},
            [_comparison("b"), _comparison("b")],
        ),
    ]
    for path_id in RUNTIME_VALUE_SET_PATHS:
        parent = (
            {"kind": "LITERAL", "type": "STRING_SET"}
            if path_id == "policy_expr.string_set.value"
            else {}
        )
        probes.extend(
            (path_id, parent, values)
            for values in (["zeta", "alpha"], ["alpha", "zeta", "alpha"])
        )
    signatures = [_signature(index) for index in (3, 1, 2)]
    probes.extend(
        ("policy_bundle.content_signatures", {}, values)
        for values in (
            signatures,
            [_signature(index) for index in range(16)],
            [_signature(index) for index in range(17)],
            signatures + [signatures[0]],
        )
    )
    string_set_parent = {"kind": "LITERAL", "type": "STRING_SET"}

    def runtime_outcome(path_id: str, parent: dict, values: list) -> tuple:
        try:
            normalized = normalize_array_path(
                contract, path_id, deepcopy(values), parent=parent
            )
        except OracleError as error:
            # The runtime closes every failure as invalid_request and reports
            # "<reason>: <detail>", which is also the focused contract's message.
            assert error.code == "invalid_request"
            return ("error", str(error))
        return ("ok", normalized)

    def focused_outcome(path_id: str, parent: dict, values: list) -> tuple:
        rule = contract.by_id(path_id)
        observation = focused.Observation(
            rule["semantic_owner"], rule["json_path"], parent
        )
        try:
            normalized = focused.normalize_array(
                focused.load_json(focused.MANIFEST_PATH),
                observation,
                deepcopy(values),
            )
        except focused.ContractFailure as error:
            return ("error", str(error))
        return ("ok", normalized)

    outcomes: list[str] = []
    for path_id, parent, values in probes:
        runtime_result = runtime_outcome(path_id, parent, values)
        assert runtime_result == focused_outcome(path_id, parent, values), (
            path_id,
            values,
        )
        outcomes.append(runtime_result[0])
    assert set(outcomes) == {"ok", "error"}
    # Agreement alone is not enough: both must implement the aligned semantics.
    assert runtime_outcome(
        "policy_expr.and_or.args", {"op": "OR"}, [_comparison("c"), _comparison("b")]
    ) == ("error", "array_not_canonically_sorted: policy_expr.and_or.args")
    assert runtime_outcome(
        "policy_expr.string_set.value", string_set_parent, ["alpha", "alpha"]
    ) == ("error", "duplicate_array_value: complete element")
    assert runtime_outcome(
        "policy_bundle.content_signatures", {}, [_signature(index) for index in range(17)]
    ) == ("error", "array_above_maximum: policy_bundle.content_signatures")


def test_reference_self_validate_rejects_byte_identical_actions_before_digest() -> None:
    vector_bundle = deepcopy(
        load_json(REPOSITORY / "contract/generated/vectors/policy.json")["values"]["bundle"]
    )
    catalog = load_json(DEFAULT_CATALOG)
    request_schema = load_json(
        REPOSITORY / "contract/generated/json-schema/policy-operation-request.json"
    )
    validator = Draft202012Validator(request_schema)

    def outcome(bundle: dict) -> dict:
        raw = json.dumps(
            {"operation": "policy_bundle_self_validate", "value": bundle},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return evaluate_s05_04_outcome(raw, set(catalog["features"]), validator)

    def reseal(bundle: dict) -> None:
        bundle["content_digest"] = domain_digest(
            POLICY_BUNDLE_DOMAIN,
            {
                key: item
                for key, item in bundle.items()
                if key not in {"content_digest", "content_signatures"}
            },
        )

    action = deepcopy(vector_bundle["effective_actions"][0])
    duplicate = deepcopy(vector_bundle)
    duplicate["effective_actions"].append(deepcopy(action))
    reseal(duplicate)
    assert outcome(duplicate)["error_code"] == "invalid_request"

    drifted = deepcopy(action)
    drifted["action"] = "urn:omni:action:acme.report:write"
    drifted["action_descriptor_digest"] = "sha256:" + "f" * 64
    before_digest = deepcopy(vector_bundle)
    before_digest["effective_actions"] = [drifted, action, deepcopy(action)]
    reseal(before_digest)
    assert outcome(before_digest)["error_code"] == "invalid_request"

    conflict = deepcopy(action)
    conflict["effective_max_stale_ms"] += 1
    conflict["action_descriptor_digest"] = domain_digest(
        EFFECTIVE_ACTION_DESCRIPTOR_DOMAIN,
        {key: item for key, item in conflict.items() if key != "action_descriptor_digest"},
    )
    conflicting = deepcopy(vector_bundle)
    conflicting["effective_actions"].append(conflict)
    reseal(conflicting)
    assert outcome(conflicting)["error_code"] == "integrity_error"


def test_reference_self_validate_settles_mixed_action_identities_in_first_seen_order() -> None:
    vector_bundle = deepcopy(
        load_json(REPOSITORY / "contract/generated/vectors/policy.json")["values"]["bundle"]
    )
    catalog = load_json(DEFAULT_CATALOG)
    request_schema = load_json(
        REPOSITORY / "contract/generated/json-schema/policy-operation-request.json"
    )
    validator = Draft202012Validator(request_schema)

    def outcome(bundle: dict) -> dict:
        raw = json.dumps(
            {"operation": "policy_bundle_self_validate", "value": bundle},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return evaluate_s05_04_outcome(raw, set(catalog["features"]), validator)

    action = deepcopy(vector_bundle["effective_actions"][0])
    conflict = deepcopy(action)
    conflict["effective_max_stale_ms"] += 1
    conflict["action_descriptor_digest"] = domain_digest(
        EFFECTIVE_ACTION_DESCRIPTOR_DOMAIN,
        {key: item for key, item in conflict.items() if key != "action_descriptor_digest"},
    )

    for order, error_code in (
        ([action, conflict, action], "integrity_error"),
        ([action, action, conflict], "invalid_request"),
        ([conflict, action, action], "integrity_error"),
    ):
        damaged = deepcopy(vector_bundle)
        damaged["effective_actions"] = deepcopy(order)
        body = deepcopy(damaged)
        body["effective_actions"] = sorted(body["effective_actions"], key=rfc8785.dumps)
        damaged["content_digest"] = domain_digest(
            POLICY_BUNDLE_DOMAIN,
            {key: item for key, item in body.items() if key not in {"content_digest", "content_signatures"}},
        )
        assert outcome(damaged)["error_code"] == error_code


def test_rbac_compile_role_arrays_keep_the_policy_rbac_compile_input_owner() -> None:
    contract = load_array_order_contract()
    for path_id in ("rbac_compile.role_definitions", "rbac_compile.role_bindings"):
        rule = contract.by_id(path_id)
        assert rule["semantic_owner"] == "PolicyRbacCompileInput"
        selected = contract.select(
            ArrayObservation("PolicyRbacCompileInput", rule["json_path"], {})
        )
        assert selected["path_id"] == path_id
        with pytest.raises(OracleError, match="unknown_array_path"):
            contract.select(ArrayObservation("RbacCompileInput", rule["json_path"], {}))

    # SCOPE_PRECEDENCE stays a semantic GLOBAL -> TENANT -> CALLER sort.
    entries_rule = contract.by_id("policy_rbac_inputs.entries")
    assert entries_rule["canonical_action"] == "SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE"
    assert entries_rule["sort_key"] == "SCOPE_PRECEDENCE"
    scopes = [
        {
            "scope_type": "CALLER",
            "tenant_id": "acme",
            "caller_id": "user-1",
            "scope_key": "caller:acme:user-1",
        },
        _rbac_scope(),
        {"scope_type": "GLOBAL", "tenant_id": None, "caller_id": None, "scope_key": "global"},
    ]
    inputs = [
        {"scope": scope, "role_definitions": [], "role_bindings": []}
        for scope in scopes
    ]
    normalized = normalize_policy_rbac_inputs(inputs, contract)
    assert [item["scope"]["scope_type"] for item in normalized] == [
        "GLOBAL",
        "TENANT",
        "CALLER",
    ]


def test_rbac_accepted_goldens_match_production_aligned_rule_projection() -> None:
    document = load_fixture_json(CASE_PATH)
    accepted = [
        case
        for case in document["cases"]
        if case["operation"] == "rbac_compile" and case["expected"]["accepted"]
    ]
    assert [case["case_id"] for case in accepted] == [
        "rbac.compile.accepted-control",
        "rbac.compile.accepted-inactive-filter",
        "rbac.compile.accepted-data-scope",
    ]

    for case in accepted:
        payload = json.loads(decode_base64(case["input_base64"]))
        compilation = compile_rbac(payload)
        assert encode_base64(canonical_bytes(compilation.projection)) == case["expected"][
            "canonical_base64"
        ]
        assert compilation.fragment_digest == case["expected"]["digest"]
        assert all(rule["module_ids"] == [] for rule in compilation.fragment["rules"])
        assert all(rule["not_before"] is None for rule in compilation.fragment["rules"])
        assert all(rule["expires_at"] is None for rule in compilation.fragment["rules"])

        if case["case_id"] == "rbac.compile.accepted-control":
            assert [rule["required_features"] for rule in compilation.fragment["rules"]] == [
                ["policy-rbac-v1"],
                ["policy-rbac-v1"],
            ]
        elif case["case_id"] == "rbac.compile.accepted-data-scope":
            feature_sets = [
                rule["required_features"] for rule in compilation.fragment["rules"]
            ]
            assert feature_sets == [
                ["policy-rbac-v1"],
                [
                    "policy-ast-v1",
                    "policy-rbac-v1",
                    "resource-instance-digest-v1",
                ],
            ]
        else:
            assert compilation.fragment["rules"] == []


def test_rbac_compile_emits_point_in_time_rules_for_windowed_binding() -> None:
    payload = _rbac_payload()
    binding = next(
        item for item in payload["role_bindings"] if item["role_binding_id"] == "zeta-binding"
    )
    binding["not_before"] = "2026-11-30T09:00:00.000Z"
    binding["expires_at"] = "2026-11-30T11:00:00.000Z"

    compilation = compile_rbac(payload)

    assert compilation.fragment["rules"]
    for rule in compilation.fragment["rules"]:
        assert rule["module_ids"] == []
        assert rule["not_before"] is None
        assert rule["expires_at"] is None
        assert rule["required_features"] == ["policy-rbac-v1"]


def _public_supported_feature_bundle_request() -> dict:
    fixture_index = json.loads(
        (CONFORMANCE / "policy/oracle/fixture-index.json").read_text()
    )
    fixture = next(
        item
        for item in fixture_index["fixtures"]
        if item["fixture_id"]
        == "policy.bundle.self_validate.accept.supported-feature.public"
    )
    return json.loads(decode_base64(fixture["raw_base64"]))


def test_semantic_oracle_accepts_unbound_resource_attributes_in_bundle_and_fragment() -> None:
    contract = load_array_order_contract()
    request = _public_supported_feature_bundle_request()
    assert request["operation"] == "policy_bundle_self_validate"
    assert request["value"]["required_features"] == ["resource-attributes-v1"]

    normalized_bundle = normalize_policy_bundle(request["value"], contract)
    assert normalized_bundle["required_features"] == ["resource-attributes-v1"]
    region_rule = next(
        rule for rule in normalized_bundle["rules"] if rule["rule_id"] == "direct-feature"
    )
    assert region_rule["required_features"] == ["resource-attributes-v1"]
    assert region_rule["conditions"]["args"][0] == {
        "kind": "ATTR",
        "source": "RESOURCE_ATTRIBUTE",
        "name": "region",
    }

    fragment_rule = deepcopy(region_rule)
    fragment_rule["data_scope"] = {
        "scope_id": "region-reader",
        "resource_type": fragment_rule["resource_types"][0],
        "expression": deepcopy(fragment_rule["conditions"]),
        "required_features": ["resource-attributes-v1"],
        "attribute_schema_digest": "sha256:" + "1" * 64,
        "policy_revision": request["value"]["policy_revision"],
        "scope_digest": "sha256:" + "2" * 64,
    }
    normalized_fragment = normalize_policy_fragment(
        {
            "scope": deepcopy(fragment_rule["source_scope"]),
            "policy_revision": request["value"]["policy_revision"],
            "rules": [fragment_rule],
            "effective_actions": [],
        },
        contract,
    )
    assert normalized_fragment["rules"][0]["required_features"] == [
        "resource-attributes-v1"
    ]
    assert normalized_fragment["rules"][0]["conditions"]["args"][0]["name"] == "region"
    assert (
        normalized_fragment["rules"][0]["data_scope"]["expression"]["args"][0]["name"]
        == "region"
    )


def test_semantic_oracle_unbound_mode_does_not_weaken_bound_validation_or_compile() -> None:
    request = _public_supported_feature_bundle_request()
    region_rule = next(
        rule for rule in request["value"]["rules"] if rule["rule_id"] == "direct-feature"
    )

    with pytest.raises(OracleError, match="RESOURCE_ATTRIBUTE is not declared: region") as error:
        validate_policy_expr(region_rule["conditions"], resource_attribute_types={})
    assert error.value.code == "invalid_request"

    payload = _rbac_payload()
    permission = payload["role_definitions"][0]["permissions"][0]
    permission["conditions"] = deepcopy(region_rule["conditions"])
    with pytest.raises(OracleError, match="RESOURCE_ATTRIBUTE is not declared: region") as error:
        compile_rbac(payload)
    assert error.value.code == "invalid_request"

    scope = {
        "scope_id": "region-reader",
        "resource_type": region_rule["resource_types"][0],
        "expression": deepcopy(region_rule["conditions"]),
        "required_features": ["resource-attributes-v1"],
        "attribute_schema_digest": "sha256:" + "1" * 64,
        "policy_revision": "1",
        "scope_digest": "sha256:" + "2" * 64,
    }
    with pytest.raises(
        OracleError, match="resource_attribute_types omits an attribute used by the expression"
    ) as error:
        validate_data_scope(scope, resource_attribute_types={})
    assert error.value.code == "integrity_error"


def _public_policy_fixture_request(fixture_id: str) -> dict:
    fixture_index = json.loads(
        (CONFORMANCE / "policy/oracle/fixture-index.json").read_text()
    )
    fixture = next(
        item for item in fixture_index["fixtures"] if item["fixture_id"] == fixture_id
    )
    return json.loads(decode_base64(fixture["raw_base64"]))


def _policy_request_bytes(request: dict) -> bytes:
    return json.dumps(
        request,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _fragment_with_scope_reference(
    *,
    source: str,
    name: str,
    scope_features: list[str],
    rule_features: list[str],
) -> dict:
    request = _public_policy_fixture_request("policy.fragment.accept.digest.public")
    rule = request["value"]["rules"][0]
    rule["data_scope"] = {
        "scope_id": "orders-reader",
        "resource_type": rule["resource_types"][0],
        "expression": {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": source, "name": name},
                {"kind": "LITERAL", "type": "STRING", "value": "value"},
            ],
        },
        "required_features": scope_features,
        "attribute_schema_digest": "sha256:" + "1" * 64,
        "policy_revision": request["value"]["policy_revision"],
        "scope_digest": "sha256:" + "2" * 64,
    }
    rule["required_features"] = sorted(rule_features)
    return request


def _authorization_request_with_scope_reference(
    *,
    source: str,
    name: str,
    scope_features: list[str],
) -> dict:
    request = _public_policy_fixture_request("policy.authorization.accept.data-scope")
    request["resource_attribute_type_map"] = {}
    data_scope = request["value"]["data_scope"]
    data_scope["expression"] = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": source, "name": name},
            {"kind": "LITERAL", "type": "STRING", "value": "value"},
        ],
    }
    data_scope["required_features"] = scope_features
    data_scope.pop("scope_digest")
    data_scope["scope_digest"] = domain_digest(DATA_SCOPE_DOMAIN, data_scope)
    request["value"]["data_scope_digest"] = data_scope["scope_digest"]
    return request


def test_reference_s05_04_enforces_shared_data_scope_attribute_whitelist() -> None:
    features = set(load_fixture_json(DEFAULT_CATALOG)["features"])
    request_schema = load_fixture_json(
        REPOSITORY / "contract/generated/json-schema/policy-operation-request.json"
    )
    validator = Draft202012Validator(request_schema)

    invalid_cases = (
        (
            "RESOURCE_INSTANCE",
            "rid",
            ["resource-instance-digest-v1"],
            ["policy-ast-v1", "policy-rbac-v1", "resource-instance-digest-v1"],
        ),
        (
            "REQUEST",
            "bogus",
            [],
            ["policy-ast-v1", "policy-rbac-v1"],
        ),
    )
    for source, name, scope_features, rule_features in invalid_cases:
        request = _fragment_with_scope_reference(
            source=source,
            name=name,
            scope_features=scope_features,
            rule_features=rule_features,
        )
        raw = _policy_request_bytes(request)
        assert validator.is_valid(request)
        direct = evaluate_s05_04_outcome(raw, features, validator)
        assert direct["accepted"] is False
        assert direct["error_code"] == "invalid_request"
        with pytest.raises(EvaluationError) as error:
            evaluate_s05_04(raw, features)
        assert error.value.error_code == "invalid_request"

    valid_cases = (
        (
            "RESOURCE_INSTANCE",
            "digest",
            ["resource-instance-digest-v1"],
            ["policy-ast-v1", "policy-rbac-v1", "resource-instance-digest-v1"],
        ),
        (
            "REQUEST",
            "operation_digest",
            [],
            ["policy-ast-v1", "policy-rbac-v1"],
        ),
    )
    for source, name, scope_features, rule_features in valid_cases:
        request = _fragment_with_scope_reference(
            source=source,
            name=name,
            scope_features=scope_features,
            rule_features=rule_features,
        )
        raw = _policy_request_bytes(request)
        assert validator.is_valid(request)
        assert evaluate_s05_04_outcome(raw, features, validator)["accepted"] is True
        assert evaluate_s05_04(raw, features)["accepted"] is True


def test_reference_s05_05_uses_the_same_data_scope_attribute_whitelist() -> None:
    features = set(load_fixture_json(DEFAULT_CATALOG)["features"])
    request_schema = load_fixture_json(
        REPOSITORY / "contract/generated/json-schema/policy-operation-request.json"
    )
    validator = Draft202012Validator(request_schema)

    invalid_request = _authorization_request_with_scope_reference(
        source="RESOURCE_INSTANCE",
        name="rid",
        scope_features=["resource-instance-digest-v1"],
    )
    invalid_raw = _policy_request_bytes(invalid_request)
    assert validator.is_valid(invalid_request)
    assert evaluate_s05_05_outcome(invalid_raw, features, validator)["error_code"] == (
        "invalid_request"
    )
    with pytest.raises(EvaluationError) as error:
        evaluate_s05_05(invalid_raw, features)
    assert error.value.error_code == "invalid_request"

    valid_request = _authorization_request_with_scope_reference(
        source="RESOURCE_INSTANCE",
        name="digest",
        scope_features=["resource-instance-digest-v1"],
    )
    valid_raw = _policy_request_bytes(valid_request)
    assert validator.is_valid(valid_request)
    assert evaluate_s05_05_outcome(valid_raw, features, validator)["accepted"] is True
    assert evaluate_s05_05(valid_raw, features)["accepted"] is True


def test_reference_self_validate_rejects_duplicate_required_features_before_integrity() -> None:
    request = _public_supported_feature_bundle_request()
    features = set(load_fixture_json(DEFAULT_CATALOG)["features"])
    request_schema = load_fixture_json(
        REPOSITORY / "contract/generated/json-schema/policy-operation-request.json"
    )
    validator = Draft202012Validator(request_schema)
    branch_schema = {
        "$schema": request_schema["$schema"],
        "$defs": request_schema["$defs"],
        **request_schema["$defs"]["PolicyBundleSelfValidateInput"],
    }
    branch_validator = Draft202012Validator(branch_schema)

    assert evaluate_s05_04_outcome(_policy_request_bytes(request), features, validator)[
        "accepted"
    ]

    duplicate = deepcopy(request)
    duplicate["value"]["required_features"] = duplicate["value"]["required_features"] * 2
    duplicate_raw = _policy_request_bytes(duplicate)
    assert not validator.is_valid(duplicate)
    assert [
        (list(error.absolute_path), error.validator)
        for error in branch_validator.iter_errors(duplicate)
    ] == [(["value", "required_features"], "uniqueItems")]
    wrapper = evaluate_s05_04_outcome(duplicate_raw, features, validator)
    assert wrapper["accepted"] is False
    assert wrapper["error_code"] == "invalid_request"
    with pytest.raises(EvaluationError) as error:
        evaluate_s05_04(duplicate_raw, features)
    assert error.value.error_code == "invalid_request"

    unique_but_wrong = deepcopy(request)
    unique_but_wrong["value"]["required_features"] = sorted(
        [*unique_but_wrong["value"]["required_features"], "policy-ast-v1"]
    )
    unique_raw = _policy_request_bytes(unique_but_wrong)
    assert validator.is_valid(unique_but_wrong)
    wrapper = evaluate_s05_04_outcome(unique_raw, features, validator)
    assert wrapper["accepted"] is False
    assert wrapper["error_code"] == "integrity_error"
    with pytest.raises(EvaluationError) as error:
        evaluate_s05_04(unique_raw, features)
    assert error.value.error_code == "integrity_error"
