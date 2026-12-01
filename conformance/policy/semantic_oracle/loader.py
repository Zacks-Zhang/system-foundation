from __future__ import annotations

from pathlib import Path
from typing import Any

from .canonical import decode_base64, sha256_bytes
from .errors import FixtureError
from .jsonio import StrictJsonError, strict_json_loads

COVERAGE_LABELS = frozenset(
    {
        "ACCEPTED_CONTROL",
        "SINGLE_FIELD_MUTATION",
        "OBJECT_RELATION_MUTATION",
        "BUDGET_BOUNDARY",
        "PERMUTATION_PROPERTY",
    }
)
OPERATIONS = frozenset(
    {
        "policy_scope_validate",
        "policy_expr_validate",
        "data_scope_validate",
        "data_scope_digest",
        "data_scope_compile",
        "rbac_compile",
    }
)
OPERATION_RESULT_KINDS = {
    "policy_scope_validate": "POLICY_SCOPE",
    "policy_expr_validate": "POLICY_EXPR",
    "data_scope_validate": "DATA_SCOPE_VALUE",
    "data_scope_digest": "DATA_SCOPE_DIGEST",
    "data_scope_compile": "DATA_SCOPE_PLAN",
    "rbac_compile": "RBAC_COMPILATION",
}
ERROR_CODES = frozenset({"invalid_request", "integrity_error"})


def _fail(message: str) -> None:
    raise FixtureError(message)


def _object(value: Any, fields: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        _fail(f"{label} must contain exactly {sorted(fields)}")
    return value


def _text_list(value: Any, label: str) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or any(not isinstance(item, str) or not item for item in value)
    ):
        _fail(f"{label} must be a non-empty unique string array")
    if len(value) != len(set(value)):
        _fail(f"{label} must be a non-empty unique string array")
    return value


def validate_case_document(document: Any) -> dict[str, Any]:
    root = _object(document, {"schema_version", "source_id", "cases"}, "case document")
    if root["schema_version"] != "s05-semantic-oracle-cases.v1":
        _fail("unsupported case document schema_version")
    if root["source_id"] != "s05.semantic-oracle.cases.v1":
        _fail("unexpected case document source_id")
    if not isinstance(root["cases"], list) or not root["cases"]:
        _fail("case document must contain cases")
    seen: set[str] = set()
    seen_inputs: set[tuple[str, str]] = set()
    for index, raw in enumerate(root["cases"]):
        case = _object(
            raw,
            {
                "case_id",
                "operation",
                "result_kind",
                "input_base64",
                "input_sha256",
                "expected",
                "matrix_refs",
                "source_refs",
                "coverage",
                "zero_side_effects",
            },
            f"case[{index}]",
        )
        case_id = case["case_id"]
        if not isinstance(case_id, str) or not case_id or case_id in seen:
            _fail(f"case[{index}] has a missing or duplicate case_id")
        seen.add(case_id)
        if (
            not isinstance(case["operation"], str)
            or case["operation"] not in OPERATIONS
        ):
            _fail(f"{case_id}: unsupported operation")
        expected_result_kind = OPERATION_RESULT_KINDS[case["operation"]]
        if case["result_kind"] != expected_result_kind:
            _fail(
                f"{case_id}: result_kind must be {expected_result_kind} for {case['operation']}"
            )
        if not isinstance(case["input_base64"], str):
            _fail(f"{case_id}: input_base64 must be a string")
        raw_input = decode_base64(case["input_base64"])
        if not raw_input:
            _fail(f"{case_id}: input bytes must not be empty")
        if case["input_sha256"] != sha256_bytes(raw_input):
            _fail(f"{case_id}: input_sha256 differs from the exact input bytes")
        input_identity = (case["operation"], case["input_sha256"])
        if input_identity in seen_inputs:
            _fail(f"{case_id}: duplicates an earlier operation/input pair")
        seen_inputs.add(input_identity)
        if (
            not isinstance(case["coverage"], str)
            or case["coverage"] not in COVERAGE_LABELS
        ):
            _fail(f"{case_id}: unknown coverage label")
        if case["zero_side_effects"] is not True:
            _fail(f"{case_id}: zero_side_effects must be true")
        _text_list(case["matrix_refs"], f"{case_id}.matrix_refs")
        _text_list(case["source_refs"], f"{case_id}.source_refs")
        expected = _object(
            case["expected"],
            {"accepted", "canonical_base64", "digest", "error_code", "side_effects"},
            f"{case_id}.expected",
        )
        if expected["side_effects"] != []:
            _fail(f"{case_id}: every baseline case must declare zero side effects")
        if expected["accepted"] is True:
            if expected["error_code"] is not None:
                _fail(f"{case_id}: accepted case must have a null error_code")
            if not isinstance(expected["canonical_base64"], str):
                _fail(f"{case_id}: accepted case requires canonical_base64")
            canonical = decode_base64(expected["canonical_base64"])
            if not canonical:
                _fail(f"{case_id}: accepted canonical bytes must not be empty")
            if not isinstance(expected["digest"], str) or not expected[
                "digest"
            ].startswith("sha256:"):
                _fail(f"{case_id}: accepted case requires a sha256 digest")
        elif expected["accepted"] is False:
            if (
                expected["canonical_base64"] is not None
                or expected["digest"] is not None
            ):
                _fail(f"{case_id}: rejected case must have null canonical/digest")
            if (
                not isinstance(expected["error_code"], str)
                or expected["error_code"] not in ERROR_CODES
            ):
                _fail(f"{case_id}: rejected case has an unknown error_code")
        else:
            _fail(f"{case_id}: expected.accepted must be a boolean")
    return root


def validate_matrix_document(matrix: Any, cases: dict[str, Any]) -> dict[str, Any]:
    root = _object(
        matrix,
        {"schema_version", "source_id", "case_schema", "cases", "matrices"},
        "matrix document",
    )
    if root["schema_version"] != "s05-semantic-oracle-matrix.v1":
        _fail("unsupported matrix schema_version")
    if root["source_id"] != "s05.semantic-oracle.matrix.v1":
        _fail("unexpected matrix source_id")
    if not isinstance(root["matrices"], list) or not root["matrices"]:
        _fail("matrix document must contain matrices")
    known_case_ids = {item["case_id"] for item in cases["cases"]}
    known_matrix_ids: set[str] = set()
    covered: set[str] = set()
    listed: set[str] = set()
    for index, raw in enumerate(root["matrices"]):
        item = _object(
            raw,
            {"matrix_id", "semantic_family", "coverage", "case_ids"},
            f"matrix[{index}]",
        )
        matrix_id = item["matrix_id"]
        if (
            not isinstance(matrix_id, str)
            or not matrix_id
            or matrix_id in known_matrix_ids
        ):
            _fail(f"matrix[{index}] has a missing or duplicate matrix_id")
        known_matrix_ids.add(matrix_id)
        if not isinstance(item["semantic_family"], str) or item[
            "semantic_family"
        ] not in {
            "policy_scope",
            "policy_expr",
            "data_scope",
            "rbac_compilation",
        }:
            _fail(f"{matrix_id}: unsupported semantic_family")
        coverage = _text_list(item["coverage"], f"{matrix_id}.coverage")
        if not set(coverage).issubset(COVERAGE_LABELS) or not COVERAGE_LABELS.issubset(
            coverage
        ):
            _fail(f"{matrix_id}: coverage must contain every required runtime category")
        covered.update(coverage)
        case_ids = _text_list(item["case_ids"], f"{matrix_id}.case_ids")
        actual_case_coverage = {
            case["coverage"] for case in cases["cases"] if case["case_id"] in case_ids
        }
        if actual_case_coverage != set(coverage):
            _fail(f"{matrix_id}: declared coverage differs from the actual case labels")
        for case_id in case_ids:
            if case_id not in known_case_ids:
                _fail(f"{matrix_id}: unknown case_id {case_id}")
            if case_id in listed:
                _fail(f"{matrix_id}: case appears in more than one matrix")
            listed.add(case_id)
    if listed != known_case_ids:
        _fail("matrix must list every case exactly once")
    for case in cases["cases"]:
        refs = set(case["matrix_refs"])
        if not refs.issubset(known_matrix_ids):
            _fail(f"{case['case_id']}: contains an unknown matrix_ref")
        if len(refs) != 1:
            _fail(f"{case['case_id']}: baseline cases require exactly one matrix_ref")
    return root


def load_json(path: Path) -> Any:
    try:
        return strict_json_loads(path.read_bytes())
    except (OSError, StrictJsonError) as error:
        raise FixtureError(f"cannot load JSON fixture: {path}") from error


def load_documents(
    case_path: Path, matrix_path: Path
) -> tuple[dict[str, Any], dict[str, Any]]:
    cases_path = case_path.resolve()
    matrix_path = matrix_path.resolve()
    case_bytes = cases_path.read_bytes()
    cases = validate_case_document(load_json(cases_path))
    matrix = validate_matrix_document(load_json(matrix_path), cases)
    schema_path = matrix_path.parent / matrix["case_schema"]["path"]
    if sha256_bytes(schema_path.read_bytes()) != matrix["case_schema"]["sha256"]:
        _fail("case schema digest differs from the matrix anchor")
    if sha256_bytes(case_bytes) != matrix["cases"]["sha256"]:
        _fail("case document digest differs from the matrix anchor")
    return cases, matrix
