from __future__ import annotations

import ast
import base64
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

import pytest
from jsonschema import Draft202012Validator

from policy.semantic_oracle.canonical import decode_base64, sha256_bytes
from policy.semantic_oracle.errors import FixtureError
from policy.semantic_oracle.loader import load_documents
from policy.semantic_oracle.reference import (
    DATA_SCOPE_DOMAIN,
    DATA_SCOPE_PLAN_DOMAIN,
    POLICY_EXPR_DOMAIN,
    POLICY_SCOPE_DOMAIN,
    evaluate,
)
from policy.semantic_oracle.runner import run_document, run_fixture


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


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def fresh_documents() -> tuple[dict, dict]:
    return load_json(CASE_PATH), load_json(MATRIX_PATH)


def case_by_id(document: dict, case_id: str) -> dict:
    return next(case for case in document["cases"] if case["case_id"] == case_id)


def evaluate_case(case: dict):
    payload = json.loads(decode_base64(case["input_base64"]))
    return evaluate(case["operation"], payload)


def test_case_and_matrix_schemas_are_closed_and_current() -> None:
    cases = load_json(CASE_PATH)
    matrix = load_json(MATRIX_PATH)
    Draft202012Validator(load_json(CASE_SCHEMA_PATH)).validate(cases)
    Draft202012Validator(load_json(MATRIX_SCHEMA_PATH)).validate(matrix)
    assert len(cases["cases"]) == 19
    assert sum(case["expected"]["accepted"] for case in cases["cases"]) == 11
    assert sum(not case["expected"]["accepted"] for case in cases["cases"]) == 8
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
        "cases": 19,
        "accepted": 11,
        "rejected": 8,
        "by_family": {
            "policy_scope": {"accepted": 4, "rejected": 2, "total": 6},
            "policy_expr": {"accepted": 3, "rejected": 3, "total": 6},
            "data_scope": {"accepted": 4, "rejected": 3, "total": 7},
        },
        "side_effect_count": 0,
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
        domain = DOMAINS[case["operation"]]
        recomputed = "sha256:" + hashlib.sha256(
            domain.encode("ascii") + b"\x00" + canonical
        ).hexdigest()
        assert recomputed == expected["digest"]
        import rfc8785

        assert rfc8785.dumps(json.loads(canonical)) == canonical


def test_accepted_inputs_include_noncanonical_raw_bytes() -> None:
    cases, _ = load_documents(CASE_PATH, MATRIX_PATH)
    for case in cases["cases"]:
        if case["expected"]["accepted"]:
            assert case["input_base64"] != case["expected"]["canonical_base64"]


def test_string_set_orders_by_complete_element_jcs_bytes_and_preserves_balance() -> None:
    cases, _ = fresh_documents()
    canonical = evaluate_case(case_by_id(cases, "expr.string-set.canonical-elements"))
    permuted = evaluate_case(case_by_id(cases, "expr.string-set.element-permutation"))
    assert canonical.canonical == permuted.canonical
    assert canonical.digest == permuted.digest
    assert canonical.material["args"][1]["value"] == ["Z", "\n"]

    canonical = evaluate_case(case_by_id(cases, "data-scope.validate.string-set-canonical"))
    permuted = evaluate_case(case_by_id(cases, "data-scope.validate.string-set-permutation"))
    assert canonical.canonical == permuted.canonical
    assert canonical.digest == permuted.digest


def test_and_order_scope_relations_and_data_features_fail_at_the_precise_boundary() -> None:
    cases, _ = fresh_documents()
    assert evaluate_case(case_by_id(cases, "expr.and.relation-order-mutation")).error_code == "invalid_request"
    assert evaluate_case(case_by_id(cases, "scope.tenant.scope-key-mutation")).error_code == "invalid_request"
    assert evaluate_case(case_by_id(cases, "scope.caller.cross-scope-mapping")).error_code == "invalid_request"
    assert evaluate_case(case_by_id(cases, "data-scope.validate.required-feature-mutation")).error_code == "integrity_error"
    assert evaluate_case(case_by_id(cases, "data-scope.compile.mapping-type-mutation")).error_code == "integrity_error"
    assert evaluate_case(case_by_id(cases, "expr.or.fanout-plus-one")).error_code == "invalid_request"
    assert evaluate_case(case_by_id(cases, "data-scope.validate.fanout-plus-one")).error_code == "invalid_request"


def test_data_scope_available_features_use_the_catalog_without_changing_derived_requirements() -> None:
    cases, _ = fresh_documents()
    case = case_by_id(cases, "data-scope.compile.accepted-plan")
    payload = json.loads(decode_base64(case["input_base64"]))
    payload["available_features"].append("approval-grant-v1")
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
    duplicate["available_features"].append("resource-attributes-v1")
    assert evaluate("data_scope_compile", duplicate).error_code == "invalid_request"

    missing = deepcopy(payload)
    missing["available_features"] = []
    assert evaluate("data_scope_compile", missing).error_code == "invalid_request"

    duplicate_required = deepcopy(payload)
    duplicate_required["value"]["required_features"].append("resource-attributes-v1")
    assert evaluate("data_scope_compile", duplicate_required).error_code == "invalid_request"

    extra_mapping = deepcopy(payload)
    extra_mapping["field_mapping"]["fields"]["owner_name"] = "STRING"
    assert evaluate("data_scope_compile", extra_mapping).error_code == "integrity_error"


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
    ],
)
def test_self_consistent_fields_cannot_be_tampered_in_isolation(mutator) -> None:
    cases, matrix = fresh_documents()
    mutator(cases)
    with pytest.raises((FixtureError, RuntimeError)):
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
