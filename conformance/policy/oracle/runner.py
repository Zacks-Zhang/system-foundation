from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

ORACLE_ROOT = Path(__file__).resolve().parent
REPOSITORY = ORACLE_ROOT.parents[2]
if str(ORACLE_ROOT) not in sys.path:
    sys.path.insert(0, str(ORACLE_ROOT))

from reference_evaluator import (
    evaluate_budget,
    evaluate_priority,
    evaluate_raw_json,
)

EXPECTED_CASE_FILES = {
    "budgets.json",
    "current-policy-vectors.json",
    "error-priority.json",
    "raw-json.json",
}


class OracleError(RuntimeError):
    pass


def _load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_bytes())
    except (OSError, json.JSONDecodeError) as error:
        raise OracleError(f"cannot load oracle input: {path}") from error
    if not isinstance(value, dict):
        raise OracleError(f"oracle input must be an object: {path}")
    return value


def _validate_cases(cases: list[dict[str, Any]], schema: dict[str, Any]) -> None:
    validator = Draft202012Validator(schema)
    seen: set[str] = set()
    for case in cases:
        errors = sorted(
            validator.iter_errors(case), key=lambda error: list(error.absolute_path)
        )
        if errors:
            raise OracleError(
                f"invalid Policy oracle case {case.get('case_id')}: {errors[0].message}"
            )
        case_id = case["case_id"]
        if case_id in seen:
            raise OracleError(f"duplicate Policy oracle case ID: {case_id}")
        seen.add(case_id)
        expected = case["expected"]
        if expected["accepted"] and expected["error_code"] is not None:
            raise OracleError(f"accepted case must have null error_code: {case_id}")
        if not expected["accepted"] and not isinstance(expected["error_code"], str):
            raise OracleError(f"rejected case must have an error_code: {case_id}")


def _assert_outcome(
    label: str, actual: dict[str, Any], expected: dict[str, Any]
) -> None:
    if (
        actual["accepted"] != expected["accepted"]
        or actual["error_code"] != expected["error_code"]
    ):
        raise OracleError(
            f"{label}: expected {expected['accepted']}/{expected['error_code']}, "
            f"got {actual['accepted']}/{actual['error_code']}"
        )


def run(
    stage: str, *, manifest_override: dict[str, Any] | None = None
) -> dict[str, Any]:
    if stage != "S05-01":
        raise OracleError(f"stage runner semantics are not implemented for {stage}")
    catalog = _load(REPOSITORY / "contract/generated/catalog.json")
    manifest = manifest_override or _load(ORACLE_ROOT / "case-manifest.json")
    schema = _load(ORACLE_ROOT / "case.schema.json")
    Draft202012Validator.check_schema(schema)

    if manifest.get("stage") != stage or manifest.get("callable_allowlist") != []:
        raise OracleError("S05-01 manifest must target the empty callable allowlist")
    actual_case_files = {path.name for path in (ORACLE_ROOT / "cases").glob("*.json")}
    if actual_case_files != EXPECTED_CASE_FILES:
        raise OracleError(
            f"unregistered or missing Policy oracle case files: {sorted(actual_case_files)}"
        )

    target_inventory = catalog.get("policy_operation_inventory")
    if not isinstance(target_inventory, list) or len(target_inventory) != 18:
        raise OracleError(
            "catalog must contain the exact 18-operation target inventory"
        )
    target_operations = {item["operation"] for item in target_inventory}
    if catalog.get("policy_operation_stage_allowlist") != []:
        raise OracleError("S05-01 stage allowlist must be empty")
    if "policy_bundle_validate" in target_operations:
        raise OracleError("removed policy_bundle_validate cannot be callable")
    removed = {
        item["operation"]
        for item in catalog["policy_operation_registry"]["removed_operations"]
    }

    current = _load(ORACLE_ROOT / "cases/current-policy-vectors.json")
    generated = _load(REPOSITORY / "contract/generated/vectors/policy.json")
    if (
        current.get("source_id") != "vectors.policy.v1"
        or current.get("inventory_only") is not True
    ):
        raise OracleError("current Policy vectors must be inventory-only")
    if (
        current.get("runnable_operations") != []
        or generated.get("runnable_operations") != []
    ):
        raise OracleError("inventory Policy vectors cannot expose runnable operations")
    if current.get("vectors") != generated.get("vectors") or current.get(
        "values"
    ) != generated.get("values"):
        raise OracleError(
            "conformance Policy inventory drifted from the generated vector artifact"
        )
    current_vectors = current["vectors"]
    if (
        len(current_vectors) != 92
        or len({item["vector_id"] for item in current_vectors}) != 92
    ):
        raise OracleError("current Policy inventory must contain 92 unique vectors")
    historical_operations = {item["operation"] for item in current_vectors}
    unknown_historical = historical_operations - target_operations - removed
    if unknown_historical:
        raise OracleError(
            f"Policy inventory contains unknown operations: {sorted(unknown_historical)}"
        )
    inventory_entries = manifest.get("inventory_only")
    if not isinstance(inventory_entries, list) or len(inventory_entries) != 1:
        raise OracleError("manifest must declare exactly one Policy inventory source")
    inventory_manifest = inventory_entries[0]
    expected_manifest = {
        "path": "cases/current-policy-vectors.json",
        "source_id": "vectors.policy.v1",
        "operation_count": len(historical_operations),
        "vector_count": len(current_vectors),
    }
    if inventory_manifest != expected_manifest:
        raise OracleError(
            f"Policy inventory manifest differs from derived inventory: {inventory_manifest!r}"
        )

    raw_document = _load(ORACLE_ROOT / "cases/raw-json.json")
    raw_cases = raw_document.get("cases")
    if not isinstance(raw_cases, list):
        raise OracleError("raw-json case file requires a cases array")
    _validate_cases(raw_cases, schema)
    raw_results = []
    for case in raw_cases:
        if (
            case["case_kind"] != "raw_json"
            or case["operation"] not in target_operations
        ):
            raise OracleError(f"invalid raw-json case boundary: {case['case_id']}")
        raw = base64.b64decode(case["raw_base64"], validate=True)
        actual = evaluate_raw_json(raw)
        _assert_outcome(case["case_id"], actual, case["expected"])
        raw_results.append({"case_id": case["case_id"], **actual})

    priority_document = _load(ORACLE_ROOT / "cases/error-priority.json")
    priority_cases = priority_document.get("cases")
    if priority_document.get("predicates") != catalog.get("policy_error_precedence"):
        raise OracleError("error-priority definitions drifted from the Wire registry")
    if not isinstance(priority_cases, list):
        raise OracleError("error-priority case file requires a cases array")
    _validate_cases(priority_cases, schema)
    for case in priority_cases:
        if (
            case["case_kind"] != "error_priority"
            or case["operation"] not in target_operations
        ):
            raise OracleError(
                f"invalid error-priority case boundary: {case['case_id']}"
            )
        _assert_outcome(
            case["case_id"],
            evaluate_priority(case["predicate_ids"], catalog),
            case["expected"],
        )

    budget_document = _load(ORACLE_ROOT / "cases/budgets.json")
    budget_cases = budget_document.get("cases")
    profile = catalog.get("policy_budget_profiles", {}).get("S05_OPERATION_BUDGET_V1")
    if budget_document.get("profile") != profile or not isinstance(budget_cases, list):
        raise OracleError("budget definitions drifted from the Wire registry")
    _validate_cases(budget_cases, schema)
    for case in budget_cases:
        if case["case_kind"] != "budget" or case["operation"] not in target_operations:
            raise OracleError(f"invalid budget case boundary: {case['case_id']}")
        _assert_outcome(
            case["case_id"],
            evaluate_budget(case["measurement"], profile),
            case["expected"],
        )

    return {
        "status": "PASS",
        "stage": stage,
        "catalog_digest": catalog["catalog_digest"],
        "target_operation_count": len(target_operations),
        "implemented_operation_count": 0,
        "callable_allowlist": [],
        "future_operation_count": len(target_operations),
        "inventory_policy_vectors": len(current_vectors),
        "inventory_operation_count": len(historical_operations),
        "stage_owned_case_count": len(raw_cases)
        + len(priority_cases)
        + len(budget_cases),
        "raw_json_case_count": len(raw_cases),
        "error_priority_case_count": len(priority_cases),
        "budget_case_count": len(budget_cases),
        "adapter_contract": "raw UTF-8 bytes only; placeholders are not invoked",
        "UNCOVERED": [
            "all Policy operation semantics",
            "callable Contract, Python, and TypeScript dispatchers",
            "real Policy service, storage, network, and side effects",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="S05 test-only Policy oracle")
    parser.add_argument("--stage", required=True)
    args = parser.parse_args()
    try:
        report = run(args.stage)
    except (OracleError, OSError, ValueError, TypeError) as error:
        print(f"Policy oracle FAIL: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
