from __future__ import annotations

import argparse
import ast
import base64
import hashlib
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
    parse_raw_json,
)

EXPECTED_CASE_FILES = {
    "budgets.json",
    "current-policy-vectors.json",
    "error-priority.json",
    "raw-json.json",
}
BUDGET_KEYS = ("deadline_ms", "json_nodes", "request_bytes", "work_units")
BUDGET_FIXTURE_CASE_IDS = {
    "case.budget.deadline-plus-one",
    "case.budget.json-nodes-plus-one",
    "case.budget.request-bytes-plus-one",
    "case.budget.work-units-plus-one",
}
EXPECTED_FIXTURE_COUNT = 324
POLICY_WORK_UNITS_FORMULA = (
    "json_nodes + policy_expr_nodes + 2*rule_count + "
    "2*effective_action_count + relation_edge_count"
)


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


def _node_count(value: Any) -> int:
    if isinstance(value, dict):
        return 1 + sum(_node_count(item) for item in value.values())
    if isinstance(value, list):
        return 1 + sum(_node_count(item) for item in value)
    return 1


def _expr_nodes(value: Any) -> int:
    if not isinstance(value, dict):
        return 0
    return (1 if "op" in value else 0) + sum(
        _expr_nodes(item) for item in value.get("args", [])
    )


def _evaluate_work_formula(formula: str, values: dict[str, int]) -> int:
    if formula != POLICY_WORK_UNITS_FORMULA:
        raise OracleError("budget work formula differs from the canonical registry")
    try:
        expression = ast.parse(formula, mode="eval")
    except SyntaxError as error:
        raise OracleError("budget work formula is not a valid expression") from error

    def evaluate(node: ast.AST) -> int:
        if isinstance(node, ast.Expression):
            return evaluate(node.body)
        if isinstance(node, ast.Name):
            if node.id not in values:
                raise OracleError(f"unknown budget work variable: {node.id}")
            return values[node.id]
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mult)):
            left = evaluate(node.left)
            right = evaluate(node.right)
            return left + right if isinstance(node.op, ast.Add) else left * right
        raise OracleError("budget work formula contains an unsupported operation")

    return evaluate(expression)


def _fixture_map(
    fixtures_doc: dict[str, Any],
    schema: dict[str, Any],
    schema_path: Path,
) -> dict[str, dict[str, Any]]:
    payload = {
        "schema": fixtures_doc.get("schema"),
        "encoding": fixtures_doc.get("encoding"),
        "fixtures": fixtures_doc.get("fixtures"),
    }
    fixture_digest = (
        "sha256:"
        + hashlib.sha256(
            json.dumps(
                payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
    )
    schema_digest = "sha256:" + hashlib.sha256(schema_path.read_bytes()).hexdigest()
    expected_bindings = {
        "design_fixture_sha256": fixture_digest,
        "design_schema_sha256": schema_digest,
        "product_fixture_sha256": fixture_digest,
        "product_schema_sha256": schema_digest,
    }
    if fixtures_doc.get("bindings") != expected_bindings:
        raise OracleError("Policy fixture design/product binding digest mismatch")
    Draft202012Validator.check_schema(schema)
    try:
        Draft202012Validator(schema).validate(fixtures_doc)
    except Exception as error:
        raise OracleError(f"invalid Policy fixture index: {error}") from error
    fixtures = fixtures_doc.get("fixtures")
    if not isinstance(fixtures, list) or len(fixtures) != EXPECTED_FIXTURE_COUNT:
        raise OracleError(
            f"Policy fixture index must contain exactly {EXPECTED_FIXTURE_COUNT} fixtures"
        )
    indexed: dict[str, dict[str, Any]] = {}
    for fixture in fixtures:
        fixture_id = fixture["fixture_id"]
        if fixture_id in indexed:
            raise OracleError(f"duplicate Policy fixture ID: {fixture_id}")
        try:
            raw = base64.b64decode(fixture["raw_base64"], validate=True)
        except (TypeError, ValueError) as error:
            raise OracleError(
                f"invalid base64 in Policy fixture: {fixture_id}"
            ) from error
        if len(raw) != fixture["byte_length"]:
            raise OracleError(f"Policy fixture byte length mismatch: {fixture_id}")
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        if digest != fixture["input_sha256"]:
            raise OracleError(f"Policy fixture hash mismatch: {fixture_id}")
        indexed[fixture_id] = fixture
    return indexed


def _budget_metrics(
    raw: bytes,
    request: dict[str, Any],
    controls: dict[str, Any],
    request_schema: dict[str, Any],
    work_formula: str,
) -> dict[str, int]:
    try:
        Draft202012Validator(request_schema).validate(request)
        parsed, json_nodes = parse_raw_json(raw)
    except Exception as error:
        raise OracleError(
            f"budget fixture is not a schema-valid raw request: {error}"
        ) from error
    if parsed != request:
        raise OracleError("budget fixture parsing was not deterministic")
    context = request.get("value")
    if not isinstance(context, dict):
        raise OracleError("budget fixture requires an object value")
    fragments = context.get("fragments")
    rbac_inputs = context.get("rbac_inputs")
    bundle = context.get("bundle")
    manifest_actions = context.get("manifest_actions")
    if not isinstance(fragments, list) or not isinstance(rbac_inputs, list):
        raise OracleError("budget fixture requires fragments and rbac_inputs arrays")
    if not isinstance(bundle, dict) or not isinstance(manifest_actions, (dict, list)):
        raise OracleError("budget fixture requires bundle and manifest_actions")
    permissions = [
        permission
        for rbac_input in rbac_inputs
        for role in rbac_input["role_definitions"]
        for permission in role["permissions"]
    ]
    bindings = [
        binding for rbac_input in rbac_inputs for binding in rbac_input["role_bindings"]
    ]
    relation_edges = (
        len(bundle["policy_dependencies"])
        + sum(
            len(rule["actions"]) for fragment in fragments for rule in fragment["rules"]
        )
        + len(manifest_actions)
        + len(permissions)
        + len(bindings) * len(permissions)
    )
    policy_expr_nodes = sum(
        _expr_nodes(rule["conditions"])
        for fragment in fragments
        for rule in fragment["rules"]
    )
    rule_count = sum(len(fragment["rules"]) for fragment in fragments)
    effective_action_count = sum(
        len(fragment["effective_actions"]) for fragment in fragments
    )
    injected_deadline = controls.get("injected_monotonic_elapsed_ms", 50)
    if not isinstance(injected_deadline, int) or isinstance(injected_deadline, bool):
        raise OracleError("deadline fixture injection must be an integer")
    work_units = _evaluate_work_formula(
        work_formula,
        {
            "json_nodes": json_nodes,
            "policy_expr_nodes": policy_expr_nodes,
            "rule_count": rule_count,
            "effective_action_count": effective_action_count,
            "relation_edge_count": relation_edges,
        },
    )
    return {
        "request_bytes": len(raw),
        "json_nodes": json_nodes,
        "policy_expr_nodes": policy_expr_nodes,
        "rule_count": rule_count,
        "effective_action_count": effective_action_count,
        "relation_edge_count": relation_edges,
        "work_units": work_units,
        "deadline_ms": injected_deadline,
    }


def _run_budgets(
    budget_document: dict[str, Any],
    profile: dict[str, Any],
    fixtures: dict[str, dict[str, Any]],
    schema: dict[str, Any],
    request_schema: dict[str, Any],
) -> list[dict[str, Any]]:
    cases = budget_document.get("cases")
    if budget_document.get("profile") != profile or not isinstance(cases, list):
        raise OracleError("budget definitions drifted from the Wire registry")
    _validate_cases(cases, schema)
    if {case["case_id"] for case in cases} != BUDGET_FIXTURE_CASE_IDS:
        raise OracleError("budget suite must contain the four exact plus-one cases")
    results: list[dict[str, Any]] = []
    for case in cases:
        case_id = case["case_id"]
        if (
            case["case_kind"] != "budget"
            or case.get("fixture_path") != "fixture-index.json"
            or case.get("oracle_control") != "AGGREGATE_BUDGET"
        ):
            raise OracleError(f"invalid budget case boundary: {case_id}")
        fixture = fixtures.get(case.get("fixture_id"))
        if fixture is None:
            raise OracleError(f"budget case references a missing fixture: {case_id}")
        if case_id != fixture["fixture_id"]:
            raise OracleError(f"budget case and fixture IDs differ: {case_id}")
        if case["input_sha256"] != fixture["input_sha256"]:
            raise OracleError(f"budget case fixture hash differs: {case_id}")
        if fixture["operation"] != case["operation"]:
            raise OracleError(f"budget fixture operation differs: {case_id}")
        raw = base64.b64decode(fixture["raw_base64"], validate=True)
        try:
            request = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise OracleError(
                f"budget fixture is not complete JSON: {case_id}"
            ) from error
        if (
            not isinstance(request, dict)
            or request.get("operation") != case["operation"]
        ):
            raise OracleError(f"budget fixture operation mismatch: {case_id}")
        controls = fixture["oracle_controls"]
        metrics = _budget_metrics(
            raw,
            request,
            controls,
            request_schema,
            profile["work_units_formula"],
        )
        budget_key = controls["budget_key"]
        if budget_key not in BUDGET_KEYS:
            raise OracleError(f"unsupported budget target: {case_id}")
        expected_controls = {
            "budget_key": budget_key,
            "limit": profile["limits"][budget_key],
            "measured": metrics[budget_key],
            **{
                key: metrics[key]
                for key in (
                    "request_bytes",
                    "json_nodes",
                    "policy_expr_nodes",
                    "rule_count",
                    "effective_action_count",
                    "relation_edge_count",
                    "work_units",
                    "deadline_ms",
                )
            },
            "all_children_schema_valid": True,
            "only_target_aggregate_exceeds": True,
        }
        if budget_key == "deadline_ms":
            expected_controls["injected_monotonic_elapsed_ms"] = metrics["deadline_ms"]
        if controls != expected_controls:
            raise OracleError(
                f"budget fixture controls are not derived measurements: {case_id}"
            )
        exceeded = [key for key in BUDGET_KEYS if metrics[key] > profile["limits"][key]]
        if (
            exceeded != [budget_key]
            or metrics[budget_key] != profile["limits"][budget_key] + 1
        ):
            raise OracleError(f"budget fixture target isolation failed: {case_id}")
        measurement = {key: metrics[key] for key in BUDGET_KEYS}
        actual = evaluate_budget(measurement, profile)
        _assert_outcome(case_id, actual, case["expected"])
        results.append(
            {
                "case_id": case_id,
                "budget_key": budget_key,
                "measurement": measurement,
                "input_sha256": fixture["input_sha256"],
            }
        )
    return sorted(results, key=lambda item: item["case_id"])


def run(
    stage: str,
    *,
    catalog_override: dict[str, Any] | None = None,
    manifest_override: dict[str, Any] | None = None,
    budget_document_override: dict[str, Any] | None = None,
    fixture_index_override: dict[str, Any] | None = None,
    repository: Path | None = None,
    oracle_root: Path | None = None,
) -> dict[str, Any]:
    if stage != "S05-01":
        raise OracleError(f"stage runner semantics are not implemented for {stage}")
    repository = (repository or REPOSITORY).resolve()
    oracle_root = (oracle_root or ORACLE_ROOT).resolve()
    catalog = catalog_override or _load(repository / "contract/generated/catalog.json")
    manifest = manifest_override or _load(oracle_root / "case-manifest.json")
    schema = _load(oracle_root / "case.schema.json")
    fixture_schema = _load(oracle_root / "fixture-index.schema.json")
    fixtures_doc = fixture_index_override or _load(oracle_root / "fixture-index.json")
    fixtures = _fixture_map(
        fixtures_doc,
        fixture_schema,
        oracle_root / "fixture-index.schema.json",
    )
    Draft202012Validator.check_schema(schema)

    if manifest.get("stage") != stage or manifest.get("callable_allowlist") != []:
        raise OracleError("S05-01 manifest must target the empty callable allowlist")
    if (
        manifest.get("fixture_index") != "fixture-index.json"
        or manifest.get("fixture_schema") != "fixture-index.schema.json"
    ):
        raise OracleError("S05-01 manifest must bind the checked-in fixture index")
    actual_case_files = {path.name for path in (oracle_root / "cases").glob("*.json")}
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

    current = _load(oracle_root / "cases/current-policy-vectors.json")
    generated = _load(repository / "contract/generated/vectors/policy.json")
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

    raw_document = _load(oracle_root / "cases/raw-json.json")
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

    priority_document = _load(oracle_root / "cases/error-priority.json")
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

    budget_document = budget_document_override or _load(
        oracle_root / "cases/budgets.json"
    )
    budget_cases = budget_document.get("cases")
    profile = catalog.get("policy_budget_profiles", {}).get("S05_OPERATION_BUDGET_V1")
    if not isinstance(profile, dict) or not isinstance(budget_cases, list):
        raise OracleError("budget definitions drifted from the Wire registry")
    request_schema = _load(
        repository / "contract/generated/json-schema/policy-operation-request.json"
    )
    budget_results = _run_budgets(
        budget_document, profile, fixtures, schema, request_schema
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
        "fixture_count": len(fixtures),
        "fixture_index_sha256": "sha256:"
        + hashlib.sha256(
            json.dumps(fixtures_doc, ensure_ascii=False, indent=2).encode() + b"\n"
        ).hexdigest(),
        "budget_results": budget_results,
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
