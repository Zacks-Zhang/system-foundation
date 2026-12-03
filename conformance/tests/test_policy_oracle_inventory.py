from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from policy.oracle.reference_evaluator import (
    evaluate_budget,
    evaluate_raw_json,
    parse_raw_json,
)
from policy.oracle.runner import OracleError, run

ROOT = Path(__file__).resolve().parents[2]
ORACLE = ROOT / "conformance/policy/oracle"


def _json(path: Path) -> dict:
    return json.loads(path.read_bytes())


def _load_adapter(name: str):
    path = ORACLE / "adapters" / name
    spec = importlib.util.spec_from_file_location(f"policy_adapter_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_s05_01_policy_oracle_executes_only_stage_owned_foundations() -> None:
    report = run("S05-01")
    assert report["status"] == "PASS"
    assert report["target_operation_count"] == 18
    assert report["implemented_operation_count"] == 0
    assert report["callable_allowlist"] == []
    assert report["inventory_policy_vectors"] == 92
    assert report["stage_owned_case_count"] == 20
    assert report["future_operation_count"] == 18


def test_policy_oracle_rejects_future_stage_execution() -> None:
    with pytest.raises(OracleError, match="not implemented"):
        run("S05-02")


def test_policy_inventory_is_exact_and_has_no_removed_alias_route() -> None:
    catalog = _json(ROOT / "contract/generated/catalog.json")
    current = _json(ORACLE / "cases/current-policy-vectors.json")
    assert len(current["vectors"]) == 92
    assert current["inventory_only"] is True
    assert current["runnable_operations"] == []
    target = {item["operation"] for item in catalog["policy_operation_inventory"]}
    assert len(target) == 18
    assert "policy_bundle_validate" not in target
    assert "data_scope_validate" in target
    removed = {
        item["operation"]
        for item in catalog["policy_operation_registry"]["removed_operations"]
    }
    assert removed == {"policy_bundle_validate"}
    assert {item["operation"] for item in current["vectors"]} - target == removed
    assert catalog["policy_operation_stage_allowlist"] == []


def test_inventory_manifest_counts_are_derived_and_tampering_fails() -> None:
    manifest = _json(ORACLE / "case-manifest.json")
    assert manifest["inventory_only"][0]["operation_count"] == 16
    tampered = json.loads(json.dumps(manifest))
    tampered["inventory_only"][0]["operation_count"] = 999
    with pytest.raises(OracleError, match="differs from derived inventory"):
        run("S05-01", manifest_override=tampered)


def test_case_schema_validates_stage_owned_cases_and_rejects_decoded_object_fields() -> (
    None
):
    schema = _json(ORACLE / "case.schema.json")
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    for relative in ("raw-json.json", "error-priority.json", "budgets.json"):
        for case in _json(ORACLE / "cases" / relative)["cases"]:
            validator.validate(case)
            invalid = {**case, "decoded_object": {"bypass": True}}
            assert list(validator.iter_errors(invalid))


@pytest.mark.parametrize(
    "raw",
    [
        b'{"value":1,"value":2}',
        b'{"nested":{"value":1,"value":2}}',
        b'{"number":NaN}',
        b'{"number":1e999}',
        b'{"integer":9007199254740992}',
        b'{"value":"\xff"}',
        b'{"value":"\\ud800"}',
    ],
)
def test_raw_oracle_rejects_duplicate_nonfinite_number_and_unicode_cases(
    raw: bytes,
) -> None:
    assert evaluate_raw_json(raw) == {
        "accepted": False,
        "error_code": "invalid_request",
        "json_nodes": None,
    }


def test_raw_oracle_never_accepts_a_decoded_object_bypass() -> None:
    with pytest.raises(TypeError):
        parse_raw_json({"value": "already-decoded"})  # type: ignore[arg-type]


def test_budget_boundary_uses_machine_profile() -> None:
    catalog = _json(ROOT / "contract/generated/catalog.json")
    profile = catalog["policy_budget_profiles"]["S05_OPERATION_BUDGET_V1"]
    assert evaluate_budget(profile["limits"], profile)["accepted"] is True
    over = dict(profile["limits"])
    over["json_nodes"] += 1
    assert evaluate_budget(over, profile) == {
        "accepted": False,
        "error_code": "invalid_request",
        "exceeded": ["json_nodes"],
    }


def test_policy_adapter_skeletons_accept_raw_bytes_only_and_are_not_callable_routes() -> (
    None
):
    contract = _load_adapter("contract_policy_adapter.py")
    python = _load_adapter("python_policy_adapter.py")
    for adapter in (contract, python):
        with pytest.raises(TypeError):
            adapter.invoke({"decoded": True})
        with pytest.raises(NotImplementedError):
            adapter.invoke(b"{}")
