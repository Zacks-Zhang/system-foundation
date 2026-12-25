from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import shutil
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from policy.oracle.reference_evaluator import (
    evaluate_budget,
    evaluate_raw_json,
    parse_raw_json,
)
from policy.oracle import runner
from policy.oracle.runner import OracleError, run, stage_oracle_cases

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
    assert report["stage_owned_case_count"] == 16
    assert report["budget_case_count"] == 4
    # The fixture total is pinned by the schema (minItems == maxItems); stages
    # append fixtures and move the pin together.
    fixture_schema = _json(ORACLE / "fixture-index.schema.json")["properties"]["fixtures"]
    assert fixture_schema["minItems"] == fixture_schema["maxItems"]
    assert report["fixture_count"] == fixture_schema["minItems"]
    assert report["future_operation_count"] == 18


def test_policy_oracle_rejects_future_stage_execution() -> None:
    with pytest.raises(OracleError, match="not implemented"):
        run("S05-02")


def test_policy_dispatch_items_default_to_frozen_clock_and_preserve_fixture_value() -> None:
    cases = [
        {"fixture_id": "no-controls"},
        {"fixture_id": "budget-only"},
        {"fixture_id": "deadline"},
        {"fixture_id": "runtime-fault"},
    ]
    raws = [b"plain", b"budget", b"deadline", b"fault"]
    fixtures = {
        "no-controls": {"oracle_controls": {}},
        "budget-only": {"oracle_controls": {"budget_key": "deadline_ms"}},
        "deadline": {
            "oracle_controls": {
                "budget_key": "deadline_ms",
                "injected_monotonic_elapsed_ms": 51,
            }
        },
        "runtime-fault": {
            "oracle_controls": {"injected_runtime_fault": "after_schema"}
        },
    }

    items = runner._policy_dispatch_items(cases, raws, fixtures)

    assert [item["raw"] for item in items] == raws
    assert [item["injected_ms"] for item in items] == [0, 0, 51, 0]
    assert [item["fault"] for item in items] == [None, None, None, "after_schema"]


def test_standalone_policy_stage_dispatches_default_to_frozen_clock(monkeypatch) -> None:
    class StopAfterDispatch(Exception):
        pass

    captured_cases: list[str] = []
    captured_items: list[dict] = []
    original_stage_cases = runner._stage_cases

    def capture_stage_cases(*args, **kwargs):
        cases, raws = original_stage_cases(*args, **kwargs)
        captured_cases.extend(case["case_id"] for case in cases)
        return cases, raws

    def capture_dispatch(repository, module, items):
        captured_items.extend(items)
        raise StopAfterDispatch

    monkeypatch.setattr(runner, "_stage_cases", capture_stage_cases)
    monkeypatch.setattr(
        runner, "_dispatch_many_python_observed", capture_dispatch
    )
    monkeypatch.setattr(runner, "run", lambda *args, **kwargs: {})

    with pytest.raises(StopAfterDispatch):
        runner.run_stage("S05-04", repository=ROOT)

    by_case = dict(zip(captured_cases, captured_items, strict=True))
    assert by_case["case.rel-bundle-provenance-context"]["injected_ms"] == 0
    assert (
        by_case[
            "case.budget.s05-04.deadline-plus-one.policy_bundle_provenance_validate"
        ]["injected_ms"]
        == 51
    )
    assert all(item["injected_ms"] is not None for item in captured_items)


def test_s05_06_final_stage_reuses_the_cumulative_case_set_and_adds_no_operation() -> (
    None
):
    from policy.oracle.runner import STAGE_CASE_FILES, STAGES

    manifest = _json(ORACLE / "case-manifest.json")
    catalog = _json(ROOT / "contract/generated/catalog.json")
    allowlist = catalog["policy_operation_registry"]["stage_allowlists"]["S05-06"]
    assert manifest["stage"] == "S05-06"
    assert manifest["callable_allowlist"] == allowlist
    assert len(allowlist) == 18
    assert set(allowlist) == set(
        catalog["policy_operation_registry"]["stage_allowlists"]["S05-05"]
    )
    assert "S05-06" in STAGES
    # S05-06 owns no new case file: it re-runs every earlier stage-owned file
    # unchanged and adds the final closure gate on top of them.
    assert STAGE_CASE_FILES["S05-06"] == STAGE_CASE_FILES["S05-05"]
    expected_cases = sum(
        len(_json(ORACLE / "cases" / name)["cases"])
        for name in STAGE_CASE_FILES["S05-06"]
    )
    cases = stage_oracle_cases("S05-06")
    assert len(cases) == expected_cases
    # The case set also carries the "unknown" sentinel cases, which assert
    # that an unrouted operation stays unrouted.
    assert {item["case"]["operation"] for item in cases} - {"unknown"} == set(
        allowlist
    )
    assert {item["case"]["stage"] for item in cases} <= set(STAGES)
    assert all(item["case"]["stage"] != "S05-06" for item in cases)
    assert all(item["raw"] for item in cases)
    assert all(item["case"]["expected"]["side_effects"] == [] for item in cases)


def test_s05_06_stage_rejects_a_stage_the_runner_does_not_implement() -> None:
    with pytest.raises(OracleError, match="not implemented"):
        stage_oracle_cases("S05-07")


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


def test_budget_boundaries_are_independent_complete_requests() -> None:
    catalog = _json(ROOT / "contract/generated/catalog.json")
    profile = catalog["policy_budget_profiles"]["S05_OPERATION_BUDGET_V1"]
    assert profile["limits"]["work_units"] == 16384
    report = run("S05-01")
    results = {item["case_id"]: item for item in report["budget_results"]}
    expected = {
        "case.budget.request-bytes-plus-one": {
            "request_bytes": 1048577,
            "json_nodes": 228,
            "work_units": 236,
            "deadline_ms": 50,
        },
        "case.budget.json-nodes-plus-one": {
            "request_bytes": 290590,
            "json_nodes": 8193,
            "work_units": 8201,
            "deadline_ms": 50,
        },
        "case.budget.work-units-plus-one": {
            "request_bytes": 190869,
            "json_nodes": 8179,
            "work_units": 16385,
            "deadline_ms": 50,
        },
        "case.budget.deadline-plus-one": {
            "request_bytes": 5667,
            "json_nodes": 228,
            "work_units": 236,
            "deadline_ms": 51,
        },
    }
    assert {
        case_id: item["measurement"] for case_id, item in results.items()
    } == expected
    for item in results.values():
        actual = evaluate_budget(item["measurement"], profile)
        assert actual == {
            "accepted": False,
            "error_code": "invalid_request",
            "exceeded": [item["budget_key"]],
        }

    original_f01_probe = {
        "request_bytes": 1048576,
        "json_nodes": 8193,
        "work_units": 8201,
        "deadline_ms": 50,
    }
    assert evaluate_budget(original_f01_probe, profile)["exceeded"] == ["json_nodes"]


def test_budget_fixture_hash_length_and_controls_fail_closed(
    tmp_path: Path,
) -> None:
    copied = tmp_path / "oracle"
    shutil.copytree(ORACLE, copied)
    index_path = copied / "fixture-index.json"
    fixture_index = _json(index_path)
    cases = {
        item["fixture_id"]: index
        for index, item in enumerate(fixture_index["fixtures"])
    }
    node_index = cases["case.budget.json-nodes-plus-one"]
    work_index = cases["case.budget.work-units-plus-one"]

    def rebind(document: dict) -> None:
        payload = {
            "schema": document["schema"],
            "encoding": document["encoding"],
            "fixtures": document["fixtures"],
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
        schema_digest = (
            "sha256:"
            + hashlib.sha256(
                (copied / "fixture-index.schema.json").read_bytes()
            ).hexdigest()
        )
        document["bindings"] = {
            "design_fixture_sha256": fixture_digest,
            "design_schema_sha256": schema_digest,
            "product_fixture_sha256": fixture_digest,
            "product_schema_sha256": schema_digest,
        }

    internally_rehashed = copy.deepcopy(fixture_index)
    changed_raw = (
        base64.b64decode(
            internally_rehashed["fixtures"][node_index]["raw_base64"],
            validate=True,
        )
        + b" "
    )
    fixture = internally_rehashed["fixtures"][node_index]
    fixture["raw_base64"] = base64.b64encode(changed_raw).decode("ascii")
    fixture["byte_length"] = len(changed_raw)
    fixture["input_sha256"] = "sha256:" + hashlib.sha256(changed_raw).hexdigest()
    index_path.write_text(json.dumps(internally_rehashed))
    with pytest.raises(OracleError, match="design/product binding"):
        run("S05-01", oracle_root=copied)

    hash_tampered = copy.deepcopy(fixture_index)
    hash_tampered["fixtures"][node_index]["input_sha256"] = "sha256:" + "0" * 64
    rebind(hash_tampered)
    index_path.write_text(json.dumps(hash_tampered))
    with pytest.raises(OracleError, match="hash mismatch"):
        run("S05-01", oracle_root=copied)

    length_tampered = copy.deepcopy(fixture_index)
    length_tampered["fixtures"][node_index]["byte_length"] += 1
    rebind(length_tampered)
    index_path.write_text(json.dumps(length_tampered))
    with pytest.raises(OracleError, match="length mismatch"):
        run("S05-01", oracle_root=copied)

    control_tampered = copy.deepcopy(fixture_index)
    control_tampered["fixtures"][work_index]["oracle_controls"]["measured"] -= 1
    rebind(control_tampered)
    index_path.write_text(json.dumps(control_tampered))
    with pytest.raises(OracleError, match="controls are not derived measurements"):
        run("S05-01", oracle_root=copied)

    extra_target = copy.deepcopy(fixture_index)
    extra_target["fixtures"][node_index]["oracle_controls"]["deadline_ms"] = 51
    rebind(extra_target)
    index_path.write_text(json.dumps(extra_target))
    with pytest.raises(OracleError, match="controls are not derived measurements"):
        run("S05-01", oracle_root=copied)

    missing = copy.deepcopy(fixture_index)
    missing["fixtures"].pop(node_index)
    rebind(missing)
    index_path.write_text(json.dumps(missing))
    with pytest.raises(OracleError, match="fixture index"):
        run("S05-01", oracle_root=copied)


def test_budget_case_cannot_handwrite_measurement_or_escape_fixture_path(
    tmp_path: Path,
) -> None:
    copied = tmp_path / "oracle"
    shutil.copytree(ORACLE, copied)
    budget_path = copied / "cases/budgets.json"
    document = _json(budget_path)

    rewritten = copy.deepcopy(document)
    rewritten["cases"][0]["measurement"] = {
        "request_bytes": 1048577,
        "json_nodes": 0,
        "work_units": 0,
        "deadline_ms": 0,
    }
    budget_path.write_text(json.dumps(rewritten))
    with pytest.raises(OracleError, match="invalid Policy oracle case"):
        run("S05-01", oracle_root=copied)

    escaped = copy.deepcopy(document)
    escaped["cases"][0]["fixture_path"] = "../fixture-index.json"
    budget_path.write_text(json.dumps(escaped))
    with pytest.raises(OracleError, match="invalid Policy oracle case"):
        run("S05-01", oracle_root=copied)

    missing_fixture = copy.deepcopy(document)
    missing_fixture["cases"][1]["fixture_id"] = "case.budget.missing"
    budget_path.write_text(json.dumps(missing_fixture))
    with pytest.raises(OracleError, match="fixture hash differs|missing fixture"):
        run("S05-01", oracle_root=copied)


def test_budget_work_formula_is_the_machine_execution_authority() -> None:
    catalog = _json(ROOT / "contract/generated/catalog.json")
    budget = _json(ORACLE / "cases/budgets.json")
    changed_catalog = copy.deepcopy(catalog)
    changed_budget = copy.deepcopy(budget)
    changed_catalog["policy_budget_profiles"]["S05_OPERATION_BUDGET_V1"][
        "work_units_formula"
    ] = "json_nodes"
    changed_budget["profile"]["work_units_formula"] = "json_nodes"
    with pytest.raises(OracleError, match="canonical registry"):
        run(
            "S05-01",
            catalog_override=changed_catalog,
            budget_document_override=changed_budget,
        )

    one_sided_budget = copy.deepcopy(budget)
    one_sided_budget["profile"]["work_units_formula"] = "json_nodes"
    with pytest.raises(OracleError, match="drifted"):
        run("S05-01", budget_document_override=one_sided_budget)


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


def _copied_oracle_root(tmp_path: Path) -> Path:
    copied = tmp_path / "oracle"
    shutil.copytree(ORACLE, copied)
    return copied


def test_policy_inventory_metadata_matches_generated_artifact_and_keeps_vectors() -> None:
    current = _json(ORACLE / "cases/current-policy-vectors.json")
    generated = _json(ROOT / "contract/generated/vectors/policy.json")
    assert current["vectors"] == generated["vectors"]
    assert current["values"] == generated["values"]
    assert len(current["vectors"]) == 92
    assert current["machine_identity"] == generated["machine_identity"]
    assert current["generation_profile"] == generated["generation_profile"]
    assert current["vector_version"] == generated["vector_version"]
    assert run("S05-01")["status"] == "PASS"


@pytest.mark.parametrize(
    ("field", "tampered"),
    [
        ("machine_identity", {"algorithm": "omni.foundation.catalog-machine-identity.v1", "digest": "sha256:" + "0" * 64}),
        ("generation_profile", {"profile_schema": "omni.foundation.generation-profile.v1", "profile_version": "1.0.0", "digest": "sha256:" + "0" * 64}),
        ("vector_version", "9.9.9"),
    ],
)
def test_policy_inventory_metadata_tampering_fails_s05_01_before_pass(
    tmp_path: Path,
    field: str,
    tampered: str,
) -> None:
    copied = _copied_oracle_root(tmp_path)
    path = copied / "cases/current-policy-vectors.json"
    document = copy.deepcopy(_json(path))
    original_vectors = copy.deepcopy(document["vectors"])
    original_values = copy.deepcopy(document["values"])
    document[field] = tampered
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + chr(10))

    assert document["vectors"] == original_vectors
    assert document["values"] == original_values
    with pytest.raises(OracleError, match=f"metadata drifted at {field}"):
        run("S05-01", repository=ROOT, oracle_root=copied)
