from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import foundation_contract
import pytest
import rfc8785
from conftest import SOURCE
from foundation_contract.errors import ContractError
from foundation_contract.generator import parse_specification
from foundation_contract.jsonio import parse_json
from jsonschema import Draft202012Validator, ValidationError

GENERATED = Path(__file__).resolve().parents[1] / "generated"


def _json(path: Path) -> dict:
    return json.loads(path.read_bytes())


def _branch_name(reference: str, root: str) -> str:
    prefix = f"{root}#/$defs/"
    assert reference.startswith(prefix)
    return reference.removeprefix(prefix)


def _mutate_registry(source: str, mutation) -> str:
    marker = "```foundation-contract\n"
    offset = 0
    while (start := source.find(marker, offset)) >= 0:
        body_start = start + len(marker)
        end = source.find("\n```", body_start)
        assert end >= 0
        block = json.loads(source[body_start:end])
        if block.get("kind") == "policy-operation-registry":
            mutation(block["payload"])
            replacement = json.dumps(block, ensure_ascii=False, indent=2)
            return source[:body_start] + replacement + source[end:]
        offset = end + 4
    raise AssertionError("PolicyOperationRegistry source block not found")


def test_policy_operation_registry_is_the_single_closed_authority() -> None:
    catalog = _json(GENERATED / "catalog.json")
    inventory = catalog["policy_operation_inventory"]
    assert len(inventory) == 18
    assert len({item["operation"] for item in inventory}) == 18
    assert catalog["policy_operation_stage_allowlist"] == []
    assert catalog["policy_operation_registry"]["public_router_allowlist"] == []
    assert catalog["policy_operation_registry"]["removed_operations"] == [
        {
            "operation": "policy_bundle_validate",
            "disposition": "removed-without-alias",
            "replacement_operations": [
                "policy_bundle_self_validate",
                "policy_bundle_provenance_validate",
            ],
        }
    ]
    assert "policy_bundle_validate" not in {item["operation"] for item in inventory}
    assert all(item["implemented_in_stage"].startswith("S05-") for item in inventory)
    assert all(item["required_case_ids"] for item in inventory)
    assert all(item["allowed_error_codes"] for item in inventory)

    request = _json(GENERATED / "json-schema/policy-operation-request.json")
    result = _json(GENERATED / "json-schema/policy-operation-result.json")
    assert len(request["oneOf"]) == 18
    assert len(result["oneOf"]) == 18
    for item in inventory:
        request_name = _branch_name(item["request_schema"], "PolicyOperationRequest")
        result_name = _branch_name(item["result_schema"], "PolicyOperationResult")
        something = request["$defs"][request_name]
        assert something["additionalProperties"] is False
        assert something["properties"]["operation"] == {
            "type": "string",
            "const": item["operation"],
        }
        outcome = result["$defs"][result_name]
        assert len(outcome["oneOf"]) == 2
        assert outcome["oneOf"][0]["properties"]["accepted"]["const"] is True
        assert outcome["oneOf"][1]["properties"]["accepted"]["const"] is False
        assert outcome["oneOf"][1]["properties"]["suppressed_effects"]["minItems"] == 5
        assert (
            result["$defs"][result_name]["oneOf"][1]["properties"]["error_code"]["enum"]
            == item["allowed_error_codes"]
        )

    request_validator = Draft202012Validator(request)
    with pytest.raises(ValidationError):
        request_validator.validate({"operation": "policy_bundle_validate"})
    with pytest.raises(ValidationError):
        request_validator.validate(
            {"operation": "policy_scope_validate", "value": {}, "unexpected": True}
        )


def test_operation_predicates_must_follow_global_error_precedence() -> None:
    def reverse_time_and_budget(payload: dict) -> None:
        operation = next(
            item
            for item in payload["operations"]
            if item["operation"] == "policy_bundle_provenance_validate"
        )
        predicates = operation["predicate_ids"]
        required_time = predicates.index("REQUIRED_TIME")
        aggregate_budget = predicates.index("AGGREGATE_BUDGET")
        predicates[required_time], predicates[aggregate_budget] = (
            predicates[aggregate_budget],
            predicates[required_time],
        )

    changed = _mutate_registry(
        SOURCE.read_text(encoding="utf-8"), reverse_time_and_budget
    )
    with pytest.raises(ContractError, match="strictly ordered subsequence"):
        parse_specification(changed)


def test_budget_work_formula_is_exact_machine_authority() -> None:
    def replace_formula(payload: dict) -> None:
        payload["budget_profiles"]["S05_OPERATION_BUDGET_V1"]["work_units_formula"] = (
            "json_nodes"
        )

    changed = _mutate_registry(SOURCE.read_text(encoding="utf-8"), replace_formula)
    with pytest.raises(ContractError, match="non-canonical work formula"):
        parse_specification(changed)


def test_policy_schema_surface_has_exact_target_count_and_new_boundaries() -> None:
    catalog = _json(GENERATED / "catalog.json")
    schemas = [
        _json(GENERATED / artifact["path"])
        for artifact in catalog["artifacts"]
        if artifact["kind"] == "json-schema"
    ]
    assert len(schemas) == 67
    titles = {schema["title"] for schema in schemas}
    assert {
        "PolicyOperationRequest",
        "PolicyOperationResult",
        "PolicyBundleValidationContext",
        "PolicyProvenanceProof",
    }.issubset(titles)
    compile_input = next(
        schema for schema in schemas if schema["title"] == "PolicyCompileInput"
    )
    assert "effective_now" in compile_input["required"]
    assert compile_input["properties"]["effective_now"]["$ref"].endswith("#/$defs/time")
    assert all(Draft202012Validator.check_schema(schema) is None for schema in schemas)


def test_current_policy_vectors_are_inventory_only_and_byte_preserved() -> None:
    document = _json(GENERATED / "vectors/policy.json")
    assert document["source_id"] == "vectors.policy.v1"
    assert document["inventory_only"] is True
    assert document["runnable_operations"] == []
    assert len(document["vectors"]) == 92
    assert sum(vector["expected"]["accepted"] for vector in document["vectors"]) == 32
    assert (
        sum(not vector["expected"]["accepted"] for vector in document["vectors"]) == 60
    )
    assert len({vector["vector_id"] for vector in document["vectors"]}) == 92
    vectors_without_generated_guard = []
    for vector in document["vectors"]:
        original = dict(vector)
        original.pop("forbidden_side_effects")
        vectors_without_generated_guard.append(original)
    inventory_digest = hashlib.sha256(
        rfc8785.dumps(
            {
                "values": document["values"],
                "vectors": vectors_without_generated_guard,
            }
        )
    ).hexdigest()
    assert (
        inventory_digest
        == "dbcb0356dfef6db2cb4d1e63fe75fae3ca26348a431af12e9738aa5bc4ff9031"
    )
    historical_operations = {vector["operation"] for vector in document["vectors"]}
    assert len(historical_operations) == 16
    assert "policy_bundle_validate" in historical_operations
    current_operations = historical_operations | {"data_scope_validate"}
    target_operations = {
        operation["operation"]
        for operation in _json(GENERATED / "catalog.json")["policy_operation_inventory"]
    }
    assert len(current_operations) == 17
    assert target_operations == (
        current_operations - {"policy_bundle_validate"}
        | {"policy_bundle_self_validate", "policy_bundle_provenance_validate"}
    )
    assert _json(GENERATED / "catalog.json")["policy_operation_stage_allowlist"] == []


def test_s05_01_has_no_policy_callable_or_compatibility_entry() -> None:
    assert not hasattr(foundation_contract, "execute_policy_operation")
    exported = set(getattr(foundation_contract, "__all__", ()))
    assert not any(
        name.startswith(("validate_policy_", "policy_", "data_scope_"))
        for name in exported
    )
    with pytest.raises(ContractError):
        parse_json(
            b'{"operation":"policy_bundle_self_validate","operation":"policy_bundle_validate"}'
        )


def test_raw_json_parser_rejects_python_integers_outside_the_safe_range() -> None:
    assert parse_json(b'{"max":9007199254740991,"min":-9007199254740991}') == {
        "max": 9007199254740991,
        "min": -9007199254740991,
    }
    for raw in (b'{"value":9007199254740992}', b'{"value":-9007199254740992}'):
        with pytest.raises(ContractError, match="safe integer range"):
            parse_json(raw)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"nested":{"x":1,"x":2}}',
        b'{"number":NaN}',
        b'{"number":Infinity}',
        b'{"value":"\\ud800"}',
        b'{"value":"\\xff"}',
    ],
)
def test_raw_policy_boundary_rejects_duplicate_nonfinite_and_invalid_unicode(
    raw: bytes,
) -> None:
    with pytest.raises(ContractError) as caught:
        parse_json(base64.b64decode(base64.b64encode(raw)))
    assert caught.value.error_code == "invalid_request"
