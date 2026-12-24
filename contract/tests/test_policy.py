from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import inspect
import itertools
import json
import time
from pathlib import Path

import foundation_contract
import foundation_contract.policy as policy_module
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
    # 18 operation branches plus the result-side "unknown" sentinel (A2).
    assert len(result["oneOf"]) == 19
    assert result["oneOf"][-1] == {"$ref": "#/$defs/UnknownResult"}
    sentinel = result["$defs"]["UnknownResult"]
    assert sentinel["type"] == "object"
    assert sentinel["additionalProperties"] is False
    assert sorted(sentinel["required"]) == sorted(sentinel["properties"]) == sorted(
        [
            "accepted",
            "canonical_hex",
            "decision",
            "digest",
            "error_code",
            "matched_rule_ids",
            "operation",
            "proof_kind",
            "provenance_proof",
            "suppressed_effects",
            "value",
        ]
    )
    assert sentinel["properties"]["operation"] == {"type": "string", "const": "unknown"}
    assert sentinel["properties"]["accepted"] == {"type": "boolean", "const": False}
    assert sentinel["properties"]["error_code"] == {
        "type": "string",
        "const": "invalid_request",
    }
    for field in (
        "canonical_hex",
        "digest",
        "value",
        "proof_kind",
        "provenance_proof",
        "decision",
    ):
        assert sentinel["properties"][field] == {"type": "null"}
    assert sentinel["properties"]["matched_rule_ids"] == {
        "type": "array",
        "items": {"type": "string"},
        "maxItems": 0,
    }
    effects = sentinel["properties"]["suppressed_effects"]
    assert effects["minItems"] == effects["maxItems"] == 5
    assert effects["uniqueItems"] is True
    assert effects["items"]["enum"] == policy_module.REJECTED_EFFECTS
    # The sentinel is a result-only branch: requests and operation branches never carry it.
    assert "unknown" not in json.dumps(request)
    assert "unknown" not in json.dumps(
        {name: branch for name, branch in result["$defs"].items() if name != "UnknownResult"}
    )
    assert "unknown" not in {
        item["operation"] for item in catalog["policy_operation_inventory"]
    }
    assert "unknown" not in json.dumps(catalog["policy_operation_registry"])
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
    assert len(schemas) == 109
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
    # Updated with the 2026-12-06 user decision that changed the frozen golden
    # of policy.bundle.reject-resource-types-unknown from integrity_error to
    # invalid_request.
    assert (
        inventory_digest
        == "7169c5131b66993ed2cffe806c3484ad5c53a692b64c5894b24ac9dd49778d6d"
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


def _raw_request(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def _data_scope(*, expression: dict, features: list[str]) -> dict:
    def normalized_expression(value):
        if isinstance(value, list):
            return [normalized_expression(item) for item in value]
        if not isinstance(value, dict):
            return value
        normalized = {key: normalized_expression(item) for key, item in value.items()}
        if normalized.get("kind") == "LITERAL" and normalized.get("type") == "STRING_SET":
            normalized["value"] = sorted(normalized["value"])
        return normalized

    body = {
        "scope_id": "scope-test",
        "resource_type": "urn:omni:resource:acme.report:report",
        "expression": normalized_expression(expression),
        "required_features": features,
        "attribute_schema_digest": "sha256:" + "1" * 64,
        "policy_revision": "1",
    }
    canonical = foundation_contract.canonicalize(body)
    digest = "sha256:" + hashlib.sha256(
        b"omni.foundation.data-scope.v1\x00" + canonical
    ).hexdigest()
    return {**body, "scope_digest": digest}


def test_s05_06_public_dispatcher_is_exactly_the_stage_allowlist() -> None:
    catalog = _json(GENERATED / "catalog.json")
    assert policy_module.CURRENT_STAGE == "S05-06"
    expected = catalog["policy_operation_registry"]["stage_allowlists"]["S05-06"]
    assert set(expected) == {
        "authorization_data_scope_validate",
        "data_scope_compile",
        "data_scope_digest",
        "data_scope_validate",
        "delegation_constraints_validate",
        "hook_expression_validate",
        "policy_bundle_compile",
        "policy_bundle_provenance_validate",
        "policy_bundle_self_validate",
        "policy_composition_digest",
        "policy_decision",
        "policy_expr_validate",
        "policy_fragment_digest",
        "policy_head_validate",
        "policy_rbac_compile",
        "policy_rbac_inputs_digest",
        "policy_scope_validate",
        "policy_source_digest",
    }
    assert len(expected) == 18
    assert policy_module._stage_operations() == frozenset(expected)
    assert hasattr(foundation_contract, "execute_policy_operation")
    exported = set(foundation_contract.__all__)
    assert "execute_policy_operation" in exported
    assert "create_policy_operation_dispatcher" not in exported
    assert not hasattr(foundation_contract, "create_policy_operation_dispatcher")
    assert not hasattr(foundation_contract, "_TEST_RUNTIME_FAULT")
    assert not hasattr(policy_module, "_TEST_RUNTIME_FAULT")
    assert policy_module.__all__ == ["execute_policy_operation"]
    assert not any(
        name in exported
        for name in (
            "authorization_data_scope_validate",
            "data_scope_compile",
            "data_scope_digest",
            "data_scope_validate",
            "delegation_constraints_validate",
            "hook_expression_validate",
            "policy_bundle_compile",
            "policy_bundle_provenance_validate",
            "policy_bundle_self_validate",
            "policy_composition_digest",
            "policy_decision",
            "policy_expr_validate",
            "policy_fragment_digest",
            "policy_head_validate",
            "policy_rbac_compile",
            "policy_rbac_inputs_digest",
            "policy_scope_validate",
            "policy_source_digest",
            "policy_bundle_validate",
        )
    )
    future = {
        item["operation"]
        for item in catalog["policy_operation_inventory"]
        if item["operation"] not in expected
    }
    assert future == set()
    assert {item["operation"] for item in catalog["policy_operation_inventory"]} == set(expected)
    for operation in future:
        result = foundation_contract.execute_policy_operation(
            _raw_request({"operation": operation, "value": {}})
        )
        assert result == _rejected_result(operation)


def test_policy_scope_expr_and_hook_are_raw_byte_only() -> None:
    scope = {
        "scope_type": "CALLER",
        "tenant_id": "acme",
        "caller_id": "portal",
        "scope_key": "caller:acme:portal",
    }
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "acme"},
        ],
    }
    for request in (
        {"operation": "policy_scope_validate", "value": scope},
        {"operation": "policy_expr_validate", "value": expression},
        {"operation": "hook_expression_validate", "value": True},
    ):
        result = foundation_contract.execute_policy_operation(_raw_request(request))
        assert result["accepted"] is True
        assert result["suppressed_effects"] == []
    with pytest.raises(TypeError):
        foundation_contract.execute_policy_operation(scope)  # type: ignore[arg-type]


def test_policy_expr_rejects_unsorted_duplicate_and_excessive_nesting() -> None:
    predicates = [
        {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
                {"kind": "LITERAL", "type": "STRING", "value": name},
            ],
        }
        for name in ("a", "b")
    ]
    expression = {"op": "AND", "args": predicates}
    for value in (
        {**expression, "args": list(reversed(predicates))},
        {**expression, "args": [predicates[0], predicates[0]]},
    ):
        request = {"operation": "policy_expr_validate", "value": value}
        result = foundation_contract.execute_policy_operation(_raw_request(request))
        assert result["accepted"] is False
        assert result["error_code"] == "invalid_request"
    nested: dict = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "a"},
        ],
    }
    for _ in range(16):
        nested = {"op": "NOT", "args": [nested]}
    result = foundation_contract.execute_policy_operation(
        _raw_request({"operation": "policy_expr_validate", "value": nested})
    )
    assert result["accepted"] is False
    assert result["error_code"] == "invalid_request"


def test_unbound_resource_attribute_is_limited_to_compatible_operations() -> None:
    resource_attribute = {
        "kind": "ATTR",
        "source": "RESOURCE_ATTRIBUTE",
        "name": "owner-id",
    }
    accepted_expressions = (
        {
            "op": "EQ",
            "args": [
                resource_attribute,
                {"kind": "LITERAL", "type": "STRING", "value": "u1"},
            ],
        },
        {"op": "EXISTS", "args": [resource_attribute]},
    )
    for expression in accepted_expressions:
        result = foundation_contract.execute_policy_operation(
            _raw_request(
                {"operation": "policy_expr_validate", "value": expression}
            )
        )
        assert result["accepted"] is True

    mismatch = {
        "op": "EQ",
        "args": [
            {"kind": "LITERAL", "type": "NUMBER", "value": 1},
            {"kind": "LITERAL", "type": "STRING", "value": "1"},
        ],
    }
    rejected = foundation_contract.execute_policy_operation(
        _raw_request(
            {"operation": "policy_expr_validate", "value": mismatch}
        )
    )
    assert rejected["accepted"] is False
    assert rejected["error_code"] == "invalid_request"


def test_unbound_slot_inference_and_hook_normalization_are_frozen() -> None:
    resource_attribute = {
        "kind": "ATTR",
        "source": "RESOURCE_ATTRIBUTE",
        "name": "owner-id",
    }
    accepted = (
        ("policy_expr_validate", {"op": "NOT", "args": [resource_attribute]}),
        (
            "hook_expression_validate",
            {
                "op": "EQ",
                "args": [
                    resource_attribute,
                    {"kind": "LITERAL", "type": "STRING", "value": "acme"},
                ],
            },
        ),
    )
    canonical: list[str] = []
    for operation, expression in accepted:
        result = foundation_contract.execute_policy_operation(
            _raw_request({"operation": operation, "value": expression})
        )
        assert result["accepted"] is True
        canonical.append(result["canonical_hex"])
    assert canonical[0] != canonical[1]

    invalid_expressions = (
        {
            "op": "IN",
            "args": [
                resource_attribute,
                {"kind": "LITERAL", "type": "STRING", "value": "acme"},
            ],
        },
        {
            "op": "IN",
            "args": [
                {"kind": "LITERAL", "type": "STRING_SET", "value": ["a"]},
                {"kind": "LITERAL", "type": "STRING_SET", "value": ["b"]},
            ],
        },
    )
    for expression in invalid_expressions:
        result = foundation_contract.execute_policy_operation(
            _raw_request(
                {"operation": "policy_expr_validate", "value": expression}
            )
        )
        assert result["error_code"] == "invalid_request"

    hook_eq = {
        "op": "EQ",
        "args": [
            resource_attribute,
            {"kind": "LITERAL", "type": "STRING", "value": "acme"},
        ],
    }
    policy_eq = foundation_contract.execute_policy_operation(
        _raw_request({"operation": "policy_expr_validate", "value": hook_eq})
    )
    hook_result = foundation_contract.execute_policy_operation(
        _raw_request({"operation": "hook_expression_validate", "value": hook_eq})
    )
    assert policy_eq["canonical_hex"] == hook_result["canonical_hex"]


def test_data_scope_still_rejects_undeclared_resource_attribute() -> None:
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner-id"},
            {"kind": "LITERAL", "type": "STRING", "value": "u1"},
        ],
    }
    scope = _data_scope(expression=expression, features=["resource-attributes-v1"])
    result = foundation_contract.execute_policy_operation(
        _raw_request(
            {
                "operation": "data_scope_validate",
                "value": scope,
                "resource_attribute_type_map": {},
            }
        )
    )
    assert result["accepted"] is False
    assert result["error_code"] == "invalid_request"


def test_data_scope_validate_exact_map_and_string_set_canonicalization() -> None:
    expression = {
        "op": "IN",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "tags"},
            {
                "kind": "LITERAL",
                "type": "STRING_SET",
                "value": ["Z", "a", "a-z", "a_z"],
            },
        ],
    }
    scope = _data_scope(expression=expression, features=["resource-attributes-v1"])
    base = {
        "operation": "data_scope_validate",
        "value": scope,
        "resource_attribute_type_map": {"tags": "STRING_SET"},
    }
    accepted = foundation_contract.execute_policy_operation(_raw_request(base))
    assert accepted["accepted"] is True
    assert accepted["digest"] == scope["scope_digest"]
    cases = [
        ({**base, "unexpected_field": {"value": "reject-me"}}, "invalid_request"),
        ({k: v for k, v in base.items() if k != "resource_attribute_type_map"}, "invalid_request"),
        ({**base, "resource_attribute_type_map": {"tags": "STRING_SET", "unused": "NUMBER"}}, "integrity_error"),
    ]
    for request, error_code in cases:
        result = foundation_contract.execute_policy_operation(_raw_request(request))
        assert result["accepted"] is False
        assert result["error_code"] == error_code
        assert result["suppressed_effects"] == policy_module.REJECTED_EFFECTS

    digest_request = {
        "operation": "data_scope_digest",
        "value": scope,
        "resource_attribute_type_map": {"tags": "STRING_SET"},
    }
    digest = foundation_contract.execute_policy_operation(_raw_request(digest_request))
    assert digest["accepted"] is True
    assert digest["digest"] == scope["scope_digest"]


def test_data_scope_compile_derives_plan_and_checks_exact_mapping() -> None:
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "u1"},
        ],
    }
    scope = _data_scope(expression=expression, features=["resource-attributes-v1"])
    request = {
        "operation": "data_scope_compile",
        "value": scope,
        "resource_attribute_types": {"owner_id": "STRING"},
        "field_mapping": {
            "digest": scope["attribute_schema_digest"],
            "fields": {"owner_id": "STRING"},
        },
        "available_features": ["resource-attributes-v1"],
        "expected_resource_type": scope["resource_type"],
        "expected_policy_revision": scope["policy_revision"],
        "operations": ["list", "count", "get"],
    }
    result = foundation_contract.execute_policy_operation(_raw_request(request))
    assert result["accepted"] is True
    assert result["digest"].startswith("sha256:")
    bad = copy.deepcopy(request)
    bad["field_mapping"]["digest"] = "sha256:" + "4" * 64
    failed = foundation_contract.execute_policy_operation(_raw_request(bad))
    assert failed["accepted"] is False
    assert failed["error_code"] == "integrity_error"


def test_raw_duplicates_precede_schema() -> None:
    duplicates = (
        b'{"operation":"policy_scope_validate","operation":"policy_expr_validate","value":{}}',
        b'{"operation":"policy_scope_validate","value":{"x":1,"x":2}}',
    )
    for duplicate in duplicates:
        result = foundation_contract.execute_policy_operation(duplicate)
        assert result["accepted"] is False
        assert result["error_code"] == "invalid_request"
        assert result["operation"] == "policy_scope_validate"
        policy_module._validate_schema(result, "PolicyOperationResult")


def test_public_deadline_uses_injected_clock_through_final_success() -> None:
    request = _raw_request(
        {
            "operation": "policy_scope_validate",
            "value": {
                "scope_type": "GLOBAL",
                "tenant_id": None,
                "caller_id": None,
                "scope_key": "global",
            },
        }
    )
    values = iter((0.0, 0.001, 0.060))
    result = policy_module._execute_policy_operation(request, clock=lambda: next(values))
    assert result["accepted"] is False
    assert result["error_code"] == "invalid_request"

    values = iter((0.0, 0.060))
    result = policy_module._execute_policy_operation(request, clock=lambda: next(values))
    assert result["accepted"] is False
    assert result["error_code"] == "invalid_request"

    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "acme"},
        ],
    }
    values = iter((0.0, 0.001, 0.002, 0.013))
    local = policy_module._execute_policy_operation(
        _raw_request({"operation": "policy_expr_validate", "value": expression}),
        clock=lambda: next(values),
    )
    assert local["accepted"] is False
    assert local["error_code"] == "invalid_request"

    data_scope = _data_scope(
        expression={
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
                {"kind": "LITERAL", "type": "STRING", "value": "acme"},
            ],
        },
        features=[],
    )
    values = iter((0.0, 0.001, 0.002, 0.013))
    data_scope_result = policy_module._execute_policy_operation(
        _raw_request(
            {
                "operation": "data_scope_validate",
                "value": data_scope,
                "resource_attribute_type_map": {},
            }
        ),
        clock=lambda: next(values),
    )
    assert data_scope_result["accepted"] is False
    assert data_scope_result["error_code"] == "invalid_request"

    values = iter((0.0, 0.011))
    with pytest.raises(
        ContractError, match="^PolicyExpr exceeds its local deadline budget$"
    ) as policy_error:
        policy_module._normalize_policy_expr(
            expression, clock=lambda: next(values)
        )
    assert policy_error.value.error_code == "invalid_request"

    values = iter((0.0, 0.011))
    with pytest.raises(
        ContractError, match="^DataScope exceeds its local deadline budget$"
    ) as data_scope_error:
        policy_module._normalize_data_scope(
            data_scope, {}, clock=lambda: next(values)
        )
    assert data_scope_error.value.error_code == "invalid_request"


def test_compile_data_scope_enforces_its_final_local_deadline() -> None:
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "acme"},
        ],
    }
    scope = _data_scope(expression=expression, features=[])
    request = {
        "value": scope,
        "resource_attribute_types": {},
        "field_mapping": {
            "digest": scope["attribute_schema_digest"],
            "fields": {},
        },
        "available_features": [],
        "expected_resource_type": scope["resource_type"],
        "expected_policy_revision": scope["policy_revision"],
        "operations": ["list", "count", "get"],
    }

    # The inner normalization clock does not advance. The outer compile scope
    # therefore reaches its own final 10 ms boundary independently.
    values = iter((0.0, 0.0, 0.0, 0.010))
    plan, _, _ = policy_module._compile_data_scope(
        request, clock=lambda: next(values)
    )
    assert plan["predicate"] == expression

    values = iter((0.0, 0.0, 0.0, 0.011))
    with pytest.raises(
        ContractError, match="^DataScope exceeds its local deadline budget$"
    ) as exc_info:
        policy_module._compile_data_scope(request, clock=lambda: next(values))
    assert exc_info.value.error_code == "invalid_request"


def test_normalize_untyped_data_scope_enforces_its_local_deadline() -> None:
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "acme"},
        ],
    }
    scope = _data_scope(expression=expression, features=[])

    values = iter((0.0, 0.010))
    normalized = policy_module._normalize_untyped_data_scope(
        scope, clock=lambda: next(values)
    )
    assert normalized["expression"] == expression
    assert normalized["required_features"] == []

    values = iter((0.0, 0.011))
    with pytest.raises(
        ContractError, match="^DataScope exceeds its local deadline budget$"
    ) as exc_info:
        policy_module._normalize_untyped_data_scope(
            scope, clock=lambda: next(values)
        )
    assert exc_info.value.error_code == "invalid_request"


def test_local_instruction_budgets_are_exact() -> None:
    policy_value = {"kind": "LITERAL", "type": "STRING_SET", "value": [str(i) for i in range(4094)]}
    policy_expression = {
        "op": "IN",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            policy_value,
        ],
    }
    assert policy_module._instruction_count(policy_expression) > 4096
    policy_result = foundation_contract.execute_policy_operation(
        _raw_request(
            {"operation": "policy_expr_validate", "value": policy_expression}
        )
    )
    assert policy_result["error_code"] == "invalid_request"
    with pytest.raises(ContractError, match="instruction budget"):
        policy_module._enforce_local_budget("PolicyExpr", 4097, 0.0)

    data_scope_value = {"kind": "LITERAL", "type": "STRING_SET", "value": [str(i) for i in range(2048)]}
    data_scope_expression = {
        "op": "IN",
        "args": [
            {"kind": "ATTR", "source": "CALLER", "name": "caller_id"},
            data_scope_value,
        ],
    }
    assert policy_module._instruction_count(data_scope_expression) > 2048
    data_scope = _data_scope(expression=data_scope_expression, features=[])
    data_scope_result = foundation_contract.execute_policy_operation(
        _raw_request(
            {
                "operation": "data_scope_validate",
                "value": data_scope,
                "resource_attribute_type_map": {},
            }
        )
    )
    assert data_scope_result["error_code"] == "invalid_request"
    with pytest.raises(ContractError, match="instruction budget"):
        policy_module._enforce_local_budget("DataScope", 2049, 0.0)


@pytest.mark.parametrize(
    "token",
    ["9007199254740992", "9007199254740992.0", "9007199254740992e0"],
)
def test_raw_parser_rejects_all_unsafe_integral_spellings(token: str) -> None:
    raw = (
        b'{"operation":"policy_expr_validate","value":{"op":"EQ","args":['
        b'{"kind":"LITERAL","type":"NUMBER","value":'
        + token.encode()
        + b'},{"kind":"LITERAL","type":"NUMBER","value":0}]}}'
    )
    result = foundation_contract.execute_policy_operation(raw)
    assert result["accepted"] is False
    assert result["error_code"] == "invalid_request"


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


UNKNOWN_RESULT = {
    "operation": "unknown",
    "accepted": False,
    "error_code": "invalid_request",
    "canonical_hex": None,
    "digest": None,
    "value": None,
    "proof_kind": None,
    "provenance_proof": None,
    "decision": None,
    "matched_rule_ids": [],
    "suppressed_effects": [
        "business_write",
        "grant_consumption",
        "permit_issuance",
        "success_audit",
        "external_send",
    ],
}


def _number_raw(token: str) -> bytes:
    return (
        b'{"operation":"policy_expr_validate","value":{"op":"EQ","args":['
        b'{"kind":"LITERAL","type":"NUMBER","value":'
        + token.encode()
        + b'},{"kind":"LITERAL","type":"NUMBER","value":0}]}}'
    )


def _rejected_result(operation: str, error_code: str = "invalid_request") -> dict:
    return {
        "operation": operation,
        "accepted": False,
        "error_code": error_code,
        "canonical_hex": None,
        "digest": None,
        "value": None,
        "proof_kind": None,
        "provenance_proof": None,
        "decision": None,
        "matched_rule_ids": [],
        "suppressed_effects": list(policy_module.REJECTED_EFFECTS),
    }


def _literal(value_type: str, value) -> dict:
    return {"kind": "LITERAL", "type": value_type, "value": value}


def _unbound(name: str = "owner-id") -> dict:
    return {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": name}


def _string_set(size: int) -> dict:
    return _literal("STRING_SET", [str(index) for index in range(size)])


@pytest.mark.parametrize(
    "token",
    [
        "9007199254740991",
        "9007199254740991.4",
        "9.0071992547409914e15",
        "-9007199254740991",
        "1.5",
        "1e3",
        "-0.0",
    ],
)
def test_raw_number_policy_accepts_parsed_values_inside_the_safe_range(token: str) -> None:
    result = foundation_contract.execute_policy_operation(_number_raw(token))
    assert result["accepted"] is True
    assert result["operation"] == "policy_expr_validate"
    policy_module._validate_schema(result, "PolicyOperationResult")


@pytest.mark.parametrize(
    "token",
    [
        "9007199254740991.5",
        "-9007199254740991.5",
        "9.0071992547409915e15",
        "-9.0071992547409915e15",
        "9007199254740992",
        "1e400",
        "-1e400",
    ],
)
def test_raw_number_policy_rejects_parsed_values_outside_the_safe_range(token: str) -> None:
    result = foundation_contract.execute_policy_operation(_number_raw(token))
    assert result == _rejected_result("policy_expr_validate")
    policy_module._validate_schema(result, "PolicyOperationResult")


def test_data_scope_compile_applies_the_parsed_number_policy() -> None:
    def compile_request(token: str) -> dict:
        expression = {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "quota"},
                _literal("NUMBER", json.loads(token)),
            ],
        }
        scope = _data_scope(expression=expression, features=["resource-attributes-v1"])
        return {
            "operation": "data_scope_compile",
            "value": scope,
            "resource_attribute_types": {"quota": "NUMBER"},
            "field_mapping": {
                "digest": scope["attribute_schema_digest"],
                "fields": {"quota": "NUMBER"},
            },
            "available_features": ["resource-attributes-v1"],
            "expected_resource_type": scope["resource_type"],
            "expected_policy_revision": scope["policy_revision"],
            "operations": ["count"],
        }

    accepted = foundation_contract.execute_policy_operation(_raw_request(compile_request("1.5")))
    assert accepted["accepted"] is True
    rejected = foundation_contract.execute_policy_operation(
        _raw_request(compile_request("9007199254740991.5"))
    )
    assert rejected == _rejected_result("data_scope_compile")


def test_leading_utf8_bom_is_rejected_through_the_unknown_sentinel() -> None:
    raw = (
        b"\xef\xbb\xbf"
        + _raw_request(
            {
                "operation": "policy_scope_validate",
                "value": {
                    "scope_type": "GLOBAL",
                    "tenant_id": None,
                    "caller_id": None,
                    "scope_key": "global",
                },
            }
        )
    )
    assert foundation_contract.execute_policy_operation(raw) == UNKNOWN_RESULT


def test_unknown_sentinel_is_schema_valid_and_empty_operation_is_not() -> None:
    schema = _json(GENERATED / "json-schema/policy-operation-result.json")
    validator = Draft202012Validator(schema)
    validator.validate(UNKNOWN_RESULT)
    for mutation in (
        {**UNKNOWN_RESULT, "operation": ""},
        {**UNKNOWN_RESULT, "error_code": "internal"},
        {**UNKNOWN_RESULT, "accepted": True},
        {**UNKNOWN_RESULT, "digest": "sha256:" + "0" * 64},
        {**UNKNOWN_RESULT, "matched_rule_ids": ["r1"]},
        {**UNKNOWN_RESULT, "suppressed_effects": []},
    ):
        with pytest.raises(ValidationError):
            validator.validate(mutation)


@pytest.mark.parametrize(
    ("raw", "operation"),
    [
        (b'{"operation":"policy_scope_validate",', "policy_scope_validate"),
        (
            b'{"operation":"policy_scope_validate","operation":"policy_scope_validate",'
            b'"value":{"scope_type":"GLOBAL","tenant_id":null,"caller_id":null,"scope_key":"global"}}',
            "policy_scope_validate",
        ),
        (b'{"operation":"policy_expr_validate","value":NaN}', "policy_expr_validate"),
        (b'{"operation":"policy_expr_validate","value":Infinity}', "policy_expr_validate"),
        (b'{"operation":"policy_scope_validate"}\x00', "policy_scope_validate"),
        (b'{"value":[NaN,{"x":1}],"operation":"policy_expr_validate"}', "policy_expr_validate"),
        (b'  \n\t {"operation":"policy_decision"}', "policy_decision"),
        (b'{"operation":"bogus",', "unknown"),
        (
            b'{"operation":"bogus","operation":"policy_scope_validate",'
            b'"value":{"scope_type":"GLOBAL","tenant_id":null,"caller_id":null,"scope_key":"global"}}',
            "unknown",
        ),
        (b'{"value":NaN,"operation":"policy_expr_validate"}', "unknown"),
        (b'{"value":Infinity,"operation":"policy_expr_validate"}', "unknown"),
        (b'{"oper\x00ation":"policy_scope_validate","value":1}', "unknown"),
        (b'{"operation":"policy_scope_validate","value":"\xff"}', "unknown"),
        (b'{"operation":123}', "unknown"),
        (b'{"operation":true,"operation":"policy_scope_validate"}', "unknown"),
        (b'{"operation":"totally_unknown_v1","value":null}', "unknown"),
        (b'{"operation":"policy_scope_validate","operation":"policy_expr_validate","value":{}}', "policy_scope_validate"),
        (b"", "unknown"),
        (b"[1,2]", "unknown"),
    ],
)
def test_raw_rejection_identity_follows_the_shared_prefix_scan(raw: bytes, operation: str) -> None:
    result = foundation_contract.execute_policy_operation(raw)
    assert result["accepted"] is False
    assert result["error_code"] == "invalid_request"
    assert result["operation"] == operation
    assert result["operation"] != ""
    policy_module._validate_schema(result, "PolicyOperationResult")
    if operation == "unknown":
        assert result == UNKNOWN_RESULT
    else:
        assert result == _rejected_result(operation)


_UNBOUND_ACCEPTED = (
    {"op": "IN", "args": [_unbound(), _unbound()]},
    {"op": "CONTAINS", "args": [_literal("STRING", "acme"), _unbound()]},
    {"op": "NOT", "args": [_unbound()]},
    {"op": "STARTS_WITH", "args": [_unbound("owner-id"), _unbound("tenant-id")]},
    {
        "op": "AND",
        "args": [
            {
                "op": "EQ",
                "args": [_literal("STRING", "a"), _literal("STRING", "a")],
            },
            _unbound("owner-id"),
            _unbound("tenant-id"),
        ],
    },
    {"op": "EQ", "args": [_unbound(), _literal("STRING", "acme")]},
)
_UNBOUND_REJECTED = (
    {"op": "CONTAINS", "args": [_unbound(), _literal("STRING", "acme")]},
    {"op": "CONTAINS", "args": [_unbound(), _unbound("tenant-id")]},
    {"op": "EQ", "args": [_unbound(), _unbound("tenant-id")]},
    {"op": "LT", "args": [_unbound(), _unbound("tenant-id")]},
)


@pytest.mark.parametrize("operation", ["policy_expr_validate", "hook_expression_validate"])
def test_unbound_slot_signatures_require_exactly_one_compatible_signature(operation: str) -> None:
    for expression in _UNBOUND_ACCEPTED:
        result = foundation_contract.execute_policy_operation(
            _raw_request({"operation": operation, "value": expression})
        )
        assert result["accepted"] is True, (operation, expression)
    for expression in _UNBOUND_REJECTED:
        result = foundation_contract.execute_policy_operation(
            _raw_request({"operation": operation, "value": expression})
        )
        assert result == _rejected_result(operation), (operation, expression)


def test_local_instruction_budget_accepts_the_exact_limit_and_rejects_plus_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A2: the exact-limit accept and limit+1 reject both run through the public
    # raw-byte dispatcher with the module-private test clock installed, so the
    # wrapper's own pre/post work is covered. The fixed clock isolates the
    # instruction boundary from the separate 10 ms local deadline tested above.
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: 0.0)
    for size in (4090, 4091):
        expression = {
            "op": "IN",
            "args": [
                {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
                _string_set(size),
            ],
        }
        assert policy_module._instruction_count(expression) == 4096 + (size - 4090)
        raw = _raw_request({"operation": "policy_expr_validate", "value": expression})
        policy_module._validate_schema(parse_json(raw), "PolicyOperationRequest")
        result = foundation_contract.execute_policy_operation(raw)
        assert result["accepted"] is (size == 4090)
        assert result["operation"] == "policy_expr_validate"
    for size in (2042, 2043):
        expression = {
            "op": "IN",
            "args": [
                {"kind": "ATTR", "source": "CALLER", "name": "caller_id"},
                _string_set(size),
            ],
        }
        assert policy_module._instruction_count(expression) == 2048 + (size - 2042)
        scope = _data_scope(expression=expression, features=[])
        body = {key: item for key, item in scope.items() if key != "scope_digest"}
        assert scope["scope_digest"] == "sha256:" + hashlib.sha256(
            b"omni.foundation.data-scope.v1\x00" + rfc8785.dumps(body)
        ).hexdigest()
        raw = _raw_request(
            {
                "operation": "data_scope_validate",
                "value": scope,
                "resource_attribute_type_map": {},
            }
        )
        policy_module._validate_schema(parse_json(raw), "PolicyOperationRequest")
        result = foundation_contract.execute_policy_operation(raw)
        assert result["accepted"] is (size == 2042)
        assert result["operation"] == "data_scope_validate"


def test_public_dispatcher_consults_the_test_only_clock_injection_point(
    monkeypatch: pytest.MonkeyPatch, host_policy_clock: None
) -> None:
    # Production default: no injection, nothing exported from the package root.
    assert policy_module._TEST_CLOCK is None
    assert not hasattr(foundation_contract, "_TEST_CLOCK")
    assert "_TEST_CLOCK" not in foundation_contract.__all__
    raw = _raw_request(
        {
            "operation": "policy_scope_validate",
            "value": {
                "scope_type": "GLOBAL",
                "tenant_id": None,
                "caller_id": None,
                "scope_key": "global",
            },
        }
    )
    policy_module._validate_schema(parse_json(raw), "PolicyOperationRequest")
    # The production default clock is the real monotonic clock.
    assert (
        inspect.signature(policy_module._execute_policy_operation).parameters["clock"].default
        is time.monotonic
    )
    # With no injection the public wrapper must reach the private entry point
    # without a clock argument, i.e. exactly the production default path. The
    # call itself runs on a controlled clock so the assertion cannot depend on
    # host timing.
    private = policy_module._execute_policy_operation
    passed: list[dict] = []

    def recording(raw_bytes, **kwargs):
        passed.append(kwargs)
        return private(raw_bytes, clock=lambda: 0.0)

    with monkeypatch.context() as scoped:
        scoped.setattr(policy_module, "_execute_policy_operation", recording)
        assert foundation_contract.execute_policy_operation(raw)["accepted"] is True
    assert passed == [{}]
    # An advancing injected clock makes the public path exceed the aggregate
    # deadline, proving the public wrapper really consults the injection point.
    ticks = itertools.count(0.0, 0.1)
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: next(ticks))
    result = foundation_contract.execute_policy_operation(raw)
    assert result["accepted"] is False
    assert result["error_code"] == "invalid_request"
    assert result["operation"] == "policy_scope_validate"


def test_unknown_feature_precedes_type_map_and_mapping_relations() -> None:
    catalog = _json(GENERATED / "catalog.json")
    assert policy_module._supported_features() == set(catalog["features"]) == {
        "approval-grant-v1",
        "policy-ast-v1",
        "policy-rbac-v1",
        "resource-attributes-v1",
        "resource-instance-digest-v1",
    }
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
            _literal("STRING", "u1"),
        ],
    }
    scope = _data_scope(expression=expression, features=["resource-attributes-v1"])
    unknown_required = copy.deepcopy(scope)
    unknown_required["required_features"] = ["not-a-catalog-feature-v1"]
    result = foundation_contract.execute_policy_operation(
        _raw_request(
            {
                "operation": "data_scope_validate",
                "value": unknown_required,
                "resource_attribute_type_map": {"owner_id": "STRING", "unused": "NUMBER"},
            }
        )
    )
    assert result == _rejected_result("data_scope_validate")
    missing_map = foundation_contract.execute_policy_operation(
        _raw_request(
            {
                "operation": "data_scope_validate",
                "value": unknown_required,
                "resource_attribute_type_map": {"unused": "NUMBER"},
            }
        )
    )
    assert missing_map == _rejected_result("data_scope_validate")

    compile_request = {
        "operation": "data_scope_compile",
        "value": scope,
        "resource_attribute_types": {"owner_id": "STRING"},
        "field_mapping": {
            "digest": "sha256:" + "4" * 64,
            "fields": {"owner_id": "NUMBER"},
        },
        "available_features": ["resource-attributes-v1", "not-a-catalog-feature-v1"],
        "expected_resource_type": "urn:omni:resource:other:thing",
        "expected_policy_revision": "0",
        "operations": ["list"],
    }
    rejected = foundation_contract.execute_policy_operation(_raw_request(compile_request))
    assert rejected == _rejected_result("data_scope_compile")
    compile_request["available_features"] = ["resource-attributes-v1"]
    compile_request["field_mapping"] = {
        "digest": scope["attribute_schema_digest"],
        "fields": {"owner_id": "STRING"},
    }
    compile_request["expected_resource_type"] = scope["resource_type"]
    compile_request["expected_policy_revision"] = scope["policy_revision"]
    compile_request["value"] = copy.deepcopy(scope)
    compile_request["value"]["required_features"] = ["not-a-catalog-feature-v1"]
    assert (
        foundation_contract.execute_policy_operation(_raw_request(compile_request))
        == _rejected_result("data_scope_compile")
    )

def test_generic_json_parser_keeps_the_frozen_jcs_number_behavior() -> None:
    # The parsed-double safe range is a policy-dispatcher gate only. The generic
    # JCS parser keeps accepting the historical L0 exponent vectors.
    assert parse_json(b'{"n":1e30}')["n"] == 1e30
    assert parse_json(b'{"n":1e20,"m":1e21,"k":1.5e30}') == {"n": 1e20, "m": 1e21, "k": 1.5e30}
    assert foundation_contract.canonicalize_json(b'{"n":1e30}') == b'{"n":1e+30}'
    with pytest.raises(ContractError, match="safe integer range"):
        parse_json(b'{"n":9007199254740992}')


# ------------------------------------------------- S05-03 RBAC source and provenance operations

_POLICY_VECTORS = _json(GENERATED / "vectors/policy.json")
_S05_03_VECTOR_IDS = (
    "policy.source.accept.role-binding",
    "policy.composition.accept",
    "policy.rbac-inputs.accept",
    "policy.rbac-inputs.reject-cross-scope",
    "policy.rbac.compile.accept",
    "policy.rbac.compile.reject-missing-revision",
    "policy.rbac.compile.reject-noncanonical-condition",
    "policy.rbac.reject-duplicate-role-element",
    "policy.rbac.reject-conflict-role-identity",
    "policy.rbac.reject-duplicate-binding-element",
    "policy.rbac.reject-conflict-binding-identity",
    "policy.rbac.accept.canonical-permission-order",
    "policy.rbac.reject-missing-effective-now",
    "policy.rbac.reject-missing-input",
    "policy.rbac.compile.accept.disabled-stale-revision",
    "policy.rbac.compile.accept.revoked-missing-revision",
    "policy.rbac.compile.reject.active-stale-revision",
    "policy.rbac-inputs.accept.inactive-history",
)
_S05_03_OPERATIONS = {
    "policy_source_digest",
    "policy_composition_digest",
    "policy_rbac_inputs_digest",
    "policy_rbac_compile",
}
_SCOPE_TENANT = {"caller_id": None, "scope_key": "tenant:acme", "scope_type": "TENANT", "tenant_id": "acme"}
_SCOPE_CALLER = {"caller_id": "portal", "scope_key": "caller:acme:portal", "scope_type": "CALLER", "tenant_id": "acme"}


def _vector(vector_id: str) -> dict:
    return next(item for item in _POLICY_VECTORS["vectors"] if item["vector_id"] == vector_id)


def _mutated(value: dict, mutations: list[dict]) -> dict:
    result = copy.deepcopy(value)
    for mutation in mutations:
        parent = result
        for part in mutation["path"][:-1]:
            parent = parent[part]
        if mutation["op"] == "set":
            parent[mutation["path"][-1]] = copy.deepcopy(mutation["value"])
        else:
            parent.pop(mutation["path"][-1], None)
    return result


def _vector_request(vector_id: str) -> dict:
    """Materialize one generated policy vector into a complete raw request.

    Vector values carry the request body without the schema-required fields
    that have only one possible value for the case (an empty request-level type
    map, a null direct_rule for ROLE_BINDING sources), so those are added here.
    """

    vector = _vector(vector_id)
    source = vector["input"]
    body = (
        copy.deepcopy(source["value"])
        if "value" in source
        else _mutated(_POLICY_VECTORS["values"][source["value_ref"]], source.get("mutations", []))
    )
    if vector["operation"] != "policy_composition_digest":
        body.setdefault("resource_attribute_type_map", {})
    if vector["operation"] == "policy_source_digest":
        body.setdefault("direct_rule", None)
    return {"operation": vector["operation"], **body}


def _run(body: dict) -> dict:
    result = foundation_contract.execute_policy_operation(_raw_request(body))
    policy_module._validate_schema(result, "PolicyOperationResult")
    return result


def _runtime_fault_helper():
    path = (
        Path(__file__).resolve().parents[2]
        / "conformance/policy/oracle/test_only_policy_fault.py"
    )
    spec = importlib.util.spec_from_file_location("fc_all_f7_runtime_fault", path)
    assert spec is not None and spec.loader is not None
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


def _run_with_runtime_fault(raw: bytes, fault: object) -> dict:
    result = _runtime_fault_helper().execute_policy_operation_with_runtime_fault(
        policy_module, raw, fault
    )
    policy_module._validate_schema(result, "PolicyOperationResult")
    return result


def _golden(vector_id: str) -> dict:
    return _vector(vector_id)["expected"]


def test_s05_03_vectors_cover_every_new_operation_and_nothing_else() -> None:
    ids = tuple(
        vector["vector_id"]
        for vector in _POLICY_VECTORS["vectors"]
        if vector["operation"] in _S05_03_OPERATIONS
    )
    assert ids == _S05_03_VECTOR_IDS


@pytest.mark.parametrize("vector_id", _S05_03_VECTOR_IDS)
def test_s05_03_generated_vectors_are_golden(vector_id: str) -> None:
    expected = _golden(vector_id)
    result = _run(_vector_request(vector_id))
    assert result["operation"] == _vector(vector_id)["operation"]
    assert result["accepted"] is expected["accepted"]
    assert result["error_code"] == expected["error_code"]
    if expected["accepted"]:
        assert result["digest"] == expected["digest"]
        assert result["canonical_hex"] == expected["canonical_hex"]
        assert result["suppressed_effects"] == []
        assert result["value"] is None and result["decision"] is None
    else:
        assert result == _rejected_result(_vector(vector_id)["operation"], expected["error_code"])


def test_s05_03_compile_fragment_and_rule_follow_the_generated_shape() -> None:
    accepted = _run(_vector_request("policy.rbac.compile.accept"))
    fragment = json.loads(bytes.fromhex(accepted["canonical_hex"]))
    request = _vector_request("policy.rbac.compile.accept")
    assert sorted(fragment) == ["effective_actions", "policy_revision", "rules", "scope"]
    assert fragment["effective_actions"] == request["effective_actions"]
    assert fragment["policy_revision"] == request["policy_revision"]
    assert fragment["scope"] == request["scope"]
    (rule,) = fragment["rules"]
    assert len(rule) == 23
    assert rule["rule_id"] == "rb-eee1adfc380158d9b8fefd190ef6798f857d14943359ccf8e2fbee7b930a47d3"
    assert rule["source_digest"] == _golden("policy.source.accept.role-binding")["digest"]
    assert rule["required_features"] == ["policy-ast-v1", "policy-rbac-v1"]
    assert rule["effect"] == "ALLOW"
    assert rule["rule_origin"] == "ROLE_BINDING"
    binding = request["role_bindings"][0]
    assert rule["principal_selector"] == binding["principal_selector"]
    assert rule["source_scope"] == request["scope"]
    assert rule["rule_revision"] == rule["source_revision"] == "1"
    assert rule["source_role_binding_id"] == "bind-read"
    assert rule["source_permission_id"] == "read"
    assert rule["source_role_definition_revision"] == "1"
    assert rule["conditions"] == request["role_definitions"][0]["permissions"][0]["conditions"]

    ordered = _run(_vector_request("policy.rbac.accept.canonical-permission-order"))
    rules = json.loads(bytes.fromhex(ordered["canonical_hex"]))["rules"]
    assert [rule["source_permission_id"] for rule in rules] == ["a-z", "a_z"]
    assert [rule["rule_id"] for rule in rules] == sorted(rule["rule_id"] for rule in rules)
    assert all(rule["required_features"] == ["policy-rbac-v1"] for rule in rules)


def test_s05_03_request_scope_key_must_match_its_fields() -> None:
    for vector_id in (
        "policy.source.accept.role-binding",
        "policy.composition.accept",
        "policy.rbac.compile.accept",
    ):
        body = _vector_request(vector_id)
        body["scope"]["tenant_id"] = "other"
        assert _run(body) == _rejected_result(body["operation"]), vector_id
    dependency = _vector_request("policy.composition.accept")
    dependency["policy_dependencies"][1]["scope"]["caller_id"] = "portal"
    assert _run(dependency) == _rejected_result("policy_composition_digest")
    inputs = _vector_request("policy.rbac-inputs.accept")
    inputs["inputs"][0]["scope"]["scope_key"] = "tenant:acme"
    assert _run(inputs) == _rejected_result("policy_rbac_inputs_digest")


def _direct_rule() -> dict:
    rule = json.loads(bytes.fromhex(_golden("policy.rbac.compile.accept")["canonical_hex"]))["rules"][0]
    rule.update(
        {
            "module_ids": ["module-b", "module-a"],
            "required_features": ["policy-rbac-v1", "policy-ast-v1"],
            "rule_origin": "DIRECT",
            "source_permission_id": None,
            "source_role_binding_id": None,
            "source_role_binding_revision": None,
            "source_role_definition_revision": None,
        }
    )
    return rule


def _direct_request(rule: dict | None = None) -> dict:
    rule = _direct_rule() if rule is None else rule
    return {
        "operation": "policy_source_digest",
        "source_kind": "DIRECT",
        "scope": _SCOPE_CALLER,
        "role_definition": None,
        "role_binding": None,
        "permission": None,
        "direct_rule": rule,
        "resource_attribute_type_map": {},
    }


def test_s05_03_direct_source_is_normalized_and_digest_domain_separated() -> None:
    request = _direct_request()
    request["direct_rule"]["resource_types"] = list(reversed(request["direct_rule"]["resource_types"]))
    request["direct_rule"]["resource_types"].append("urn:omni:resource:acme.report:archive")
    result = _run(request)
    assert result["accepted"] is True
    canonical = bytes.fromhex(result["canonical_hex"])
    preimage = json.loads(canonical)
    assert sorted(preimage) == ["direct_rule", "scope"]
    assert preimage["scope"] == _SCOPE_CALLER
    assert preimage["direct_rule"]["resource_types"] == sorted(
        request["direct_rule"]["resource_types"]
    )
    assert preimage["direct_rule"]["module_ids"] == ["module-a", "module-b"]
    assert preimage["direct_rule"]["required_features"] == ["policy-ast-v1", "policy-rbac-v1"]
    assert preimage["direct_rule"]["source_digest"] is None
    assert result["digest"] == "sha256:" + hashlib.sha256(
        b"omni.foundation.policy-source.v1\x00" + canonical
    ).hexdigest()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("rule_origin", "ROLE_BINDING"),
        ("source_permission_id", "read"),
        ("source_role_binding_id", "bind-read"),
        ("source_role_binding_revision", "1"),
        ("source_role_definition_revision", "1"),
        ("source_revision", "2"),
    ],
)
def test_s05_03_direct_source_rejects_role_binding_provenance(field: str, value: str) -> None:
    rule = _direct_rule()
    rule[field] = value
    assert _run(_direct_request(rule)) == _rejected_result("policy_source_digest", "integrity_error")


def test_s05_03_direct_source_accepts_an_omitted_optional_module_ids() -> None:
    omitted = _direct_request()
    del omitted["direct_rule"]["module_ids"]
    policy_module._validate_schema(omitted, "PolicyOperationRequest")
    result = _run(omitted)
    assert result["accepted"] is True
    assert json.loads(bytes.fromhex(result["canonical_hex"]))["direct_rule"]["module_ids"] == []
    explicit = _direct_request()
    explicit["direct_rule"]["module_ids"] = []
    assert result == _run(explicit)


# The raw request of conformance fixture case.source.accept.direct-rule.public.
_DIRECT_GOLDEN_REQUEST = {
    "operation": "policy_source_digest",
    "source_kind": "DIRECT",
    "scope": _SCOPE_CALLER,
    "role_definition": None,
    "role_binding": None,
    "permission": None,
    "resource_attribute_type_map": {},
    "direct_rule": {
        "rule_id": "direct-read",
        "rule_revision": "1",
        "rule_origin": "DIRECT",
        "effect": "ALLOW",
        "principal_selector": None,
        "actions": ["urn:omni:action:acme.report:read"],
        "resource_types": ["urn:omni:resource:acme.report:report"],
        "conditions": None,
        "data_scope": None,
        "field_projection": None,
        "approval_template_id": None,
        "approval_template_revision": None,
        "source_role_binding_id": None,
        "source_role_binding_revision": None,
        "source_role_definition_revision": None,
        "source_permission_id": None,
        "source_scope": _SCOPE_CALLER,
        "source_revision": "1",
        "source_digest": "sha256:" + "0" * 64,
        "not_before": None,
        "expires_at": None,
        "required_features": [],
        "module_ids": [],
    },
}
_DIRECT_GOLDEN_DIGEST = "sha256:66f1ff71d7c62cce77fd811f34543a3574affcca676d7d3d9034030706e3270d"
_DIRECT_GOLDEN_CANONICAL_SHA256 = "de3faf697d0bb72b12c8f1bd7a237af6254d59d2dca0012734e8c7ace00d5a7f"


def test_s05_03_direct_source_golden_excludes_the_input_digest(monkeypatch) -> None:
    # Static digest assertions only: hold the module-private clock still so CPU
    # load cannot trip the 50 ms aggregate deadline on the backfilled call.
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: 0.0)
    result = _run(copy.deepcopy(_DIRECT_GOLDEN_REQUEST))
    assert result["accepted"] is True
    assert result["digest"] == _DIRECT_GOLDEN_DIGEST
    assert hashlib.sha256(bytes.fromhex(result["canonical_hex"])).hexdigest() == _DIRECT_GOLDEN_CANONICAL_SHA256
    assert json.loads(bytes.fromhex(result["canonical_hex"]))["direct_rule"]["source_digest"] is None
    # Any placeholder yields the same answer, and feeding the answer back is a
    # fixed point: the input digest never enters the preimage.
    answers = []
    for placeholder in ("sha256:" + "1" * 64, result["digest"]):
        body = copy.deepcopy(_DIRECT_GOLDEN_REQUEST)
        body["direct_rule"]["source_digest"] = placeholder
        answers.append(_run(body))
    assert answers == [result, result]


def test_s05_03_direct_source_revision_mismatch_is_an_integrity_error() -> None:
    body = copy.deepcopy(_DIRECT_GOLDEN_REQUEST)
    body["direct_rule"]["source_revision"] = "2"
    assert _run(body) == _rejected_result("policy_source_digest", "integrity_error")


def test_s05_03_source_rejects_duplicate_or_conflicting_role_permissions() -> None:
    body = _vector_request("policy.source.accept.role-binding")
    body["role_definition"]["permissions"] *= 2
    assert _run(body) == _rejected_result("policy_source_digest")

    body = _vector_request("policy.source.accept.role-binding")
    conflicting = copy.deepcopy(body["role_definition"]["permissions"][0])
    conflicting["actions"] = ["urn:omni:action:acme.report:write"]
    body["role_definition"]["permissions"].append(conflicting)
    assert _run(body) == _rejected_result("policy_source_digest")
    # The structural duplicate check precedes the cross-scope integrity check.
    body["role_definition"]["scope"] = copy.deepcopy(_SCOPE_TENANT)
    assert _run(body) == _rejected_result("policy_source_digest")


def test_s05_03_source_union_shape_and_scope_relations() -> None:
    body = _vector_request("policy.source.accept.role-binding")
    body["direct_rule"] = _direct_rule()
    assert _run(body) == _rejected_result("policy_source_digest")
    direct = _direct_request()
    direct["permission"] = _vector_request("policy.source.accept.role-binding")["permission"]
    assert _run(direct) == _rejected_result("policy_source_digest")
    direct = _direct_request()
    direct["role_binding"] = _vector_request("policy.source.accept.role-binding")["role_binding"]
    assert _run(direct) == _rejected_result("policy_source_digest")

    body = _vector_request("policy.source.accept.role-binding")
    body["role_definition"]["scope"] = copy.deepcopy(_SCOPE_TENANT)
    assert _run(body) == _rejected_result("policy_source_digest", "integrity_error")
    body = _vector_request("policy.source.accept.role-binding")
    body["role_binding"]["scope"] = copy.deepcopy(_SCOPE_TENANT)
    assert _run(body) == _rejected_result("policy_source_digest", "integrity_error")
    direct = _direct_request()
    direct["direct_rule"]["source_scope"] = copy.deepcopy(_SCOPE_TENANT)
    assert _run(direct) == _rejected_result("policy_source_digest", "integrity_error")


def test_s05_03_source_object_relations_and_revision() -> None:
    body = _vector_request("policy.source.accept.role-binding")
    body["role_binding"]["role_id"] = "writer"
    assert _run(body) == _rejected_result("policy_source_digest", "integrity_error")

    body = _vector_request("policy.source.accept.role-binding")
    body["permission"]["actions"] = ["urn:omni:action:acme.report:write"]
    assert _run(body) == _rejected_result("policy_source_digest", "integrity_error")

    body = _vector_request("policy.source.accept.role-binding")
    body["role_binding"]["role_definition_revision"] = "2"
    assert _run(body) == _rejected_result("policy_source_digest")

    # Unsorted arrays are normalized before the membership comparison, so a
    # permuted standalone permission is still the same member.
    body = _vector_request("policy.source.accept.role-binding")
    body["permission"]["resource_types"] = [
        "urn:omni:resource:acme.report:summary",
        "urn:omni:resource:acme.report:report",
    ]
    body["role_definition"]["permissions"][0]["resource_types"] = [
        "urn:omni:resource:acme.report:report",
        "urn:omni:resource:acme.report:summary",
    ]
    assert _run(body)["accepted"] is True

    body = _vector_request("policy.source.accept.role-binding")
    body["permission"]["conditions"] = {
        "op": "AND",
        "args": [
            {"op": "EQ", "args": [_literal("STRING", "b"), _literal("STRING", "b")]},
            {"op": "EQ", "args": [_literal("STRING", "a"), _literal("STRING", "a")]},
        ],
    }
    assert _run(body) == _rejected_result("policy_source_digest")


def test_s05_03_composition_dependency_order_and_applicability() -> None:
    body = _vector_request("policy.composition.accept")
    body["policy_dependencies"].reverse()
    assert _run(body) == _rejected_result("policy_composition_digest")

    body = _vector_request("policy.composition.accept")
    body["policy_dependencies"].insert(0, copy.deepcopy(body["policy_dependencies"][0]))
    assert _run(body) == _rejected_result("policy_composition_digest")

    body = _vector_request("policy.composition.accept")
    body["policy_dependencies"][1]["scope"] = {
        "caller_id": None,
        "scope_key": "tenant:other",
        "scope_type": "TENANT",
        "tenant_id": "other",
    }
    assert _run(body) == _rejected_result("policy_composition_digest", "integrity_error")

    body = _vector_request("policy.composition.accept")
    body["policy_dependencies"][2]["scope"] = {
        "caller_id": "other",
        "scope_key": "caller:acme:other",
        "scope_type": "CALLER",
        "tenant_id": "acme",
    }
    assert _run(body) == _rejected_result("policy_composition_digest", "integrity_error")

    body = _vector_request("policy.composition.accept")
    body["scope"] = copy.deepcopy(_SCOPE_TENANT)
    body["policy_dependencies"].pop()
    assert _run(body)["accepted"] is True
    body["policy_dependencies"].append(
        {
            "digest": "sha256:" + "3" * 64,
            "rbac_input_digest": "sha256:" + "4" * 64,
            "revision": "1",
            "scope": copy.deepcopy(_SCOPE_CALLER),
        }
    )
    assert _run(body) == _rejected_result("policy_composition_digest", "integrity_error")

    body = _vector_request("policy.composition.accept")
    body["rbac_compiler_owner"] = "BAD OWNER"
    assert _run(body) == _rejected_result("policy_composition_digest")


def test_s05_03_inputs_reject_conflicts_and_live_binding_faults() -> None:
    body = _vector_request("policy.rbac-inputs.accept")
    body["inputs"][1]["role_definitions"].append(copy.deepcopy(body["inputs"][1]["role_definitions"][0]))
    assert _run(body) == _rejected_result("policy_rbac_inputs_digest")

    body = _vector_request("policy.rbac-inputs.accept")
    conflicting = copy.deepcopy(body["inputs"][1]["role_bindings"][0])
    conflicting["principal_selector"]["value"] = "u2"
    body["inputs"][1]["role_bindings"].append(conflicting)
    assert _run(body) == _rejected_result("policy_rbac_inputs_digest")

    body = _vector_request("policy.rbac-inputs.accept")
    body["inputs"][0]["role_definitions"][0]["permissions"] *= 2
    assert _run(body) == _rejected_result("policy_rbac_inputs_digest")

    body = _vector_request("policy.rbac-inputs.accept")
    body["inputs"].append(copy.deepcopy(body["inputs"][0]))
    assert _run(body) == _rejected_result("policy_rbac_inputs_digest")

    body = _vector_request("policy.rbac-inputs.accept")
    body["inputs"][2]["role_bindings"][0]["role_id"] = "missing"
    assert _run(body) == _rejected_result("policy_rbac_inputs_digest", "integrity_error")

    body = _vector_request("policy.rbac-inputs.accept.inactive-history")
    body["inputs"][2]["role_bindings"][0]["state"] = "ACTIVE"
    assert _run(body) == _rejected_result("policy_rbac_inputs_digest")

    body = _vector_request("policy.rbac-inputs.accept")
    body["inputs"][1]["role_bindings"][0]["role_definition_revision"] = "999"
    assert _run(body) == _rejected_result("policy_rbac_inputs_digest")


def test_s05_03_object_relation_precedes_revision_regardless_of_binding_order() -> None:
    # A stale revision on one binding and an unknown role on another: the
    # integrity_error of the missing role wins for either array order, in both
    # operations that share the relation/revision predicates.
    binding = _vector_request("policy.rbac.compile.accept")["role_bindings"][0]
    stale = {**copy.deepcopy(binding), "role_binding_id": "bind-stale", "role_definition_revision": "999"}
    missing = {**copy.deepcopy(binding), "role_binding_id": "bind-missing", "role_id": "missing"}
    for template in (_compile_request(), _vector_request("policy.rbac-inputs.accept")):
        for bindings in ([stale, missing], [missing, stale]):
            body = copy.deepcopy(template)
            if "inputs" in body:
                body["inputs"][2]["role_bindings"] = copy.deepcopy(bindings)
            else:
                body["role_bindings"] = copy.deepcopy(bindings)
            assert _run(body) == _rejected_result(body["operation"], "integrity_error")


def test_s05_03_role_permissions_keep_input_order_in_digest_preimages() -> None:
    # RoleDefinition.permissions has no x-unordered marker in the generated
    # schema, so only its members' own arrays are normalized: the preimages of
    # policy_source_digest and policy_rbac_inputs_digest follow input order,
    # while policy_rbac_compile still sorts the generated rules by JCS bytes.
    def permissions(role: dict, first: str) -> list[dict]:
        second = "p-b" if first == "p-a" else "p-a"
        return [
            {**copy.deepcopy(role["permissions"][0]), "permission_id": first},
            {**copy.deepcopy(role["permissions"][0]), "permission_id": second},
        ]

    def source_body(first: str) -> dict:
        body = _vector_request("policy.source.accept.role-binding")
        body["role_definition"]["permissions"] = permissions(body["role_definition"], first)
        body["permission"] = copy.deepcopy(body["role_definition"]["permissions"][0])
        return body

    body = source_body("p-b")
    assert [item["permission_id"] for item in body["role_definition"]["permissions"]] == ["p-b", "p-a"]
    reversed_order = _run(body)
    assert reversed_order["accepted"] is True
    expected = {
        "permission": body["permission"],
        "role_binding": body["role_binding"],
        "role_definition": body["role_definition"],
        "scope": body["scope"],
    }
    assert reversed_order["canonical_hex"] == foundation_contract.canonicalize(expected).hex()
    assert reversed_order["digest"] != _run(source_body("p-a"))["digest"]

    def inputs_body(first: str) -> dict:
        body = _vector_request("policy.rbac-inputs.accept")
        role = body["inputs"][2]["role_definitions"][0]
        role["permissions"] = permissions(role, first)
        return body

    body = inputs_body("p-b")
    reversed_order = _run(body)
    assert reversed_order["accepted"] is True
    rank = {"GLOBAL": 0, "TENANT": 1, "CALLER": 2}
    expected = [
        {
            "role_bindings": item["role_bindings"],
            "role_definitions": item["role_definitions"],
            "scope": item["scope"],
        }
        for item in sorted(
            body["inputs"],
            key=lambda item: (rank[item["scope"]["scope_type"]], item["scope"]["scope_key"]),
        )
    ]
    assert reversed_order["canonical_hex"] == foundation_contract.canonicalize(expected).hex()
    assert reversed_order["digest"] != _run(inputs_body("p-a"))["digest"]

    def compile_body(first: str) -> dict:
        body = _compile_request()
        body["role_definitions"][0]["permissions"] = permissions(body["role_definitions"][0], first)
        return body

    compiled = _run(compile_body("p-b"))
    assert compiled["accepted"] is True
    rules = json.loads(bytes.fromhex(compiled["canonical_hex"]))["rules"]
    assert sorted(rule["source_permission_id"] for rule in rules) == ["p-a", "p-b"]
    assert [foundation_contract.canonicalize(rule) for rule in rules] == sorted(
        foundation_contract.canonicalize(rule) for rule in rules
    )
    other_rules = json.loads(bytes.fromhex(_run(compile_body("p-a"))["canonical_hex"]))["rules"]
    # rule_id depends on identifiers only; source_digest covers the role
    # definition as given, so it follows the permission order.
    assert [rule["rule_id"] for rule in rules] == [rule["rule_id"] for rule in other_rules]
    assert [rule["source_digest"] for rule in rules] != [rule["source_digest"] for rule in other_rules]


def test_s05_03_inputs_and_compile_normalize_expressions_with_a_shared_type_map() -> None:
    conditions = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "name": "owner_id", "source": "RESOURCE_ATTRIBUTE"},
            {"kind": "LITERAL", "type": "STRING", "value": "u1"},
        ],
    }
    for vector_id in ("policy.rbac-inputs.accept", "policy.rbac.compile.accept"):
        body = _vector_request(vector_id)
        container = body["inputs"][2]["role_definitions"] if "inputs" in body else body["role_definitions"]
        container[0]["permissions"][0]["conditions"] = copy.deepcopy(conditions)
        missing = copy.deepcopy(body)
        assert _run(missing) == _rejected_result(body["operation"]), vector_id
        # An unused extra declaration is allowed: the map is request-level.
        body["resource_attribute_type_map"] = {"owner_id": "STRING", "unused": "NUMBER"}
        result = _run(body)
        assert result["accepted"] is True, vector_id
        assert result["digest"] != _golden(vector_id)["digest"]
        permission = json.loads(bytes.fromhex(result["canonical_hex"]))
        if "inputs" in body:
            permission = permission[-1]["role_definitions"][0]["permissions"][0]
        else:
            permission = permission["rules"][0]
        assert permission["conditions"] == conditions


def _compile_request(**overrides) -> dict:
    body = _vector_request("policy.rbac.compile.accept")
    body.update(copy.deepcopy(overrides))
    return body


@pytest.mark.parametrize(
    "overrides",
    [
        {"role_definitions": []},
        {"role_definitions": [{**_vector_request("policy.rbac.compile.accept")["role_definitions"][0], "scope": _SCOPE_TENANT}]},
        {"role_bindings": [{**_vector_request("policy.rbac.compile.accept")["role_bindings"][0], "scope": _SCOPE_TENANT}]},
    ],
)
def test_s05_03_compile_rejects_cross_scope_and_live_bindings_without_a_role(overrides: dict) -> None:
    assert _run(_compile_request(**overrides)) == _rejected_result("policy_rbac_compile", "integrity_error")


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("role_bindings", 0, "not_before"), "2026-11-25T00:00:00.001Z"),
        (("role_bindings", 0, "expires_at"), "2026-11-25T00:00:00.000Z"),
        (("role_definitions", 0, "not_before"), "2026-11-26T00:00:00.000Z"),
        (("role_definitions", 0, "state"), "DISABLED"),
    ],
)
def test_s05_03_compile_filters_inactive_or_out_of_time_sources(path: tuple, value) -> None:
    body = _compile_request()
    body = _mutated(body, [{"op": "set", "path": list(path), "value": value}])
    result = _run(body)
    assert result["accepted"] is True
    assert json.loads(bytes.fromhex(result["canonical_hex"]))["rules"] == []
    assert result["digest"] == _golden("policy.rbac.compile.accept.disabled-stale-revision")["digest"]


def test_s05_03_compile_rejects_duplicate_and_tampered_effective_actions() -> None:
    body = _compile_request()
    body["effective_actions"] *= 2
    assert _run(body) == _rejected_result("policy_rbac_compile")

    body = _compile_request()
    body["effective_actions"][0]["effective_max_stale_ms"] = 999
    assert _run(body) == _rejected_result("policy_rbac_compile", "integrity_error")

    body = _compile_request()
    action = body["effective_actions"][0]
    action["approval_request_field_projection"] = {"fields": ["a", "b"]}
    action = _redigested(action)
    action["approval_request_field_projection"] = {"fields": ["b", "a"]}
    body["effective_actions"] = [action]
    result = _run(body)
    assert result["accepted"] is True
    assert json.loads(bytes.fromhex(result["canonical_hex"]))["effective_actions"][0][
        "approval_request_field_projection"
    ] == {"fields": ["a", "b"]}


def test_s05_03_compile_duplicate_action_precedes_descriptor_digest_recomputation() -> None:
    body = _compile_request()
    tampered = copy.deepcopy(body["effective_actions"][0])
    tampered["effective_max_stale_ms"] = 999
    # The same action twice (structural) plus a stale descriptor digest
    # (integrity): the structural invalid_request wins.
    body["effective_actions"] = [body["effective_actions"][0], tampered]
    assert _run(body) == _rejected_result("policy_rbac_compile")
    body["effective_actions"] = [tampered]
    assert _run(body) == _rejected_result("policy_rbac_compile", "integrity_error")


def _redigested(action: dict) -> dict:
    body = {key: item for key, item in action.items() if key != "action_descriptor_digest"}
    return {
        **action,
        "action_descriptor_digest": "sha256:"
        + hashlib.sha256(
            b"omni.foundation.effective-action-descriptor.v1\x00" + rfc8785.dumps(body)
        ).hexdigest(),
    }


def _assert_s05_03_compile_and_source_verify_data_scope_digest() -> None:
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "name": "owner_id", "source": "RESOURCE_ATTRIBUTE"},
            {"kind": "LITERAL", "type": "STRING", "value": "u1"},
        ],
    }
    scope = _data_scope(expression=expression, features=["resource-attributes-v1"])

    def with_data_scope(vector_id: str, *, tampered: bool) -> dict:
        body = _vector_request(vector_id)
        data_scope = copy.deepcopy(scope)
        if tampered:
            data_scope["scope_digest"] = "sha256:" + "0" * 64
        body["resource_attribute_type_map"] = {"owner_id": "STRING"}
        if "inputs" in body:
            body["inputs"][2]["role_definitions"][0]["permissions"][0]["data_scope"] = data_scope
        elif "permission" in body:
            body["permission"]["data_scope"] = copy.deepcopy(data_scope)
            body["role_definition"]["permissions"][0]["data_scope"] = data_scope
        else:
            body["role_definitions"][0]["permissions"][0]["data_scope"] = data_scope
        return body

    for vector_id in ("policy.source.accept.role-binding", "policy.rbac-inputs.accept", "policy.rbac.compile.accept"):
        operation = _vector(vector_id)["operation"]
        assert _run(with_data_scope(vector_id, tampered=True)) == _rejected_result(
            operation, "integrity_error"
        ), vector_id
        result = _run(with_data_scope(vector_id, tampered=False))
        assert result["accepted"] is True, vector_id
    compiled = _run(with_data_scope("policy.rbac.compile.accept", tampered=False))
    rule = json.loads(bytes.fromhex(compiled["canonical_hex"]))["rules"][0]
    assert rule["data_scope"] == with_data_scope("policy.rbac.compile.accept", tampered=False)[
        "role_definitions"
    ][0]["permissions"][0]["data_scope"]
    assert rule["required_features"] == ["policy-ast-v1", "policy-rbac-v1", "resource-attributes-v1"]


def test_s05_03_compile_and_source_verify_data_scope_digest() -> None:
    _assert_s05_03_compile_and_source_verify_data_scope_digest()


def _stall_request_schema_validation(monkeypatch: pytest.MonkeyPatch, stall_ms: int) -> list[str]:
    """Make every request schema validation take ``stall_ms`` of real time.

    The stall happens inside the dispatcher's deadline window, like work on a
    loaded host, and does not depend on how fast the machine really is. The
    returned list records each validation that was stalled.
    """

    validate = policy_module._validate_schema
    stalled_titles: list[str] = []

    def stalled(value, title: str) -> None:
        if title == "PolicyOperationRequest":
            time.sleep(stall_ms / 1000)
            stalled_titles.append(title)
        return validate(value, title)

    monkeypatch.setattr(policy_module, "_validate_schema", stalled)
    return stalled_titles


@pytest.mark.parametrize("stall_ms", [0, 51], ids=["idle-host", "host-stalled-past-deadline"])
def test_s05_03_data_scope_digest_semantics_ignore_a_host_stall(
    monkeypatch: pytest.MonkeyPatch, stall_ms: int
) -> None:
    """Regression for OP465: a stalled host must not change the semantic result.

    The post-merge CI runner once rejected an accepted request here because a
    single dispatch crossed the 50 ms aggregate deadline on the real clock.
    """

    stalled = _stall_request_schema_validation(monkeypatch, stall_ms)
    _assert_s05_03_compile_and_source_verify_data_scope_digest()
    # All seven dispatches ran with the host stall inside their deadline window.
    assert len(stalled) == 7


def test_s05_03_request_bytes_budget_accepts_the_limit_and_rejects_one_more_byte(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The fixed clock isolates the byte boundary from the aggregate deadline.
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: 0.0)
    limit = _json(GENERATED / "catalog.json")["policy_budget_profiles"]["S05_OPERATION_BUDGET_V1"][
        "limits"
    ]["request_bytes"]

    def padded_inputs(length: int) -> dict:
        body = _vector_request("policy.rbac-inputs.accept")
        role = body["inputs"][2]["role_definitions"][0]
        template = copy.deepcopy(role["permissions"][0])

        def permission(index: int) -> dict:
            item = copy.deepcopy(template)
            item["permission_id"] = f"p-{index:02d}"
            item["conditions"] = {
                "op": "IN",
                "args": [
                    {"kind": "ATTR", "name": "tenant_id", "source": "TENANT"},
                    {
                        "kind": "LITERAL",
                        "type": "STRING_SET",
                        "value": [f"{index:02d}{slot:02d}" + "x" * length for slot in range(31)],
                    },
                ],
            }
            return item

        # One PolicyExpr is capped at 64 KiB, so the padding is spread over 20
        # permissions of 31 bounded STRING_SET members each.
        role["permissions"] = [permission(index) for index in range(20)]
        return body

    low, high = 0, 2048
    while high - low > 1:
        middle = (low + high) // 2
        if len(_raw_request(padded_inputs(middle))) <= limit:
            low = middle
        else:
            high = middle
    body = padded_inputs(low)
    raw = _raw_request(body)
    assert len(raw) <= limit < len(_raw_request(padded_inputs(high)))
    remainder = limit - len(raw)
    # Raising every member by one byte grows the request by 20 * 31 bytes, so
    # the remainder always fits as single extra bytes on distinct members.
    assert remainder < 20 * 31
    for item in body["inputs"][2]["role_definitions"][0]["permissions"]:
        values = item["conditions"]["args"][1]["value"]
        for slot in range(min(remainder, len(values))):
            values[slot] += "y"
        remainder -= min(remainder, len(values))
    raw = _raw_request(body)
    assert len(raw) == limit
    assert remainder == 0

    accepted = _run(body)
    assert accepted["accepted"] is True
    assert accepted["operation"] == "policy_rbac_inputs_digest"
    assert json.loads(bytes.fromhex(accepted["canonical_hex"]))[-1]["role_definitions"][0]["permissions"]
    # Whitespace is still part of the captured raw bytes.
    rejected = foundation_contract.execute_policy_operation(raw + b" ")
    assert rejected == _rejected_result("policy_rbac_inputs_digest")


def test_s05_03_aggregate_deadline_exceeding_fifty_ms_is_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = _vector_request("policy.composition.accept")
    assert _run(body)["accepted"] is True
    # 0 ms at start, 30 ms at the budget gate, 60 ms at finish(): only the
    # final aggregate check rejects, so the finish() deadline is exercised.
    ticks = itertools.count(0.0, 0.03)
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: next(ticks))
    result = foundation_contract.execute_policy_operation(_raw_request(body))
    assert result == _rejected_result("policy_composition_digest")


# --- S05-04: fragment, bundle and typed validation proof ---------------------

_S05_04_GLOBAL = {"caller_id": None, "scope_key": "global", "scope_type": "GLOBAL", "tenant_id": None}
_S05_04_TENANT = {"caller_id": None, "scope_key": "tenant:acme", "scope_type": "TENANT", "tenant_id": "acme"}
_S05_04_CALLER = {"caller_id": "portal", "scope_key": "caller:acme:portal", "scope_type": "CALLER", "tenant_id": "acme"}
_S05_04_ACTION = "urn:omni:action:acme.report:read"
_S05_04_RESOURCE = "urn:omni:resource:acme.report:report"
_S05_04_ZERO = "sha256:" + "0" * 64
_S05_04_NOW = "2026-11-25T00:00:00.000Z"


def _domain_digest(domain: str, body) -> str:
    return "sha256:" + hashlib.sha256(domain.encode("ascii") + b"\x00" + rfc8785.dumps(body)).hexdigest()


def _s05_04_effective_action(**overrides) -> dict:
    return {
        **copy.deepcopy(_POLICY_VECTORS["values"]["fragment_base"]["effective_actions"][0]),
        **overrides,
    }


def _s05_04_direct_rule(scope: dict, **overrides) -> dict:
    rule = {
        "actions": [_S05_04_ACTION],
        "approval_template_id": None,
        "approval_template_revision": None,
        "conditions": {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "name": "tenant_id", "source": "TENANT"},
                {"kind": "LITERAL", "type": "STRING", "value": "acme"},
            ],
        },
        "data_scope": None,
        "effect": "ALLOW",
        "expires_at": None,
        "field_projection": None,
        "module_ids": [],
        "not_before": None,
        "principal_selector": None,
        "required_features": [],
        "resource_types": [_S05_04_RESOURCE],
        "rule_id": "direct-read",
        "rule_origin": "DIRECT",
        "rule_revision": "1",
        "source_digest": None,
        "source_permission_id": None,
        "source_revision": "1",
        "source_role_binding_id": None,
        "source_role_binding_revision": None,
        "source_role_definition_revision": None,
        "source_scope": copy.deepcopy(scope),
    }
    rule.update(copy.deepcopy(overrides))
    rule["source_digest"] = _domain_digest(
        "omni.foundation.policy-source.v1", {"direct_rule": rule, "scope": scope}
    )
    return rule


def _s05_04_fragment(scope: dict, rules: list[dict] | None = None, actions: list[dict] | None = None) -> dict:
    return {
        "effective_actions": [_s05_04_effective_action()] if actions is None else actions,
        "policy_revision": "1",
        "rules": [_s05_04_direct_rule(scope)] if rules is None else rules,
        "scope": copy.deepcopy(scope),
    }


def _s05_04_fragment_digest(fragment: dict) -> str:
    result = _run({"operation": "policy_fragment_digest", "value": fragment})
    assert result["accepted"] is True, result
    return result["digest"]


def _s05_04_compile_input(mutate_fragments=None) -> dict:
    """Frozen S05-01 compile inputs with the vector's ROLE_BINDING rules.

    The frozen vector rules carry the S05-03 compiler markers, which are
    catalog features; each dependency digest is re-derived through the public
    fragment operation. RBAC inputs, compiler fields, windows, the manifest map
    and the descriptors stay byte-identical to the vector, so the compiled
    bundle is the frozen policy.bundle.accept.compile golden.
    """

    body = copy.deepcopy(_POLICY_VECTORS["values"]["compile"])
    body["effective_now"] = _S05_04_NOW
    if mutate_fragments is not None:
        mutate_fragments(body["fragments"])
    for dependency, fragment in zip(body["policy_dependencies"], body["fragments"]):
        dependency["digest"] = _s05_04_fragment_digest(fragment)
    return body


def _s05_04_direct_compile_input(rules: list[dict], *, type_map: dict | None = None) -> tuple[dict, dict]:
    """Build one GLOBAL-layer compile input around DIRECT rules."""

    fragment = _s05_04_fragment(_S05_04_GLOBAL, rules)
    body = {
        "schema": "omni.foundation.policy-compile-input.v1",
        "contract_version": "1.0",
        "bundle_id": "bundle-direct",
        "scope": copy.deepcopy(_S05_04_GLOBAL),
        "policy_revision": "1",
        "created_at": _S05_04_NOW,
        "not_before": _S05_04_NOW,
        "valid_until": "2026-11-26T00:00:00.000Z",
        "max_stale_ms": 1000,
        "rbac_compiler_owner": "foundation",
        "rbac_compiler_version": "rbac-to-policy.v1",
        "rbac_compiler_revision": "1",
        "fragments": [fragment],
        "policy_dependencies": [
            {
                "scope": copy.deepcopy(_S05_04_GLOBAL),
                "revision": "1",
                "digest": _s05_04_fragment_digest(fragment),
                "rbac_input_digest": _domain_digest(
                    "omni.foundation.rbac-input.v1", {"role_bindings": [], "role_definitions": []}
                ),
            }
        ],
        "rbac_inputs": [{"role_bindings": [], "role_definitions": [], "scope": copy.deepcopy(_S05_04_GLOBAL)}],
        "input_windows": [{"max_stale_ms": 1000, "not_before": _S05_04_NOW, "valid_until": "2026-11-26T00:00:00.000Z"}],
        "manifest_actions": {_S05_04_ACTION: _s05_04_effective_action()["manifest_digest"]},
        "resource_attribute_types": [_S05_04_RESOURCE],
        "resource_attribute_type_map": {} if type_map is None else type_map,
        "content_signatures": ["A.B.C"],
        "effective_now": _S05_04_NOW,
    }
    return body, fragment


def _s05_04_context(bundle: dict, body: dict, fragments: list[dict] | None = None) -> dict:
    return {
        "schema": "omni.foundation.policy-bundle-validation-context.v1",
        "contract_version": "1.0",
        "bundle": bundle,
        "fragments": copy.deepcopy(body["fragments"]) if fragments is None else fragments,
        "rbac_inputs": copy.deepcopy(body["rbac_inputs"]),
        "manifest_actions": copy.deepcopy(body["manifest_actions"]),
        "resource_attribute_types": copy.deepcopy(body["resource_attribute_types"]),
        "resource_attribute_type_map": copy.deepcopy(body["resource_attribute_type_map"]),
        # Exactly the features the compiled bundle requires.
        "available_features": copy.deepcopy(bundle["required_features"]),
        "input_windows": copy.deepcopy(body["input_windows"]),
        "effective_now": _S05_04_NOW,
    }


def _s05_04_decoded(result: dict) -> dict:
    assert result["accepted"] is True, result
    return json.loads(bytes.fromhex(result["canonical_hex"]))


def test_s05_04_fragment_digest_normalizes_and_digests_the_fragment() -> None:
    rule = _s05_04_direct_rule(
        _S05_04_TENANT,
        actions=[_S05_04_ACTION, "urn:omni:action:acme.report:export"],
        module_ids=["module-b", "module-a"],
    )
    result = _run({"operation": "policy_fragment_digest", "value": _s05_04_fragment(_S05_04_TENANT, [rule])})
    assert result["accepted"] is True and result["error_code"] is None
    assert result["proof_kind"] is None and result["provenance_proof"] is None
    assert result["suppressed_effects"] == [] and result["decision"] is None
    fragment = _s05_04_decoded(result)
    assert sorted(fragment) == ["effective_actions", "policy_revision", "rules", "scope"]
    assert fragment["rules"][0]["actions"] == sorted(rule["actions"])
    assert fragment["rules"][0]["module_ids"] == ["module-a", "module-b"]
    assert fragment["rules"][0]["source_digest"] == rule["source_digest"]
    assert result["digest"] == _domain_digest("omni.foundation.policy-fragment.v1", fragment)
    assert foundation_contract.canonicalize(fragment).hex() == result["canonical_hex"]

    plain = _run({"operation": "policy_fragment_digest", "value": _s05_04_fragment(_S05_04_TENANT)})
    assert plain["accepted"] is True
    assert plain["digest"] == "sha256:f80991971b5e9491532ffd7ff012ed434645d80730a9c227c462e7b0e8929492"
    assert _s05_04_decoded(plain)["rules"][0]["module_ids"] == []

    mismatch = _s05_04_fragment(_S05_04_TENANT)
    mismatch["scope"]["tenant_id"] = "other"
    assert _run({"operation": "policy_fragment_digest", "value": mismatch}) == _rejected_result(
        "policy_fragment_digest"
    )


def test_s05_04_fragment_digest_rejects_duplicate_and_conflicting_rule_identities() -> None:
    rule = _s05_04_direct_rule(_S05_04_TENANT)
    operation = "policy_fragment_digest"
    duplicated = _s05_04_fragment(_S05_04_TENANT, [rule, copy.deepcopy(rule)])
    assert _run({"operation": operation, "value": duplicated}) == _rejected_result(operation)
    conflicting = _s05_04_fragment(_S05_04_TENANT, [rule, _s05_04_direct_rule(_S05_04_TENANT, effect="DENY")])
    assert _run({"operation": operation, "value": conflicting}) == _rejected_result(operation)
    # The same rule_id under another source scope is a different identity.
    other_scope = _s05_04_fragment(_S05_04_TENANT, [rule, _s05_04_direct_rule(_S05_04_CALLER)])
    assert _run({"operation": operation, "value": other_scope})["accepted"] is True


def test_s05_04_fragment_digest_closes_rule_features_and_action_identities() -> None:
    operation = "policy_fragment_digest"

    def run_rule(rule: dict) -> dict:
        return _run({"operation": operation, "value": _s05_04_fragment(_S05_04_TENANT, [rule])})

    unknown = _s05_04_direct_rule(_S05_04_TENANT, required_features=["future-unsafe-v1"])
    assert run_rule(unknown) == _rejected_result(operation)
    # The S05-03 compiler markers are catalog features that a DIRECT rule
    # never derives, so declaring one is an integrity error.
    for marker in (["policy-rbac-v1"], ["policy-ast-v1"]):
        overdeclared_marker = _s05_04_direct_rule(_S05_04_TENANT, required_features=marker)
        assert run_rule(overdeclared_marker) == _rejected_result(operation, "integrity_error")
    overdeclared = _s05_04_direct_rule(_S05_04_TENANT, required_features=["approval-grant-v1"])
    assert run_rule(overdeclared) == _rejected_result(operation, "integrity_error")
    approval = _s05_04_direct_rule(
        _S05_04_TENANT, effect="APPROVAL_REQUIRED", approval_template_id="tpl-approval", approval_template_revision="1"
    )
    assert run_rule(approval) == _rejected_result(operation, "integrity_error")
    approval["required_features"] = ["approval-grant-v1"]
    assert run_rule(approval)["accepted"] is True

    tampered = _s05_04_effective_action(effective_max_stale_ms=999)
    assert _run({"operation": operation, "value": _s05_04_fragment(_S05_04_TENANT, actions=[tampered])}) == _rejected_result(
        operation, "integrity_error"
    )
    action = _s05_04_effective_action()
    duplicated = _s05_04_fragment(_S05_04_TENANT, actions=[action, copy.deepcopy(action)])
    assert _run({"operation": operation, "value": duplicated}) == _rejected_result(operation)
    conflicting = _s05_04_fragment(
        _S05_04_TENANT, actions=[action, _redigested(_s05_04_effective_action(effective_max_stale_ms=999))]
    )
    assert _run({"operation": operation, "value": conflicting}) == _rejected_result(operation)


def test_s05_04_rule_data_scope_is_closed_without_a_type_map() -> None:
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "name": "owner_id", "source": "RESOURCE_ATTRIBUTE"},
            {"kind": "LITERAL", "type": "STRING", "value": "u1"},
        ],
    }
    scope = _data_scope(expression=expression, features=["resource-attributes-v1"])
    unverified = copy.deepcopy(scope)
    unverified["scope_digest"] = _S05_04_ZERO
    rule = _s05_04_direct_rule(
        _S05_04_GLOBAL, data_scope=unverified, required_features=["resource-attributes-v1"]
    )
    fragment = _s05_04_fragment(_S05_04_GLOBAL, [rule])
    accepted = _run({"operation": "policy_fragment_digest", "value": fragment})
    assert accepted["accepted"] is True, accepted
    assert _s05_04_decoded(accepted)["rules"][0]["data_scope"]["scope_digest"] == _S05_04_ZERO

    unknown = _data_scope(expression=expression, features=["future-unsafe-v1"])
    bad_name = _s05_04_direct_rule(_S05_04_GLOBAL, data_scope=unknown, required_features=["future-unsafe-v1"])
    assert _run({"operation": "policy_fragment_digest", "value": _s05_04_fragment(_S05_04_GLOBAL, [bad_name])}) == _rejected_result(
        "policy_fragment_digest"
    )
    mismatch = _data_scope(expression=expression, features=["resource-instance-digest-v1"])
    closed = _s05_04_direct_rule(_S05_04_GLOBAL, data_scope=mismatch, required_features=["resource-instance-digest-v1"])
    assert _run({"operation": "policy_fragment_digest", "value": _s05_04_fragment(_S05_04_GLOBAL, [closed])}) == _rejected_result(
        "policy_fragment_digest", "integrity_error"
    )

    # With a request-level type map the DataScope digest is verified.
    body, _ = _s05_04_direct_compile_input([rule], type_map={"owner_id": "STRING"})
    assert _run({"operation": "policy_bundle_compile", "value": body}) == _rejected_result(
        "policy_bundle_compile", "integrity_error"
    )
    verified = _s05_04_direct_rule(
        _S05_04_GLOBAL, data_scope=scope, required_features=["resource-attributes-v1"]
    )
    body, _ = _s05_04_direct_compile_input([verified], type_map={"owner_id": "STRING"})
    compiled = _run({"operation": "policy_bundle_compile", "value": body})
    assert compiled["accepted"] is True, compiled
    assert _s05_04_decoded(compiled)["required_features"] == ["resource-attributes-v1"]


def test_s05_04_role_binding_rules_close_with_the_compiler_markers() -> None:
    """Rule feature closure mirrors the S05-03 compiler markers per origin.

    The compiler marks every ROLE_BINDING rule with policy-rbac-v1 and adds
    policy-ast-v1 (plus the DataScope features) when the permission carries an
    AST. A compiled rule from these permission shapes passes closure exactly
    as produced, including condition and DataScope source features, a DIRECT
    rule still derives neither marker, and an unknown name stays
    invalid_request.
    """

    operation = "policy_fragment_digest"
    owner_expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "name": "owner_id", "source": "RESOURCE_ATTRIBUTE"},
            {"kind": "LITERAL", "type": "STRING", "value": "u1"},
        ],
    }

    def compiled_rule(mutate) -> dict:
        body = _vector_request("policy.rbac.compile.accept")
        mutate(body, body["role_definitions"][0]["permissions"][0])
        result = _run(body)
        assert result["accepted"] is True, result
        (rule,) = json.loads(bytes.fromhex(result["canonical_hex"]))["rules"]
        return rule

    def fragment_digest(rule: dict) -> dict:
        fragment = {
            "effective_actions": [_s05_04_effective_action()],
            "policy_revision": "1",
            "rules": [rule],
            "scope": copy.deepcopy(rule["source_scope"]),
        }
        return _run({"operation": operation, "value": fragment})

    def scoped(body: dict, permission: dict) -> None:
        permission["conditions"] = None
        permission["data_scope"] = _data_scope(
            expression=owner_expression, features=["resource-attributes-v1"]
        )
        body["resource_attribute_type_map"] = {"owner_id": "STRING"}

    plain = compiled_rule(lambda body, permission: permission.update(conditions=None))
    conditioned = compiled_rule(lambda body, permission: None)
    with_scope = compiled_rule(scoped)
    assert plain["required_features"] == ["policy-rbac-v1"]
    assert conditioned["required_features"] == ["policy-ast-v1", "policy-rbac-v1"]
    assert with_scope["required_features"] == [
        "policy-ast-v1",
        "policy-rbac-v1",
        "resource-attributes-v1",
    ]
    for rule in (plain, conditioned, with_scope):
        assert fragment_digest(rule)["accepted"] is True, rule["required_features"]

    # Dropping any marker the compiler wrote is an integrity error.
    for incomplete in (["policy-ast-v1"], ["policy-rbac-v1"], []):
        damaged = {**copy.deepcopy(conditioned), "required_features": incomplete}
        assert fragment_digest(damaged) == _rejected_result(operation, "integrity_error")
    missing_scope_feature = {**copy.deepcopy(with_scope), "required_features": ["policy-ast-v1", "policy-rbac-v1"]}
    assert fragment_digest(missing_scope_feature) == _rejected_result(operation, "integrity_error")

    # DIRECT rules keep their semantics: neither marker is derived for them.
    def direct(rule: dict, required: list[str]) -> dict:
        return {
            **copy.deepcopy(rule),
            "rule_origin": "DIRECT",
            "required_features": required,
            "source_permission_id": None,
            "source_role_binding_id": None,
            "source_role_binding_revision": None,
            "source_role_definition_revision": None,
        }

    assert fragment_digest(direct(plain, []))["accepted"] is True
    for declared in (["policy-rbac-v1"], ["policy-ast-v1"], ["policy-ast-v1", "policy-rbac-v1"]):
        assert fragment_digest(direct(plain, declared)) == _rejected_result(operation, "integrity_error")

    # An unknown name is invalid_request even when the markers are missing too.
    unknown = {**copy.deepcopy(conditioned), "required_features": ["future-unsafe-v1"]}
    assert fragment_digest(unknown) == _rejected_result(operation)


def test_s05_04_role_binding_compiler_and_closure_derive_the_same_source_features() -> None:
    """OP451: compiled ROLE_BINDING rules close for every expression source."""

    attribute_feature = "resource-attributes-v1"
    instance_feature = "resource-instance-digest-v1"
    attribute = {
        "kind": "ATTR",
        "name": "owner_id",
        "source": "RESOURCE_ATTRIBUTE",
    }
    instance = {"kind": "ATTR", "name": "digest", "source": "RESOURCE_INSTANCE"}
    attribute_expression = {
        "op": "EQ",
        "args": [copy.deepcopy(attribute), _literal("STRING", "u1")],
    }
    instance_expression = {
        "op": "EQ",
        "args": [copy.deepcopy(instance), _literal("STRING", "sha256:" + "1" * 64)],
    }
    nested_expression = {
        "op": "AND",
        "args": [copy.deepcopy(instance_expression), copy.deepcopy(attribute_expression)],
    }
    cases = (
        (
            "attribute-only",
            attribute_expression,
            None,
            {"owner_id": "STRING"},
            ["policy-ast-v1", "policy-rbac-v1", attribute_feature],
        ),
        (
            "instance-only",
            instance_expression,
            None,
            {},
            ["policy-ast-v1", "policy-rbac-v1", instance_feature],
        ),
        (
            "nested-mixed",
            nested_expression,
            None,
            {"owner_id": "STRING"},
            ["policy-ast-v1", "policy-rbac-v1", attribute_feature, instance_feature],
        ),
        (
            "scope-other-source",
            attribute_expression,
            _data_scope(expression=instance_expression, features=[instance_feature]),
            {"owner_id": "STRING"},
            ["policy-ast-v1", "policy-rbac-v1", attribute_feature, instance_feature],
        ),
        (
            "scope-same-source-dedup",
            attribute_expression,
            _data_scope(expression=attribute_expression, features=[attribute_feature]),
            {"owner_id": "STRING"},
            ["policy-ast-v1", "policy-rbac-v1", attribute_feature],
        ),
    )

    compiled_cases: dict[str, tuple[dict, dict[str, str]]] = {}
    for name, conditions, data_scope, type_map, expected in cases:
        body = _vector_request("policy.rbac.compile.accept")
        permission = body["role_definitions"][0]["permissions"][0]
        permission["conditions"] = copy.deepcopy(conditions)
        permission["data_scope"] = copy.deepcopy(data_scope)
        body["resource_attribute_type_map"] = copy.deepcopy(type_map)
        compiled = _run(body)
        assert compiled["accepted"] is True, (name, compiled)
        (rule,) = _s05_04_decoded(compiled)["rules"]
        assert rule["required_features"] == expected, name
        assert rule["required_features"] == sorted(set(rule["required_features"])), name

        fragment = _s05_04_fragment(rule["source_scope"], [rule])
        closed = _run({"operation": "policy_fragment_digest", "value": fragment})
        assert closed["accepted"] is True, (name, closed)
        for source_feature in (attribute_feature, instance_feature):
            if source_feature not in expected:
                continue
            damaged = copy.deepcopy(rule)
            damaged["required_features"] = [
                feature for feature in expected if feature != source_feature
            ]
            rejected = _run(
                {
                    "operation": "policy_fragment_digest",
                    "value": _s05_04_fragment(rule["source_scope"], [damaged]),
                }
            )
            assert rejected == _rejected_result(
                "policy_fragment_digest", "integrity_error"
            ), (name, source_feature)
        compiled_cases[name] = (copy.deepcopy(rule), copy.deepcopy(type_map))

    unknown = copy.deepcopy(compiled_cases["attribute-only"][0])
    unknown["required_features"] = ["future-unsafe-v1"]
    assert _run(
        {
            "operation": "policy_fragment_digest",
            "value": _s05_04_fragment(unknown["source_scope"], [unknown]),
        }
    ) == _rejected_result("policy_fragment_digest")

    for name, removed_features in (
        ("nested-mixed", [attribute_feature, instance_feature]),
        ("scope-other-source", [attribute_feature]),
    ):
        rule, type_map = compiled_cases[name]
        body = _s05_04_compile_input()
        caller_input = body["rbac_inputs"][2]
        permission = caller_input["role_definitions"][0]["permissions"][0]
        permission["conditions"] = copy.deepcopy(rule["conditions"])
        permission["data_scope"] = copy.deepcopy(rule["data_scope"])
        body["resource_attribute_type_map"] = copy.deepcopy(type_map)
        body["fragments"][2]["rules"] = [copy.deepcopy(rule)]
        dependency = body["policy_dependencies"][2]
        dependency["digest"] = _s05_04_fragment_digest(body["fragments"][2])
        dependency["rbac_input_digest"] = _domain_digest(
            "omni.foundation.rbac-input.v1",
            {
                "role_bindings": caller_input["role_bindings"],
                "role_definitions": caller_input["role_definitions"],
            },
        )

        compiled = _run({"operation": "policy_bundle_compile", "value": body})
        assert compiled["accepted"] is True, (name, compiled)
        bundle = _s05_04_decoded(compiled)
        assert set(rule["required_features"]) <= set(bundle["required_features"]), name
        self_validated = _run(
            {"operation": "policy_bundle_self_validate", "value": bundle}
        )
        assert self_validated["accepted"] is True, (name, self_validated)

        damaged = copy.deepcopy(bundle)
        damaged_rule = next(
            candidate for candidate in damaged["rules"] if candidate["rule_id"] == rule["rule_id"]
        )
        damaged_rule["required_features"] = [
            feature
            for feature in damaged_rule["required_features"]
            if feature not in removed_features
        ]
        damaged["required_features"] = [
            feature
            for feature in damaged["required_features"]
            if feature not in removed_features
        ]
        damaged["content_digest"] = _domain_digest(
            "omni.foundation.policy-bundle.v1",
            {
                key: value
                for key, value in damaged.items()
                if key not in ("content_digest", "content_signatures")
            },
        )
        rejected = _run(
            {"operation": "policy_bundle_self_validate", "value": damaged}
        )
        assert rejected == _rejected_result(
            "policy_bundle_self_validate", "integrity_error"
        ), name


def test_s05_04_compile_emits_a_self_validating_bundle_with_frozen_sub_digests() -> None:
    body = _s05_04_compile_input()
    result = _run({"operation": "policy_bundle_compile", "value": body})
    assert result["accepted"] is True and result["error_code"] is None
    assert result["proof_kind"] is None and result["provenance_proof"] is None
    assert result["digest"] == _golden("policy.bundle.accept.compile")["digest"]
    bundle = _s05_04_decoded(result)
    frozen = _POLICY_VECTORS["values"]["bundle"]
    assert bundle["composition_digest"] == _domain_digest(
        "omni.foundation.policy-composition.v1",
        {
            "policy_dependencies": body["policy_dependencies"],
            "rbac_compiler_owner": body["rbac_compiler_owner"],
            "rbac_compiler_revision": body["rbac_compiler_revision"],
            "rbac_compiler_version": body["rbac_compiler_version"],
            "scope": body["scope"],
        },
    )
    # The RBAC inputs and the manifest/action set are byte-identical to the
    # frozen vector, so both digests must equal the frozen golden values.
    assert bundle["rbac_input_digest"] == frozen["rbac_input_digest"]
    assert bundle["manifest_set_digest"] == frozen["manifest_set_digest"]
    assert bundle["required_features"] == ["policy-ast-v1", "policy-rbac-v1"]
    assert bundle["default_effect"] == "DENY"
    assert bundle["not_before"] == _S05_04_NOW and bundle["valid_until"] == "2026-11-26T00:00:00.000Z"
    assert bundle["policy_dependencies"] == body["policy_dependencies"]
    assert bundle["content_signatures"] == body["content_signatures"]
    assert [rule["rule_id"] for rule in bundle["rules"]] == sorted(rule["rule_id"] for rule in bundle["rules"])
    assert result["digest"] == bundle["content_digest"] == _domain_digest(
        "omni.foundation.policy-bundle.v1",
        {key: item for key, item in bundle.items() if key not in ("content_digest", "content_signatures")},
    )
    self_validated = _run({"operation": "policy_bundle_self_validate", "value": bundle})
    assert self_validated["accepted"] is True and self_validated["proof_kind"] == "SELF_ONLY"
    assert self_validated["digest"] == bundle["content_digest"]
    assert self_validated["canonical_hex"] == result["canonical_hex"]


# The frozen fragment and compile vectors carry S05-03 ROLE_BINDING rules whose
# compiler markers are catalog features, so every golden outcome is reachable.
# policy.bundle.reject-resource-types-unknown keeps its frozen request; its
# golden was changed from integrity_error to invalid_request by the user
# decision of 2026-12-06, matching the S05-04 classification of a
# resource_attribute_types list that omits a used type (pinned by
# test_s05_04_compile_rejects_window_dependency_rbac_scope_and_type_map_defects).
_S05_04_FROZEN_VECTOR_IDS = (
    "policy.fragment.accept.digest",
    "policy.fragment.reject-duplicate-identical",
    "policy.fragment.reject-duplicate-conflict",
    "policy.bundle.accept.compile",
    "policy.bundle.reject-window",
    "policy.bundle.reject-dependency-digest",
    "policy.bundle.reject-rbac-digest",
    "policy.bundle.reject-cross-scope",
    "policy.bundle.reject-missing-resource-types",
    "policy.bundle.reject-resource-types-unknown",
    "policy.bundle.reject-resource-types-null",
    "policy.bundle.reject-resource-types-object",
    "policy.bundle.reject-resource-types-string",
    "policy.bundle.reject-resource-types-duplicate",
)


@pytest.mark.parametrize("vector_id", _S05_04_FROZEN_VECTOR_IDS)
def test_s05_04_frozen_fragment_and_compile_vectors_stay_golden(vector_id: str) -> None:
    vector = _vector(vector_id)
    value = _vector_request(vector_id)
    value.pop("operation")
    if vector["operation"] == "policy_fragment_digest":
        value.pop("resource_attribute_type_map")
    else:
        value.setdefault("effective_now", _S05_04_NOW)
    result = _run({"operation": vector["operation"], "value": value})
    expected = vector["expected"]
    assert result["accepted"] is expected["accepted"], result
    assert result["error_code"] == expected["error_code"]
    if expected["accepted"]:
        assert result["digest"] == expected["digest"]
        assert result["canonical_hex"] == expected["canonical_hex"]
    else:
        assert result == _rejected_result(vector["operation"], expected["error_code"])


@pytest.mark.parametrize(
    ("mutations", "error_code"),
    [
        ([{"op": "set", "path": ["valid_until"], "value": "2026-11-27T00:00:00.000Z"}], "invalid_request"),
        ([{"op": "set", "path": ["max_stale_ms"], "value": 2000}], "invalid_request"),
        ([{"op": "set", "path": ["effective_now"], "value": "2026-11-26T00:00:00.000Z"}], "snapshot_stale"),
        ([{"op": "set", "path": ["policy_dependencies", 2, "digest"], "value": _S05_04_ZERO}], "integrity_error"),
        ([{"op": "set", "path": ["policy_dependencies", 1, "rbac_input_digest"], "value": _S05_04_ZERO}], "integrity_error"),
        (
            [
                {
                    "op": "set",
                    "path": ["rbac_inputs", 1, "role_definitions", 0, "scope"],
                    "value": {"caller_id": "portal", "scope_key": "caller:other:portal", "scope_type": "CALLER", "tenant_id": "other"},
                }
            ],
            "integrity_error",
        ),
        ([{"op": "set", "path": ["rbac_inputs", 2, "scope"], "value": _S05_04_TENANT}], "integrity_error"),
        ([{"op": "set", "path": ["resource_attribute_types"], "value": []}], "invalid_request"),
        ([{"op": "set", "path": ["resource_attribute_types"], "value": ["urn:omni:resource:acme.report:unknown"]}], "invalid_request"),
        ([{"op": "set", "path": ["resource_attribute_types"], "value": [_S05_04_RESOURCE, "urn:omni:resource:acme.report:unknown"]}], "integrity_error"),
        ([{"op": "set", "path": ["manifest_actions", "urn:omni:action:acme.report:extra"], "value": _s05_04_effective_action()["manifest_digest"]}], "integrity_error"),
        ([{"op": "set", "path": ["manifest_actions", _S05_04_ACTION], "value": _S05_04_ZERO}], "integrity_error"),
        ([{"op": "set", "path": ["input_windows", 0, "not_before"], "value": "2026-11-26T00:00:00.000Z"}], "invalid_request"),
        ([{"op": "delete", "path": ["input_windows"]}], "invalid_request"),
        ([{"op": "delete", "path": ["effective_now"]}], "invalid_request"),
        ([{"op": "set", "path": ["policy_dependencies", 0, "revision"], "value": "2"}], "integrity_error"),
    ],
)
def test_s05_04_compile_rejects_window_dependency_rbac_scope_and_type_map_defects(
    mutations: list[dict], error_code: str
) -> None:
    body = _s05_04_compile_input()
    body = _mutated(body, mutations)
    assert _run({"operation": "policy_bundle_compile", "value": body}) == _rejected_result(
        "policy_bundle_compile", error_code
    )


def test_s05_04_compile_closes_type_maps_manifests_and_rule_features() -> None:
    owner_condition = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "name": "owner_id", "source": "RESOURCE_ATTRIBUTE"},
            {"kind": "LITERAL", "type": "STRING", "value": "u1"},
        ],
    }

    def use_owner(fragments: list[dict]) -> None:
        fragments[0]["rules"][0]["conditions"] = copy.deepcopy(owner_condition)
        fragments[0]["rules"][0]["required_features"] = [
            "policy-ast-v1",
            "policy-rbac-v1",
            "resource-attributes-v1",
        ]

    missing = _s05_04_compile_input(use_owner)
    assert _run({"operation": "policy_bundle_compile", "value": missing}) == _rejected_result("policy_bundle_compile")
    extra = _s05_04_compile_input()
    extra["resource_attribute_type_map"] = {"unused": "STRING"}
    assert _run({"operation": "policy_bundle_compile", "value": extra}) == _rejected_result(
        "policy_bundle_compile", "integrity_error"
    )
    # The unknown rule feature is checked before any scope or digest relation.
    unknown = _s05_04_compile_input()
    unknown["fragments"][0]["rules"][0]["required_features"] = ["future-unsafe-v1"]
    unknown["rbac_inputs"][1]["role_definitions"][0]["scope"] = _S05_04_CALLER
    unknown["policy_dependencies"][0]["digest"] = _S05_04_ZERO
    assert _run({"operation": "policy_bundle_compile", "value": unknown}) == _rejected_result("policy_bundle_compile")

    def undocumented_action(fragments: list[dict]) -> None:
        fragments[0]["rules"][0]["actions"] = ["urn:omni:action:acme.report:write"]

    assert _run({"operation": "policy_bundle_compile", "value": _s05_04_compile_input(undocumented_action)}) == _rejected_result(
        "policy_bundle_compile", "integrity_error"
    )

    def foreign_source_scope(fragments: list[dict]) -> None:
        fragments[0]["rules"][0]["source_scope"] = {
            "caller_id": "other",
            "scope_key": "caller:acme:other",
            "scope_type": "CALLER",
            "tenant_id": "acme",
        }

    assert _run({"operation": "policy_bundle_compile", "value": _s05_04_compile_input(foreign_source_scope)}) == _rejected_result(
        "policy_bundle_compile", "integrity_error"
    )

    def inconsistent_manifest(fragments: list[dict]) -> None:
        fragments[0]["effective_actions"][0] = _redigested(
            _s05_04_effective_action(manifest_digest="sha256:" + "3" * 64)
        )

    assert _run({"operation": "policy_bundle_compile", "value": _s05_04_compile_input(inconsistent_manifest)}) == _rejected_result(
        "policy_bundle_compile", "integrity_error"
    )


def test_s05_04_compile_merges_effective_actions_and_requires_critical_material() -> None:
    def escalate(fragments: list[dict]) -> None:
        fragments[1]["effective_actions"][0] = _redigested(
            _s05_04_effective_action(effective_category="LOCAL_WRITE", effective_max_stale_ms=500)
        )

    result = _run({"operation": "policy_bundle_compile", "value": _s05_04_compile_input(escalate)})
    assert result["accepted"] is True, result
    (merged,) = _s05_04_decoded(result)["effective_actions"]
    assert merged["effective_category"] == "LOCAL_WRITE" and merged["effective_max_stale_ms"] == 500
    assert merged["effective_revision"] == "1" and merged["declared_category"] == "LOCAL_READ"
    assert merged["action_descriptor_digest"] == _domain_digest(
        "omni.foundation.effective-action-descriptor.v1",
        {key: item for key, item in merged.items() if key != "action_descriptor_digest"},
    )
    assert _s05_04_decoded(result)["required_features"] == ["policy-ast-v1", "policy-rbac-v1"]

    def critical_without_material(fragments: list[dict]) -> None:
        fragments[0]["effective_actions"][0] = _redigested(
            _s05_04_effective_action(effective_category="CRITICAL_APPROVAL", effective_max_stale_ms=0)
        )

    assert _run({"operation": "policy_bundle_compile", "value": _s05_04_compile_input(critical_without_material)}) == _rejected_result(
        "policy_bundle_compile", "integrity_error"
    )

    def critical_with_material(fragments: list[dict]) -> None:
        critical = _redigested(
            _s05_04_effective_action(
                effective_category="CRITICAL_APPROVAL",
                effective_max_stale_ms=0,
                approval_template_id="tpl-approval",
                approval_template_revision="1",
                oa_capability="urn:omni:capability:foundation:approval.grant",
                approval_request_action="urn:omni:action:acme.report:request-approval",
                approval_request_field_projection={"fields": ["reason"]},
            )
        )
        for fragment in fragments:
            fragment["effective_actions"] = [copy.deepcopy(critical)]

    promoted = _run({"operation": "policy_bundle_compile", "value": _s05_04_compile_input(critical_with_material)})
    assert promoted["accepted"] is True, promoted
    assert _s05_04_decoded(promoted)["required_features"] == [
        "approval-grant-v1",
        "policy-ast-v1",
        "policy-rbac-v1",
    ]


def _s05_04_direct_bundle(rules: list[dict], *, type_map: dict | None = None) -> tuple[dict, dict, dict]:
    body, fragment = _s05_04_direct_compile_input(rules, type_map=type_map)
    compiled = _run({"operation": "policy_bundle_compile", "value": body})
    assert compiled["accepted"] is True, compiled
    return _s05_04_decoded(compiled), body, fragment


def test_s05_04_self_validate_accepts_with_a_self_only_proof_over_the_full_bundle() -> None:
    bundle, _, _ = _s05_04_direct_bundle([_s05_04_direct_rule(_S05_04_GLOBAL)])
    assert bundle["content_digest"] == "sha256:1d03edc08ba78e709394b66537fae322236d0364c7f31b6048a594faa1ca03b9"
    result = _run({"operation": "policy_bundle_self_validate", "value": bundle})
    assert result["accepted"] is True and result["error_code"] is None
    assert result["proof_kind"] == "SELF_ONLY" and result["provenance_proof"] is None
    assert result["decision"] is None and result["matched_rule_ids"] == [] and result["suppressed_effects"] == []
    assert result["digest"] == bundle["content_digest"]
    assert result["canonical_hex"] == foundation_contract.canonicalize(bundle).hex()
    assert sorted(_s05_04_decoded(result)) == sorted(bundle)

    # Unordered feature arrays are normalized into the content digest.
    approval = _s05_04_direct_rule(
        _S05_04_GLOBAL,
        rule_id="direct-approval",
        effect="APPROVAL_REQUIRED",
        approval_template_id="tpl-approval",
        approval_template_revision="1",
        required_features=["approval-grant-v1"],
    )
    owner = _s05_04_direct_rule(
        _S05_04_GLOBAL,
        rule_id="direct-owner",
        conditions={
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "name": "owner_id", "source": "RESOURCE_ATTRIBUTE"},
                {"kind": "LITERAL", "type": "STRING", "value": "u1"},
            ],
        },
        required_features=["resource-attributes-v1"],
    )
    two_features, _, _ = _s05_04_direct_bundle([approval, owner], type_map={"owner_id": "STRING"})
    assert two_features["required_features"] == ["approval-grant-v1", "resource-attributes-v1"]
    unordered = copy.deepcopy(two_features)
    unordered["required_features"].reverse()
    unordered["rules"].reverse()
    normalized = _run({"operation": "policy_bundle_self_validate", "value": unordered})
    assert normalized["accepted"] is True
    assert normalized["digest"] == two_features["content_digest"]
    assert _s05_04_decoded(normalized) == two_features


def test_s05_04_self_validate_rejects_provenance_context_digests_and_unknown_features() -> None:
    bundle, _, _ = _s05_04_direct_bundle([_s05_04_direct_rule(_S05_04_GLOBAL)])
    operation = "policy_bundle_self_validate"
    for extra in ({"effective_now": _S05_04_NOW}, {"available_features": []}, {"fragments": []}):
        assert _run({"operation": operation, "value": bundle, **extra}) == _rejected_result(operation)
    assert _run({"operation": operation, "value": {**bundle, "effective_now": _S05_04_NOW}}) == _rejected_result(operation)

    for field in ("content_digest", "composition_digest", "manifest_set_digest"):
        tampered = {**copy.deepcopy(bundle), field: _S05_04_ZERO}
        assert _run({"operation": operation, "value": tampered}) == _rejected_result(operation, "integrity_error"), field

    foreign = copy.deepcopy(bundle)
    foreign["rules"][0]["source_scope"] = copy.deepcopy(_S05_04_TENANT)
    foreign["content_digest"] = _domain_digest(
        "omni.foundation.policy-bundle.v1",
        {key: item for key, item in foreign.items() if key not in ("content_digest", "content_signatures")},
    )
    assert _run({"operation": operation, "value": foreign}) == _rejected_result(operation, "integrity_error")

    unknown = copy.deepcopy(bundle)
    unknown["required_features"] = ["future-unsafe-v1"]
    assert _run({"operation": operation, "value": unknown}) == _rejected_result(operation)
    unknown["composition_digest"] = _S05_04_ZERO
    assert _run({"operation": operation, "value": unknown}) == _rejected_result(operation)
    rule_unknown = copy.deepcopy(bundle)
    rule_unknown["rules"][0]["required_features"] = ["future-unsafe-v1"]
    assert _run({"operation": operation, "value": rule_unknown}) == _rejected_result(operation)

    layered = _s05_04_decoded(_run({"operation": "policy_bundle_compile", "value": _s05_04_compile_input()}))
    incomplete = copy.deepcopy(layered)
    incomplete["policy_dependencies"] = incomplete["policy_dependencies"][:2]
    assert _run({"operation": operation, "value": incomplete}) == _rejected_result(operation, "integrity_error")
    reordered = copy.deepcopy(layered)
    reordered["policy_dependencies"].reverse()
    assert _run({"operation": operation, "value": reordered}) == _rejected_result(operation, "integrity_error")


def test_s05_04_self_validate_rejects_byte_identical_actions_before_digest() -> None:
    bundle, _, _ = _s05_04_direct_bundle([_s05_04_direct_rule(_S05_04_GLOBAL)])
    operation = "policy_bundle_self_validate"
    action = copy.deepcopy(bundle["effective_actions"][0])

    duplicate = copy.deepcopy(bundle)
    duplicate["effective_actions"].append(copy.deepcopy(action))
    assert _run({"operation": operation, "value": duplicate}) == _rejected_result(
        operation, "invalid_request"
    )

    drifted = copy.deepcopy(action)
    drifted["action"] = "urn:omni:action:acme.report:write"
    drifted["action_descriptor_digest"] = _S05_04_ZERO
    before_digest = copy.deepcopy(bundle)
    before_digest["effective_actions"] = [drifted, copy.deepcopy(action), copy.deepcopy(action)]
    assert _run({"operation": operation, "value": before_digest}) == _rejected_result(
        operation, "invalid_request"
    )

    conflict = copy.deepcopy(action)
    conflict["effective_max_stale_ms"] += 1
    conflict["action_descriptor_digest"] = _domain_digest(
        "omni.foundation.effective-action-descriptor.v1",
        {key: item for key, item in conflict.items() if key != "action_descriptor_digest"},
    )
    conflicting = copy.deepcopy(bundle)
    conflicting["effective_actions"].append(conflict)
    assert _run({"operation": operation, "value": conflicting}) == _rejected_result(
        operation, "integrity_error"
    )


def test_s05_04_self_validate_settles_mixed_action_identities_in_first_seen_order() -> None:
    bundle, _, _ = _s05_04_direct_bundle([_s05_04_direct_rule(_S05_04_GLOBAL)])
    operation = "policy_bundle_self_validate"
    action = copy.deepcopy(bundle["effective_actions"][0])
    conflict = copy.deepcopy(action)
    conflict["effective_max_stale_ms"] += 1
    conflict["action_descriptor_digest"] = _domain_digest(
        "omni.foundation.effective-action-descriptor.v1",
        {key: item for key, item in conflict.items() if key != "action_descriptor_digest"},
    )

    for order, error_code in (
        ([action, conflict, action], "integrity_error"),
        ([action, action, conflict], "invalid_request"),
        ([conflict, action, action], "integrity_error"),
    ):
        damaged = copy.deepcopy(bundle)
        damaged["effective_actions"] = copy.deepcopy(order)
        body = copy.deepcopy(damaged)
        body["effective_actions"] = sorted(body["effective_actions"], key=rfc8785.dumps)
        damaged["content_digest"] = _domain_digest(
            "omni.foundation.policy-bundle.v1",
            {key: item for key, item in body.items() if key not in ("content_digest", "content_signatures")},
        )
        assert _run({"operation": operation, "value": damaged}) == _rejected_result(
            operation, error_code
        )


def test_s05_04_provenance_validate_accepts_with_the_complete_proof() -> None:
    body = _s05_04_compile_input()
    compiled = _run({"operation": "policy_bundle_compile", "value": body})
    bundle = _s05_04_decoded(compiled)
    result = _run({"operation": "policy_bundle_provenance_validate", "value": _s05_04_context(bundle, body)})
    assert result["accepted"] is True and result["error_code"] is None
    assert result["proof_kind"] == "PROVENANCE"
    assert result["decision"] is None and result["matched_rule_ids"] == [] and result["suppressed_effects"] == []
    proof = _s05_04_decoded(result)
    assert sorted(proof) == [
        "available_features",
        "composition_digest",
        "contract_version",
        "effective_now",
        "manifest_set_digest",
        "policy_revision",
        "rbac_inputs_digest",
        "schema",
        "scope",
        "source_digests",
    ]
    assert proof["schema"] == "omni.foundation.policy-provenance-proof.v1" and proof["contract_version"] == "1.0"
    assert proof["scope"] == bundle["scope"] and proof["policy_revision"] == "1"
    assert proof["composition_digest"] == bundle["composition_digest"]
    assert proof["rbac_inputs_digest"] == bundle["rbac_input_digest"]
    assert proof["manifest_set_digest"] == bundle["manifest_set_digest"]
    assert proof["source_digests"] == [dependency["digest"] for dependency in bundle["policy_dependencies"]]
    assert proof["available_features"] == ["policy-ast-v1", "policy-rbac-v1"]
    assert proof["effective_now"] == _S05_04_NOW
    assert result["digest"] == _domain_digest("omni.foundation.policy-provenance-proof.v1", proof)
    assert result["provenance_proof"] == {**proof, "proof_digest": result["digest"]}
    # The proof types are mutually exclusive: self carries no proof, provenance
    # always carries the complete proof with its digest.
    self_result = _run({"operation": "policy_bundle_self_validate", "value": bundle})
    assert self_result["proof_kind"] == "SELF_ONLY" and self_result["provenance_proof"] is None
    assert result["proof_kind"] == "PROVENANCE" and result["provenance_proof"]["proof_digest"] == result["digest"]


def test_s05_04_provenance_validate_rejects_context_relation_and_priority_defects() -> None:
    body = _s05_04_compile_input()
    bundle = _s05_04_decoded(_run({"operation": "policy_bundle_compile", "value": body}))
    operation = "policy_bundle_provenance_validate"
    context = _s05_04_context(bundle, body)

    def run(**overrides) -> dict:
        return _run({"operation": operation, "value": {**copy.deepcopy(context), **overrides}})

    assert run(effective_now="2026-11-26T00:00:00.000Z") == _rejected_result(operation, "snapshot_stale")
    missing_time = copy.deepcopy(context)
    del missing_time["effective_now"]
    assert _run({"operation": operation, "value": missing_time}) == _rejected_result(operation)
    assert run(available_features=["future-unsafe-v1"]) == _rejected_result(operation)

    stale = {"effective_now": "2026-11-26T00:00:00.000Z"}
    integrity_first = copy.deepcopy(context)
    integrity_first["bundle"]["composition_digest"] = _S05_04_ZERO
    integrity_first.update(stale)
    assert _run({"operation": operation, "value": integrity_first}) == _rejected_result(operation, "integrity_error")
    scope_first = copy.deepcopy(context)
    scope_first["rbac_inputs"][2]["role_definitions"][0]["scope"] = {
        "caller_id": "portal",
        "scope_key": "caller:other:portal",
        "scope_type": "CALLER",
        "tenant_id": "other",
    }
    scope_first["rbac_inputs"][2]["role_bindings"][0]["scope"] = scope_first["rbac_inputs"][2]["role_definitions"][0]["scope"]
    scope_first.update(stale)
    assert _run({"operation": operation, "value": scope_first}) == _rejected_result(operation, "integrity_error")
    invalid_first = copy.deepcopy(context)
    invalid_first["bundle"]["composition_digest"] = _S05_04_ZERO
    invalid_first["available_features"] = ["future-unsafe-v1"]
    invalid_first.update(stale)
    assert _run({"operation": operation, "value": invalid_first}) == _rejected_result(operation)

    fragment_mismatch = copy.deepcopy(context)
    fragment_mismatch["fragments"][0]["rules"][0]["effect"] = "DENY"
    assert _run({"operation": operation, "value": fragment_mismatch}) == _rejected_result(operation, "integrity_error")
    action_mismatch = copy.deepcopy(context)
    action_mismatch["bundle"]["effective_actions"] = []
    assert _run({"operation": operation, "value": action_mismatch}) == _rejected_result(operation, "integrity_error")
    assert run(manifest_actions={**body["manifest_actions"], "urn:omni:action:acme.report:extra": _S05_04_ZERO}) == _rejected_result(
        operation, "integrity_error"
    )
    assert run(manifest_actions={_S05_04_ACTION: _S05_04_ZERO}) == _rejected_result(operation, "integrity_error")
    assert run(resource_attribute_type_map={"unused": "STRING"}) == _rejected_result(operation, "integrity_error")
    assert run(resource_attribute_types=[]) == _rejected_result(operation)
    assert run(input_windows=[{"max_stale_ms": 1000, "not_before": "2026-11-26T00:00:00.000Z", "valid_until": "2026-11-27T00:00:00.000Z"}]) == _rejected_result(
        operation, "integrity_error"
    )
    assert run(input_windows=[]) == _rejected_result(operation)
    swapped_dependency = copy.deepcopy(context)
    swapped_dependency["rbac_inputs"][0], swapped_dependency["rbac_inputs"][1] = (
        swapped_dependency["rbac_inputs"][1],
        swapped_dependency["rbac_inputs"][0],
    )
    assert _run({"operation": operation, "value": swapped_dependency}) == _rejected_result(operation, "integrity_error")


def test_s05_04_provenance_validate_recomputes_rule_sources() -> None:
    operation = "policy_bundle_provenance_validate"

    def provenance(rule: dict, **overrides) -> dict:
        bundle, body, fragment = _s05_04_direct_bundle([rule])
        context = _s05_04_context(bundle, body, [fragment])
        return _run({"operation": operation, "value": {**context, **overrides}})

    assert provenance(_s05_04_direct_rule(_S05_04_GLOBAL))["accepted"] is True
    zeroed = _s05_04_direct_rule(_S05_04_GLOBAL)
    zeroed["source_digest"] = _S05_04_ZERO
    assert provenance(zeroed) == _rejected_result(operation, "integrity_error")
    revised = _s05_04_direct_rule(_S05_04_GLOBAL)
    revised["source_revision"] = "2"
    assert provenance(revised) == _rejected_result(operation)
    foreign_fields = _s05_04_direct_rule(_S05_04_GLOBAL, source_role_binding_id="bind-read")
    assert provenance(foreign_fields) == _rejected_result(operation)

    approval = _s05_04_direct_rule(
        _S05_04_GLOBAL,
        effect="APPROVAL_REQUIRED",
        approval_template_id="tpl-approval",
        approval_template_revision="1",
        required_features=["approval-grant-v1"],
    )
    assert provenance(approval, available_features=[]) == _rejected_result(operation)
    accepted = provenance(approval, available_features=["approval-grant-v1"])
    assert accepted["accepted"] is True
    assert accepted["provenance_proof"]["available_features"] == ["approval-grant-v1"]

    # ROLE_BINDING rules produced by the S05-03 compiler are verified against
    # the rbac inputs: the frozen compile vector carries three of them.
    body = _s05_04_compile_input()
    compiled = _run({"operation": "policy_bundle_compile", "value": body})
    bundle = _s05_04_decoded(compiled)
    context = _s05_04_context(bundle, body)
    assert _run({"operation": operation, "value": context})["accepted"] is True

    def tampered_rule_id(fragments: list[dict]) -> None:
        fragments[2]["rules"][0]["rule_id"] = "rb-" + "0" * 64

    tampered_body = _s05_04_compile_input(tampered_rule_id)
    tampered_bundle = _s05_04_decoded(_run({"operation": "policy_bundle_compile", "value": tampered_body}))
    assert _run({"operation": operation, "value": _s05_04_context(tampered_bundle, tampered_body)}) == _rejected_result(
        operation, "integrity_error"
    )

    def zeroed_source(fragments: list[dict]) -> None:
        fragments[1]["rules"][0]["source_digest"] = _S05_04_ZERO

    zeroed_body = _s05_04_compile_input(zeroed_source)
    zeroed_bundle = _s05_04_decoded(_run({"operation": "policy_bundle_compile", "value": zeroed_body}))
    assert _run({"operation": operation, "value": _s05_04_context(zeroed_bundle, zeroed_body)}) == _rejected_result(
        operation, "integrity_error"
    )


def test_s05_04_removed_alias_and_future_operations_are_not_routable() -> None:
    bundle, _, _ = _s05_04_direct_bundle([_s05_04_direct_rule(_S05_04_GLOBAL)])
    alias = {"operation": "policy_bundle_validate", "value": bundle}
    assert foundation_contract.execute_policy_operation(_raw_request(alias)) == UNKNOWN_RESULT
    assert foundation_contract.execute_policy_operation(b'{"operation":"policy_bundle_validate"}') == UNKNOWN_RESULT
    for operation in ("policy_decision", "policy_head_validate", "authorization_data_scope_validate", "delegation_constraints_validate"):
        result = foundation_contract.execute_policy_operation(_raw_request({"operation": operation, "value": {}}))
        assert result == _rejected_result(operation)
        assert result["proof_kind"] is None and result["digest"] is None
    assert foundation_contract.execute_policy_operation(b'{"operation":"policy_bundle_self_validate"}') == _rejected_result(
        "policy_bundle_self_validate"
    )


@pytest.fixture
def host_policy_clock() -> None:
    """Keep the real monotonic clock for a test that asserts the production default."""


@pytest.fixture(autouse=True)
def frozen_policy_clock(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep semantic paths in this module off the host clock (review F-02, OP465).

    Observation cost: freezing the test-only clock at 0 means the semantic cases
    no longer observe elapsed time and cannot detect host-clock or real-latency
    regressions. Explicit local and aggregate deadline tests inject fixed tick
    sequences and are solely responsible for covering the threshold branches.
    This does not make production use a fake clock.

    Accepted and rejected cases assert semantics, not timing, so every test in
    this module freezes the dispatcher clock unless it requests
    ``host_policy_clock``. Tests that measure a deadline install their own
    ticking clock on top of this fixture.
    """

    if "host_policy_clock" in request.fixturenames:
        return
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: 0.0)


def _s05_04_bodies() -> dict[str, dict]:
    bundle, body, fragment = _s05_04_direct_bundle([_s05_04_direct_rule(_S05_04_GLOBAL)])
    provenance_body = _s05_04_compile_input()
    provenance_bundle = _s05_04_decoded(_run({"operation": "policy_bundle_compile", "value": provenance_body}))
    return {
        "policy_fragment_digest": {"operation": "policy_fragment_digest", "value": fragment},
        "policy_bundle_self_validate": {"operation": "policy_bundle_self_validate", "value": bundle},
        "policy_bundle_compile": {"operation": "policy_bundle_compile", "value": body},
        "policy_bundle_provenance_validate": {
            "operation": "policy_bundle_provenance_validate",
            "value": _s05_04_context(provenance_bundle, provenance_body),
        },
    }


def test_s05_04_runtime_fault_is_internal_only_after_schema_and_budget() -> None:
    bodies = _s05_04_bodies()
    for operation, body in bodies.items():
        assert _run(body)["accepted"] is True, operation
    assert not hasattr(policy_module, "_TEST_RUNTIME_FAULT")
    for operation, body in bodies.items():
        assert _run_with_runtime_fault(
            _raw_request(body), "s05-04 oracle fault"
        ) == _rejected_result(operation, "internal"), operation
    # Schema and aggregate budget failures keep their own outcome.
    assert _run_with_runtime_fault(
        _raw_request({"operation": "policy_bundle_compile", "value": {}}),
        "s05-04 oracle fault",
    ) == _rejected_result("policy_bundle_compile")
    limit = _json(GENERATED / "catalog.json")["policy_budget_profiles"]["S05_OPERATION_BUDGET_V1"]["limits"]["request_bytes"]
    oversized = _raw_request(bodies["policy_bundle_compile"]) + b" " * (limit + 1)
    assert _run_with_runtime_fault(oversized, "s05-04 oracle fault") == _rejected_result("policy_bundle_compile")


def test_s05_04_factory_hook_runs_only_after_schema_and_budget() -> None:
    body = _s05_04_bodies()["policy_bundle_compile"]
    calls: list[str] = []
    dispatcher = policy_module.create_policy_operation_dispatcher(
        before_execution=lambda: calls.append("before")
    )
    assert dispatcher(_raw_request({"operation": "policy_bundle_compile", "value": {}})) == _rejected_result(
        "policy_bundle_compile"
    )
    limit = _json(GENERATED / "catalog.json")["policy_budget_profiles"]["S05_OPERATION_BUDGET_V1"]["limits"]["request_bytes"]
    oversized = _raw_request(body) + b" " * (limit + 1)
    assert dispatcher(oversized) == _rejected_result("policy_bundle_compile")
    assert calls == []
    accepted = dispatcher(_raw_request(body))
    assert accepted["accepted"] is True
    assert calls == ["before"]


def test_removed_runtime_fault_state_cannot_affect_public_dispatcher(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = _s05_04_bodies()["policy_fragment_digest"]
    raw = _raw_request(body)
    expected = foundation_contract.execute_policy_operation(raw)
    assert expected["accepted"] is True
    with monkeypatch.context() as scoped:
        scoped.setattr(
            policy_module,
            "_TEST_RUNTIME_FAULT",
            "legacy module state",
            raising=False,
        )
        scoped.setenv("FOUNDATION_POLICY_TEST_RUNTIME_FAULT", "legacy environment state")
        assert foundation_contract.execute_policy_operation(raw) == expected
    assert not hasattr(policy_module, "_TEST_RUNTIME_FAULT")


@pytest.mark.parametrize(
    ("ticks", "later", "accepted"),
    [
        ((0.0, 0.050), 0.050, True),
        ((0.0, 0.051), 0.051, False),
        ((0.0, 0.0), 0.050, True),
        ((0.0, 0.0), 0.051, False),
    ],
)
def test_s05_04_aggregate_deadline_accepts_fifty_ms_and_rejects_fifty_one(
    monkeypatch: pytest.MonkeyPatch, ticks: tuple[float, float], later: float, accepted: bool
) -> None:
    # The first tick starts the request, the second is the aggregate budget
    # gate, and every later tick is constant so local deadlines measure 0 ms
    # and only the budget gate or the final finish() check can exceed 50 ms.
    bodies = _s05_04_bodies()
    for operation, body in bodies.items():
        values = iter(ticks)
        monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda values=values: next(values, later))
        result = foundation_contract.execute_policy_operation(_raw_request(body))
        if accepted:
            assert result["accepted"] is True, operation
        else:
            assert result == _rejected_result(operation), operation


def test_s05_04_work_units_follow_the_frozen_formula() -> None:
    def nodes(value) -> int:
        if isinstance(value, dict):
            return 1 + sum(nodes(item) for item in value.values())
        if isinstance(value, list):
            return 1 + sum(nodes(item) for item in value)
        return 1

    def condition_nodes(conditions) -> int:
        if not isinstance(conditions, dict):
            return 0
        return (1 if "op" in conditions else 0) + sum(
            condition_nodes(item) for item in conditions.get("args", [])
        )

    def measured(request: dict, fragments: list[dict], *, dependencies: int, manifest_actions: int, rbac_inputs: list[dict]) -> int:
        rules = [rule for fragment in fragments for rule in fragment["rules"]]
        actions = [action for fragment in fragments for action in fragment["effective_actions"]]
        permissions = sum(len(role["permissions"]) for item in rbac_inputs for role in item["role_definitions"])
        bindings = sum(len(item["role_bindings"]) for item in rbac_inputs)
        return (
            nodes(request)
            + sum(condition_nodes(rule["conditions"]) for rule in rules if rule["conditions"] is not None)
            + 2 * len(rules)
            + 2 * len(actions)
            + dependencies
            + sum(len(rule["actions"]) for rule in rules)
            + manifest_actions
            + permissions
            + bindings * permissions
        )

    bodies = _s05_04_bodies()
    compile_body = bodies["policy_bundle_compile"]
    compile_input = compile_body["value"]
    assert policy_module._work_units("policy_bundle_compile", compile_body) == measured(
        compile_body,
        compile_input["fragments"],
        dependencies=len(compile_input["policy_dependencies"]),
        manifest_actions=len(compile_input["manifest_actions"]),
        rbac_inputs=compile_input["rbac_inputs"],
    )
    self_body = bodies["policy_bundle_self_validate"]
    bundle = self_body["value"]
    assert policy_module._work_units("policy_bundle_self_validate", self_body) == measured(
        self_body, [bundle], dependencies=len(bundle["policy_dependencies"]), manifest_actions=0, rbac_inputs=[]
    )
    provenance_body = bodies["policy_bundle_provenance_validate"]
    context = provenance_body["value"]
    assert policy_module._work_units("policy_bundle_provenance_validate", provenance_body) == measured(
        provenance_body,
        context["fragments"],
        dependencies=len(context["bundle"]["policy_dependencies"]),
        manifest_actions=len(context["manifest_actions"]),
        rbac_inputs=context["rbac_inputs"],
    )
    fragment_body = bodies["policy_fragment_digest"]
    fragment = fragment_body["value"]
    # Every rule action is one relation edge for the bare fragment operation,
    # exactly as it is for compile, self and provenance validation.
    assert policy_module._relation_edges("policy_fragment_digest", fragment_body) == sum(
        len(rule["actions"]) for rule in fragment["rules"]
    )
    assert policy_module._work_units("policy_fragment_digest", fragment_body) == measured(
        fragment_body, [fragment], dependencies=0, manifest_actions=0, rbac_inputs=[]
    )


def test_s05_04_fragment_work_units_count_every_rule_action() -> None:
    """Regression for review F-01: the Contract fragment branch drifted to zero edges."""

    fragment_body = copy.deepcopy(_s05_04_bodies()["policy_fragment_digest"])
    fragment = fragment_body["value"]
    extra_actions = [
        "urn:omni:action:acme.report:export",
        "urn:omni:action:acme.report:archive",
    ]
    widened = copy.deepcopy(fragment_body)
    widened["value"]["rules"][0]["actions"].extend(extra_actions)
    # Each action is one JSON node plus one relation edge; counting only the
    # JSON nodes (the drifted behaviour) would yield len(extra_actions).
    assert (
        policy_module._work_units("policy_fragment_digest", widened)
        - policy_module._work_units("policy_fragment_digest", fragment_body)
        == 2 * len(extra_actions)
    )
    assert policy_module._relation_edges("policy_fragment_digest", widened) == len(
        fragment["rules"][0]["actions"]
    ) + len(extra_actions)


# --- S05-05: decision, head, delegation and authorization -------------------

_S05_05_ACTION = "urn:omni:action:acme.report:read"
_S05_05_RESOURCE = "urn:omni:resource:acme.report:report"
_S05_05_VECTOR_IDS = tuple(
    vector["vector_id"]
    for vector in _POLICY_VECTORS["vectors"]
    if vector["operation"]
    in {
        "authorization_data_scope_validate",
        "delegation_constraints_validate",
        "policy_decision",
        "policy_head_validate",
    }
)


def _s05_05_public_request(vector_id: str) -> dict:
    """Materialize one generated S05-05 vector into its public raw request."""

    vector = _vector(vector_id)
    source = vector["input"]
    body = (
        copy.deepcopy(source["value"])
        if "value" in source
        else _mutated(
            _POLICY_VECTORS["values"][source["value_ref"]], source.get("mutations", [])
        )
    )
    operation = vector["operation"]
    if operation == "policy_decision":
        # The vector payload predates the schema-required evaluation budget and
        # the public name of the request-level type map.
        body["resource_attribute_type_map"] = body.pop("resource_attribute_types", {})
        body.setdefault("max_duration_ms", 10)
        body.setdefault("max_instructions", 4096)
    elif operation == "authorization_data_scope_validate":
        body.setdefault("resource_attribute_type_map", {"owner_id": "STRING"})
        body.setdefault("effective_now", "2026-11-25T12:00:00.000Z")
    elif operation == "delegation_constraints_validate":
        body.setdefault("resource_attribute_type_map", {})
        body.setdefault("effective_now", "2026-11-25T12:00:00.000Z")
    return {"operation": operation, **body}


def _s05_05_decision_request(bundle: dict | None = None, **overrides) -> dict:
    base = _POLICY_VECTORS["values"]["decision"]
    body = {
        "effective_now": base["effective_now"],
        "environment": copy.deepcopy(base["environment"]),
        "resource_attribute_type_map": copy.deepcopy(base["resource_attribute_types"]),
        "max_duration_ms": 10,
        "max_instructions": 4096,
        "value": copy.deepcopy(base["value"]) if bundle is None else bundle,
    }
    body.update(copy.deepcopy(overrides))
    return {"operation": "policy_decision", **body}


def _s05_05_redigest(bundle: dict) -> dict:
    """Recompute content_digest over the canonically ordered bundle preimage."""

    result = copy.deepcopy(bundle)
    result["rules"] = sorted(result["rules"], key=foundation_contract.canonicalize)
    result["effective_actions"] = sorted(
        result["effective_actions"], key=foundation_contract.canonicalize
    )
    result["required_features"] = sorted(
        result["required_features"], key=foundation_contract.canonicalize
    )
    preimage = {
        key: item
        for key, item in result.items()
        if key not in ("content_digest", "content_signatures")
    }
    result["content_digest"] = _domain_digest("omni.foundation.policy-bundle.v1", preimage)
    return result


def _s05_05_redigest_head(head: dict) -> dict:
    result = copy.deepcopy(head)
    body = {
        key: item for key, item in result.items() if key not in ("head_digest", "head_signatures")
    }
    result["head_digest"] = _domain_digest("omni.foundation.policy-head.v1", body)
    return result


def _s05_05_redigest_action(action: dict) -> dict:
    result = copy.deepcopy(action)
    body = {key: item for key, item in result.items() if key != "action_descriptor_digest"}
    result["action_descriptor_digest"] = _domain_digest(
        "omni.foundation.effective-action-descriptor.v1", body
    )
    return result


def _s05_05_eq(source: str, name: str, value: str) -> dict:
    return {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": source, "name": name},
            {"kind": "LITERAL", "type": "STRING", "value": value},
        ],
    }


def _s05_05_and(*members: dict) -> dict:
    return {"op": "AND", "args": sorted(members, key=foundation_contract.canonicalize)}


def _s05_05_scope_features(expression: dict) -> list[str]:
    features: set[str] = set()
    pending = [expression]
    while pending:
        node = pending.pop()
        if node.get("kind") == "ATTR":
            if node["source"] == "RESOURCE_ATTRIBUTE":
                features.add("resource-attributes-v1")
            elif node["source"] == "RESOURCE_INSTANCE":
                features.add("resource-instance-digest-v1")
        else:
            pending.extend(node.get("args", []))
    return sorted(features)


def _s05_05_data_scope(expression: dict, **overrides) -> dict:
    body = {
        "scope_id": "scope-s05-05",
        "resource_type": _S05_05_RESOURCE,
        "expression": expression,
        "required_features": _s05_05_scope_features(expression),
        "attribute_schema_digest": "sha256:" + "1" * 64,
        "policy_revision": "1",
        **copy.deepcopy(overrides),
    }
    return {**body, "scope_digest": _domain_digest("omni.foundation.data-scope.v1", body)}


def _s05_05_baseline(**overrides) -> dict:
    scope = {
        "schema": "omni.foundation.authorization-scope.v1",
        "contract_version": "1.0",
        "action": _S05_05_ACTION,
        "resource": {
            "resource_type": _S05_05_RESOURCE,
            "selector": {"kind": "COLLECTION", "resource_instance_digest": None},
        },
        "data_scope": None,
        "data_scope_digest": None,
        "field_projection": None,
        "field_projection_digest": None,
        "effective_freshness_class": "LOCAL_READ",
        "approval_required": False,
        "not_after": "2026-11-26T00:00:00.000Z",
        "operation_digest": "sha256:" + "2" * 64,
        "request_payload_digest": "sha256:" + "3" * 64,
        "resource_attribute_digest": "sha256:" + "4" * 64,
        "parent_scope_digest": None,
    }
    scope.update(copy.deepcopy(overrides))
    if scope["data_scope"] is not None:
        scope["data_scope_digest"] = scope["data_scope"]["scope_digest"]
    if scope["field_projection"] is not None:
        scope["field_projection"] = {"fields": sorted(scope["field_projection"]["fields"])}
        scope["field_projection_digest"] = _domain_digest(
            "omni.foundation.field-projection.v1", scope["field_projection"]
        )
    return scope


@pytest.mark.parametrize("vector_id", _S05_05_VECTOR_IDS)
def test_s05_05_generated_vectors_are_golden(vector_id: str) -> None:
    expected = _golden(vector_id)
    operation = _vector(vector_id)["operation"]
    result = _run(_s05_05_public_request(vector_id))
    assert result["operation"] == operation
    assert result["accepted"] is expected["accepted"]
    assert result["error_code"] == expected["error_code"]
    if expected["accepted"]:
        assert result["canonical_hex"] == expected["canonical_hex"]
        if expected.get("digest") is not None:
            assert result["digest"] == expected["digest"]
        assert result["suppressed_effects"] == []
    else:
        assert result == _rejected_result(operation, expected["error_code"])


def test_s05_05_decision_accepted_result_carries_its_typed_decision() -> None:
    result = _run(_s05_05_public_request("policy.decision.accept.allow"))
    assert result["accepted"] is True
    assert result["value"] == "ALLOW" and result["decision"] == "ALLOW"
    assert result["proof_kind"] is None and result["provenance_proof"] is None
    subject = json.loads(bytes.fromhex(result["canonical_hex"]))
    assert set(subject) == {
        "approval_required",
        "composition_digest",
        "content_digest",
        "data_scopes",
        "decision",
        "effective_category",
        "error",
        "field_projection",
        "matched_rule_ids",
        "policy_revision",
    }
    assert subject["matched_rule_ids"] == sorted(
        subject["matched_rule_ids"], key=lambda value: value.encode("utf-8")
    )


def test_s05_05_decision_requires_declared_features_to_cover_derived_features() -> None:
    bundle = copy.deepcopy(_POLICY_VECTORS["values"]["error_bundle"])
    rule = next(item for item in bundle["rules"] if item["rule_id"] == "direct-allow")
    assert "resource-attributes-v1" in rule["required_features"]
    rule["required_features"] = [
        name for name in rule["required_features"] if name != "resource-attributes-v1"
    ]
    bundle["required_features"] = [
        name for name in bundle["required_features"] if name != "resource-attributes-v1"
    ]
    assert _run(_s05_05_decision_request(_s05_05_redigest(bundle))) == _rejected_result(
        "policy_decision", "integrity_error"
    )
    # A declaration that is wider than the derived set stays legal.
    widened = copy.deepcopy(_POLICY_VECTORS["values"]["decision"]["value"])
    widened["rules"][0]["required_features"] = ["policy-ast-v1", "policy-rbac-v1"]
    assert _run(_s05_05_decision_request(_s05_05_redigest(widened)))["accepted"] is True


def test_s05_05_decision_data_scope_revision_is_a_revision_conflict() -> None:
    bundle = copy.deepcopy(_POLICY_VECTORS["values"]["decision"]["value"])
    expression = _s05_05_eq("TENANT", "tenant_id", "acme")
    bundle["rules"][0]["data_scope"] = _s05_05_data_scope(expression, policy_revision="2")
    assert _run(_s05_05_decision_request(_s05_05_redigest(bundle))) == _rejected_result(
        "policy_decision", "revision_conflict"
    )
    aligned = copy.deepcopy(_POLICY_VECTORS["values"]["decision"]["value"])
    aligned["rules"][0]["data_scope"] = _s05_05_data_scope(expression)
    result = _run(_s05_05_decision_request(_s05_05_redigest(aligned)))
    assert result["accepted"] is True
    assert json.loads(bytes.fromhex(result["canonical_hex"]))["data_scopes"] == [
        aligned["rules"][0]["data_scope"]
    ]


def test_s05_05_decision_intersects_matched_allow_projections() -> None:
    def bundle_with(projections: list[list[str] | None]) -> dict:
        bundle = copy.deepcopy(_POLICY_VECTORS["values"]["decision"]["value"])
        for rule, fields in zip(bundle["rules"], projections):
            rule["field_projection"] = (
                None if fields is None else {"fields": sorted(fields)}
            )
        return _s05_05_redigest(bundle)

    intersected = _run(_s05_05_decision_request(bundle_with([["owner_id", "title"], ["owner_id"], None])))
    assert intersected["accepted"] is True
    assert json.loads(bytes.fromhex(intersected["canonical_hex"]))["field_projection"] == {
        "fields": ["owner_id"]
    }
    empty = _run(_s05_05_decision_request(bundle_with([["owner_id"], ["title"], None])))
    assert empty["accepted"] is True
    assert json.loads(bytes.fromhex(empty["canonical_hex"]))["field_projection"] == {"fields": []}
    unrestricted = _run(_s05_05_decision_request(bundle_with([None, None, None])))
    assert json.loads(bytes.fromhex(unrestricted["canonical_hex"]))["field_projection"] is None


def test_s05_05_decision_data_scopes_are_a_canonical_set() -> None:
    bundle = copy.deepcopy(_POLICY_VECTORS["values"]["decision"]["value"])
    scope = _s05_05_data_scope(_s05_05_eq("TENANT", "tenant_id", "acme"))
    other = _s05_05_data_scope(
        _s05_05_eq("CALLER", "caller_id", "portal"), scope_id="scope-s05-05-caller"
    )
    bundle["rules"][0]["data_scope"] = copy.deepcopy(scope)
    bundle["rules"][1]["data_scope"] = copy.deepcopy(scope)
    bundle["rules"][2]["data_scope"] = copy.deepcopy(other)
    result = _run(_s05_05_decision_request(_s05_05_redigest(bundle)))
    assert result["accepted"] is True
    scopes = json.loads(bytes.fromhex(result["canonical_hex"]))["data_scopes"]
    assert scopes == sorted(scopes, key=foundation_contract.canonicalize)
    assert len(scopes) == 2


def test_s05_05_decision_baseline_that_is_not_widened_keeps_its_outcome() -> None:
    result = _run(_s05_05_decision_request(authorization_baseline=_s05_05_baseline()))
    assert result["accepted"] is True and result["decision"] == "ALLOW"
    # A null parent DataScope and a null parent projection leave the child free.
    parent = _s05_05_data_scope(_s05_05_eq("TENANT", "tenant_id", "acme"))
    bundle = copy.deepcopy(_POLICY_VECTORS["values"]["decision"]["value"])
    for rule in bundle["rules"]:
        rule["data_scope"] = _s05_05_data_scope(
            _s05_05_and(parent["expression"], _s05_05_eq("CALLER", "caller_id", "portal")),
            scope_id="child-scope",
        )
        rule["field_projection"] = {"fields": ["owner_id"]}
    narrowed = _run(
        _s05_05_decision_request(
            _s05_05_redigest(bundle),
            authorization_baseline=_s05_05_baseline(
                data_scope=parent, field_projection={"fields": ["owner_id", "title"]}
            ),
        )
    )
    assert narrowed["accepted"] is True and narrowed["decision"] == "ALLOW"


@pytest.mark.parametrize(
    "overrides",
    [
        {"action": "urn:omni:action:acme.report:export"},
        {
            "resource": {
                "resource_type": "urn:omni:resource:acme.report:other",
                "selector": {"kind": "COLLECTION", "resource_instance_digest": None},
            }
        },
        {"data_scope": _s05_05_data_scope(_s05_05_eq("TENANT", "tenant_id", "acme"))},
        {"field_projection": {"fields": ["owner_id"]}},
        {"not_after": "2026-11-25T12:00:00.000Z"},
    ],
    ids=["action", "resource-type", "data-scope", "field-projection", "deadline"],
)
def test_s05_05_decision_baseline_widening_is_forbidden(overrides: dict) -> None:
    body = _s05_05_decision_request(authorization_baseline=_s05_05_baseline(**overrides))
    assert _run(body) == _rejected_result("policy_decision", "forbidden")


def test_s05_05_decision_baseline_needs_a_matched_allow_rule() -> None:
    body = _s05_05_decision_request(
        copy.deepcopy(_POLICY_VECTORS["values"]["empty_bundle"]),
        authorization_baseline=_s05_05_baseline(action="urn:omni:action:acme.report:export"),
    )
    result = _run(body)
    assert result["accepted"] is True and result["decision"] == "DENY"
    assert result["matched_rule_ids"] == []


def test_s05_05_decision_priority_integrity_over_stale_over_forbidden() -> None:
    widened = _s05_05_baseline(action="urn:omni:action:acme.report:export")
    tampered = copy.deepcopy(_POLICY_VECTORS["values"]["decision"]["value"])
    tampered["content_digest"] = _S05_04_ZERO
    assert _run(
        _s05_05_decision_request(
            tampered,
            effective_now="2026-11-24T00:00:00.000Z",
            authorization_baseline=widened,
        )
    ) == _rejected_result("policy_decision", "integrity_error")
    assert _run(
        _s05_05_decision_request(
            effective_now="2026-11-24T00:00:00.000Z", authorization_baseline=widened
        )
    ) == _rejected_result("policy_decision", "snapshot_stale")
    assert _run(_s05_05_decision_request(authorization_baseline=widened)) == _rejected_result(
        "policy_decision", "forbidden"
    )


def test_s05_05_decision_fault_is_injected_after_rank_eleven() -> None:
    body = _s05_05_decision_request()
    assert _run(body)["accepted"] is True
    assert _run_with_runtime_fault(
        _raw_request(body), {"kind": "authorization_widening"}
    ) == _rejected_result("policy_decision", "forbidden")
    denied = _run_with_runtime_fault(_raw_request(body), "s05-05 oracle fault")
    assert denied["accepted"] is True and denied["decision"] == "DENY"
    assert denied["matched_rule_ids"] == []
    assert (
        json.loads(bytes.fromhex(denied["canonical_hex"]))["error"]
        == "injected runtime evaluation fault"
    )
    # A rejection of an earlier predicate keeps its own outcome.
    assert _run_with_runtime_fault(
        _raw_request(_s05_05_decision_request(effective_now="2026-11-24T00:00:00.000Z")),
        {"kind": "authorization_widening"},
    ) == (
        _rejected_result("policy_decision", "snapshot_stale")
    )


def test_removed_runtime_fault_state_cannot_affect_public_decision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = _s05_05_decision_request()
    raw = _raw_request(body)
    expected = foundation_contract.execute_policy_operation(raw)
    assert expected["accepted"] is True
    with monkeypatch.context() as scoped:
        scoped.setattr(
            policy_module,
            "_TEST_RUNTIME_FAULT",
            {"kind": "authorization_widening"},
            raising=False,
        )
        assert foundation_contract.execute_policy_operation(raw) == expected
    assert not hasattr(policy_module, "_TEST_RUNTIME_FAULT")


def test_s05_05_decision_factory_hook_runs_after_real_rank_eleven() -> None:
    calls: list[str] = []
    dispatcher = policy_module.create_policy_operation_dispatcher(
        after_authorization=lambda: calls.append("after") or {"kind": "authorization_widening"}
    )
    body = _s05_05_decision_request()
    assert dispatcher(_raw_request(body)) == _rejected_result("policy_decision", "forbidden")
    assert calls == ["after"]
    calls.clear()
    actual_widening = _s05_05_decision_request(
        authorization_baseline=_s05_05_baseline(
            action="urn:omni:action:acme.report:export"
        )
    )
    assert dispatcher(_raw_request(actual_widening)) == _rejected_result(
        "policy_decision", "forbidden"
    )
    assert calls == []
    calls.clear()
    stale = _s05_05_decision_request(effective_now="2026-11-24T00:00:00.000Z")
    assert dispatcher(_raw_request(stale)) == _rejected_result(
        "policy_decision", "snapshot_stale"
    )
    assert calls == []


def test_s05_05_non_decision_operations_keep_the_internal_fault() -> None:
    bodies = {
        "delegation_constraints_validate": _s05_05_public_request(
            "policy.delegation.accept.constraints"
        ),
        "authorization_data_scope_validate": _s05_05_public_request(
            "policy.authorization.accept.data-scope"
        ),
        "policy_head_validate": _s05_05_public_request("policy.head.accept.transition"),
    }
    for operation, body in bodies.items():
        assert _run(body)["accepted"] is True, operation
    for operation, body in bodies.items():
        assert _run_with_runtime_fault(
            _raw_request(body), "s05-05 oracle fault"
        ) == _rejected_result(operation, "internal"), operation


def test_s05_05_head_revision_transition_rules() -> None:
    body = _s05_05_public_request("policy.head.accept.transition")
    value = body["value"]
    previous = body["previous"]
    # An idempotent replay is the complete canonical equality of both heads.
    assert _run(
        {"operation": "policy_head_validate", "value": value, "previous": copy.deepcopy(value)}
    )["accepted"] is True
    # Any difference at the same revision is a conflict.
    changed = _s05_05_redigest_head(
        {**copy.deepcopy(value), "updated_at": "2026-11-25T02:00:00.000Z"}
    )
    assert _run(
        {"operation": "policy_head_validate", "value": changed, "previous": copy.deepcopy(value)}
    ) == _rejected_result("policy_head_validate", "revision_conflict")
    # A skipped revision is a conflict.
    skipped = _s05_05_redigest_head(
        {**copy.deepcopy(value), "head_revision": str(int(previous["head_revision"]) + 2)}
    )
    assert _run(
        {"operation": "policy_head_validate", "value": skipped, "previous": previous}
    ) == _rejected_result("policy_head_validate", "revision_conflict")
    # A null previous imposes no transition constraint.
    assert _run({"operation": "policy_head_validate", "value": value})["accepted"] is True


def test_s05_05_head_rank_six_precedes_rank_nine() -> None:
    body = _s05_05_public_request("policy.head.accept.transition")
    rollback = _s05_05_redigest_head({**copy.deepcopy(body["value"]), "head_revision": "0"})
    tampered = {**copy.deepcopy(body["checkpoint"]), "composition_digest": _S05_04_ZERO}
    assert _run(
        {
            "operation": "policy_head_validate",
            "value": rollback,
            "previous": body["previous"],
            "checkpoint": tampered,
        }
    ) == _rejected_result("policy_head_validate", "integrity_error")


def test_s05_05_authorization_integrity_and_forbidden_are_both_reachable() -> None:
    base = _s05_05_public_request("policy.authorization.accept.data-scope")
    assert _run(base)["accepted"] is True

    def mutated(**changes) -> dict:
        body = copy.deepcopy(base)
        for path, value in changes.items():
            target = body
            parts = path.split(".")
            for part in parts[:-1]:
                target = target[part]
            target[parts[-1]] = value
        return body

    assert _run(mutated(**{"value.action": "urn:omni:action:acme.report:export"})) == (
        _rejected_result("authorization_data_scope_validate", "integrity_error")
    )
    assert _run(
        mutated(**{"resource_descriptor.resource_type": "urn:omni:resource:acme.report:other"})
    ) == _rejected_result("authorization_data_scope_validate", "integrity_error")
    assert _run(
        mutated(
            **{
                "value.resource.selector": {
                    "kind": "COLLECTION",
                    "resource_instance_digest": None,
                }
            }
        )
    ) == _rejected_result("authorization_data_scope_validate", "integrity_error")
    assert _run(mutated(**{"resource_descriptor.data_scope_features": []})) == _rejected_result(
        "authorization_data_scope_validate", "integrity_error"
    )
    undeclared = copy.deepcopy(base["value"])
    undeclared["field_projection"] = {"fields": ["secret"]}
    undeclared["field_projection_digest"] = _domain_digest(
        "omni.foundation.field-projection.v1", {"fields": ["secret"]}
    )
    assert _run({**copy.deepcopy(base), "value": undeclared}) == _rejected_result(
        "authorization_data_scope_validate", "integrity_error"
    )
    assert _run(mutated(**{"value.effective_freshness_class": "PUBLIC_NONSECURITY"})) == (
        _rejected_result("authorization_data_scope_validate", "forbidden")
    )
    critical = _s05_05_redigest_action(
        {**copy.deepcopy(base["effective_action"]), "effective_category": "CRITICAL_APPROVAL"}
    )
    assert _run({**copy.deepcopy(base), "effective_action": critical}) == _rejected_result(
        "authorization_data_scope_validate", "forbidden"
    )
    assert _run(mutated(**{"effective_now": base["value"]["not_after"]})) == _rejected_result(
        "authorization_data_scope_validate", "snapshot_stale"
    )
    assert _run(
        mutated(
            **{
                "value.data_scope_digest": _S05_04_ZERO,
                "effective_now": base["value"]["not_after"],
            }
        )
    ) == _rejected_result("authorization_data_scope_validate", "integrity_error")


def test_s05_05_delegation_time_window_boundaries() -> None:
    base = _s05_05_public_request("policy.delegation.accept.constraints")
    operation = "delegation_constraints_validate"
    assert _run(base)["accepted"] is True
    assert _run({**base, "not_before": "2026-11-26T00:00:00.000Z"}) == _rejected_result(
        operation, "snapshot_stale"
    )
    assert _run({**base, "expires_at": base["effective_now"]}) == _rejected_result(
        operation, "snapshot_stale"
    )
    assert _run({**base, "expires_at": "2026-11-26T00:00:00.000Z"})["accepted"] is True
    assert _run({**base, "not_before": "2026-11-25T00:00:00.000Z"})["accepted"] is True
    assert _run(
        {
            **base,
            "not_before": "2026-11-26T00:00:00.000Z",
            "expires_at": "2026-11-25T00:00:00.000Z",
        }
    ) == _rejected_result(operation)


def test_s05_05_delegation_attenuation_rules() -> None:
    base = _s05_05_public_request("policy.delegation.accept.constraints")
    operation = "delegation_constraints_validate"
    parent_scope = _s05_05_data_scope(
        _s05_05_eq("TENANT", "tenant_id", "acme"), scope_id="parent-scope"
    )
    parent_constraints = _s05_05_eq("TENANT", "tenant_id", "acme")

    def body(**changes) -> dict:
        return {**copy.deepcopy(base), **copy.deepcopy(changes)}

    # A canonically equal child and an AND-root narrowing both stay legal.
    equal_child = copy.deepcopy(parent_scope)
    assert _run(
        body(
            data_scope=equal_child,
            data_scope_digest=equal_child["scope_digest"],
            parent_data_scope=parent_scope,
        )
    )["accepted"] is True
    narrowed_scope = _s05_05_data_scope(
        _s05_05_and(parent_scope["expression"], _s05_05_eq("CALLER", "caller_id", "portal")),
        scope_id="child-scope",
    )
    assert _run(
        body(
            data_scope=narrowed_scope,
            data_scope_digest=narrowed_scope["scope_digest"],
            parent_data_scope=parent_scope,
        )
    )["accepted"] is True
    # The AND-root branch keeps the fail-closed non-expression fields equal.
    diverged = _s05_05_data_scope(
        _s05_05_and(parent_scope["expression"], _s05_05_eq("CALLER", "caller_id", "portal")),
        scope_id="child-scope",
        attribute_schema_digest="sha256:" + "9" * 64,
    )
    assert _run(
        body(
            data_scope=diverged,
            data_scope_digest=diverged["scope_digest"],
            parent_data_scope=parent_scope,
        )
    ) == _rejected_result(operation, "forbidden")
    widened_scope = _s05_05_data_scope(
        _s05_05_eq("TENANT", "tenant_id", "other"), scope_id="child-scope"
    )
    assert _run(
        body(
            data_scope=widened_scope,
            data_scope_digest=widened_scope["scope_digest"],
            parent_data_scope=parent_scope,
        )
    ) == _rejected_result(operation, "forbidden")
    assert _run(body(data_scope=None, data_scope_digest=None, parent_data_scope=parent_scope)) == (
        _rejected_result(operation, "forbidden")
    )
    # resource_constraints follows the same candidate B rule.
    narrowed_constraints = _s05_05_and(
        parent_constraints, _s05_05_eq("CALLER", "caller_id", "portal")
    )
    assert _run(
        body(
            parent_resource_constraints=parent_constraints,
            resource_constraints=narrowed_constraints,
        )
    )["accepted"] is True
    assert _run(
        body(
            parent_resource_constraints=parent_constraints,
            resource_constraints=_s05_05_eq("TENANT", "tenant_id", "other"),
        )
    ) == _rejected_result(operation, "forbidden")
    assert _run(
        body(
            parent_resource_constraints=parent_constraints,
            resource_constraints={
                "op": "OR",
                "args": sorted(
                    [parent_constraints, _s05_05_eq("CALLER", "caller_id", "portal")],
                    key=foundation_contract.canonicalize,
                ),
            },
        )
    ) == _rejected_result(operation, "forbidden")
    assert _run(
        body(resource_constraints=_s05_05_eq("TENANT", "tenant_id", "other"))
    )["accepted"] is True


def test_s05_05_delegation_priority_integrity_over_stale_over_forbidden() -> None:
    base = _s05_05_public_request("policy.delegation.accept.constraints")
    operation = "delegation_constraints_validate"
    widened = {
        "parent_resource_constraints": _s05_05_eq("TENANT", "tenant_id", "acme"),
        "resource_constraints": _s05_05_eq("TENANT", "tenant_id", "other"),
    }
    assert _run({**base, **widened, "expires_at": base["effective_now"]}) == _rejected_result(
        operation, "snapshot_stale"
    )
    assert _run({**base, **widened, "data_scope_digest": _S05_04_ZERO}) == _rejected_result(
        operation, "integrity_error"
    )
    assert _run({**base, **widened}) == _rejected_result(operation, "forbidden")


def test_s05_05_delegation_rejects_a_negated_parent_and_a_drifting_scope_identity() -> None:
    base = _s05_05_public_request("policy.delegation.accept.constraints")
    operation = "delegation_constraints_validate"
    parent_scope = _s05_05_data_scope(
        _s05_05_eq("TENANT", "tenant_id", "acme"), scope_id="parent-scope"
    )
    parent_constraints = _s05_05_eq("TENANT", "tenant_id", "acme")

    def body(**changes) -> dict:
        return {**copy.deepcopy(base), **copy.deepcopy(changes)}

    # Negating the parent beside its own conjunction is never an attenuation.
    negated_constraints = _s05_05_and(
        parent_constraints, {"op": "NOT", "args": [copy.deepcopy(parent_constraints)]}
    )
    assert _run(
        body(
            parent_resource_constraints=parent_constraints,
            resource_constraints=negated_constraints,
        )
    ) == _rejected_result(operation, "forbidden")
    negated_scope = _s05_05_data_scope(
        _s05_05_and(
            parent_scope["expression"],
            {"op": "NOT", "args": [copy.deepcopy(parent_scope["expression"])]},
        ),
        scope_id="child-scope",
    )
    assert _run(
        body(
            data_scope=negated_scope,
            data_scope_digest=negated_scope["scope_digest"],
            parent_data_scope=parent_scope,
        )
    ) == _rejected_result(operation, "forbidden")

    # An equal expression never exempts the DataScope identity of the child.
    identity_scope = _s05_05_data_scope(parent_scope["expression"], scope_id="child-scope")
    assert _run(
        body(
            data_scope=identity_scope,
            data_scope_digest=identity_scope["scope_digest"],
            parent_data_scope=parent_scope,
        )
    ) == _rejected_result(operation, "forbidden")


def test_s05_05_decision_baseline_rejects_a_negated_parent_and_a_drifting_scope_identity() -> None:
    parent = _s05_05_data_scope(
        _s05_05_eq("TENANT", "tenant_id", "acme"), scope_id="parent-scope"
    )
    negated = _s05_05_data_scope(
        _s05_05_and(
            parent["expression"], {"op": "NOT", "args": [copy.deepcopy(parent["expression"])]}
        ),
        scope_id="child-scope",
    )
    identity = _s05_05_data_scope(parent["expression"], scope_id="child-scope")
    baseline = _s05_05_baseline(data_scope=parent)

    def decision(scope: dict) -> dict:
        bundle = copy.deepcopy(_POLICY_VECTORS["values"]["decision"]["value"])
        for rule in bundle["rules"]:
            rule["data_scope"] = copy.deepcopy(scope)
        return _s05_05_decision_request(
            _s05_05_redigest(bundle), authorization_baseline=baseline
        )

    assert _run(decision(negated)) == _rejected_result("policy_decision", "forbidden")
    assert _run(decision(identity)) == _rejected_result("policy_decision", "forbidden")


def test_s05_05_decision_rejects_byte_identical_effective_actions_before_relations() -> None:
    body = _s05_05_decision_request()
    duplicated = copy.deepcopy(body)
    duplicated["value"]["effective_actions"].append(
        copy.deepcopy(duplicated["value"]["effective_actions"][0])
    )
    assert _run(duplicated) == _rejected_result("policy_decision", "invalid_request")

    # A conflicting body for one action identity stays the rank 8 relation.
    conflicting = copy.deepcopy(body)
    other = copy.deepcopy(conflicting["value"]["effective_actions"][0])
    other["effective_max_stale_ms"] = other["effective_max_stale_ms"] + 1
    conflicting["value"]["effective_actions"].append(_s05_05_redigest_action(other))
    conflicting["value"] = _s05_05_redigest(conflicting["value"])
    assert _run(conflicting) == _rejected_result("policy_decision", "integrity_error")

