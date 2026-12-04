from __future__ import annotations

import base64
import copy
import hashlib
import json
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


def test_s05_02_public_dispatcher_is_exactly_the_stage_allowlist() -> None:
    catalog = _json(GENERATED / "catalog.json")
    expected = catalog["policy_operation_registry"]["stage_allowlists"]["S05-02"]
    assert set(expected) == {
        "data_scope_compile",
        "data_scope_digest",
        "data_scope_validate",
        "hook_expression_validate",
        "policy_expr_validate",
        "policy_scope_validate",
    }
    assert hasattr(foundation_contract, "execute_policy_operation")
    exported = set(foundation_contract.__all__)
    assert "execute_policy_operation" in exported
    assert not any(
        name in exported
        for name in (
            "data_scope_compile",
            "data_scope_digest",
            "data_scope_validate",
            "hook_expression_validate",
            "policy_expr_validate",
            "policy_scope_validate",
        )
    )
    future = {
        item["operation"]
        for item in catalog["policy_operation_inventory"]
        if item["operation"] not in expected
    }
    assert len(future) == 12
    for operation in future:
        result = foundation_contract.execute_policy_operation(
            _raw_request({"operation": operation, "value": {}})
        )
        assert result["accepted"] is False
        assert result["error_code"] == "invalid_request"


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
