from __future__ import annotations

import base64
import copy
import hashlib
import itertools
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


def test_s05_03_public_dispatcher_is_exactly_the_stage_allowlist() -> None:
    catalog = _json(GENERATED / "catalog.json")
    assert policy_module.CURRENT_STAGE == "S05-03"
    expected = catalog["policy_operation_registry"]["stage_allowlists"]["S05-03"]
    assert set(expected) == {
        "data_scope_compile",
        "data_scope_digest",
        "data_scope_validate",
        "hook_expression_validate",
        "policy_composition_digest",
        "policy_expr_validate",
        "policy_rbac_compile",
        "policy_rbac_inputs_digest",
        "policy_scope_validate",
        "policy_source_digest",
    }
    assert policy_module._stage_operations() == frozenset(expected)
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
            "policy_composition_digest",
            "policy_expr_validate",
            "policy_rbac_compile",
            "policy_rbac_inputs_digest",
            "policy_scope_validate",
            "policy_source_digest",
        )
    )
    future = {
        item["operation"]
        for item in catalog["policy_operation_inventory"]
        if item["operation"] not in expected
    }
    assert len(future) == 8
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
    monkeypatch: pytest.MonkeyPatch,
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
    assert foundation_contract.execute_policy_operation(raw)["accepted"] is True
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


def test_s05_03_compile_and_source_verify_data_scope_digest() -> None:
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
