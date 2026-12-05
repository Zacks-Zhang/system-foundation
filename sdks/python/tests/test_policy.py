from __future__ import annotations

import copy
import hashlib
import itertools
import json

import foundation_sdk
import foundation_sdk.policy as policy_module
import pytest
import rfc8785
from jsonschema import ValidationError
from foundation_sdk.contract import (
    ContractError,
    _catalog,
    _validator,
    canonicalize,
    canonicalize_json,
    parse_json,
)


def _raw(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def _data_scope(*, expression: dict, features: list[str]) -> dict:
    def normalize(value):
        if isinstance(value, list):
            return [normalize(item) for item in value]
        if not isinstance(value, dict):
            return value
        normalized = {key: normalize(item) for key, item in value.items()}
        if normalized.get("kind") == "LITERAL" and normalized.get("type") == "STRING_SET":
            normalized["value"] = sorted(normalized["value"])
        return normalized

    body = {
        "scope_id": "scope-test",
        "resource_type": "urn:omni:resource:acme.report:report",
        "expression": normalize(expression),
        "required_features": features,
        "attribute_schema_digest": "sha256:" + "1" * 64,
        "policy_revision": "1",
    }
    digest = "sha256:" + hashlib.sha256(
        b"omni.foundation.data-scope.v1\x00" + canonicalize(body)
    ).hexdigest()
    return {**body, "scope_digest": digest}


def test_public_dispatcher_is_raw_byte_only_and_stage_bounded() -> None:
    allowed = set(
        _catalog()["policy_operation_registry"]["stage_allowlists"]["S05-02"]
    )
    target = {
        item["operation"] for item in _catalog()["policy_operation_inventory"]
    }
    assert len(allowed) == 6
    assert set(foundation_sdk.__all__).isdisjoint(allowed)
    assert "execute_policy_operation" in foundation_sdk.__all__
    for operation in target - allowed:
        result = foundation_sdk.execute_policy_operation(
            _raw({"operation": operation, "value": {}})
        )
        assert result["accepted"] is False
        assert result["error_code"] == "invalid_request"
        assert result["suppressed_effects"] == policy_module.REJECTED_EFFECTS


def test_data_scope_validate_accepts_reordered_string_set_and_exact_map() -> None:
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
    request = {
        "operation": "data_scope_validate",
        "value": scope,
        "resource_attribute_type_map": {"tags": "STRING_SET"},
    }
    result = foundation_sdk.execute_policy_operation(_raw(request))
    assert result["accepted"] is True
    assert result["digest"] == scope["scope_digest"]
    assert result["suppressed_effects"] == []
    for bad, error_code in (
        ({**request, "unexpected": True}, "invalid_request"),
        (
            {
                **request,
                "resource_attribute_type_map": {
                    "tags": "STRING_SET",
                    "unused": "NUMBER",
                },
            },
            "integrity_error",
        ),
    ):
        rejected = foundation_sdk.execute_policy_operation(_raw(bad))
        assert rejected["error_code"] == error_code
        assert rejected["canonical_hex"] is None
        assert rejected["matched_rule_ids"] == []
        assert rejected["suppressed_effects"] == policy_module.REJECTED_EFFECTS


def test_data_scope_compile_uses_flat_public_request() -> None:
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
        "operations": ["get", "list"],
    }
    result = foundation_sdk.execute_policy_operation(_raw(request))
    assert result["accepted"] is True
    assert result["digest"].startswith("sha256:")
    bad = copy.deepcopy(request)
    bad["field_mapping"]["digest"] = "sha256:" + "4" * 64
    assert foundation_sdk.execute_policy_operation(_raw(bad))["error_code"] == "integrity_error"


def test_scope_expr_hook_budget_and_raw_duplicate() -> None:
    scope = {
        "scope_type": "GLOBAL",
        "tenant_id": None,
        "caller_id": None,
        "scope_key": "global",
    }
    request = _raw({"operation": "policy_scope_validate", "value": scope})
    assert foundation_sdk.execute_policy_operation(request)["accepted"] is True
    assert foundation_sdk.execute_policy_operation(
        b'{"operation":"policy_scope_validate","operation":"policy_expr_validate","value":{}}'
    )["error_code"] == "invalid_request"
    assert foundation_sdk.execute_policy_operation(
        _raw({"operation": "hook_expression_validate", "value": True})
    )["accepted"] is True
    assert policy_module._execute_policy_operation(request)["accepted"] is True


def test_unbound_resource_attribute_is_limited_and_data_scope_remains_bound() -> None:
    resource_attribute = {
        "kind": "ATTR",
        "source": "RESOURCE_ATTRIBUTE",
        "name": "owner-id",
    }
    for expression in (
        {
            "op": "EQ",
            "args": [
                resource_attribute,
                {"kind": "LITERAL", "type": "STRING", "value": "u1"},
            ],
        },
        {"op": "EXISTS", "args": [resource_attribute]},
    ):
        result = foundation_sdk.execute_policy_operation(
            _raw({"operation": "policy_expr_validate", "value": expression})
        )
        assert result["accepted"] is True

    mismatch = foundation_sdk.execute_policy_operation(
        _raw(
            {
                "operation": "policy_expr_validate",
                "value": {
                    "op": "EQ",
                    "args": [
                        {"kind": "LITERAL", "type": "NUMBER", "value": 1},
                        {"kind": "LITERAL", "type": "STRING", "value": "1"},
                    ],
                },
            }
        )
    )
    assert mismatch["error_code"] == "invalid_request"

    scope = _data_scope(
        expression={
            "op": "EQ",
            "args": [
                resource_attribute,
                {"kind": "LITERAL", "type": "STRING", "value": "u1"},
            ],
        },
        features=["resource-attributes-v1"],
    )
    unbound = foundation_sdk.execute_policy_operation(
        _raw(
            {
                "operation": "data_scope_validate",
                "value": scope,
                "resource_attribute_type_map": {},
            }
        )
    )
    assert unbound["error_code"] == "invalid_request"


def test_duplicate_rejection_preserves_first_operation_and_validates_result_schema() -> None:
    for raw in (
        b'{"operation":"policy_scope_validate","operation":"policy_expr_validate","value":{}}',
        b'{"operation":"policy_scope_validate","value":{"x":1,"x":2}}',
    ):
        result = foundation_sdk.execute_policy_operation(raw)
        assert result["operation"] == "policy_scope_validate"
        assert result["error_code"] == "invalid_request"
        policy_module._validate_schema(result, "PolicyOperationResult")


def test_unbound_slots_and_hook_canonical_are_consistent() -> None:
    resource_attribute = {
        "kind": "ATTR",
        "source": "RESOURCE_ATTRIBUTE",
        "name": "owner-id",
    }
    eq = {
        "op": "EQ",
        "args": [
            resource_attribute,
            {"kind": "LITERAL", "type": "STRING", "value": "acme"},
        ],
    }
    not_unbound = foundation_sdk.execute_policy_operation(
        _raw(
            {
                "operation": "policy_expr_validate",
                "value": {"op": "NOT", "args": [resource_attribute]},
            }
        )
    )
    assert not_unbound["accepted"] is True
    policy_eq = foundation_sdk.execute_policy_operation(
        _raw({"operation": "policy_expr_validate", "value": eq})
    )
    hook_eq = foundation_sdk.execute_policy_operation(
        _raw({"operation": "hook_expression_validate", "value": eq})
    )
    assert policy_eq["canonical_hex"] == hook_eq["canonical_hex"]

    for expression in (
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
    ):
        result = foundation_sdk.execute_policy_operation(
            _raw({"operation": "policy_expr_validate", "value": expression})
        )
        assert result["error_code"] == "invalid_request"


def test_deadline_and_local_budgets_use_injected_monotonic_clock() -> None:
    scope_request = _raw(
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
    result = policy_module._execute_policy_operation(
        scope_request,
        clock=lambda: next(values),
    )
    assert result["error_code"] == "invalid_request"

    values = iter((0.0, 0.060))
    result = policy_module._execute_policy_operation(
        scope_request,
        clock=lambda: next(values),
    )
    assert result["error_code"] == "invalid_request"

    values = iter((0.0, 0.001, 0.002, 0.013))
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "acme"},
        ],
    }
    local = policy_module._execute_policy_operation(
        _raw({"operation": "policy_expr_validate", "value": expression}),
        clock=lambda: next(values),
    )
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
        _raw(
            {
                "operation": "data_scope_validate",
                "value": data_scope,
                "resource_attribute_type_map": {},
            }
        ),
        clock=lambda: next(values),
    )
    assert data_scope_result["error_code"] == "invalid_request"

    policy_value = {
        "kind": "LITERAL",
        "type": "STRING_SET",
        "value": [str(i) for i in range(4094)],
    }
    policy_expression = {
        "op": "IN",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            policy_value,
        ],
    }
    assert policy_module._instruction_count(policy_expression) > 4096
    assert foundation_sdk.execute_policy_operation(
        _raw({"operation": "policy_expr_validate", "value": policy_expression})
    )["error_code"] == "invalid_request"

    data_scope_expression = {
        "op": "IN",
        "args": [
            {"kind": "ATTR", "source": "CALLER", "name": "caller_id"},
            {
                "kind": "LITERAL",
                "type": "STRING_SET",
                "value": [str(i) for i in range(2048)],
            },
        ],
    }
    data_scope = _data_scope(expression=data_scope_expression, features=[])
    assert foundation_sdk.execute_policy_operation(
        _raw(
            {
                "operation": "data_scope_validate",
                "value": data_scope,
                "resource_attribute_type_map": {},
            }
        )
    )["error_code"] == "invalid_request"

    with pytest.raises(ContractError, match="instruction budget"):
        policy_module._enforce_local_budget("PolicyExpr", 4097, 0.0)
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
    result = foundation_sdk.execute_policy_operation(raw)
    assert result["error_code"] == "invalid_request"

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
    result = foundation_sdk.execute_policy_operation(_number_raw(token))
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
    result = foundation_sdk.execute_policy_operation(_number_raw(token))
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

    accepted = foundation_sdk.execute_policy_operation(_raw(compile_request("1.5")))
    assert accepted["accepted"] is True
    rejected = foundation_sdk.execute_policy_operation(
        _raw(compile_request("9007199254740991.5"))
    )
    assert rejected == _rejected_result("data_scope_compile")


def test_leading_utf8_bom_is_rejected_through_the_unknown_sentinel() -> None:
    raw = (
        b"\xef\xbb\xbf"
        + _raw(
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
    assert foundation_sdk.execute_policy_operation(raw) == UNKNOWN_RESULT


def test_unknown_sentinel_is_schema_valid_and_empty_operation_is_not() -> None:
    validator = _validator("PolicyOperationResult")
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
    result = foundation_sdk.execute_policy_operation(raw)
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
        result = foundation_sdk.execute_policy_operation(
            _raw({"operation": operation, "value": expression})
        )
        assert result["accepted"] is True, (operation, expression)
    for expression in _UNBOUND_REJECTED:
        result = foundation_sdk.execute_policy_operation(
            _raw({"operation": operation, "value": expression})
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
        raw = _raw({"operation": "policy_expr_validate", "value": expression})
        policy_module._validate_schema(parse_json(raw), "PolicyOperationRequest")
        result = foundation_sdk.execute_policy_operation(raw)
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
        raw = _raw(
            {
                "operation": "data_scope_validate",
                "value": scope,
                "resource_attribute_type_map": {},
            }
        )
        policy_module._validate_schema(parse_json(raw), "PolicyOperationRequest")
        result = foundation_sdk.execute_policy_operation(raw)
        assert result["accepted"] is (size == 2042)
        assert result["operation"] == "data_scope_validate"


def test_public_dispatcher_consults_the_test_only_clock_injection_point(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Production default: no injection, nothing exported from the package root.
    assert policy_module._TEST_CLOCK is None
    assert not hasattr(foundation_sdk, "_TEST_CLOCK")
    assert "_TEST_CLOCK" not in foundation_sdk.__all__
    raw = _raw(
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
    assert foundation_sdk.execute_policy_operation(raw)["accepted"] is True
    # An advancing injected clock makes the public path exceed the aggregate
    # deadline, proving the public wrapper really consults the injection point.
    ticks = itertools.count(0.0, 0.1)
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: next(ticks))
    result = foundation_sdk.execute_policy_operation(raw)
    assert result["accepted"] is False
    assert result["error_code"] == "invalid_request"
    assert result["operation"] == "policy_scope_validate"


def test_unknown_feature_precedes_type_map_and_mapping_relations() -> None:
    catalog = _catalog()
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
    result = foundation_sdk.execute_policy_operation(
        _raw(
            {
                "operation": "data_scope_validate",
                "value": unknown_required,
                "resource_attribute_type_map": {"owner_id": "STRING", "unused": "NUMBER"},
            }
        )
    )
    assert result == _rejected_result("data_scope_validate")
    missing_map = foundation_sdk.execute_policy_operation(
        _raw(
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
    rejected = foundation_sdk.execute_policy_operation(_raw(compile_request))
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
        foundation_sdk.execute_policy_operation(_raw(compile_request))
        == _rejected_result("data_scope_compile")
    )

def test_generic_json_parser_keeps_the_frozen_jcs_number_behavior() -> None:
    # The parsed-double safe range is a policy-dispatcher gate only. The generic
    # JCS parser keeps accepting the historical L0 exponent vectors.
    assert parse_json(b'{"n":1e30}')["n"] == 1e30
    assert parse_json(b'{"n":1e20,"m":1e21,"k":1.5e30}') == {"n": 1e20, "m": 1e21, "k": 1.5e30}
    assert canonicalize_json(b'{"n":1e30}') == b'{"n":1e+30}'
    with pytest.raises(ContractError, match="safe integer range"):
        parse_json(b'{"n":9007199254740992}')
