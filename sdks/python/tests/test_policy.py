from __future__ import annotations

import copy
import hashlib
import importlib.util
import inspect
import itertools
import json
import time
from pathlib import Path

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


def _runtime_fault_helper():
    path = (
        Path(__file__).resolve().parents[3]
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
        _catalog()["policy_operation_registry"]["stage_allowlists"]["S05-06"]
    )
    target = {
        item["operation"] for item in _catalog()["policy_operation_inventory"]
    }
    assert policy_module.CURRENT_STAGE == "S05-06"
    assert len(allowed) == 18
    assert set(policy_module._stage_operations()) == allowed
    assert target == allowed
    assert set(foundation_sdk.__all__).isdisjoint(allowed)
    assert "execute_policy_operation" in foundation_sdk.__all__
    assert "create_policy_operation_dispatcher" not in foundation_sdk.__all__
    assert not hasattr(foundation_sdk, "create_policy_operation_dispatcher")
    assert not hasattr(foundation_sdk, "_TEST_RUNTIME_FAULT")
    assert not hasattr(policy_module, "_TEST_RUNTIME_FAULT")
    assert policy_module.__all__ == ["execute_policy_operation"]
    for operation in sorted(target):
        result = foundation_sdk.execute_policy_operation(
            _raw({"operation": operation, "value": {}})
        )
        assert result["accepted"] is False
        assert result["error_code"] == "invalid_request"
        assert result["operation"] == operation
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
    # A semantic assertion about the private entry, so it runs on a controlled clock.
    private = policy_module._execute_policy_operation(request, clock=lambda: 0.0)
    assert private["accepted"] is True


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


@pytest.fixture
def host_policy_clock() -> None:
    """Keep the real monotonic clock for a test that asserts the production default."""


@pytest.fixture(autouse=True)
def frozen_policy_clock(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep semantic paths in this module off the host clock (OP470).

    Accepted and rejected cases assert semantics, not timing, so every test in
    this module freezes the SDK dispatcher clock unless it requests
    ``host_policy_clock``. Tests that measure a deadline install their own
    ticking clock on top of this fixture.
    """

    if "host_policy_clock" in request.fixturenames:
        return
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: 0.0)


def test_public_dispatcher_consults_the_test_only_clock_injection_point(
    monkeypatch: pytest.MonkeyPatch, host_policy_clock: None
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
    # The production default clock is the real monotonic clock.
    assert (
        inspect.signature(policy_module._execute_policy_operation).parameters["clock"].default
        is time.monotonic
    )
    # With no injection the public wrapper must reach the private entry point
    # without a clock argument, i.e. exactly the production default path. The
    # call itself runs on a controlled clock so the acceptance assertion cannot
    # depend on host timing.
    private = policy_module._execute_policy_operation
    passed: list[dict] = []

    def recording(raw_bytes, **kwargs):
        passed.append(kwargs)
        return private(raw_bytes, clock=lambda: 0.0)

    with monkeypatch.context() as scoped:
        scoped.setattr(policy_module, "_execute_policy_operation", recording)
        assert foundation_sdk.execute_policy_operation(raw)["accepted"] is True
    assert passed == [{}]
    # An advancing injected clock makes the public path exceed the aggregate
    # deadline, proving the public wrapper really consults the injection point.
    ticks = itertools.count(0.0, 0.1)
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: next(ticks))
    result = foundation_sdk.execute_policy_operation(raw)
    assert result["accepted"] is False
    assert result["error_code"] == "invalid_request"
    assert result["operation"] == "policy_scope_validate"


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
def test_public_dispatch_semantics_ignore_a_host_stall(
    monkeypatch: pytest.MonkeyPatch, stall_ms: int
) -> None:
    """Regression for OP470: a stalled host must not change the semantic result.

    The stall lands inside the 50 ms aggregate deadline window of each public
    dispatch. On the real clock it would turn both an accepted request and a
    specific ``integrity_error`` into the ``invalid_request`` deadline rejection;
    the frozen module clock keeps both semantic results unchanged.
    """

    stalled = _stall_request_schema_validation(monkeypatch, stall_ms)
    accepted = foundation_sdk.execute_policy_operation(
        _raw(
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
    assert accepted["accepted"] is True
    expression = {
        "op": "IN",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "tags"},
            {"kind": "LITERAL", "type": "STRING_SET", "value": ["Z", "a"]},
        ],
    }
    rejected = foundation_sdk.execute_policy_operation(
        _raw(
            {
                "operation": "data_scope_validate",
                "value": _data_scope(expression=expression, features=["resource-attributes-v1"]),
                "resource_attribute_type_map": {"tags": "STRING_SET", "unused": "NUMBER"},
            }
        )
    )
    assert rejected["error_code"] == "integrity_error"
    # Both dispatches ran with the host stall inside their deadline window.
    assert len(stalled) == 2


def test_unknown_feature_precedes_type_map_and_mapping_relations() -> None:
    catalog = _catalog()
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


# --- S05-03: RBAC source and provenance digest operations -----------------------

S05_03_OPERATIONS = {
    "policy_source_digest",
    "policy_composition_digest",
    "policy_rbac_inputs_digest",
    "policy_rbac_compile",
}
S05_03_VECTOR_VALUES = {
    "policy_source_digest": "source_input",
    "policy_composition_digest": "composition_input",
    "policy_rbac_inputs_digest": "rbac_inputs",
    "policy_rbac_compile": "rbac_compile",
}
S05_03_ACCEPTED_VECTORS = (
    "policy.source.accept.role-binding",
    "policy.composition.accept",
    "policy.rbac-inputs.accept",
    "policy.rbac-inputs.accept.inactive-history",
    "policy.rbac.compile.accept",
    "policy.rbac.accept.canonical-permission-order",
    "policy.rbac.compile.accept.disabled-stale-revision",
    "policy.rbac.compile.accept.revoked-missing-revision",
)
S05_03_REJECTED_VECTORS = {
    "policy.rbac-inputs.reject-cross-scope": "integrity_error",
    "policy.rbac.compile.reject-missing-revision": "invalid_request",
    "policy.rbac.compile.reject-noncanonical-condition": "invalid_request",
    "policy.rbac.reject-missing-effective-now": "invalid_request",
    "policy.rbac.reject-missing-input": "invalid_request",
    "policy.rbac.reject-duplicate-role-element": "invalid_request",
    "policy.rbac.reject-conflict-role-identity": "invalid_request",
    "policy.rbac.reject-duplicate-binding-element": "invalid_request",
    "policy.rbac.reject-conflict-binding-identity": "invalid_request",
    "policy.rbac.compile.reject.active-stale-revision": "invalid_request",
}
# Golden digest of the fragment whose binding is filtered out (no rules).
EMPTY_RULES_FRAGMENT_DIGEST = "sha256:309a1e720131d01b9303a319fc5a41c964d7dec524b8ab72ab10d8d4146638b1"
# DIRECT source shape built by _direct_source_request once the optional
# module_ids set is normalized to the explicit empty array and the preimage
# carries source_digest = null (the supplied value is excluded).
DIRECT_SOURCE_DIGEST = "sha256:66f1ff71d7c62cce77fd811f34543a3574affcca676d7d3d9034030706e3270d"


def _policy_vectors() -> dict:
    path = Path(__file__).resolve().parents[3] / "contract/generated/vectors/policy.json"
    return json.loads(path.read_bytes())


def _apply_mutation(value: dict, mutation: dict) -> None:
    target = value
    for key in mutation["path"][:-1]:
        target = target[key]
    if mutation["op"] == "set":
        target[mutation["path"][-1]] = copy.deepcopy(mutation["value"])
    else:
        del target[mutation["path"][-1]]


def _s05_vector_request(document: dict, vector_id: str) -> tuple[dict, dict]:
    vector = next(item for item in document["vectors"] if item["vector_id"] == vector_id)
    source = vector["input"]
    if "value_ref" in source:
        value = copy.deepcopy(document["values"][source["value_ref"]])
        for mutation in source.get("mutations", []):
            _apply_mutation(value, mutation)
    else:
        value = copy.deepcopy(source["value"])
    request = {**value, "operation": vector["operation"]}
    if vector["operation"] != "policy_composition_digest":
        request.setdefault("resource_attribute_type_map", {})
    if vector["operation"] == "policy_source_digest":
        # The vector value carries the union members it exercises; the closed
        # request schema still requires the nullable direct_rule member.
        request.setdefault("direct_rule", None)
    return request, vector["expected"]


def _s05_request(operation: str) -> dict:
    document = _policy_vectors()
    request = copy.deepcopy(document["values"][S05_03_VECTOR_VALUES[operation]])
    request["operation"] = operation
    if operation != "policy_composition_digest":
        request["resource_attribute_type_map"] = {}
    if operation == "policy_source_digest":
        request["direct_rule"] = None
    return request


def _canonical_json(result: dict) -> dict:
    return json.loads(bytes.fromhex(result["canonical_hex"]))


@pytest.mark.parametrize("vector_id", S05_03_ACCEPTED_VECTORS)
def test_s05_03_accepted_vectors_match_generated_golden(vector_id: str) -> None:
    request, expected = _s05_vector_request(_policy_vectors(), vector_id)
    result = foundation_sdk.execute_policy_operation(_raw(request))
    assert result["accepted"] is True, (vector_id, result)
    assert result["operation"] == request["operation"]
    assert result["canonical_hex"] == expected["canonical_hex"]
    assert result["digest"] == expected["digest"]
    assert result["value"] is None
    assert result["matched_rule_ids"] == []
    assert result["suppressed_effects"] == []
    policy_module._validate_schema(result, "PolicyOperationResult")


@pytest.mark.parametrize(("vector_id", "error_code"), sorted(S05_03_REJECTED_VECTORS.items()))
def test_s05_03_rejected_vectors_keep_the_operation_identity(vector_id: str, error_code: str) -> None:
    request, expected = _s05_vector_request(_policy_vectors(), vector_id)
    result = foundation_sdk.execute_policy_operation(_raw(request))
    assert result == _rejected_result(request["operation"], error_code)
    assert expected["error_code"] == error_code
    policy_module._validate_schema(result, "PolicyOperationResult")


def test_s05_03_compile_rule_generation_matches_the_golden_fragment() -> None:
    result = foundation_sdk.execute_policy_operation(_raw(_s05_request("policy_rbac_compile")))
    fragment = _canonical_json(result)
    assert set(fragment) == {"effective_actions", "policy_revision", "rules", "scope"}
    assert fragment["policy_revision"] == "1"
    assert len(fragment["rules"]) == 1
    rule = fragment["rules"][0]
    assert rule["rule_id"] == "rb-eee1adfc380158d9b8fefd190ef6798f857d14943359ccf8e2fbee7b930a47d3"
    assert rule["source_digest"] == "sha256:b7100de4a4a41810380534ed4e6d88af7ac5045356f4dfe7a1f1def6cbf5e74d"
    assert rule["required_features"] == ["policy-ast-v1", "policy-rbac-v1"]
    assert rule["effect"] == "ALLOW"
    assert rule["rule_origin"] == "ROLE_BINDING"
    assert (rule["source_role_binding_id"], rule["source_permission_id"]) == ("bind-read", "read")
    assert (rule["rule_revision"], rule["source_revision"]) == ("1", "1")


@pytest.mark.parametrize("operation", sorted(S05_03_OPERATIONS))
def test_s05_03_request_scope_key_mismatch_is_invalid_request(operation: str) -> None:
    request = _s05_request(operation)
    scope = request["inputs"][0]["scope"] if operation == "policy_rbac_inputs_digest" else request["scope"]
    scope["scope_key"] = "tenant:acme"
    assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(operation)


def test_s05_03_dependency_scope_key_mismatch_is_invalid_request() -> None:
    request = _s05_request("policy_composition_digest")
    request["policy_dependencies"][1]["scope"]["tenant_id"] = "other"
    assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(
        "policy_composition_digest"
    )


def _direct_source_request(role_binding_request: dict) -> dict:
    scope = copy.deepcopy(role_binding_request["scope"])
    return {
        "operation": "policy_source_digest",
        "source_kind": "DIRECT",
        "scope": copy.deepcopy(scope),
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
            "source_scope": copy.deepcopy(scope),
            "source_revision": "1",
            "source_digest": "sha256:" + "0" * 64,
            "not_before": None,
            "expires_at": None,
            "required_features": [],
        },
    }


def test_s05_03_source_union_shape_and_direct_relation() -> None:
    role_binding = _s05_request("policy_source_digest")
    direct = _direct_source_request(role_binding)
    accepted = foundation_sdk.execute_policy_operation(_raw(direct))
    assert accepted["accepted"] is True
    assert accepted["digest"] == DIRECT_SOURCE_DIGEST
    assert _canonical_json(accepted)["direct_rule"]["required_features"] == []
    unordered = copy.deepcopy(direct)
    unordered["direct_rule"]["required_features"] = ["policy-rbac-v1", "policy-ast-v1"]
    unordered_result = foundation_sdk.execute_policy_operation(_raw(unordered))
    assert unordered_result["accepted"] is True
    assert _canonical_json(unordered_result)["direct_rule"]["required_features"] == [
        "policy-ast-v1",
        "policy-rbac-v1",
    ]

    shape_errors = []
    both = copy.deepcopy(role_binding)
    both["direct_rule"] = direct["direct_rule"]
    shape_errors.append(both)
    missing_permission = copy.deepcopy(role_binding)
    missing_permission["permission"] = None
    shape_errors.append(missing_permission)
    both_kinds = copy.deepcopy(direct)
    both_kinds["role_definition"] = role_binding["role_definition"]
    shape_errors.append(both_kinds)
    missing_rule = copy.deepcopy(direct)
    missing_rule["direct_rule"] = None
    shape_errors.append(missing_rule)
    for request in shape_errors:
        policy_module._validate_schema(parse_json(_raw(request)), "PolicyOperationRequest")
        assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(
            "policy_source_digest"
        )

    for mutate, error_code in (
        (lambda rule: rule.__setitem__("rule_origin", "ROLE_BINDING"), "integrity_error"),
        (lambda rule: rule.__setitem__("source_role_binding_id", "bind-read"), "integrity_error"),
        (lambda rule: rule.__setitem__("source_revision", "2"), "integrity_error"),
        (lambda rule: rule["source_scope"].__setitem__("tenant_id", "other"), "integrity_error"),
    ):
        rejected = copy.deepcopy(direct)
        mutate(rejected["direct_rule"])
        result = foundation_sdk.execute_policy_operation(_raw(rejected))
        assert result == _rejected_result("policy_source_digest", error_code)


def test_s05_03_direct_rule_may_omit_optional_module_ids() -> None:
    direct = _direct_source_request(_s05_request("policy_source_digest"))
    assert "module_ids" not in direct["direct_rule"]
    policy_module._validate_schema(parse_json(_raw(direct)), "PolicyOperationRequest")
    result = foundation_sdk.execute_policy_operation(_raw(direct))
    assert result["accepted"] is True, result
    explicit = copy.deepcopy(direct)
    explicit["direct_rule"]["module_ids"] = []
    explicit_result = foundation_sdk.execute_policy_operation(_raw(explicit))
    assert explicit_result["accepted"] is True
    # An omitted optional set normalizes to the explicit empty module set, so
    # both spellings digest to the same bytes.
    assert result["digest"] == DIRECT_SOURCE_DIGEST
    assert result["canonical_hex"] == explicit_result["canonical_hex"]
    assert result["digest"] == explicit_result["digest"]
    assert _canonical_json(result)["direct_rule"]["module_ids"] == []

    present = copy.deepcopy(direct)
    present["direct_rule"]["module_ids"] = ["zeta", "alpha"]
    sorted_result = foundation_sdk.execute_policy_operation(_raw(present))
    assert sorted_result["accepted"] is True, sorted_result
    assert _canonical_json(sorted_result)["direct_rule"]["module_ids"] == ["alpha", "zeta"]


@pytest.mark.parametrize("operation", ["policy_rbac_compile", "policy_rbac_inputs_digest"])
def test_s05_03_binding_relation_precedence_is_order_independent(operation: str) -> None:
    # A stale-revision binding listed before an unknown-role binding must not
    # let the revision check (invalid_request) win over OBJECT_RELATION.
    for reverse in (False, True):
        request = _s05_request(operation)
        container = request["inputs"][0] if operation == "policy_rbac_inputs_digest" else request
        bindings = container["role_bindings"]
        stale = copy.deepcopy(bindings[0])
        stale["role_binding_id"] = "bind-stale"
        stale["role_definition_revision"] = "999"
        unknown = copy.deepcopy(bindings[0])
        unknown["role_binding_id"] = "bind-unknown"
        unknown["role_id"] = "ghost"
        container["role_bindings"] = [stale, unknown] if not reverse else [unknown, stale]
        policy_module._validate_schema(parse_json(_raw(request)), "PolicyOperationRequest")
        assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(
            operation, "integrity_error"
        )


def test_s05_03_direct_source_digest_excludes_the_supplied_digest() -> None:
    placeholder = _direct_source_request(_s05_request("policy_source_digest"))
    placeholder["direct_rule"]["source_digest"] = "sha256:" + "0" * 64
    other = copy.deepcopy(placeholder)
    other["direct_rule"]["source_digest"] = "sha256:" + "1" * 64
    first = foundation_sdk.execute_policy_operation(_raw(placeholder))
    second = foundation_sdk.execute_policy_operation(_raw(other))
    assert first["accepted"] is True, first
    assert first["canonical_hex"] == second["canonical_hex"]
    assert first["digest"] == second["digest"] == DIRECT_SOURCE_DIGEST
    assert _canonical_json(first)["direct_rule"]["source_digest"] is None
    # Refilling the result digest into the input is a fixed point.
    refilled = copy.deepcopy(placeholder)
    refilled["direct_rule"]["source_digest"] = first["digest"]
    again = foundation_sdk.execute_policy_operation(_raw(refilled))
    assert again["canonical_hex"] == first["canonical_hex"]
    assert again["digest"] == first["digest"]


def test_s05_03_direct_rule_source_revision_is_an_object_relation() -> None:
    direct = _direct_source_request(_s05_request("policy_source_digest"))
    direct["direct_rule"]["source_revision"] = "2"
    policy_module._validate_schema(parse_json(_raw(direct)), "PolicyOperationRequest")
    assert foundation_sdk.execute_policy_operation(_raw(direct)) == _rejected_result(
        "policy_source_digest", "integrity_error"
    )
    direct["direct_rule"]["source_revision"] = "1"
    assert foundation_sdk.execute_policy_operation(_raw(direct))["accepted"] is True


def test_s05_03_source_permissions_duplicates_precede_cross_scope() -> None:
    base = _s05_request("policy_source_digest")
    member = copy.deepcopy(base["role_definition"]["permissions"][0])
    conflict = copy.deepcopy(member)
    conflict["actions"] = ["urn:omni:action:acme.report:export"]
    for extra, label in ((member, "duplicate"), (conflict, "conflict")):
        request = copy.deepcopy(base)
        request["role_definition"]["permissions"].append(copy.deepcopy(extra))
        # Cross scope would be integrity_error; the structural duplicate check
        # runs first and must win with invalid_request.
        request["role_binding"]["scope"]["caller_id"] = "other"
        policy_module._validate_schema(parse_json(_raw(request)), "PolicyOperationRequest")
        assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(
            "policy_source_digest"
        ), label
    request = copy.deepcopy(base)
    request["role_binding"]["scope"]["caller_id"] = "other"
    assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(
        "policy_source_digest", "integrity_error"
    )


def test_s05_03_compile_rejects_duplicate_action_before_descriptor_digest() -> None:
    base = _s05_request("policy_rbac_compile")
    first = base["effective_actions"][0]
    # A different action with a bad descriptor digest, listed before the
    # repeated first action: the whole-list duplicate scan must decide first.
    tampered = copy.deepcopy(first)
    tampered["action"] = "urn:omni:action:acme.report:export"
    tampered["action_descriptor_digest"] = "sha256:" + "1" * 64
    duplicated = copy.deepcopy(base)
    duplicated["effective_actions"] = [first, tampered, copy.deepcopy(first)]
    policy_module._validate_schema(parse_json(_raw(duplicated)), "PolicyOperationRequest")
    assert foundation_sdk.execute_policy_operation(_raw(duplicated)) == _rejected_result(
        "policy_rbac_compile"
    )
    single = copy.deepcopy(base)
    single["effective_actions"] = [tampered]
    assert foundation_sdk.execute_policy_operation(_raw(single)) == _rejected_result(
        "policy_rbac_compile", "integrity_error"
    )
    without_duplicate = copy.deepcopy(base)
    without_duplicate["effective_actions"] = [first, tampered]
    assert foundation_sdk.execute_policy_operation(_raw(without_duplicate)) == _rejected_result(
        "policy_rbac_compile", "integrity_error"
    )


def test_s05_03_role_binding_source_relations_and_revision() -> None:
    base = _s05_request("policy_source_digest")
    for mutate, error_code in (
        (lambda r: r["role_binding"]["scope"].__setitem__("caller_id", "other"), "integrity_error"),
        (lambda r: r["role_definition"]["scope"].__setitem__("caller_id", "other"), "integrity_error"),
        (lambda r: r["role_binding"].__setitem__("role_id", "writer"), "integrity_error"),
        (lambda r: r["permission"].__setitem__("permission_id", "nope"), "integrity_error"),
        (
            lambda r: r["permission"].__setitem__("actions", ["urn:omni:action:acme.report:export"]),
            "integrity_error",
        ),
        (lambda r: r["role_binding"].__setitem__("role_definition_revision", "2"), "invalid_request"),
    ):
        request = copy.deepcopy(base)
        mutate(request)
        policy_module._validate_schema(parse_json(_raw(request)), "PolicyOperationRequest")
        assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(
            "policy_source_digest", error_code
        )


def test_s05_03_resource_attribute_type_map_is_shared_and_must_bind_references() -> None:
    owner = {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"}
    unsorted_and = {
        "op": "AND",
        "args": [
            {
                "op": "EQ",
                "args": [
                    {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
                    {"kind": "LITERAL", "type": "STRING", "value": "acme"},
                ],
            },
            {
                "op": "EQ",
                "args": [
                    {"kind": "ATTR", "source": "CALLER", "name": "caller_id"},
                    {"kind": "LITERAL", "type": "STRING", "value": "portal"},
                ],
            },
        ],
    }
    for operation in ("policy_source_digest", "policy_rbac_inputs_digest", "policy_rbac_compile"):
        request = _s05_request(operation)
        if operation == "policy_source_digest":
            request["permission"]["conditions"] = copy.deepcopy(unsorted_and)
            request["role_definition"]["permissions"][0]["conditions"] = copy.deepcopy(unsorted_and)
        else:
            container = request["inputs"][0] if operation == "policy_rbac_inputs_digest" else request
            container["role_definitions"][0]["permissions"][0]["conditions"] = copy.deepcopy(unsorted_and)
        assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(operation)

    request = _s05_request("policy_rbac_compile")
    permission = request["role_definitions"][0]["permissions"][0]
    permission["conditions"] = {"op": "EQ", "args": [owner, _literal("STRING", "u1")]}
    scope = _data_scope(
        expression={"op": "EQ", "args": [owner, _literal("STRING", "u1")]},
        features=["resource-attributes-v1"],
    )
    permission["data_scope"] = copy.deepcopy(scope)
    request["resource_attribute_type_map"] = {"owner_id": "STRING", "unused": "NUMBER"}
    accepted = foundation_sdk.execute_policy_operation(_raw(request))
    assert accepted["accepted"] is True, accepted
    rule = _canonical_json(accepted)["rules"][0]
    assert rule["required_features"] == ["policy-ast-v1", "policy-rbac-v1", "resource-attributes-v1"]
    assert rule["data_scope"] == scope

    tampered = copy.deepcopy(request)
    tampered["role_definitions"][0]["permissions"][0]["data_scope"]["scope_digest"] = "sha256:" + "0" * 64
    assert foundation_sdk.execute_policy_operation(_raw(tampered)) == _rejected_result(
        "policy_rbac_compile", "integrity_error"
    )
    for type_map, error_code in (
        ({}, "invalid_request"),
        ({"owner_id": "NUMBER"}, "invalid_request"),
    ):
        unbound = copy.deepcopy(request)
        unbound["resource_attribute_type_map"] = type_map
        assert foundation_sdk.execute_policy_operation(_raw(unbound)) == _rejected_result(
            "policy_rbac_compile", error_code
        )


def test_s05_03_inputs_binding_relations_and_duplicate_identities() -> None:
    base = _s05_request("policy_rbac_inputs_digest")
    for mutate, error_code in (
        (lambda r: r["inputs"][2]["role_bindings"][0].__setitem__("role_definition_revision", "999"), "invalid_request"),
        (lambda r: r["inputs"][0]["role_bindings"][0].__setitem__("role_id", "ghost"), "integrity_error"),
        (lambda r: r["inputs"][0]["role_definitions"][0].__setitem__("scope", copy.deepcopy(r["inputs"][1]["scope"])), "integrity_error"),
        (lambda r: r["inputs"].__setitem__(1, copy.deepcopy(r["inputs"][0])), "invalid_request"),
        (
            lambda r: r["inputs"][0]["role_definitions"].append(copy.deepcopy(r["inputs"][0]["role_definitions"][0])),
            "invalid_request",
        ),
        (
            lambda r: r["inputs"][0]["role_bindings"].append(copy.deepcopy(r["inputs"][0]["role_bindings"][0])),
            "invalid_request",
        ),
        (
            lambda r: r["inputs"][0]["role_definitions"][0]["permissions"].append(
                copy.deepcopy(r["inputs"][0]["role_definitions"][0]["permissions"][0])
            ),
            "invalid_request",
        ),
    ):
        request = copy.deepcopy(base)
        mutate(request)
        policy_module._validate_schema(parse_json(_raw(request)), "PolicyOperationRequest")
        assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(
            "policy_rbac_inputs_digest", error_code
        )


def test_s05_03_reordered_inputs_are_canonicalized_before_digesting() -> None:
    request = _s05_request("policy_rbac_inputs_digest")
    request["inputs"].reverse()
    result = foundation_sdk.execute_policy_operation(_raw(request))
    _, expected = _s05_vector_request(_policy_vectors(), "policy.rbac-inputs.accept")
    assert result["accepted"] is True
    assert result["digest"] == expected["digest"]
    assert result["canonical_hex"] == expected["canonical_hex"]


def _permission(permission_id: str) -> dict:
    return {
        "permission_id": permission_id,
        "actions": ["urn:omni:action:acme.report:read"],
        "resource_types": ["urn:omni:resource:acme.report:report"],
        "conditions": None,
        "data_scope": None,
        "field_projection": None,
    }


def test_s05_03_role_permissions_keep_input_order_in_digests() -> None:
    # "aaa" sorts before "read" by JCS bytes, so [read, aaa] is the reverse of
    # the sorted order. permissions has no x-unordered marker in the generated
    # schema and must keep its declared order inside both digest preimages.
    def with_permissions(request: dict, ids: list[str], *, where: str) -> dict:
        request = copy.deepcopy(request)
        if where == "inputs":
            role = request["inputs"][0]["role_definitions"][0]
        elif where == "source":
            role = request["role_definition"]
        else:
            role = request["role_definitions"][0]
        role["permissions"] = [_permission(i) for i in ids]
        return request

    forward = ["read", "aaa"]
    reverse = ["aaa", "read"]

    source = _s05_request("policy_source_digest")
    source["permission"] = _permission("read")
    source_forward = with_permissions(source, forward, where="source")
    policy_module._validate_schema(parse_json(_raw(source_forward)), "PolicyOperationRequest")
    forward_result = foundation_sdk.execute_policy_operation(_raw(source_forward))
    reverse_result = foundation_sdk.execute_policy_operation(
        _raw(with_permissions(source, reverse, where="source"))
    )
    assert forward_result["accepted"] is True, forward_result
    assert [
        item["permission_id"]
        for item in _canonical_json(forward_result)["role_definition"]["permissions"]
    ] == forward
    assert forward_result["canonical_hex"] != reverse_result["canonical_hex"]
    assert forward_result["digest"] != reverse_result["digest"]

    forward_result = foundation_sdk.execute_policy_operation(
        _raw(with_permissions(_s05_request("policy_rbac_inputs_digest"), forward, where="inputs"))
    )
    reverse_result = foundation_sdk.execute_policy_operation(
        _raw(with_permissions(_s05_request("policy_rbac_inputs_digest"), reverse, where="inputs"))
    )
    assert forward_result["accepted"] is True, forward_result
    assert [
        item["permission_id"]
        for item in _canonical_json(forward_result)[0]["role_definitions"][0]["permissions"]
    ] == forward
    assert forward_result["digest"] != reverse_result["digest"]

    # Compiled rules are an unordered container: every permission yields one
    # rule and the fragment lists the rules by JCS bytes regardless of the
    # declared permission order.
    for ids in (forward, reverse):
        compile_result = foundation_sdk.execute_policy_operation(
            _raw(with_permissions(_s05_request("policy_rbac_compile"), ids, where="compile"))
        )
        assert compile_result["accepted"] is True, compile_result
        rules = _canonical_json(compile_result)["rules"]
        assert sorted(rule["source_permission_id"] for rule in rules) == ["aaa", "read"]
        assert [canonicalize(rule) for rule in rules] == sorted(
            canonicalize(rule) for rule in rules
        )


def test_s05_03_composition_dependency_order_and_applicability() -> None:
    base = _s05_request("policy_composition_digest")
    reordered = copy.deepcopy(base)
    reordered["policy_dependencies"].reverse()
    assert foundation_sdk.execute_policy_operation(_raw(reordered)) == _rejected_result(
        "policy_composition_digest"
    )
    duplicated = copy.deepcopy(base)
    duplicated["policy_dependencies"].insert(1, copy.deepcopy(duplicated["policy_dependencies"][1]))
    assert foundation_sdk.execute_policy_operation(_raw(duplicated)) == _rejected_result(
        "policy_composition_digest"
    )
    for owner in ("BAD OWNER", "Foundation", ""):
        request = copy.deepcopy(base)
        request["rbac_compiler_owner"] = owner
        assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(
            "policy_composition_digest"
        )

    cross_tenant = copy.deepcopy(base)
    cross_tenant["policy_dependencies"][1]["scope"] = {
        "scope_type": "TENANT",
        "tenant_id": "other",
        "caller_id": None,
        "scope_key": "tenant:other",
    }
    assert foundation_sdk.execute_policy_operation(_raw(cross_tenant)) == _rejected_result(
        "policy_composition_digest", "integrity_error"
    )
    tenant_target = copy.deepcopy(base)
    tenant_target["scope"] = copy.deepcopy(base["policy_dependencies"][1]["scope"])
    tenant_target["policy_dependencies"] = base["policy_dependencies"][:2]
    assert foundation_sdk.execute_policy_operation(_raw(tenant_target))["accepted"] is True
    tenant_target["policy_dependencies"].append(copy.deepcopy(base["policy_dependencies"][2]))
    assert foundation_sdk.execute_policy_operation(_raw(tenant_target)) == _rejected_result(
        "policy_composition_digest", "integrity_error"
    )
    global_target = copy.deepcopy(tenant_target)
    global_target["scope"] = copy.deepcopy(base["policy_dependencies"][0]["scope"])
    assert foundation_sdk.execute_policy_operation(_raw(global_target)) == _rejected_result(
        "policy_composition_digest", "integrity_error"
    )


def test_s05_03_compile_relations_digests_and_time_filtering() -> None:
    base = _s05_request("policy_rbac_compile")
    for mutate, error_code in (
        (lambda r: r["role_bindings"][0].__setitem__("role_id", "ghost"), "integrity_error"),
        (lambda r: r["role_definitions"][0]["scope"].__setitem__("caller_id", "other"), "integrity_error"),
        (
            lambda r: r["effective_actions"][0].__setitem__("action_descriptor_digest", "sha256:" + "1" * 64),
            "integrity_error",
        ),
        (
            lambda r: r["effective_actions"].append(copy.deepcopy(r["effective_actions"][0])),
            "invalid_request",
        ),
        (lambda r: r["role_bindings"][0].__setitem__("role_definition_revision", "999"), "invalid_request"),
    ):
        request = copy.deepcopy(base)
        mutate(request)
        policy_module._validate_schema(parse_json(_raw(request)), "PolicyOperationRequest")
        assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(
            "policy_rbac_compile", error_code
        )

    for mutate in (
        lambda r: r["role_bindings"][0].__setitem__("not_before", "2026-11-26T00:00:00.000Z"),
        lambda r: r["role_bindings"][0].__setitem__("expires_at", "2026-11-25T00:00:00.000Z"),
        lambda r: r["role_definitions"][0].__setitem__("not_before", "2026-11-26T00:00:00.000Z"),
        lambda r: r["role_definitions"][0].__setitem__("expires_at", "2026-11-25T00:00:00.000Z"),
        lambda r: r["role_definitions"][0].__setitem__("state", "DISABLED"),
    ):
        request = copy.deepcopy(base)
        mutate(request)
        result = foundation_sdk.execute_policy_operation(_raw(request))
        assert result["accepted"] is True, result
        assert result["digest"] == EMPTY_RULES_FRAGMENT_DIGEST
        assert _canonical_json(result)["rules"] == []

    # Equality boundary: not_before == effective_now is already valid.
    boundary = copy.deepcopy(base)
    boundary["role_bindings"][0]["not_before"] = boundary["effective_now"]
    boundary_result = foundation_sdk.execute_policy_operation(_raw(boundary))
    assert boundary_result["accepted"] is True
    assert len(_canonical_json(boundary_result)["rules"]) == 1


def test_s05_03_aggregate_request_bytes_boundary_and_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request, expected = _s05_vector_request(_policy_vectors(), "policy.source.accept.role-binding")
    limits = _catalog()["policy_budget_profiles"]["S05_OPERATION_BUDGET_V1"]["limits"]
    body = _raw(request)
    assert len(body) < limits["request_bytes"]
    exact = body + b" " * (limits["request_bytes"] - len(body))
    assert len(exact) == limits["request_bytes"]
    # The raw unsafe-number scan of a 1 MiB body takes longer than the 50 ms
    # aggregate deadline on a real clock; the injected clock isolates the byte
    # boundary so the request_bytes limit itself is what accepts the request.
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: 0.0)
    accepted = foundation_sdk.execute_policy_operation(exact)
    assert accepted["accepted"] is True, accepted
    assert accepted["digest"] == expected["digest"]
    assert foundation_sdk.execute_policy_operation(exact + b" ") == _rejected_result(
        "policy_source_digest"
    )

    ticks = iter([0.0] + [0.050] * 20)
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: next(ticks))
    at_limit = foundation_sdk.execute_policy_operation(body)
    assert at_limit["accepted"] is True, at_limit
    assert at_limit["digest"] == expected["digest"]
    ticks = iter([0.0] + [0.051] * 20)
    over_limit = foundation_sdk.execute_policy_operation(body)
    assert over_limit == _rejected_result("policy_source_digest")
    for operation in ("policy_composition_digest", "policy_rbac_inputs_digest", "policy_rbac_compile"):
        ticks = iter([0.0] + [0.051] * 20)
        assert foundation_sdk.execute_policy_operation(_raw(_s05_request(operation))) == _rejected_result(
            operation
        )


# ---------------------------------------------------------------------------
# S05-04: fragment, bundle and typed validation proof.
#
# Every request below is built from a minimal DIRECT-rule fixture and sent
# through the public raw-byte dispatcher. Expected digests are recomputed with
# the plan formula SHA-256(domain || 0x00 || JCS(body)) through rfc8785 and
# hashlib directly, independent of the module-private SDK helpers.
# ---------------------------------------------------------------------------

S05_04_ACTION = "urn:omni:action:acme.report:read"
S05_04_RESOURCE = "urn:omni:resource:acme.report:report"
S05_04_MANIFEST = "sha256:" + "2" * 64
S05_04_SCOPE = {
    "scope_type": "GLOBAL",
    "tenant_id": None,
    "caller_id": None,
    "scope_key": "global",
}
S05_04_WINDOW = {
    "not_before": "2026-11-25T00:00:00.000Z",
    "valid_until": "2026-11-26T00:00:00.000Z",
    "max_stale_ms": 1000,
}
S05_04_NOW = "2026-11-25T12:00:00.000Z"
# Frozen goldens for the fixture below; each equals the independent formula
# asserted alongside it in the tests.
S05_04_FRAGMENT_DIGEST = "sha256:ed77abf1f5cd86155d3ddba1e17b1639cfe82d5650739189db6485366c650d90"
S05_04_CONTENT_DIGEST = "sha256:98dd6e384d4949eff3769d05d8e5ffc1b1db81653ca4783479e5263e9c78f200"
S05_04_PROOF_DIGEST = "sha256:0ddba617324ba1a18bc8483f8e3efc67a35b62276ee0cc117783a7d43425bb5b"


def _domain_digest(domain: str, body) -> str:
    return "sha256:" + hashlib.sha256(
        domain.encode("ascii") + b"\x00" + rfc8785.dumps(body)
    ).hexdigest()


def _canonical_sorted(values: list) -> list:
    return sorted(values, key=rfc8785.dumps)


def _s05_04_descriptor() -> dict:
    body = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": S05_04_ACTION,
        "resource_type": S05_04_RESOURCE,
        "declared_category": "LOCAL_READ",
        "effective_category": "LOCAL_READ",
        "effective_max_stale_ms": 1000,
        "approval_template_id": None,
        "approval_template_revision": None,
        "oa_capability": None,
        "approval_request_action": None,
        "approval_request_field_projection": None,
        "manifest_digest": S05_04_MANIFEST,
        "effective_revision": "1",
    }
    return {
        **body,
        "action_descriptor_digest": _domain_digest(
            "omni.foundation.effective-action-descriptor.v1", body
        ),
    }


def _s05_04_rule(rule_id: str, *, effect: str = "ALLOW", features=None, **overrides) -> dict:
    # The rule is written in its normalized shape and carries the DIRECT
    # source digest computed over {direct_rule (source_digest=null), scope}.
    rule = {
        "rule_id": rule_id,
        "rule_revision": "1",
        "rule_origin": "DIRECT",
        "effect": effect,
        "principal_selector": None,
        "module_ids": [],
        "actions": [S05_04_ACTION],
        "resource_types": [S05_04_RESOURCE],
        "conditions": None,
        "data_scope": None,
        "field_projection": None,
        "approval_template_id": None,
        "approval_template_revision": None,
        "source_role_binding_id": None,
        "source_role_binding_revision": None,
        "source_role_definition_revision": None,
        "source_permission_id": None,
        "source_scope": dict(S05_04_SCOPE),
        "source_revision": "1",
        "source_digest": None,
        "not_before": None,
        "expires_at": None,
        "required_features": [] if features is None else features,
    }
    rule.update(overrides)
    rule["source_digest"] = _domain_digest(
        "omni.foundation.policy-source.v1",
        {"direct_rule": rule, "scope": rule["source_scope"]},
    )
    return rule


def _s05_04_fragment() -> dict:
    # Listed in reverse canonical order to prove the digest sorts both sets.
    return {
        "scope": dict(S05_04_SCOPE),
        "policy_revision": "1",
        "rules": [
            _s05_04_rule("direct-read"),
            _s05_04_rule(
                "direct-approve", effect="APPROVAL_REQUIRED", features=["approval-grant-v1"]
            ),
        ],
        "effective_actions": [_s05_04_descriptor()],
    }


def _s05_04_normalized_fragment(fragment: dict) -> dict:
    # The fixture rules and descriptors are already normalized; only the
    # unordered sets need canonical ordering before the independent digest.
    return {
        "scope": fragment["scope"],
        "policy_revision": fragment["policy_revision"],
        "rules": _canonical_sorted(copy.deepcopy(fragment["rules"])),
        "effective_actions": _canonical_sorted(
            copy.deepcopy(fragment["effective_actions"])
        ),
    }


def _s05_04_rbac_input() -> dict:
    return {
        "scope": dict(S05_04_SCOPE),
        "role_definitions": [],
        "role_bindings": [],
    }


def _s05_04_dependency(fragment: dict) -> dict:
    return {
        "scope": dict(S05_04_SCOPE),
        "revision": fragment["policy_revision"],
        "digest": _domain_digest(
            "omni.foundation.policy-fragment.v1",
            _s05_04_normalized_fragment(fragment),
        ),
        "rbac_input_digest": _domain_digest(
            "omni.foundation.rbac-input.v1",
            {"role_bindings": [], "role_definitions": []},
        ),
    }


def _s05_04_compile_request() -> dict:
    fragment = _s05_04_fragment()
    return {
        "operation": "policy_bundle_compile",
        "value": {
            "schema": "omni.foundation.policy-compile-input.v1",
            "contract_version": "1.0",
            "bundle_id": "bundle-s05-04",
            "scope": dict(S05_04_SCOPE),
            "policy_revision": "1",
            "created_at": "2026-11-25T00:00:00.000Z",
            "effective_now": S05_04_NOW,
            **S05_04_WINDOW,
            "input_windows": [dict(S05_04_WINDOW)],
            "rbac_compiler_owner": "foundation",
            "rbac_compiler_version": "rbac-to-policy.v1",
            "rbac_compiler_revision": "1",
            "policy_dependencies": [_s05_04_dependency(fragment)],
            "fragments": [fragment],
            "rbac_inputs": [_s05_04_rbac_input()],
            "resource_attribute_types": [S05_04_RESOURCE],
            "resource_attribute_type_map": {},
            "manifest_actions": {S05_04_ACTION: S05_04_MANIFEST},
            "content_signatures": ["A.B.C"],
        },
    }


def _s05_04_expected_bundle(request: dict) -> dict:
    value = request["value"]
    fragment = _s05_04_normalized_fragment(value["fragments"][0])
    dependency = value["policy_dependencies"][0]
    scope = value["scope"]
    bundle = {
        "schema": "omni.foundation.policy-bundle.v1",
        "contract_version": "1.0",
        "bundle_id": value["bundle_id"],
        "scope": scope,
        "policy_revision": value["policy_revision"],
        "created_at": value["created_at"],
        "not_before": value["not_before"],
        "valid_until": value["valid_until"],
        "max_stale_ms": value["max_stale_ms"],
        "default_effect": "DENY",
        "rbac_compiler_owner": value["rbac_compiler_owner"],
        "rbac_compiler_version": value["rbac_compiler_version"],
        "rbac_compiler_revision": value["rbac_compiler_revision"],
        "rbac_input_digest": _domain_digest(
            "omni.foundation.policy-rbac-inputs.v1",
            [{"role_bindings": [], "role_definitions": [], "scope": scope}],
        ),
        "policy_dependencies": [dependency],
        "composition_digest": _domain_digest(
            "omni.foundation.policy-composition.v1",
            {
                "policy_dependencies": [dependency],
                "rbac_compiler_owner": value["rbac_compiler_owner"],
                "rbac_compiler_revision": value["rbac_compiler_revision"],
                "rbac_compiler_version": value["rbac_compiler_version"],
                "scope": scope,
            },
        ),
        "rules": fragment["rules"],
        "effective_actions": fragment["effective_actions"],
        "required_features": sorted(
            {feature for rule in fragment["rules"] for feature in rule["required_features"]}
        ),
        "manifest_set_digest": _domain_digest(
            "omni.foundation.manifest-set.v1",
            [{"manifest_digest": S05_04_MANIFEST, "action": S05_04_ACTION}],
        ),
        "content_signatures": value["content_signatures"],
    }
    bundle["content_digest"] = _domain_digest(
        "omni.foundation.policy-bundle.v1",
        {key: item for key, item in bundle.items() if key != "content_signatures"},
    )
    return bundle


def _s05_04_seal(bundle: dict) -> dict:
    # Recompute content_digest after a mutation so the bundle stays
    # self-consistent and later provenance relations are what reject it.
    bundle["content_digest"] = _domain_digest(
        "omni.foundation.policy-bundle.v1",
        {
            key: item
            for key, item in bundle.items()
            if key not in {"content_digest", "content_signatures"}
        },
    )
    return bundle


def _s05_04_relink(request: dict) -> None:
    # Point the context at its (mutated) fragments and reseal the bundle so
    # the triple, union and self relations hold; later relations then reject.
    value = request["value"]
    bundle = value["bundle"]
    bundle["policy_dependencies"] = [
        _s05_04_dependency(fragment) for fragment in value["fragments"]
    ]
    dependency = bundle["policy_dependencies"][0]
    bundle["composition_digest"] = _domain_digest(
        "omni.foundation.policy-composition.v1",
        {
            "policy_dependencies": [dependency],
            "rbac_compiler_owner": bundle["rbac_compiler_owner"],
            "rbac_compiler_revision": bundle["rbac_compiler_revision"],
            "rbac_compiler_version": bundle["rbac_compiler_version"],
            "scope": bundle["scope"],
        },
    )
    bundle["rules"] = [
        rule
        for fragment in value["fragments"]
        for rule in _s05_04_normalized_fragment(fragment)["rules"]
    ]
    _s05_04_seal(bundle)


def _s05_04_provenance_request(bundle: dict) -> dict:
    return {
        "operation": "policy_bundle_provenance_validate",
        "value": {
            "schema": "omni.foundation.policy-bundle-validation-context.v1",
            "contract_version": "1.0",
            "available_features": ["approval-grant-v1"],
            "bundle": bundle,
            "effective_now": S05_04_NOW,
            "fragments": [_s05_04_fragment()],
            "input_windows": [dict(S05_04_WINDOW)],
            "manifest_actions": {S05_04_ACTION: S05_04_MANIFEST},
            "rbac_inputs": [_s05_04_rbac_input()],
            "resource_attribute_type_map": {},
            "resource_attribute_types": [S05_04_RESOURCE],
        },
    }


def _s05_04_expected_proof(
    bundle: dict, available: list[str] | None = None
) -> tuple[dict, dict]:
    features = ["approval-grant-v1"] if available is None else available
    body = {
        "schema": "omni.foundation.policy-provenance-proof.v1",
        "contract_version": "1.0",
        "scope": bundle["scope"],
        "policy_revision": bundle["policy_revision"],
        "composition_digest": bundle["composition_digest"],
        "rbac_inputs_digest": bundle["rbac_input_digest"],
        "manifest_set_digest": bundle["manifest_set_digest"],
        "source_digests": [
            item["digest"] for item in bundle["policy_dependencies"]
        ],
        "available_features": features,
        "effective_now": S05_04_NOW,
    }
    proof = {
        **body,
        "proof_digest": _domain_digest(
            "omni.foundation.policy-provenance-proof.v1", body
        ),
    }
    return proof, body


def _s05_04_compiled_bundle() -> dict:
    result = foundation_sdk.execute_policy_operation(_raw(_s05_04_compile_request()))
    assert result["accepted"] is True, result
    return json.loads(bytes.fromhex(result["canonical_hex"]))


def test_s05_04_fragment_digest_normalizes_sets_and_matches_the_preimage_formula() -> None:
    request = {"operation": "policy_fragment_digest", "value": _s05_04_fragment()}
    result = foundation_sdk.execute_policy_operation(_raw(request))
    fragment = _s05_04_normalized_fragment(request["value"])
    assert result["accepted"] is True, result
    assert result["operation"] == "policy_fragment_digest"
    assert result["canonical_hex"] == rfc8785.dumps(fragment).hex()
    assert result["digest"] == _domain_digest("omni.foundation.policy-fragment.v1", fragment)
    assert result["digest"] == S05_04_FRAGMENT_DIGEST
    assert result["proof_kind"] is None
    assert result["provenance_proof"] is None
    assert result["decision"] is None
    assert result["matched_rule_ids"] == []
    assert result["suppressed_effects"] == []
    policy_module._validate_schema(result, "PolicyOperationResult")
    # Permutations of both unordered sets produce the same bytes and digest.
    permuted = copy.deepcopy(request)
    permuted["value"]["rules"].reverse()
    assert foundation_sdk.execute_policy_operation(_raw(permuted)) == result
    # The dependency digest consumed by compile is this very fragment digest.
    assert _s05_04_dependency(request["value"])["digest"] == result["digest"]


def test_s05_04_fragment_digest_rejects_identity_and_feature_defects() -> None:
    base = _s05_04_fragment()

    def fragment_request(mutate) -> dict:
        fragment = copy.deepcopy(base)
        mutate(fragment)
        return {"operation": "policy_fragment_digest", "value": fragment}

    for mutate, error_code in (
        (lambda f: f["rules"].append(copy.deepcopy(f["rules"][0])), "invalid_request"),
        (lambda f: f["rules"].append(_s05_04_rule("direct-read", effect="DENY")), "invalid_request"),
        (lambda f: f["rules"][0].__setitem__("required_features", ["future-unsafe-v1"]), "invalid_request"),
        # The S05-03 compiler markers are catalog features that a DIRECT rule
        # never derives, so declaring one is an integrity error.
        (lambda f: f["rules"][0].__setitem__("required_features", ["policy-rbac-v1"]), "integrity_error"),
        (lambda f: f["rules"][0].__setitem__("required_features", ["policy-ast-v1"]), "integrity_error"),
        (lambda f: f["rules"][0].__setitem__("required_features", ["approval-grant-v1"]), "integrity_error"),
        (lambda f: f["rules"][1].__setitem__("required_features", []), "integrity_error"),
        (lambda f: f["rules"][0]["source_scope"].__setitem__("scope_key", "tenant:acme"), "invalid_request"),
        (lambda f: f["effective_actions"].append(copy.deepcopy(f["effective_actions"][0])), "invalid_request"),
        (
            lambda f: f["effective_actions"].append(
                {**copy.deepcopy(f["effective_actions"][0]), "manifest_digest": "sha256:" + "3" * 64}
            ),
            "invalid_request",
        ),
        (
            lambda f: f["effective_actions"][0].__setitem__(
                "action_descriptor_digest", "sha256:" + "0" * 64
            ),
            "integrity_error",
        ),
    ):
        request = fragment_request(mutate)
        result = foundation_sdk.execute_policy_operation(_raw(request))
        assert result == _rejected_result("policy_fragment_digest", error_code), mutate
        policy_module._validate_schema(result, "PolicyOperationResult")

    # Identity is settled before descriptor digests: a duplicate action wins
    # over a third descriptor with a broken digest.
    dual = copy.deepcopy(base)
    dual["effective_actions"].append(copy.deepcopy(dual["effective_actions"][0]))
    broken = copy.deepcopy(dual["effective_actions"][0])
    broken["action"] = "urn:omni:action:acme.report:write"
    broken["action_descriptor_digest"] = "sha256:" + "0" * 64
    dual["effective_actions"].append(broken)
    assert foundation_sdk.execute_policy_operation(
        _raw({"operation": "policy_fragment_digest", "value": dual})
    ) == _rejected_result("policy_fragment_digest")


def test_s05_04_fragment_digest_keeps_resource_attributes_unbound_without_a_type_map() -> None:
    conditions = {"op": "EQ", "args": [_unbound("owner-id"), _literal("STRING", "o1")]}
    bound = _s05_04_rule(
        "direct-owner", conditions=conditions, features=["resource-attributes-v1"]
    )
    fragment = _s05_04_fragment()
    fragment["rules"].append(bound)
    accepted = foundation_sdk.execute_policy_operation(
        _raw({"operation": "policy_fragment_digest", "value": fragment})
    )
    assert accepted["accepted"] is True, accepted
    assert accepted["digest"] == _domain_digest(
        "omni.foundation.policy-fragment.v1", _s05_04_normalized_fragment(fragment)
    )
    unbound = copy.deepcopy(fragment)
    unbound["rules"][-1]["required_features"] = []
    assert foundation_sdk.execute_policy_operation(
        _raw({"operation": "policy_fragment_digest", "value": unbound})
    ) == _rejected_result("policy_fragment_digest", "integrity_error")


def test_s05_04_compile_self_and_provenance_hand_off_the_same_bundle() -> None:
    compile_request = _s05_04_compile_request()
    compiled = foundation_sdk.execute_policy_operation(_raw(compile_request))
    bundle = _s05_04_expected_bundle(compile_request)
    assert compiled["accepted"] is True, compiled
    assert compiled["operation"] == "policy_bundle_compile"
    assert compiled["canonical_hex"] == rfc8785.dumps(bundle).hex()
    assert compiled["digest"] == bundle["content_digest"] == S05_04_CONTENT_DIGEST
    assert compiled["proof_kind"] is None
    assert compiled["provenance_proof"] is None
    assert compiled["decision"] is None
    assert compiled["suppressed_effects"] == []
    policy_module._validate_schema(compiled, "PolicyOperationResult")

    self_result = foundation_sdk.execute_policy_operation(
        _raw({"operation": "policy_bundle_self_validate", "value": bundle})
    )
    assert self_result["accepted"] is True, self_result
    assert self_result["proof_kind"] == "SELF_ONLY"
    assert self_result["provenance_proof"] is None
    assert self_result["canonical_hex"] == compiled["canonical_hex"]
    assert self_result["digest"] == bundle["content_digest"]
    policy_module._validate_schema(self_result, "PolicyOperationResult")

    provenance = foundation_sdk.execute_policy_operation(
        _raw(_s05_04_provenance_request(bundle))
    )
    proof, body = _s05_04_expected_proof(bundle)
    assert provenance["accepted"] is True, provenance
    assert provenance["proof_kind"] == "PROVENANCE"
    assert provenance["provenance_proof"] == proof
    assert provenance["digest"] == proof["proof_digest"] == S05_04_PROOF_DIGEST
    # The canonical subject excludes proof_digest; the typed proof carries it.
    assert provenance["canonical_hex"] == rfc8785.dumps(body).hex()
    assert "proof_digest" not in json.loads(bytes.fromhex(provenance["canonical_hex"]))
    assert provenance["decision"] is None
    assert provenance["matched_rule_ids"] == []
    assert provenance["suppressed_effects"] == []
    policy_module._validate_schema(provenance, "PolicyOperationResult")
    # Self and provenance proofs are mutually exclusive typed results.
    assert self_result["provenance_proof"] is None
    assert provenance["provenance_proof"] is not None
    assert (self_result["proof_kind"], provenance["proof_kind"]) == (
        "SELF_ONLY",
        "PROVENANCE",
    )


def test_s05_04_compile_rejects_window_dependency_rbac_scope_and_type_map_defects() -> None:
    tenant_scope = {"scope_type": "TENANT", "tenant_id": "acme", "scope_key": "tenant:acme"}
    for mutate, error_code in (
        (lambda r: r["value"].__setitem__("valid_until", "2026-11-27T00:00:00.000Z"), "invalid_request"),
        (lambda r: r["value"].__setitem__("max_stale_ms", 2000), "invalid_request"),
        (lambda r: r["value"]["input_windows"].clear(), "invalid_request"),
        (
            lambda r: r["value"]["policy_dependencies"][0].__setitem__("digest", "sha256:" + "0" * 64),
            "integrity_error",
        ),
        (
            lambda r: r["value"]["policy_dependencies"][0].__setitem__(
                "rbac_input_digest", "sha256:" + "0" * 64
            ),
            "integrity_error",
        ),
        (lambda r: r["value"]["policy_dependencies"][0].__setitem__("revision", "2"), "integrity_error"),
        (lambda r: r["value"]["rbac_inputs"][0]["scope"].update(tenant_scope), "integrity_error"),
        (lambda r: r["value"]["policy_dependencies"][0]["scope"].update(tenant_scope), "integrity_error"),
        (lambda r: r["value"].__setitem__("effective_now", "2026-11-26T00:00:00.000Z"), "snapshot_stale"),
        (lambda r: r["value"].__setitem__("effective_now", "2026-11-24T23:59:59.999Z"), "snapshot_stale"),
        (
            lambda r: r["value"].__setitem__(
                "resource_attribute_types",
                [S05_04_RESOURCE, "urn:omni:resource:acme.report:other"],
            ),
            "integrity_error",
        ),
        (
            lambda r: r["value"]["manifest_actions"].__setitem__(
                "urn:omni:action:acme.report:write", S05_04_MANIFEST
            ),
            "integrity_error",
        ),
        (
            lambda r: r["value"]["manifest_actions"].__setitem__(
                S05_04_ACTION, "sha256:" + "3" * 64
            ),
            "integrity_error",
        ),
        (lambda r: r["value"]["manifest_actions"].clear(), "invalid_request"),
        (lambda r: r["value"]["resource_attribute_type_map"].__setitem__("unused", "STRING"), "integrity_error"),
        (lambda r: r["value"].__setitem__("scope_key", "tenant:acme"), "invalid_request"),
    ):
        request = _s05_04_compile_request()
        mutate(request)
        result = foundation_sdk.execute_policy_operation(_raw(request))
        assert result == _rejected_result("policy_bundle_compile", error_code), mutate
        policy_module._validate_schema(result, "PolicyOperationResult")

    # Dual defects: a structural invalid_request wins over staleness and
    # integrity, while an integrity_error wins over staleness.
    missing = _s05_04_compile_request()
    del missing["value"]["resource_attribute_types"]
    missing["value"]["effective_now"] = "2026-11-26T00:00:00.000Z"
    assert foundation_sdk.execute_policy_operation(_raw(missing)) == _rejected_result(
        "policy_bundle_compile"
    )
    unknown = _s05_04_compile_request()
    unknown["value"]["resource_attribute_types"] = [
        S05_04_RESOURCE,
        "urn:omni:resource:acme.report:unknown",
    ]
    unknown["value"]["effective_now"] = "2026-11-26T00:00:00.000Z"
    assert foundation_sdk.execute_policy_operation(_raw(unknown)) == _rejected_result(
        "policy_bundle_compile", "integrity_error"
    )
    undeclared = _s05_04_compile_request()
    undeclared["value"]["resource_attribute_types"] = []
    undeclared["value"]["effective_now"] = "2026-11-26T00:00:00.000Z"
    assert foundation_sdk.execute_policy_operation(_raw(undeclared)) == _rejected_result(
        "policy_bundle_compile"
    )
    feature = _s05_04_compile_request()
    feature["value"]["fragments"][0]["rules"][0]["required_features"] = ["future-unsafe-v1"]
    feature["value"]["policy_dependencies"][0]["digest"] = "sha256:" + "0" * 64
    feature["value"]["effective_now"] = "2026-11-26T00:00:00.000Z"
    assert foundation_sdk.execute_policy_operation(_raw(feature)) == _rejected_result(
        "policy_bundle_compile"
    )
    missing_now = _s05_04_compile_request()
    del missing_now["value"]["effective_now"]
    assert foundation_sdk.execute_policy_operation(_raw(missing_now)) == _rejected_result(
        "policy_bundle_compile"
    )


def test_s05_04_type_maps_must_declare_exactly_what_the_content_uses() -> None:
    conditions = {"op": "EQ", "args": [_unbound("owner-id"), _literal("STRING", "o1")]}
    request = _s05_04_compile_request()
    request["value"]["fragments"][0]["rules"][0]["conditions"] = conditions
    request["value"]["fragments"][0]["rules"][0]["required_features"] = ["resource-attributes-v1"]
    request["value"]["policy_dependencies"] = [
        _s05_04_dependency(request["value"]["fragments"][0])
    ]
    # Declared but unused: integrity_error before any window or staleness.
    request["value"]["resource_attribute_type_map"] = {
        "owner-id": "STRING",
        "unused": "STRING",
    }
    assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(
        "policy_bundle_compile", "integrity_error"
    )
    # Used but undeclared: invalid_request.
    request["value"]["resource_attribute_type_map"] = {}
    assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(
        "policy_bundle_compile"
    )
    # Exact declaration accepts; the digest follows the same formula.
    request["value"]["resource_attribute_type_map"] = {"owner-id": "STRING"}
    accepted = foundation_sdk.execute_policy_operation(_raw(request))
    assert accepted["accepted"] is True, accepted
    assert accepted["digest"] == _s05_04_expected_bundle(request)["content_digest"]




def test_s05_04_compile_rejects_bundle_level_rule_identity_duplicates() -> None:
    # Two dependency layers may both carry a rule, but the compiled union is
    # one bundle-level set: an identical duplicate is invalid_request and a
    # conflicting body for one identity is integrity_error.
    tenant = {
        "scope_type": "TENANT",
        "tenant_id": "acme",
        "caller_id": None,
        "scope_key": "tenant:acme",
    }
    rule = _s05_04_rule("direct-read")
    descriptor = _s05_04_descriptor()

    def fragment(scope: dict, rules: list) -> dict:
        return {
            "scope": dict(scope),
            "policy_revision": "1",
            "rules": copy.deepcopy(rules),
            "effective_actions": [copy.deepcopy(descriptor)],
        }

    def dependency(item: dict) -> dict:
        return {
            "scope": dict(item["scope"]),
            "revision": "1",
            "digest": _domain_digest(
                "omni.foundation.policy-fragment.v1", _s05_04_normalized_fragment(item)
            ),
            "rbac_input_digest": _domain_digest(
                "omni.foundation.rbac-input.v1",
                {"role_bindings": [], "role_definitions": []},
            ),
        }

    def request(second_rule: dict) -> dict:
        fragments = [
            fragment(S05_04_SCOPE, [rule]),
            fragment(tenant, [second_rule]),
        ]
        value = _s05_04_compile_request()["value"]
        value.update(
            {
                "scope": dict(tenant),
                "policy_dependencies": [dependency(item) for item in fragments],
                "fragments": fragments,
                "rbac_inputs": [
                    {"scope": dict(item["scope"]), "role_definitions": [], "role_bindings": []}
                    for item in fragments
                ],
            }
        )
        return {"operation": "policy_bundle_compile", "value": value}

    assert foundation_sdk.execute_policy_operation(
        _raw(request(copy.deepcopy(rule)))
    ) == _rejected_result("policy_bundle_compile")
    assert foundation_sdk.execute_policy_operation(
        _raw(request({**copy.deepcopy(rule), "effect": "DENY"}))
    ) == _rejected_result("policy_bundle_compile", "integrity_error")


def test_s05_04_self_validate_returns_self_only_and_rejects_internal_defects() -> None:
    bundle = _s05_04_compiled_bundle()
    tenant_scope = {"scope_type": "TENANT", "tenant_id": "acme", "scope_key": "tenant:acme"}
    for mutate, error_code in (
        (lambda b: b.__setitem__("content_digest", "sha256:" + "0" * 64), "integrity_error"),
        (lambda b: b.__setitem__("composition_digest", "sha256:" + "0" * 64), "integrity_error"),
        (lambda b: b.__setitem__("manifest_set_digest", "sha256:" + "0" * 64), "integrity_error"),
        (lambda b: b.__setitem__("required_features", []), "integrity_error"),
        (lambda b: b["rules"][1].__setitem__("required_features", []), "integrity_error"),
        (
            lambda b: b["policy_dependencies"].append(copy.deepcopy(b["policy_dependencies"][0])),
            "integrity_error",
        ),
        (lambda b: b["policy_dependencies"][0]["scope"].update(tenant_scope), "integrity_error"),
        (lambda b: b["rules"].append(copy.deepcopy(b["rules"][0])), "invalid_request"),
        (
            lambda b: b["rules"].append({**copy.deepcopy(b["rules"][0]), "effect": "DENY"}),
            "integrity_error",
        ),
        (lambda b: b["effective_actions"].append(copy.deepcopy(b["effective_actions"][0])), "invalid_request"),
        (
            lambda b: b["effective_actions"].append(
                {**copy.deepcopy(b["effective_actions"][0]), "manifest_digest": "sha256:" + "3" * 64}
            ),
            "integrity_error",
        ),
        (
            lambda b: b["effective_actions"][0].__setitem__(
                "action_descriptor_digest", "sha256:" + "0" * 64
            ),
            "integrity_error",
        ),
        (lambda b: b["rules"][0].__setitem__("expires_at", "2026-11-27T00:00:00.000Z"), "integrity_error"),
        (lambda b: b["rules"][0].__setitem__("not_before", "2026-11-24T00:00:00.000Z"), "integrity_error"),
        (
            lambda b: b.__setitem__("required_features", ["future-unsafe-v1", "approval-grant-v1"]),
            "invalid_request",
        ),
        (lambda b: b["rules"][0].__setitem__("required_features", ["future-unsafe-v1"]), "invalid_request"),
        (lambda b: b["scope"].__setitem__("scope_key", "tenant:acme"), "invalid_request"),
    ):
        damaged = copy.deepcopy(bundle)
        mutate(damaged)
        result = foundation_sdk.execute_policy_operation(
            _raw({"operation": "policy_bundle_self_validate", "value": damaged})
        )
        assert result == _rejected_result("policy_bundle_self_validate", error_code), mutate
        policy_module._validate_schema(result, "PolicyOperationResult")

    # The closed self request rejects every provenance-context shape.
    context = _s05_04_provenance_request(bundle)
    for request in (
        {**context, "operation": "policy_bundle_self_validate"},
        {"operation": "policy_bundle_self_validate", "value": {**bundle, "effective_now": S05_04_NOW}},
        {"operation": "policy_bundle_self_validate", "value": bundle, "available_features": []},
        {"operation": "policy_bundle_self_validate", "value": bundle, "fragments": [_s05_04_fragment()]},
    ):
        result = foundation_sdk.execute_policy_operation(_raw(request))
        assert result == _rejected_result("policy_bundle_self_validate"), request
        assert result["proof_kind"] is None and result["provenance_proof"] is None
        policy_module._validate_schema(result, "PolicyOperationResult")


def test_s05_04_self_validate_rejects_byte_identical_actions_before_digest() -> None:
    bundle = _s05_04_compiled_bundle()
    action = copy.deepcopy(bundle["effective_actions"][0])
    drifted = copy.deepcopy(action)
    drifted["action"] = "urn:omni:action:acme.report:write"
    drifted["action_descriptor_digest"] = "sha256:" + "f" * 64

    damaged = copy.deepcopy(bundle)
    damaged["effective_actions"] = [drifted, action, copy.deepcopy(action)]
    assert foundation_sdk.execute_policy_operation(
        _raw({"operation": "policy_bundle_self_validate", "value": damaged})
    ) == _rejected_result("policy_bundle_self_validate", "invalid_request")


def test_s05_04_self_validate_settles_mixed_action_identities_in_first_seen_order() -> None:
    bundle = _s05_04_compiled_bundle()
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
        assert foundation_sdk.execute_policy_operation(
            _raw({"operation": "policy_bundle_self_validate", "value": damaged})
        ) == _rejected_result("policy_bundle_self_validate", error_code)


def test_s05_04_provenance_validate_rejects_context_and_priority_defects() -> None:
    bundle = _s05_04_compiled_bundle()
    stale = "2026-11-26T00:00:00.000Z"
    tenant_scope = {"scope_type": "TENANT", "tenant_id": "acme", "scope_key": "tenant:acme"}

    def run(mutate) -> dict:
        request = _s05_04_provenance_request(copy.deepcopy(bundle))
        mutate(request)
        return foundation_sdk.execute_policy_operation(_raw(request))

    def available(request, features):
        request["value"]["available_features"] = features

    assert run(lambda r: available(r, [])) == _rejected_result(
        "policy_bundle_provenance_validate"
    )
    assert run(lambda r: available(r, ["approval-grant-v1", "future-unsafe-v1"])) == _rejected_result(
        "policy_bundle_provenance_validate"
    )
    assert run(lambda r: r["value"].__setitem__("effective_now", stale)) == _rejected_result(
        "policy_bundle_provenance_validate", "snapshot_stale"
    )
    missing_now = _s05_04_provenance_request(copy.deepcopy(bundle))
    del missing_now["value"]["effective_now"]
    assert foundation_sdk.execute_policy_operation(_raw(missing_now)) == _rejected_result(
        "policy_bundle_provenance_validate"
    )
    for mutate, error_code in (
        (
            lambda r: r["value"]["bundle"].__setitem__("content_digest", "sha256:" + "0" * 64),
            "integrity_error",
        ),
        (lambda r: r["value"]["bundle"]["policy_dependencies"][0]["scope"].update(tenant_scope), "integrity_error"),
        (lambda r: r["value"]["fragments"][0]["rules"][0].__setitem__("effect", "DENY"), "integrity_error"),
        (lambda r: r["value"]["fragments"][0]["rules"].pop(0), "integrity_error"),
        (
            lambda r: r["value"]["manifest_actions"].__setitem__(
                S05_04_ACTION, "sha256:" + "3" * 64
            ),
            "integrity_error",
        ),
        (lambda r: r["value"]["resource_attribute_type_map"].__setitem__("unused", "STRING"), "integrity_error"),
        (lambda r: r["value"]["rbac_inputs"][0]["scope"].update(tenant_scope), "integrity_error"),
        (
            lambda r: r["value"]["input_windows"][0].__setitem__("valid_until", "2026-11-27T00:00:00.000Z"),
            "integrity_error",
        ),
    ):
        # Every mutation is combined with a stale effective_now: the
        # integrity_error still wins over snapshot_stale.
        def stale_mutation(request, mutate=mutate):
            mutate(request)
            request["value"]["effective_now"] = stale

        result = run(stale_mutation)
        assert result == _rejected_result("policy_bundle_provenance_validate", error_code), mutate

    # A resealed bundle keeps its self relation, so the rule source rejects.
    def source_digest_zero(request):
        request["value"]["bundle"]["rules"][0]["source_digest"] = "sha256:" + "0" * 64
        _s05_04_seal(request["value"]["bundle"])

    assert run(source_digest_zero) == _rejected_result(
        "policy_bundle_provenance_validate", "integrity_error"
    )

    def source_revision_drift(request):
        request["value"]["fragments"][0]["rules"][0]["source_revision"] = "2"
        _s05_04_relink(request)

    assert run(source_revision_drift) == _rejected_result("policy_bundle_provenance_validate")

    # Unknown available features win over integrity and staleness together.
    def invalid_over_all(request):
        source_digest_zero(request)
        available(request, ["not-a-catalog-feature-v1"])
        request["value"]["effective_now"] = stale

    assert run(invalid_over_all) == _rejected_result("policy_bundle_provenance_validate")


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
            _literal("STRING", "u1"),
        ],
    }

    def compiled_rule(mutate) -> dict:
        request = _s05_request("policy_rbac_compile")
        mutate(request, request["role_definitions"][0]["permissions"][0])
        result = foundation_sdk.execute_policy_operation(_raw(request))
        assert result["accepted"] is True, result
        return _canonical_json(result)["rules"][0]

    def fragment_digest(rule: dict) -> dict:
        fragment = {
            "effective_actions": [_s05_04_descriptor()],
            "policy_revision": "1",
            "rules": [rule],
            "scope": copy.deepcopy(rule["source_scope"]),
        }
        return foundation_sdk.execute_policy_operation(
            _raw({"operation": operation, "value": fragment})
        )

    def scoped(request: dict, permission: dict) -> None:
        permission["conditions"] = None
        permission["data_scope"] = _data_scope(
            expression=owner_expression, features=["resource-attributes-v1"]
        )
        request["resource_attribute_type_map"] = {"owner_id": "STRING"}

    plain = compiled_rule(lambda request, permission: permission.update(conditions=None))
    conditioned = compiled_rule(lambda request, permission: None)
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
    missing_scope_feature = {
        **copy.deepcopy(with_scope),
        "required_features": ["policy-ast-v1", "policy-rbac-v1"],
    }
    assert fragment_digest(missing_scope_feature) == _rejected_result(
        operation, "integrity_error"
    )

    # DIRECT rules keep their semantics: neither marker is derived for them.
    assert fragment_digest(_s05_04_rule("direct-plain"))["accepted"] is True
    for declared in (["policy-rbac-v1"], ["policy-ast-v1"], ["policy-ast-v1", "policy-rbac-v1"]):
        direct = _s05_04_rule("direct-plain", features=declared)
        assert fragment_digest(direct) == _rejected_result(operation, "integrity_error")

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

    def fragment_for(rule: dict) -> dict:
        return {
            "effective_actions": [_s05_04_descriptor()],
            "policy_revision": "1",
            "rules": [copy.deepcopy(rule)],
            "scope": copy.deepcopy(rule["source_scope"]),
        }

    compiled_cases: dict[str, tuple[dict, dict[str, str]]] = {}
    for name, conditions, data_scope, type_map, expected in cases:
        request = _s05_request("policy_rbac_compile")
        permission = request["role_definitions"][0]["permissions"][0]
        permission["conditions"] = copy.deepcopy(conditions)
        permission["data_scope"] = copy.deepcopy(data_scope)
        request["resource_attribute_type_map"] = copy.deepcopy(type_map)
        compiled = foundation_sdk.execute_policy_operation(_raw(request))
        assert compiled["accepted"] is True, (name, compiled)
        (rule,) = _canonical_json(compiled)["rules"]
        assert rule["required_features"] == expected, name
        assert rule["required_features"] == sorted(set(rule["required_features"])), name

        closed = foundation_sdk.execute_policy_operation(
            _raw({"operation": "policy_fragment_digest", "value": fragment_for(rule)})
        )
        assert closed["accepted"] is True, (name, closed)
        for source_feature in (attribute_feature, instance_feature):
            if source_feature not in expected:
                continue
            damaged = copy.deepcopy(rule)
            damaged["required_features"] = [
                feature for feature in expected if feature != source_feature
            ]
            rejected = foundation_sdk.execute_policy_operation(
                _raw(
                    {
                        "operation": "policy_fragment_digest",
                        "value": fragment_for(damaged),
                    }
                )
            )
            assert rejected == _rejected_result(
                "policy_fragment_digest", "integrity_error"
            ), (name, source_feature)
        compiled_cases[name] = (copy.deepcopy(rule), copy.deepcopy(type_map))

    unknown = copy.deepcopy(compiled_cases["attribute-only"][0])
    unknown["required_features"] = ["future-unsafe-v1"]
    assert foundation_sdk.execute_policy_operation(
        _raw({"operation": "policy_fragment_digest", "value": fragment_for(unknown)})
    ) == _rejected_result("policy_fragment_digest")

    for name, removed_features in (
        ("nested-mixed", [attribute_feature, instance_feature]),
        ("scope-other-source", [attribute_feature]),
    ):
        rule, type_map = compiled_cases[name]
        body = copy.deepcopy(_policy_vectors()["values"]["compile"])
        body["effective_now"] = S05_04_NOW
        caller_input = body["rbac_inputs"][2]
        permission = caller_input["role_definitions"][0]["permissions"][0]
        permission["conditions"] = copy.deepcopy(rule["conditions"])
        permission["data_scope"] = copy.deepcopy(rule["data_scope"])
        body["resource_attribute_type_map"] = copy.deepcopy(type_map)
        body["fragments"][2]["rules"] = [copy.deepcopy(rule)]
        dependency = body["policy_dependencies"][2]
        dependency["digest"] = _domain_digest(
            "omni.foundation.policy-fragment.v1",
            _s05_04_normalized_fragment(body["fragments"][2]),
        )
        dependency["rbac_input_digest"] = _domain_digest(
            "omni.foundation.rbac-input.v1",
            {
                "role_bindings": caller_input["role_bindings"],
                "role_definitions": caller_input["role_definitions"],
            },
        )

        compiled = foundation_sdk.execute_policy_operation(
            _raw({"operation": "policy_bundle_compile", "value": body})
        )
        assert compiled["accepted"] is True, (name, compiled)
        bundle = _canonical_json(compiled)
        assert set(rule["required_features"]) <= set(bundle["required_features"]), name
        self_validated = foundation_sdk.execute_policy_operation(
            _raw({"operation": "policy_bundle_self_validate", "value": bundle})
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
        _s05_04_seal(damaged)
        rejected = foundation_sdk.execute_policy_operation(
            _raw({"operation": "policy_bundle_self_validate", "value": damaged})
        )
        assert rejected == _rejected_result(
            "policy_bundle_self_validate", "integrity_error"
        ), name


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
    document = _policy_vectors()
    vector = next(item for item in document["vectors"] if item["vector_id"] == vector_id)
    source = vector["input"]
    value = (
        copy.deepcopy(document["values"][source["value_ref"]])
        if "value_ref" in source
        else copy.deepcopy(source["value"])
    )
    for mutation in source.get("mutations", []):
        _apply_mutation(value, mutation)
    if vector["operation"] != "policy_fragment_digest":
        value.setdefault("effective_now", S05_04_NOW)
        value.setdefault("resource_attribute_type_map", {})
    result = foundation_sdk.execute_policy_operation(
        _raw({"operation": vector["operation"], "value": value})
    )
    expected = vector["expected"]
    assert result["accepted"] is expected["accepted"], result
    assert result["error_code"] == expected["error_code"]
    if expected["accepted"]:
        assert result["digest"] == expected["digest"]
        assert result["canonical_hex"] == expected["canonical_hex"]
    else:
        assert result == _rejected_result(vector["operation"], expected["error_code"])


def test_s05_04_provenance_verifies_role_binding_rule_sources() -> None:
    # A compiled ROLE_BINDING rule from S05-03 keeps its rule_id, source_digest
    # and compiler markers. The vector compiles at CALLER scope, so the bundle
    # carries the complete GLOBAL -> TENANT -> CALLER layer with empty outer
    # fragments; its required features are exactly the compiler markers.
    source = _s05_request("policy_rbac_compile")
    compiled = foundation_sdk.execute_policy_operation(_raw(source))
    assert compiled["accepted"] is True, compiled
    rule = _canonical_json(compiled)["rules"][0]
    markers = ["policy-ast-v1", "policy-rbac-v1"]
    assert rule["required_features"] == markers
    source_digest = foundation_sdk.execute_policy_operation(
        _raw(_s05_request("policy_source_digest"))
    )
    assert source_digest["accepted"] is True, source_digest
    assert rule["source_digest"] == source_digest["digest"]
    assert rule["source_role_binding_id"] == "bind-read"
    target = copy.deepcopy(source["scope"])
    assert target["scope_type"] == "CALLER"
    layers = [
        dict(S05_04_SCOPE),
        {
            "scope_type": "TENANT",
            "tenant_id": target["tenant_id"],
            "caller_id": None,
            "scope_key": f"tenant:{target['tenant_id']}",
        },
        target,
    ]
    fragment = {
        "scope": target,
        "policy_revision": "1",
        "rules": [rule],
        "effective_actions": copy.deepcopy(source["effective_actions"]),
    }
    rbac_input = {
        "scope": copy.deepcopy(target),
        "role_definitions": copy.deepcopy(source["role_definitions"]),
        "role_bindings": copy.deepcopy(source["role_bindings"]),
    }

    def dependency(fragment: dict, rbac_input: dict) -> dict:
        return {
            "scope": copy.deepcopy(fragment["scope"]),
            "revision": "1",
            "digest": _domain_digest(
                "omni.foundation.policy-fragment.v1", _s05_04_normalized_fragment(fragment)
            ),
            "rbac_input_digest": _domain_digest(
                "omni.foundation.rbac-input.v1",
                {
                    "role_bindings": copy.deepcopy(rbac_input["role_bindings"]),
                    "role_definitions": copy.deepcopy(rbac_input["role_definitions"]),
                },
            ),
        }

    fragments = [
        {"scope": scope, "policy_revision": "1", "rules": [], "effective_actions": []}
        for scope in layers[:-1]
    ] + [fragment]
    inputs = [
        {"scope": copy.deepcopy(scope), "role_definitions": [], "role_bindings": []}
        for scope in layers[:-1]
    ] + [rbac_input]
    dependencies = [
        dependency(item, source_input) for item, source_input in zip(fragments, inputs, strict=True)
    ]
    compile_value = _s05_04_compile_request()["value"]
    compile_value.update(
        {
            "scope": target,
            "policy_dependencies": dependencies,
            "fragments": fragments,
            "rbac_inputs": inputs,
        }
    )
    compiled_bundle = foundation_sdk.execute_policy_operation(
        _raw({"operation": "policy_bundle_compile", "value": compile_value})
    )
    assert compiled_bundle["accepted"] is True, compiled_bundle
    bundle = json.loads(bytes.fromhex(compiled_bundle["canonical_hex"]))
    assert bundle["required_features"] == markers
    assert bundle["rbac_input_digest"] == _domain_digest(
        "omni.foundation.policy-rbac-inputs.v1",
        [
            {"role_bindings": [], "role_definitions": [], "scope": scope}
            for scope in layers[:-1]
        ]
        + [
            {
                "role_bindings": copy.deepcopy(source["role_bindings"]),
                "role_definitions": copy.deepcopy(source["role_definitions"]),
                "scope": target,
            }
        ],
    )

    def context(damaged: dict) -> dict:
        return {
            "operation": "policy_bundle_provenance_validate",
            "value": {
                "schema": "omni.foundation.policy-bundle-validation-context.v1",
                "contract_version": "1.0",
                "available_features": list(markers),
                "bundle": damaged,
                "effective_now": S05_04_NOW,
                "fragments": fragments,
                "input_windows": [dict(S05_04_WINDOW)],
                "manifest_actions": {S05_04_ACTION: S05_04_MANIFEST},
                "rbac_inputs": inputs,
                "resource_attribute_type_map": {},
                "resource_attribute_types": [S05_04_RESOURCE],
            },
        }

    accepted = foundation_sdk.execute_policy_operation(_raw(context(bundle)))
    proof, _ = _s05_04_expected_proof(bundle, available=list(markers))
    assert accepted["accepted"] is True, accepted
    assert accepted["proof_kind"] == "PROVENANCE"
    assert accepted["provenance_proof"] == proof
    assert proof["source_digests"] == [item["digest"] for item in dependencies]
    for mutate in (
        lambda r: r["rules"][0].__setitem__("source_role_binding_id", "ghost"),
        lambda r: r["rules"][0].__setitem__("source_permission_id", "ghost"),
        lambda r: r["rules"][0].__setitem__("source_role_definition_revision", "2"),
        lambda r: r["rules"][0].__setitem__("rule_revision", "2"),
        lambda r: r["rules"][0].__setitem__("rule_id", "rb-" + "0" * 64),
        lambda r: r["rules"][0].__setitem__("source_digest", "sha256:" + "0" * 64),
    ):
        damaged = copy.deepcopy(bundle)
        mutate(damaged)
        _s05_04_seal(damaged)
        result = foundation_sdk.execute_policy_operation(_raw(context(damaged)))
        assert result == _rejected_result(
            "policy_bundle_provenance_validate", "integrity_error"
        ), mutate


def test_s05_04_data_scope_digest_is_checked_only_with_a_type_map() -> None:
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            _literal("STRING", "acme"),
        ],
    }
    fragment = _s05_04_fragment()
    fragment["rules"][0]["data_scope"] = _data_scope(expression=expression, features=[])
    fragment["rules"][0]["data_scope"]["scope_digest"] = "sha256:" + "0" * 64
    # No reader type map: the DataScope is normalized, its scope digest is not.
    digested = foundation_sdk.execute_policy_operation(
        _raw({"operation": "policy_fragment_digest", "value": fragment})
    )
    assert digested["accepted"] is True, digested
    assert digested["digest"] == _domain_digest(
        "omni.foundation.policy-fragment.v1", _s05_04_normalized_fragment(fragment)
    )
    # Compile owns a type map, so the same DataScope fails its digest preimage.
    request = _s05_04_compile_request()
    request["value"]["fragments"] = [fragment]
    request["value"]["policy_dependencies"] = [_s05_04_dependency(fragment)]
    assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(
        "policy_bundle_compile", "integrity_error"
    )


def test_s05_05_removed_alias_stays_unrouted_and_stage_is_exact() -> None:
    bundle = _s05_04_compiled_bundle()
    for raw in (
        _raw({"operation": "policy_bundle_validate", "value": bundle}),
        b'{"operation":"policy_bundle_validate","operation":"policy_bundle_self_validate","value":{}}',
    ):
        assert foundation_sdk.execute_policy_operation(raw) == UNKNOWN_RESULT
    for operation in (
        "authorization_data_scope_validate",
        "delegation_constraints_validate",
        "policy_decision",
        "policy_head_validate",
    ):
        result = foundation_sdk.execute_policy_operation(_raw({"operation": operation, "value": {}}))
        assert result == _rejected_result(operation)
        assert operation in policy_module._stage_operations()
    assert len(policy_module._stage_operations()) == 18
    assert not hasattr(foundation_sdk, "policy_bundle_validate")
    assert "policy_bundle_validate" not in foundation_sdk.__all__


def test_s05_04_work_units_follow_the_registry_formula() -> None:
    compile_request = _s05_04_compile_request()
    fragment_request = {"operation": "policy_fragment_digest", "value": _s05_04_fragment()}
    self_request = {"operation": "policy_bundle_self_validate", "value": _s05_04_compiled_bundle()}
    provenance_request = _s05_04_provenance_request(self_request["value"])
    # Two rules x one action, one effective action, no conditions; the
    # op_nodes argument is ignored because only rule conditions count.
    assert policy_module._work_units(fragment_request, 100, 999) == 100 + 2 * 2 + 2 * 1 + 2
    assert policy_module._work_units(self_request, 100, 999) == 100 + 2 * 2 + 2 * 1 + (1 + 2)
    # Compile and provenance add the dependency, manifest map and RBAC terms.
    assert policy_module._work_units(compile_request, 100, 999) == 100 + 2 * 2 + 2 * 1 + (1 + 2 + 1)
    assert policy_module._work_units(provenance_request, 100, 999) == 100 + 2 * 2 + 2 * 1 + (1 + 2 + 1)
    conditions = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            _literal("STRING", "acme"),
        ],
    }
    fragment_request["value"]["rules"][0]["conditions"] = conditions
    compile_request["value"]["fragments"][0]["rules"][0]["conditions"] = conditions
    self_request["value"]["rules"][0]["conditions"] = conditions
    assert policy_module._work_units(fragment_request, 100, 999) == 100 + 1 + 2 * 2 + 2 * 1 + 2
    assert policy_module._work_units(compile_request, 100, 999) == 100 + 1 + 2 * 2 + 2 * 1 + (1 + 2 + 1)
    assert policy_module._work_units(self_request, 100, 999) == 100 + 1 + 2 * 2 + 2 * 1 + (1 + 2)
    # A DataScope expression is budgeted locally, never as a policy_expr node.
    scoped = copy.deepcopy(fragment_request)
    scoped["value"]["rules"][0]["conditions"] = None
    scoped["value"]["rules"][0]["data_scope"] = _data_scope(expression=conditions, features=[])
    assert policy_module._work_units(scoped, 100, 999) == 100 + 2 * 2 + 2 * 1 + 2


def test_s05_04_aggregate_budget_boundaries_use_the_injected_clock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    limits = _catalog()["policy_budget_profiles"]["S05_OPERATION_BUDGET_V1"]["limits"]
    body = _raw({"operation": "policy_fragment_digest", "value": _s05_04_fragment()})
    expected = foundation_sdk.execute_policy_operation(body)
    assert expected["accepted"] is True, expected
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: 0.0)
    exact = body + b" " * (limits["request_bytes"] - len(body))
    accepted = foundation_sdk.execute_policy_operation(exact)
    assert accepted["accepted"] is True, accepted
    assert accepted["digest"] == expected["digest"]
    assert foundation_sdk.execute_policy_operation(exact + b" ") == _rejected_result(
        "policy_fragment_digest"
    )
    requests = [
        {"operation": "policy_fragment_digest", "value": _s05_04_fragment()},
        {"operation": "policy_bundle_self_validate", "value": _s05_04_compiled_bundle()},
        _s05_04_compile_request(),
        _s05_04_provenance_request(_s05_04_compiled_bundle()),
    ]
    for request in requests:
        operation = request["operation"]
        ticks = iter([0.0] + [0.050] * 20)
        monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: next(ticks))
        at_limit = foundation_sdk.execute_policy_operation(_raw(request))
        assert at_limit["accepted"] is True, at_limit
        ticks = iter([0.0] + [0.051] * 20)
        assert foundation_sdk.execute_policy_operation(_raw(request)) == _rejected_result(operation)
    assert not hasattr(policy_module, "_TEST_RUNTIME_FAULT")


def test_s05_04_runtime_fault_maps_to_internal_after_schema_and_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert not hasattr(policy_module, "_TEST_RUNTIME_FAULT")
    assert not hasattr(foundation_sdk, "_TEST_RUNTIME_FAULT")
    request = _s05_04_compile_request()
    result = _run_with_runtime_fault(_raw(request), "injected evaluator fault")
    assert result == _rejected_result("policy_bundle_compile", "internal")
    policy_module._validate_schema(result, "PolicyOperationResult")
    # Schema and budget rejections still precede the injected fault.
    del request["value"]["effective_now"]
    assert _run_with_runtime_fault(
        _raw(request), "injected evaluator fault"
    ) == _rejected_result("policy_bundle_compile")
    ticks = iter([0.0, 0.2])
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: next(ticks))
    assert _run_with_runtime_fault(
        _raw(_s05_04_compile_request()), "injected evaluator fault"
    ) == _rejected_result("policy_bundle_compile")


def test_s05_04_factory_hook_runs_only_after_schema_and_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = _s05_04_compile_request()
    calls: list[str] = []
    dispatcher = policy_module.create_policy_operation_dispatcher(
        before_execution=lambda: calls.append("before")
    )
    invalid = copy.deepcopy(body)
    del invalid["value"]["effective_now"]
    assert dispatcher(_raw(invalid)) == _rejected_result("policy_bundle_compile")
    ticks = iter([0.0, 0.2])
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: next(ticks))
    assert dispatcher(_raw(body)) == _rejected_result("policy_bundle_compile")
    assert calls == []
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: 0.0)
    accepted = dispatcher(_raw(body))
    assert accepted["accepted"] is True
    assert calls == ["before"]


def test_removed_runtime_fault_state_cannot_affect_public_dispatcher(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = _raw(_s05_04_compile_request())
    expected = foundation_sdk.execute_policy_operation(raw)
    assert expected["accepted"] is True
    with monkeypatch.context() as scoped:
        scoped.setattr(
            policy_module,
            "_TEST_RUNTIME_FAULT",
            "legacy module state",
            raising=False,
        )
        scoped.setenv("FOUNDATION_POLICY_TEST_RUNTIME_FAULT", "legacy environment state")
        assert foundation_sdk.execute_policy_operation(raw) == expected
    assert not hasattr(policy_module, "_TEST_RUNTIME_FAULT")


# ---------------------------------------------------------------------------
# S05-05: authorization, delegation, decision and head validation.
# ---------------------------------------------------------------------------

S05_05_OPERATIONS = {
    "authorization_data_scope_validate",
    "delegation_constraints_validate",
    "policy_decision",
    "policy_head_validate",
}
S05_05_VECTOR_IDS = tuple(
    item["vector_id"]
    for item in _policy_vectors()["vectors"]
    if item["operation"] in S05_05_OPERATIONS
)


def _s05_05_vector_request(vector_id: str) -> tuple[dict, dict]:
    document = _policy_vectors()
    vector = next(item for item in document["vectors"] if item["vector_id"] == vector_id)
    source = vector["input"]
    value = (
        copy.deepcopy(document["values"][source["value_ref"]])
        if "value_ref" in source
        else copy.deepcopy(source["value"])
    )
    for mutation in source.get("mutations", []):
        _apply_mutation(value, mutation)
    operation = vector["operation"]
    if operation == "policy_decision":
        value["resource_attribute_type_map"] = value.pop(
            "resource_attribute_types", {}
        )
        value["max_duration_ms"] = 10
        value["max_instructions"] = 4096
    elif operation == "delegation_constraints_validate":
        value["effective_now"] = S05_04_NOW
        value["resource_attribute_type_map"] = {}
    elif operation == "authorization_data_scope_validate":
        value["effective_now"] = S05_04_NOW
        value["resource_attribute_type_map"] = {"owner_id": "STRING"}
    return {"operation": operation, **value}, vector["expected"]


def _s05_05_decision_request(bundle: dict | None = None, **overrides) -> dict:
    request = {
        "operation": "policy_decision",
        "effective_now": S05_04_NOW,
        "environment": {
            "actor": {"membership_active": True, "user_id": "u1"},
            "caller": {"caller_id": "portal"},
            "request": {
                "action": S05_04_ACTION,
                "resource_type": S05_04_RESOURCE,
            },
            "tenant": {"tenant_id": "acme"},
        },
        "max_duration_ms": 10,
        "max_instructions": 4096,
        "resource_attribute_type_map": {},
        "value": copy.deepcopy(bundle or _s05_04_compiled_bundle()),
    }
    request.update(overrides)
    return request


def _reseal_data_scope(scope: dict) -> dict:
    scope["scope_digest"] = _domain_digest(
        "omni.foundation.data-scope.v1",
        {key: item for key, item in scope.items() if key != "scope_digest"},
    )
    return scope


def _reseal_bundle_features(bundle: dict) -> dict:
    for rule in bundle["rules"]:
        rule["actions"] = _canonical_sorted(rule["actions"])
        rule["resource_types"] = _canonical_sorted(rule["resource_types"])
        rule["module_ids"] = _canonical_sorted(rule.get("module_ids", []))
        rule["required_features"] = _canonical_sorted(
            rule["required_features"]
        )
        if rule["field_projection"] is not None:
            rule["field_projection"]["fields"] = _canonical_sorted(
                rule["field_projection"]["fields"]
            )
    bundle["rules"] = _canonical_sorted(bundle["rules"])
    for descriptor in bundle["effective_actions"]:
        projection = descriptor["approval_request_field_projection"]
        if projection is not None:
            projection["fields"] = _canonical_sorted(projection["fields"])
    bundle["effective_actions"] = _canonical_sorted(
        bundle["effective_actions"]
    )
    bundle["required_features"] = sorted(
        {feature for rule in bundle["rules"] for feature in rule["required_features"]}
    )
    return _s05_04_seal(bundle)


def _s05_05_baseline(
    *,
    action: str = S05_04_ACTION,
    data_scope: dict | None = None,
    field_projection: dict | None = None,
    not_after: str = "2026-11-26T00:00:00.000Z",
) -> dict:
    value = copy.deepcopy(_policy_vectors()["values"]["auth_input"]["value"])
    value["action"] = action
    value["resource"]["resource_type"] = S05_04_RESOURCE
    value["data_scope"] = copy.deepcopy(data_scope)
    value["data_scope_digest"] = (
        None if data_scope is None else data_scope["scope_digest"]
    )
    value["field_projection"] = copy.deepcopy(field_projection)
    value["field_projection_digest"] = (
        None
        if field_projection is None
        else _domain_digest(
            "omni.foundation.field-projection.v1", field_projection
        )
    )
    value["not_after"] = not_after
    return value


def _s05_05_delegation_request(**overrides) -> dict:
    value = copy.deepcopy(_policy_vectors()["values"]["delegation_input"])
    request = {
        "operation": "delegation_constraints_validate",
        "effective_now": S05_04_NOW,
        "resource_attribute_type_map": {},
        **value,
    }
    request.update(overrides)
    return request


def _s05_05_authorization_request(**overrides) -> dict:
    value = copy.deepcopy(_policy_vectors()["values"]["auth_input"])
    request = {
        "operation": "authorization_data_scope_validate",
        "effective_now": S05_04_NOW,
        "resource_attribute_type_map": {"owner_id": "STRING"},
        **value,
    }
    request.update(overrides)
    return request


def _seal_head(head: dict) -> dict:
    head["head_digest"] = _domain_digest(
        "omni.foundation.policy-head.v1",
        {
            key: item
            for key, item in head.items()
            if key not in {"head_digest", "head_signatures"}
        },
    )
    return head


@pytest.mark.parametrize("vector_id", S05_05_VECTOR_IDS)
def test_s05_05_frozen_operation_vectors_match_generated_golden(vector_id: str) -> None:
    request, expected = _s05_05_vector_request(vector_id)
    result = foundation_sdk.execute_policy_operation(_raw(request))
    assert result["operation"] == request["operation"]
    assert result["accepted"] is expected["accepted"], (vector_id, result)
    assert result["error_code"] == expected["error_code"]
    if expected["accepted"]:
        assert result["canonical_hex"] == expected["canonical_hex"]
        assert result["digest"] == expected.get("digest")
        assert result["suppressed_effects"] == []
    else:
        assert result == _rejected_result(
            request["operation"], expected["error_code"]
        )
    policy_module._validate_schema(result, "PolicyOperationResult")


def test_s05_05_decision_feature_closure_is_a_subset_and_revision_uses_data_scope() -> None:
    extra = _s05_04_compiled_bundle()
    extra["rules"][0]["required_features"] = ["policy-ast-v1"]
    _reseal_bundle_features(extra)
    accepted = foundation_sdk.execute_policy_operation(
        _raw(_s05_05_decision_request(extra))
    )
    assert accepted["accepted"] is True, accepted

    missing = _s05_04_compiled_bundle()
    missing["rules"][0]["conditions"] = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
            _literal("STRING", "u1"),
        ],
    }
    missing["rules"][0]["required_features"] = []
    missing["required_features"] = ["resource-attributes-v1"]
    _reseal_bundle_features(missing)
    missing_request = _s05_05_decision_request(missing)
    missing_request["resource_attribute_type_map"] = {"owner_id": "STRING"}
    missing_request["environment"]["resource_attribute"] = {"owner_id": "u1"}
    assert foundation_sdk.execute_policy_operation(
        _raw(missing_request)
    ) == _rejected_result("policy_decision", "integrity_error")

    revision = _s05_04_compiled_bundle()
    scope = _data_scope(
        expression={
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
                _literal("STRING", "acme"),
            ],
        },
        features=[],
    )
    scope["policy_revision"] = "2"
    _reseal_data_scope(scope)
    revision["rules"][0]["data_scope"] = scope
    _reseal_bundle_features(revision)
    assert foundation_sdk.execute_policy_operation(
        _raw(_s05_05_decision_request(revision))
    ) == _rejected_result("policy_decision", "revision_conflict")


def test_s05_05_decision_projection_intersection_and_data_scope_set_semantics() -> None:
    bundle = _s05_04_compiled_bundle()
    tenant_scope = _data_scope(
        expression={
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
                _literal("STRING", "acme"),
            ],
        },
        features=[],
    )
    caller_scope = _data_scope(
        expression={
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "CALLER", "name": "caller_id"},
                _literal("STRING", "portal"),
            ],
        },
        features=[],
    )
    caller_scope["scope_id"] = "scope-caller"
    _reseal_data_scope(caller_scope)
    third = copy.deepcopy(bundle["rules"][0])
    third["rule_id"] = "direct-third"
    bundle["rules"] = [bundle["rules"][0], bundle["rules"][1], third]
    for rule, scope, fields in zip(
        bundle["rules"],
        (tenant_scope, tenant_scope, caller_scope),
        (["alpha", "beta"], ["beta", "gamma"], ["beta", "delta"]),
        strict=True,
    ):
        rule["effect"] = "ALLOW"
        rule["data_scope"] = copy.deepcopy(scope)
        rule["field_projection"] = {"fields": fields}
        rule["required_features"] = []
    _reseal_bundle_features(bundle)
    result = foundation_sdk.execute_policy_operation(
        _raw(_s05_05_decision_request(bundle))
    )
    assert result["accepted"] is True, result
    assert result["decision"] == "ALLOW"
    assert result["matched_rule_ids"] == [
        "direct-approve",
        "direct-read",
        "direct-third",
    ]
    subject = _canonical_json(result)
    assert subject["field_projection"] == {"fields": ["beta"]}
    assert len(subject["data_scopes"]) == 2
    assert [item["scope_id"] for item in subject["data_scopes"]] == [
        "scope-caller",
        "scope-test",
    ]

    disjoint = _s05_04_compiled_bundle()
    for rule, fields in zip(
        disjoint["rules"], (["alpha"], ["beta"]), strict=True
    ):
        rule["effect"] = "ALLOW"
        rule["field_projection"] = {"fields": fields}
        rule["required_features"] = []
    _reseal_bundle_features(disjoint)
    empty = foundation_sdk.execute_policy_operation(
        _raw(_s05_05_decision_request(disjoint))
    )
    assert empty["accepted"] is True, empty
    assert empty["decision"] == "ALLOW"
    assert _canonical_json(empty)["field_projection"] == {"fields": []}


def test_s05_05_decision_authorization_baseline_is_checked_per_allow_rule() -> None:
    projection = {"fields": ["owner_id"]}
    data_scope = copy.deepcopy(
        _policy_vectors()["values"]["auth_input"]["value"]["data_scope"]
    )
    accepted = foundation_sdk.execute_policy_operation(
        _raw(
            _s05_05_decision_request(
                authorization_baseline=_s05_05_baseline()
            )
        )
    )
    assert accepted["accepted"] is True, accepted

    for baseline in (
        _s05_05_baseline(action="urn:omni:action:acme.report:write"),
        _s05_05_baseline(field_projection=projection),
        _s05_05_baseline(data_scope=data_scope),
        _s05_05_baseline(not_after="2026-11-25T23:59:59.999Z"),
    ):
        assert foundation_sdk.execute_policy_operation(
            _raw(
                _s05_05_decision_request(authorization_baseline=baseline)
            )
        ) == _rejected_result("policy_decision", "forbidden")

    denied = _s05_04_compiled_bundle()
    for rule in denied["rules"]:
        rule["effect"] = "DENY"
        rule["required_features"] = []
    _reseal_bundle_features(denied)
    no_allow = foundation_sdk.execute_policy_operation(
        _raw(
            _s05_05_decision_request(
                denied,
                authorization_baseline=_s05_05_baseline(
                    action="urn:omni:action:acme.report:write"
                ),
            )
        )
    )
    assert no_allow["accepted"] is True
    assert no_allow["decision"] == "DENY"


def test_s05_05_decision_error_precedence_and_fault_injection() -> None:
    damaged = _s05_04_compiled_bundle()
    damaged["content_digest"] = "sha256:" + "0" * 64
    integrity = _s05_05_decision_request(
        damaged, effective_now="2026-11-26T00:00:00.000Z"
    )
    assert foundation_sdk.execute_policy_operation(
        _raw(integrity)
    ) == _rejected_result("policy_decision", "integrity_error")

    widening = _s05_05_decision_request(
        authorization_baseline=_s05_05_baseline(
            field_projection={"fields": ["owner_id"]}
        ),
        effective_now="2026-11-26T00:00:00.000Z",
    )
    assert foundation_sdk.execute_policy_operation(
        _raw(widening)
    ) == _rejected_result("policy_decision", "snapshot_stale")

    runtime = _s05_04_compiled_bundle()
    for rule in runtime["rules"]:
        rule["effect"] = "ALLOW"
        rule["required_features"] = []
    runtime["rules"][0]["conditions"] = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
            _literal("STRING", "u1"),
        ],
    }
    runtime["rules"][0]["required_features"] = ["resource-attributes-v1"]
    _reseal_bundle_features(runtime)
    runtime_request = _s05_05_decision_request(
        runtime,
        authorization_baseline=_s05_05_baseline(
            field_projection={"fields": ["owner_id"]}
        ),
    )
    runtime_request["resource_attribute_type_map"] = {"owner_id": "STRING"}
    assert foundation_sdk.execute_policy_operation(
        _raw(runtime_request)
    ) == _rejected_result("policy_decision", "forbidden")

    normal = _s05_05_decision_request()
    assert _run_with_runtime_fault(
        _raw(normal), {"kind": "authorization_widening"}
    ) == _rejected_result("policy_decision", "forbidden")
    denied = _run_with_runtime_fault(_raw(normal), "other fault")
    assert denied["accepted"] is True
    assert denied["decision"] == "DENY"
    assert denied["matched_rule_ids"] == []
    assert _canonical_json(denied)["error"] == "injected runtime evaluation fault"
    assert _run_with_runtime_fault(
        _raw(integrity), {"kind": "authorization_widening"}
    ) == _rejected_result("policy_decision", "integrity_error")
    assert _run_with_runtime_fault(
        _raw(widening), {"kind": "authorization_widening"}
    ) == _rejected_result("policy_decision", "snapshot_stale")


def test_s05_05_decision_factory_hook_runs_after_real_rank_eleven() -> None:
    calls: list[str] = []
    dispatcher = policy_module.create_policy_operation_dispatcher(
        after_authorization=lambda: calls.append("after") or {"kind": "authorization_widening"}
    )
    normal = _s05_05_decision_request()
    assert dispatcher(_raw(normal)) == _rejected_result("policy_decision", "forbidden")
    assert calls == ["after"]
    calls.clear()
    runtime = _s05_04_compiled_bundle()
    for rule in runtime["rules"]:
        rule["effect"] = "ALLOW"
        rule["required_features"] = []
    runtime["rules"][0]["conditions"] = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
            _literal("STRING", "u1"),
        ],
    }
    runtime["rules"][0]["required_features"] = ["resource-attributes-v1"]
    _reseal_bundle_features(runtime)
    widening = _s05_05_decision_request(
        runtime,
        authorization_baseline=_s05_05_baseline(
            field_projection={"fields": ["owner_id"]}
        ),
    )
    widening["resource_attribute_type_map"] = {"owner_id": "STRING"}
    assert dispatcher(_raw(widening)) == _rejected_result("policy_decision", "forbidden")
    assert calls == []
    calls.clear()
    stale = _s05_05_decision_request(effective_now="2026-11-24T00:00:00.000Z")
    assert dispatcher(_raw(stale)) == _rejected_result(
        "policy_decision", "snapshot_stale"
    )
    assert calls == []


def test_removed_runtime_fault_state_cannot_affect_public_decision(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = _raw(_s05_05_decision_request())
    expected = foundation_sdk.execute_policy_operation(raw)
    assert expected["accepted"] is True
    with monkeypatch.context() as scoped:
        scoped.setattr(
            policy_module,
            "_TEST_RUNTIME_FAULT",
            {"kind": "authorization_widening"},
            raising=False,
        )
        assert foundation_sdk.execute_policy_operation(raw) == expected
    assert not hasattr(policy_module, "_TEST_RUNTIME_FAULT")


def test_s05_05_delegation_time_window_boundaries() -> None:
    assert foundation_sdk.execute_policy_operation(
        _raw(_s05_05_delegation_request())
    )["accepted"] is True
    assert foundation_sdk.execute_policy_operation(
        _raw(
            _s05_05_delegation_request(not_before=S05_04_NOW)
        )
    )["accepted"] is True
    for request in (
        _s05_05_delegation_request(
            not_before="2026-11-25T12:00:00.001Z"
        ),
        _s05_05_delegation_request(expires_at=S05_04_NOW),
        _s05_05_delegation_request(
            expires_at="2026-11-25T11:59:59.999Z"
        ),
    ):
        assert foundation_sdk.execute_policy_operation(
            _raw(request)
        ) == _rejected_result(
            "delegation_constraints_validate", "snapshot_stale"
        )
    assert foundation_sdk.execute_policy_operation(
        _raw(
            _s05_05_delegation_request(
                not_before="2026-11-25T13:00:00.000Z",
                expires_at=S05_04_NOW,
            )
        )
    ) == _rejected_result("delegation_constraints_validate")


def test_s05_05_delegation_attenuation_and_error_precedence() -> None:
    base = _s05_05_delegation_request()
    parent_constraint = copy.deepcopy(base["resource_constraints"])
    extra = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "CALLER", "name": "caller_id"},
            _literal("STRING", "portal"),
        ],
    }
    and_constraint = {
        "op": "AND",
        "args": _canonical_sorted(
            [copy.deepcopy(parent_constraint), copy.deepcopy(extra)]
        ),
    }
    or_constraint = {
        "op": "OR",
        "args": _canonical_sorted(
            [copy.deepcopy(parent_constraint), copy.deepcopy(extra)]
        ),
    }
    for request in (
        {**base, "parent_resource_constraints": None},
        {**base, "parent_resource_constraints": parent_constraint},
        {
            **base,
            "parent_resource_constraints": parent_constraint,
            "resource_constraints": and_constraint,
        },
    ):
        assert foundation_sdk.execute_policy_operation(
            _raw(request)
        )["accepted"] is True

    parent_scope = copy.deepcopy(base["data_scope"])
    child_scope = copy.deepcopy(parent_scope)
    child_scope["scope_id"] = "tenant-scope-child"
    child_scope["expression"] = {
        "op": "AND",
        "args": _canonical_sorted(
            [copy.deepcopy(parent_scope["expression"]), copy.deepcopy(extra)]
        ),
    }
    _reseal_data_scope(child_scope)
    narrowed = {
        **base,
        "parent_data_scope": parent_scope,
        "data_scope": child_scope,
        "data_scope_digest": child_scope["scope_digest"],
    }
    assert foundation_sdk.execute_policy_operation(
        _raw(narrowed)
    )["accepted"] is True

    widened_scope = copy.deepcopy(child_scope)
    widened_scope["resource_type"] = "urn:omni:resource:acme.report:other"
    _reseal_data_scope(widened_scope)
    for request in (
        {
            **base,
            "parent_resource_constraints": parent_constraint,
            "resource_constraints": or_constraint,
        },
        {
            **base,
            "parent_data_scope": parent_scope,
            "data_scope": widened_scope,
            "data_scope_digest": widened_scope["scope_digest"],
        },
    ):
        assert foundation_sdk.execute_policy_operation(
            _raw(request)
        ) == _rejected_result(
            "delegation_constraints_validate", "forbidden"
        )

    integrity = {
        **base,
        "data_scope_digest": "sha256:" + "0" * 64,
        "parent_resource_constraints": parent_constraint,
        "resource_constraints": or_constraint,
    }
    assert foundation_sdk.execute_policy_operation(
        _raw(integrity)
    ) == _rejected_result(
        "delegation_constraints_validate", "integrity_error"
    )
    stale = {
        **base,
        "expires_at": S05_04_NOW,
        "parent_resource_constraints": parent_constraint,
        "resource_constraints": or_constraint,
    }
    assert foundation_sdk.execute_policy_operation(
        _raw(stale)
    ) == _rejected_result(
        "delegation_constraints_validate", "snapshot_stale"
    )


def test_s05_05_authorization_integrity_and_forbidden_are_reachable() -> None:
    accepted = foundation_sdk.execute_policy_operation(
        _raw(_s05_05_authorization_request())
    )
    assert accepted["accepted"] is True, accepted

    action = _s05_05_authorization_request()
    action["value"]["action"] = "urn:omni:action:acme.report:write"
    resource = _s05_05_authorization_request()
    resource["resource_descriptor"]["resource_type"] = (
        "urn:omni:resource:acme.report:other"
    )
    selector = _s05_05_authorization_request()
    selector["expected_resource_instance_digest"] = "sha256:" + "9" * 64
    data_scope = _s05_05_authorization_request()
    data_scope["value"]["data_scope_digest"] = "sha256:" + "0" * 64
    projection = _s05_05_authorization_request()
    projection["value"]["field_projection"] = {"fields": ["secret"]}
    projection["value"]["field_projection_digest"] = _domain_digest(
        "omni.foundation.field-projection.v1", {"fields": ["secret"]}
    )
    type_map = _s05_05_authorization_request()
    type_map["resource_attribute_type_map"]["unused"] = "NUMBER"
    for request in (action, resource, selector, data_scope, projection, type_map):
        assert foundation_sdk.execute_policy_operation(
            _raw(request)
        ) == _rejected_result(
            "authorization_data_scope_validate", "integrity_error"
        )

    freshness = _s05_05_authorization_request()
    freshness["effective_action"]["effective_category"] = "LOCAL_WRITE"
    freshness["effective_action"]["action_descriptor_digest"] = _domain_digest(
        "omni.foundation.effective-action-descriptor.v1",
        {
            key: item
            for key, item in freshness["effective_action"].items()
            if key != "action_descriptor_digest"
        },
    )
    assert foundation_sdk.execute_policy_operation(
        _raw(freshness)
    ) == _rejected_result(
        "authorization_data_scope_validate", "forbidden"
    )

    approval = _s05_05_authorization_request()
    approval["effective_action"]["effective_category"] = "CRITICAL_APPROVAL"
    approval["effective_action"]["action_descriptor_digest"] = _domain_digest(
        "omni.foundation.effective-action-descriptor.v1",
        {
            key: item
            for key, item in approval["effective_action"].items()
            if key != "action_descriptor_digest"
        },
    )
    approval["value"]["effective_freshness_class"] = "CRITICAL_APPROVAL"
    approval["value"]["approval_required"] = False
    assert foundation_sdk.execute_policy_operation(
        _raw(approval)
    ) == _rejected_result(
        "authorization_data_scope_validate", "forbidden"
    )

    stale = copy.deepcopy(freshness)
    stale["effective_now"] = stale["value"]["not_after"]
    assert foundation_sdk.execute_policy_operation(
        _raw(stale)
    ) == _rejected_result(
        "authorization_data_scope_validate", "snapshot_stale"
    )

    unknown = _s05_05_authorization_request()
    unknown["value"]["data_scope"]["required_features"] = [
        "not-a-catalog-feature-v1"
    ]
    assert foundation_sdk.execute_policy_operation(
        _raw(unknown)
    ) == _rejected_result("authorization_data_scope_validate")


def test_s05_05_context_envelope_accepts_the_valid_authorization_data_scope() -> None:
    value = copy.deepcopy(_policy_vectors()["values"]["auth_input"])
    material = foundation_sdk.validate_authorization_scope(
        value["value"],
        effective_action=value["effective_action"],
        resource_descriptor=value["resource_descriptor"],
        declared_fields=value["declared_fields"],
        expected_resource_instance_digest=value[
            "expected_resource_instance_digest"
        ],
    )
    assert material.digest == (
        "sha256:9eaadc7b181de81c0bff355d6991d7403ddeed09f235503a833b7ee98c731c4a"
    )
    assert material.value["data_scope"]["scope_id"] == "owner-scope"


def test_s05_05_head_revision_replay_and_strict_increment() -> None:
    transition, _ = _s05_05_vector_request("policy.head.accept.transition")
    previous = copy.deepcopy(transition["previous"])
    value = copy.deepcopy(transition["value"])

    assert foundation_sdk.execute_policy_operation(
        _raw({"operation": "policy_head_validate", "value": value})
    )["accepted"] is True
    assert foundation_sdk.execute_policy_operation(
        _raw(
            {
                "operation": "policy_head_validate",
                "value": copy.deepcopy(previous),
                "previous": copy.deepcopy(previous),
            }
        )
    )["accepted"] is True

    replay = copy.deepcopy(previous)
    replay["head_signatures"] = ["D.E.F"]
    assert foundation_sdk.execute_policy_operation(
        _raw(
            {
                "operation": "policy_head_validate",
                "value": replay,
                "previous": previous,
            }
        )
    ) == _rejected_result("policy_head_validate", "revision_conflict")

    skipped = copy.deepcopy(value)
    skipped["head_revision"] = "2"
    _seal_head(skipped)
    assert foundation_sdk.execute_policy_operation(
        _raw(
            {
                "operation": "policy_head_validate",
                "value": skipped,
                "previous": previous,
            }
        )
    ) == _rejected_result("policy_head_validate", "revision_conflict")

    damaged = copy.deepcopy(value)
    damaged["head_digest"] = "sha256:" + "0" * 64
    assert foundation_sdk.execute_policy_operation(
        _raw(
            {
                "operation": "policy_head_validate",
                "value": damaged,
                "previous": previous,
            }
        )
    ) == _rejected_result("policy_head_validate", "integrity_error")

    dependency = copy.deepcopy(value)
    dependency["policy_dependencies"][0]["scope"]["scope_key"] = "tenant:acme"
    assert foundation_sdk.execute_policy_operation(
        _raw(
            {
                "operation": "policy_head_validate",
                "value": dependency,
                "previous": previous,
            }
        )
    ) == _rejected_result("policy_head_validate", "integrity_error")


def test_s05_05_work_units_add_the_new_operation_shapes() -> None:
    decision = _s05_05_decision_request()
    conditions = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            _literal("STRING", "acme"),
        ],
    }
    decision["value"]["rules"][0]["conditions"] = conditions
    assert policy_module._work_units(decision, 100, 999) == (
        100
        + 1
        + 2 * len(decision["value"]["rules"])
        + 2 * len(decision["value"]["effective_actions"])
        + len(decision["value"]["policy_dependencies"])
        + sum(len(rule["actions"]) for rule in decision["value"]["rules"])
    )
    authorization = _s05_05_authorization_request()
    assert policy_module._work_units(authorization, 100, 999) == 100 + 999


def test_s05_05_delegation_rejects_a_negated_parent_and_a_drifting_scope_identity() -> None:
    base = _s05_05_delegation_request()
    operation = "delegation_constraints_validate"
    parent_constraint = copy.deepcopy(base["resource_constraints"])
    negated_constraint = {
        "op": "AND",
        "args": _canonical_sorted(
            [
                copy.deepcopy(parent_constraint),
                {"op": "NOT", "args": [copy.deepcopy(parent_constraint)]},
            ]
        ),
    }
    assert foundation_sdk.execute_policy_operation(
        _raw(
            {
                **base,
                "parent_resource_constraints": parent_constraint,
                "resource_constraints": negated_constraint,
            }
        )
    ) == _rejected_result(operation, "forbidden")

    parent_scope = copy.deepcopy(base["data_scope"])
    negated_scope = copy.deepcopy(parent_scope)
    negated_scope["scope_id"] = "tenant-scope-negated"
    negated_scope["expression"] = {
        "op": "AND",
        "args": _canonical_sorted(
            [
                copy.deepcopy(parent_scope["expression"]),
                {"op": "NOT", "args": [copy.deepcopy(parent_scope["expression"])]},
            ]
        ),
    }
    _reseal_data_scope(negated_scope)
    identity_scope = copy.deepcopy(parent_scope)
    identity_scope["scope_id"] = "tenant-scope-identity"
    _reseal_data_scope(identity_scope)
    for child in (negated_scope, identity_scope):
        assert foundation_sdk.execute_policy_operation(
            _raw(
                {
                    **base,
                    "parent_data_scope": parent_scope,
                    "data_scope": child,
                    "data_scope_digest": child["scope_digest"],
                }
            )
        ) == _rejected_result(operation, "forbidden")


def test_s05_05_decision_baseline_rejects_a_negated_parent_and_a_drifting_scope_identity() -> None:
    parent_expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            _literal("STRING", "acme"),
        ],
    }

    def scope(scope_id: str, expression: dict) -> dict:
        return _reseal_data_scope(
            {
                "scope_id": scope_id,
                "resource_type": S05_04_RESOURCE,
                "expression": expression,
                "required_features": [],
                "attribute_schema_digest": "sha256:" + "1" * 64,
                "policy_revision": "1",
            }
        )

    parent = scope("parent-scope", copy.deepcopy(parent_expression))
    negated = scope(
        "child-scope",
        {
            "op": "AND",
            "args": _canonical_sorted(
                [
                    copy.deepcopy(parent_expression),
                    {"op": "NOT", "args": [copy.deepcopy(parent_expression)]},
                ]
            ),
        },
    )
    identity = scope("child-scope", copy.deepcopy(parent_expression))

    for child in (negated, identity):
        bundle = _s05_04_compiled_bundle()
        for rule in bundle["rules"]:
            rule["data_scope"] = copy.deepcopy(child)
            rule["required_features"] = _canonical_sorted(
                list(set(rule["required_features"]) | set(child["required_features"]))
            )
        _reseal_bundle_features(bundle)
        assert foundation_sdk.execute_policy_operation(
            _raw(
                _s05_05_decision_request(
                    bundle,
                    authorization_baseline=_s05_05_baseline(data_scope=parent),
                )
            )
        ) == _rejected_result("policy_decision", "forbidden")


def test_s05_05_decision_rejects_byte_identical_effective_actions_before_relations() -> None:
    body = _s05_05_decision_request()
    duplicated = copy.deepcopy(body)
    duplicated["value"]["effective_actions"].append(
        copy.deepcopy(duplicated["value"]["effective_actions"][0])
    )
    assert foundation_sdk.execute_policy_operation(
        _raw(duplicated)
    ) == _rejected_result("policy_decision", "invalid_request")

    # A conflicting body for one action identity stays an integrity_error.
    conflicting = copy.deepcopy(body)
    other = copy.deepcopy(conflicting["value"]["effective_actions"][0])
    other["effective_max_stale_ms"] = other["effective_max_stale_ms"] + 1
    other["action_descriptor_digest"] = _domain_digest(
        "omni.foundation.effective-action-descriptor.v1",
        {key: item for key, item in other.items() if key != "action_descriptor_digest"},
    )
    conflicting["value"]["effective_actions"].append(other)
    _reseal_bundle_features(conflicting["value"])
    assert foundation_sdk.execute_policy_operation(
        _raw(conflicting)
    ) == _rejected_result("policy_decision", "integrity_error")

