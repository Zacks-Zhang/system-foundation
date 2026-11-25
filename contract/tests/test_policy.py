from __future__ import annotations

import copy
import json

import pytest

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize
from foundation_contract.policy import (
    attenuate_data_scope,
    compile_data_scope,
    compile_policy_bundle,
    compile_policy_fragment,
    data_scope_digest,
    evaluate_policy_expr,
    normalize_policy_expr,
    policy_composition_material,
    policy_expr_digest,
    policy_fragment_digest,
    policy_rbac_inputs_material,
    policy_source_material,
    resolve_data_scope,
    rbac_input_digest,
    run_policy_operation,
    validate_data_scope,
    validate_delegation_constraints,
    validate_hook_expression,
    validate_policy_expr,
    validate_policy_scope,
    validate_role_binding,
    validate_role_definition,
)
from foundation_contract.semantics import domain_separated_digest

CATALOG = __import__("conftest", fromlist=["CATALOG"]).CATALOG
GENERATED = __import__("conftest", fromlist=["GENERATED"]).GENERATED
D0 = "sha256:" + "0" * 64
D1 = "sha256:" + "1" * 64
ACTION = "urn:omni:action:acme.report:read"
RESOURCE = "urn:omni:resource:acme.report:report"
SCOPE = {"scope_type": "CALLER", "tenant_id": "acme", "caller_id": "portal", "scope_key": "caller:acme:portal"}
TENANT_SCOPE = {"scope_type": "TENANT", "tenant_id": "acme", "caller_id": None, "scope_key": "tenant:acme"}
OTHER_SCOPE = {"scope_type": "CALLER", "tenant_id": "other", "caller_id": "portal", "scope_key": "caller:other:portal"}
ENV = {
    "actor": {"actor_kind": "END_USER", "user_id": "u1", "membership_id": "m1", "org_unit_ids": ["ou1"]},
    "delegation": {"leaf_delegation_id": "d1", "root_delegation_id": "d0", "remaining_depth": 1, "chain_digest": D1},
    "tenant": {"tenant_id": "acme"},
    "caller": {"caller_id": "portal", "client_id": "client"},
    "request": {"action": ACTION, "resource_type": RESOURCE, "operation_digest": D1, "request_id": "a" * 32},
    "resource_attribute": {"owner_id": "u1", "labels": ["a", "b"], "score": 3},
    "resource_instance": {"digest": D1},
}


def attr(source: str, name: str) -> dict:
    return {"kind": "ATTR", "source": source, "name": name}


def lit(kind: str, value) -> dict:
    return {"kind": "LITERAL", "type": kind, "value": value}


def expr(op: str, *args: dict) -> dict:
    return {"op": op, "args": list(args)}


def data_scope(
    expression: dict,
    *,
    revision: str = "1",
    required_features: list[str] | None = None,
) -> dict:
    if required_features is None:
        required_features = []
        if "RESOURCE_ATTRIBUTE" in json.dumps(expression):
            required_features.append("resource-attributes-v1")
        if "RESOURCE_INSTANCE" in json.dumps(expression):
            required_features.append("resource-instance-digest-v1")
    body = {
        "scope_id": "scope-one",
        "resource_type": RESOURCE,
        "expression": expression,
        "required_features": required_features,
        "attribute_schema_digest": D1,
        "policy_revision": revision,
    }
    return {**body, "scope_digest": domain_separated_digest("omni.foundation.data-scope.v1", body)}


def role(scope: dict, *, state: str = "ACTIVE", condition: dict | None = None) -> dict:
    return {
        "role_id": "reader",
        "role_revision": "1",
        "scope": copy.deepcopy(scope),
        "state": state,
        "permissions": [{
            "permission_id": "read",
            "actions": [ACTION],
            "resource_types": [RESOURCE],
            "conditions": copy.deepcopy(condition),
            "data_scope": None,
            "field_projection": None,
        }],
        "not_before": None,
        "expires_at": None,
    }


def binding(scope: dict, *, state: str = "ACTIVE") -> dict:
    return {
        "role_binding_id": "read-binding",
        "role_binding_revision": "1",
        "role_id": "reader",
        "role_definition_revision": "1",
        "scope": copy.deepcopy(scope),
        "state": state,
        "principal_selector": {"kind": "USER_ID", "value": "u1"},
        "not_before": None,
        "expires_at": None,
    }


def test_policy_scope_matrix_and_extra_fields() -> None:
    assert validate_policy_scope(SCOPE) == SCOPE
    assert validate_policy_scope({"scope_type": "GLOBAL", "tenant_id": None, "caller_id": None, "scope_key": "global"})
    assert validate_policy_scope(TENANT_SCOPE) == TENANT_SCOPE
    for mutation in (
        {**SCOPE, "scope_key": "global"},
        {**SCOPE, "tenant_id": None},
        {**SCOPE, "unknown": True},
    ):
        with pytest.raises(ContractError):
            validate_policy_scope(mutation)


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        (expr("EQ", attr("TENANT", "tenant_id"), lit("STRING", "acme")), True),
        (expr("NE", attr("CALLER", "caller_id"), lit("STRING", "other")), True),
        (expr("IN", attr("ACTOR", "user_id"), lit("STRING_SET", ["u1", "u2"])), True),
        (expr("NOT_IN", attr("ACTOR", "user_id"), lit("STRING_SET", ["u2"])), True),
        (expr("LT", attr("RESOURCE_ATTRIBUTE", "score"), lit("NUMBER", 4)), True),
        (expr("LE", attr("DELEGATION", "remaining_depth"), lit("NUMBER", 1)), True),
        (expr("GT", lit("NUMBER", 4), attr("RESOURCE_ATTRIBUTE", "score")), True),
        (expr("GE", lit("NUMBER", 3), attr("RESOURCE_ATTRIBUTE", "score")), True),
        (expr("STARTS_WITH", attr("CALLER", "caller_id"), lit("STRING", "por")), True),
        (expr("ENDS_WITH", attr("TENANT", "tenant_id"), lit("STRING", "me")), True),
        (expr("CONTAINS", attr("CALLER", "caller_id"), lit("STRING", "ort")), True),
        (expr("CONTAINS", attr("RESOURCE_ATTRIBUTE", "labels"), lit("STRING", "a")), True),
        (expr("EXISTS", attr("ACTOR", "user_id")), True),
        (expr("TIME_BEFORE", lit("TIME", "2026-01-01T00:00:00.000Z"), lit("TIME", "2026-01-02T00:00:00.000Z")), True),
        (expr("TIME_AFTER", lit("TIME", "2026-01-02T00:00:00.000Z"), lit("TIME", "2026-01-01T00:00:00.000Z")), True),
    ],
)
def test_policy_expr_operator_matrix(expression: dict, expected: bool) -> None:
    assert evaluate_policy_expr(
        expression,
        ENV,
        resource_attribute_types={"owner_id": "STRING", "labels": "STRING_SET", "score": "NUMBER"},
    ) is expected


def test_policy_expr_rejects_unknown_noncanonical_and_type_errors() -> None:
    invalid = [
        expr("ALL", lit("BOOLEAN", True)),
        expr("EQ", attr("TENANT", "unknown"), lit("STRING", "acme")),
        expr("EQ", lit("STRING", "x"), lit("NUMBER", 1)),
    ]
    for value in invalid:
        with pytest.raises(ContractError):
            validate_policy_expr(value)
    left = expr("EQ", attr("TENANT", "tenant_id"), lit("STRING", "acme"))
    right = expr("EQ", attr("CALLER", "caller_id"), lit("STRING", "portal"))
    unsorted = sorted([left, right], key=canonicalize)[::-1]
    with pytest.raises(ContractError):
        validate_policy_expr(expr("AND", *unsorted))
    assert run_policy_operation(
        "policy_expr_validate", expr("AND", *unsorted)
    )["error_code"] == "invalid_request"
    with pytest.raises(ContractError):
        validate_policy_expr(expr("AND", left, left))
    assert run_policy_operation(
        "policy_expr_validate", expr("AND", left, left)
    )["error_code"] == "invalid_request"
    with pytest.raises(ContractError):
        evaluate_policy_expr(
            expr("EQ", attr("RESOURCE_ATTRIBUTE", "missing"), lit("STRING", "x")),
            ENV,
            resource_attribute_types={"missing": "STRING"},
        )


def test_string_set_uses_complete_element_jcs_order_before_digest() -> None:
    value = expr("IN", attr("ACTOR", "user_id"), lit("STRING_SET", ["Z", "\n"]))
    reordered = expr("IN", attr("ACTOR", "user_id"), lit("STRING_SET", ["\n", "Z"]))
    assert normalize_policy_expr(value) == value
    assert validate_policy_expr(value) == value
    assert validate_policy_expr(reordered) == value
    assert normalize_policy_expr(reordered) == value
    assert policy_expr_digest(value) == policy_expr_digest(reordered)
    result = run_policy_operation("policy_expr_validate", reordered)
    assert result["accepted"] is True
    assert result["canonical_hex"] == canonicalize(value).hex()

    scope = data_scope(
        expr("IN", attr("TENANT", "tenant_id"), lit("STRING_SET", ["Z", "\n"]))
    )
    reordered_scope = copy.deepcopy(scope)
    reordered_scope["expression"]["args"][1]["value"] = ["\n", "Z"]
    assert validate_data_scope(reordered_scope) == scope
    result = run_policy_operation("data_scope_validate", reordered_scope)
    assert result["accepted"] is True
    assert result["canonical_hex"] == canonicalize(scope).hex()


def test_policy_expr_budget_boundaries() -> None:
    base = expr("EQ", attr("TENANT", "tenant_id"), lit("STRING", "acme"))
    depth_16 = base
    for _ in range(15):
        depth_16 = expr("NOT", depth_16)
    assert isinstance(evaluate_policy_expr(depth_16, ENV, resource_attribute_types={}), bool)
    with pytest.raises(ContractError):
        validate_policy_expr(expr("NOT", depth_16))
    too_many = [lit("BOOLEAN", True) for _ in range(65)]
    with pytest.raises(ContractError):
        validate_policy_expr(expr("AND", *too_many))


def test_data_scope_is_compiled_before_any_executor_call() -> None:
    scope = data_scope(expr("EQ", attr("RESOURCE_ATTRIBUTE", "owner_id"), lit("STRING", "u1")))
    calls: list[tuple[str, str]] = []

    def execute(plan: dict, operation: str) -> str:
        calls.append(("execute", operation))
        assert plan["scope_digest"] == scope["scope_digest"]
        return operation

    plan = compile_data_scope(
        scope,
        field_mapping={"digest": D1, "fields": {"owner_id": "STRING"}},
        resource_attribute_types={"owner_id": "STRING"},
        available_features=["resource-attributes-v1"],
        expected_resource_type=RESOURCE,
        expected_policy_revision="1",
        operations=["list", "count", "aggregate", "sort", "export", "get"],
    )
    assert calls == []
    assert plan.value["operations"] == ["aggregate", "count", "export", "get", "list", "sort"]
    result = resolve_data_scope(
        scope,
        field_mapping={"digest": D1, "fields": {"owner_id": "STRING"}},
        resource_attribute_types={"owner_id": "STRING"},
        available_features=["resource-attributes-v1"],
        expected_resource_type=RESOURCE,
        expected_policy_revision="1",
        operations=["list", "count"],
        executor=execute,
    )
    assert result["results"] == {"count": "count", "list": "list"}
    assert calls == [("execute", "count"), ("execute", "list")]
    calls.clear()
    with pytest.raises(ContractError):
        resolve_data_scope(
            scope,
            field_mapping={"digest": D0, "fields": {"owner_id": "STRING"}},
            resource_attribute_types={"owner_id": "STRING"},
            available_features=["resource-attributes-v1"],
            expected_resource_type=RESOURCE,
            expected_policy_revision="1",
            operations=["list"],
            executor=execute,
        )
    assert calls == []


@pytest.mark.parametrize(
    ("expression", "expected", "irrelevant"),
    [
        (expr("EQ", attr("TENANT", "tenant_id"), lit("STRING", "acme")), [], "resource-attributes-v1"),
        (
            expr("EQ", attr("RESOURCE_ATTRIBUTE", "owner_id"), lit("STRING", "u1")),
            ["resource-attributes-v1"],
            "approval-grant-v1",
        ),
        (
            expr("EQ", attr("RESOURCE_INSTANCE", "digest"), lit("STRING", D1)),
            ["resource-instance-digest-v1"],
            "resource-attributes-v1",
        ),
    ],
)
def test_data_scope_required_features_are_derived_exactly(
    expression: dict, expected: list[str], irrelevant: str
) -> None:
    attribute_types = {"owner_id": "STRING"} if "RESOURCE_ATTRIBUTE" in json.dumps(expression) else {}
    assert validate_data_scope(
        data_scope(expression), resource_attribute_types=attribute_types
    )["required_features"] == expected
    mismatched = data_scope(expression, required_features=[irrelevant])
    with pytest.raises(ContractError) as caught:
        validate_data_scope(mismatched, resource_attribute_types=attribute_types)
    assert caught.value.error_code == "integrity_error"


def test_data_scope_attenuation_requires_direct_parent_member() -> None:
    parent = data_scope(expr("EQ", attr("TENANT", "tenant_id"), lit("STRING", "acme")))
    extra = expr("EQ", attr("CALLER", "caller_id"), lit("STRING", "portal"))
    child_body = copy.deepcopy(parent)
    child_body["expression"] = normalize_policy_expr(expr("AND", parent["expression"], extra))
    child_body.pop("scope_digest")
    child_body["scope_digest"] = domain_separated_digest("omni.foundation.data-scope.v1", child_body)
    assert validate_data_scope(attenuate_data_scope(parent, child_body)) == child_body
    widened = copy.deepcopy(child_body)
    widened["expression"] = normalize_policy_expr(expr("OR", parent["expression"], extra))
    widened.pop("scope_digest")
    widened["scope_digest"] = domain_separated_digest("omni.foundation.data-scope.v1", widened)
    with pytest.raises(ContractError):
        attenuate_data_scope(parent, widened)


def test_rbac_digest_includes_inactive_revisions_and_rejects_identity_conflicts() -> None:
    active_role = role(SCOPE)
    inactive_role = role(SCOPE, state="DISABLED")
    inactive_role["role_revision"] = "2"
    active_binding = binding(SCOPE)
    digest_active = rbac_input_digest(scope=SCOPE, role_definitions=[active_role], role_bindings=[active_binding])
    digest_inactive = rbac_input_digest(scope=SCOPE, role_definitions=[active_role, inactive_role], role_bindings=[active_binding])
    assert digest_active != digest_inactive
    conflicting_inactive = role(SCOPE, state="DISABLED")
    with pytest.raises(ContractError):
        rbac_input_digest(
            scope=SCOPE,
            role_definitions=[active_role, conflicting_inactive],
            role_bindings=[active_binding],
        )
    foreign = role(OTHER_SCOPE)
    with pytest.raises(ContractError):
        rbac_input_digest(scope=SCOPE, role_definitions=[foreign], role_bindings=[active_binding])


def test_rbac_compile_is_deterministic_and_rejects_missing_revision() -> None:
    first = compile_policy_fragment(
        scope=SCOPE,
        policy_revision="1",
        role_definitions=[role(SCOPE)],
        role_bindings=[binding(SCOPE)],
        effective_now="2026-11-25T00:00:00.000Z",
    )
    second = compile_policy_fragment(
        scope=SCOPE,
        policy_revision="1",
        role_definitions=[role(SCOPE)],
        role_bindings=[binding(SCOPE)],
        effective_now="2026-11-25T00:00:00.000Z",
    )
    assert first.value == second.value and first.digest == second.digest
    assert len(first.value["rules"]) == 1
    bad = binding(SCOPE)
    bad["role_definition_revision"] = "2"
    with pytest.raises(ContractError):
        compile_policy_fragment(
            scope=SCOPE,
            policy_revision="1",
            role_definitions=[role(SCOPE)],
            role_bindings=[bad],
            effective_now="2026-11-25T00:00:00.000Z",
        )


def test_source_composition_and_rbac_input_materials_are_independently_recomputed() -> None:
    role_value = role(SCOPE)
    binding_value = binding(SCOPE)
    source = policy_source_material(
        scope=SCOPE,
        source_kind="ROLE_BINDING",
        role_definition=role_value,
        role_binding=binding_value,
        permission=role_value["permissions"][0],
    )
    assert source.digest == domain_separated_digest("omni.foundation.policy-source.v1", source.value)
    dependency = {"scope": SCOPE, "revision": "1", "digest": D1, "rbac_input_digest": D0}
    composition = policy_composition_material(
        scope=SCOPE,
        rbac_compiler_owner="foundation",
        rbac_compiler_version="rbac-to-policy.v1",
        rbac_compiler_revision="1",
        policy_dependencies=[dependency],
    )
    assert composition.digest == domain_separated_digest("omni.foundation.policy-composition.v1", composition.value)
    inputs = policy_rbac_inputs_material([
        {"scope": SCOPE, "role_definitions": [role_value], "role_bindings": [binding_value]}
    ])
    assert inputs.digest == domain_separated_digest("omni.foundation.policy-rbac-inputs.v1", inputs.canonical and __import__("foundation_contract.jsonio", fromlist=["parse_json"]).parse_json(inputs.canonical))


def test_hook_and_delegation_and_authorization_accept_s05_non_null_paths() -> None:
    assert validate_hook_expression({"operator": "TRUE"}) == {"operator": "TRUE"}
    full = expr("EQ", attr("TENANT", "tenant_id"), lit("STRING", "acme"))
    assert validate_hook_expression(full) == full
    scope = data_scope(expr("EQ", attr("TENANT", "tenant_id"), lit("STRING", "acme")))
    constraints, parsed = validate_delegation_constraints(full, scope, scope["scope_digest"])
    assert constraints == full and parsed == scope
    with pytest.raises(ContractError):
        validate_delegation_constraints(full, None, scope["scope_digest"])


def test_policy_fragment_digest_is_a_closed_dispatcher_operation() -> None:
    fragment = compile_policy_fragment(
        scope=SCOPE,
        policy_revision="1",
        role_definitions=[role(SCOPE)],
        role_bindings=[binding(SCOPE)],
        effective_now="2026-11-25T00:00:00.000Z",
    ).value
    result = run_policy_operation("policy_fragment_digest", fragment)
    assert result["accepted"] is True
    assert result["canonical_hex"] == canonicalize(fragment).hex()
    assert result["digest"] == policy_fragment_digest(fragment)
    with_extra = copy.deepcopy(fragment)
    with_extra["unknown"] = True
    assert run_policy_operation("policy_fragment_digest", with_extra)["error_code"] == "invalid_request"
    duplicate = copy.deepcopy(fragment)
    duplicate["rules"].append(copy.deepcopy(duplicate["rules"][0]))
    assert run_policy_operation("policy_fragment_digest", duplicate)["error_code"] == "invalid_request"


def test_policy_bundle_compile_input_closes_resource_type_and_attribute_type_fields() -> None:
    policy_document = json.loads((GENERATED / "vectors/policy.json").read_bytes())
    vector = next(
        item for item in policy_document["vectors"]
        if item["vector_id"] == "policy.bundle.accept.compile"
    )
    payload = copy.deepcopy(vector["input"]["value"])
    payload["resource_attribute_types"] = [RESOURCE]
    payload["resource_attribute_type_map"] = {}
    assert compile_policy_bundle(payload).value["schema"] == "omni.foundation.policy-bundle.v1"
    for invalid_resource_types in (
        None,
        {},
        RESOURCE,
        [RESOURCE, RESOURCE],
    ):
        mutated = copy.deepcopy(payload)
        mutated["resource_attribute_types"] = invalid_resource_types
        with pytest.raises(ContractError) as caught:
            compile_policy_bundle(mutated)
        assert caught.value.error_code == "invalid_request"
    unknown_resource_type = copy.deepcopy(payload)
    unknown_resource_type["resource_attribute_types"] = [
        "urn:omni:resource:acme.report:unknown"
    ]
    with pytest.raises(ContractError) as caught:
        compile_policy_bundle(unknown_resource_type)
    assert caught.value.error_code == "integrity_error"
    for invalid_type_map in (
        None,
        "owner_id",
        ["owner_id"],
        {"owner_id": "UNKNOWN"},
        {"Owner_id": "STRING"},
    ):
        mutated = copy.deepcopy(payload)
        mutated["resource_attribute_type_map"] = invalid_type_map
        with pytest.raises(ContractError) as caught:
            compile_policy_bundle(mutated)
        assert caught.value.error_code == "invalid_request"
    for missing_field in ("resource_attribute_types", "resource_attribute_type_map"):
        mutated = copy.deepcopy(payload)
        mutated.pop(missing_field)
        with pytest.raises(ContractError) as caught:
            compile_policy_bundle(mutated)
        assert caught.value.error_code == "invalid_request"
    extra_input_field = copy.deepcopy(payload)
    extra_input_field["unexpected"] = True
    with pytest.raises(ContractError) as caught:
        compile_policy_bundle(extra_input_field)
    assert caught.value.error_code == "invalid_request"
    missing_resource_type = copy.deepcopy(payload)
    missing_resource_type["resource_attribute_types"] = []
    with pytest.raises(ContractError) as caught:
        compile_policy_bundle(missing_resource_type)
    assert caught.value.error_code == "integrity_error"
    extra_resource_type = copy.deepcopy(payload)
    extra_resource_type["resource_attribute_types"].append(
        "urn:omni:resource:acme.report:audit"
    )
    with pytest.raises(ContractError) as caught:
        compile_policy_bundle(extra_resource_type)
    assert caught.value.error_code == "integrity_error"
    extra_attribute_type = copy.deepcopy(payload)
    extra_attribute_type["resource_attribute_type_map"] = {"owner_id": "STRING"}
    with pytest.raises(ContractError) as caught:
        compile_policy_bundle(extra_attribute_type)
    assert caught.value.error_code == "integrity_error"
    missing_attribute_type = copy.deepcopy(payload)
    missing_attribute_type["fragments"][0]["rules"][0]["conditions"] = expr(
        "EQ", attr("RESOURCE_ATTRIBUTE", "owner_id"), lit("STRING", "u1")
    )
    with pytest.raises(ContractError) as caught:
        compile_policy_bundle(missing_attribute_type)
    assert caught.value.error_code == "integrity_error"


def test_generated_policy_schema_and_vector_inventory() -> None:
    catalog = json.loads((CATALOG).read_bytes())
    names = {
        "DataScope", "PolicyScope", "PolicyDependency", "PolicyFragment", "PolicyRule",
        "PolicyBundle", "PolicyCompileInput", "RolePermission", "RoleDefinition", "RoleBinding", "PolicyHead",
        "PolicyExpr", "PolicySource", "PolicyComposition", "PolicyRBACInput", "PolicyRBACInputs",
    }
    titles = {
        json.loads(path.read_bytes())["title"]
        for path in (GENERATED / "json-schema").glob("*.json")
    }
    assert names <= titles
    compile_schema = json.loads(
        (GENERATED / "json-schema/policy-compile-input.json").read_bytes()
    )
    assert compile_schema["additionalProperties"] is False
    assert compile_schema["properties"]["resource_attribute_types"]["type"] == "array"
    assert compile_schema["properties"]["resource_attribute_types"]["items"] == {
        "$ref": "#/$defs/resource_urn"
    }
    assert compile_schema["$defs"]["resource_urn"]["pattern"].startswith(
        "^(?!.*[\\r\\n])urn:omni:resource:"
    )
    assert compile_schema["properties"]["resource_attribute_type_map"]["type"] == "object"
    assert compile_schema["properties"]["resource_attribute_type_map"]["x-bounded-map"] is True
    policy_document = json.loads((GENERATED / "vectors/policy.json").read_bytes())
    assert len(policy_document["vectors"]) == 92
    assert sum(vector["expected"]["accepted"] for vector in policy_document["vectors"]) == 32
    assert sum(not vector["expected"]["accepted"] for vector in policy_document["vectors"]) == 60
