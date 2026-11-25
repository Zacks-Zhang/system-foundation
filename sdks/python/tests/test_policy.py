from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from foundation_sdk import (
    ContractError,
    DATA_SCOPE_DIGEST_DOMAIN,
    POLICY_BUNDLE_DIGEST_DOMAIN,
    POLICY_HEAD_DIGEST_DOMAIN,
    attenuate_data_scope,
    canonicalize,
    delegation_grant_digest,
    manifest_digest,
    evaluate_policy_bundle,
    evaluate_policy_expr,
    normalize_policy_expr,
    policy_fragment_digest,
    policy_composition_material,
    policy_expr_digest,
    rbac_input_digest,
    resolve_data_scope,
    run_policy_operation,
    sign_delegation_grant,
    validate_manifest,
    validate_policy_bundle,
    validate_policy_expr,
    validate_policy_head,
)


POLICY_VECTOR_OPERATIONS = {
    "authorization_data_scope_validate",
    "data_scope_compile",
    "data_scope_digest",
    "delegation_constraints_validate",
    "hook_expression_validate",
    "policy_bundle_compile",
    "policy_bundle_validate",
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
POLICY_OPERATIONS = POLICY_VECTOR_OPERATIONS


def _policy_vectors(repository_root: Path) -> list[dict]:
    document = json.loads(
        (repository_root / "contract/generated/vectors/policy.json").read_text(encoding="utf-8")
    )
    assert document["source_id"] == "vectors.policy.v1"
    return document["vectors"]


def _vector(repository_root: Path, vector_id: str) -> dict:
    return next(
        vector for vector in _policy_vectors(repository_root)
        if vector["vector_id"] == vector_id
    )


def _rehash_bundle(bundle: dict) -> None:
    body = {
        key: copy.deepcopy(value)
        for key, value in bundle.items()
        if key not in {"content_digest", "content_signatures"}
    }
    bundle["content_digest"] = "sha256:" + hashlib.sha256(
        POLICY_BUNDLE_DIGEST_DOMAIN.encode("ascii") + b"\x00" + canonicalize(body)
    ).hexdigest()


def _rehash_head(head: dict) -> None:
    head["composition_digest"] = policy_composition_material(
        scope=head["scope"],
        rbac_compiler_owner=head["rbac_compiler_owner"],
        rbac_compiler_version=head["rbac_compiler_version"],
        rbac_compiler_revision=head["rbac_compiler_revision"],
        policy_dependencies=head["policy_dependencies"],
    ).digest
    body = {
        key: copy.deepcopy(value)
        for key, value in head.items()
        if key not in {"head_digest", "head_signatures"}
    }
    head["head_digest"] = "sha256:" + hashlib.sha256(
        POLICY_HEAD_DIGEST_DOMAIN.encode("ascii") + b"\x00" + canonicalize(body)
    ).hexdigest()


def _bundle_compile_input(repository_root: Path) -> dict:
    value = copy.deepcopy(
        _vector(repository_root, "policy.bundle.accept.compile")["input"]["value"]
    )
    value.pop("resource_attribute_types")
    value["resource_attribute_type_map"] = {}
    value["resource_attribute_types"] = sorted(
        {
            resource_type
            for fragment in value["fragments"]
            for rule in fragment["rules"]
            for resource_type in rule["resource_types"]
        }
        | {
            action["resource_type"]
            for fragment in value["fragments"]
            for action in fragment["effective_actions"]
        },
        key=canonicalize,
    )
    return value


def _private_jwk() -> dict[str, str]:
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": base64.urlsafe_b64encode(public).rstrip(b"=").decode("ascii"),
        "d": base64.urlsafe_b64encode(private.private_bytes_raw()).rstrip(b"=").decode("ascii"),
    }


def test_policy_vectors_execute_through_the_public_dispatcher(repository_root: Path) -> None:
    vectors = _policy_vectors(repository_root)
    assert len(vectors) == 92
    assert sum(vector["expected"]["accepted"] for vector in vectors) == 32
    assert {vector["operation"] for vector in vectors} == POLICY_VECTOR_OPERATIONS
    assert "policy_fragment_digest" in POLICY_OPERATIONS
    assert len({vector["vector_id"] for vector in vectors}) == 92

    for vector in vectors:
        result = run_policy_operation(vector["operation"], vector["input"]["value"])
        assert set(result) == {"canonical_hex", "digest", "accepted", "error_code"}, vector["vector_id"]
        for field, expected in vector["expected"].items():
            assert result.get(field) == expected, (vector["vector_id"], field)
        if not result["accepted"]:
            assert result["canonical_hex"] is None, vector["vector_id"]
            assert result["digest"] is None, vector["vector_id"]


def test_hook_expression_preserves_legacy_true_and_accepts_full_ast() -> None:
    legacy = run_policy_operation("hook_expression_validate", {"operator": "TRUE"})
    assert legacy["accepted"] is True
    assert bytes.fromhex(legacy["canonical_hex"]) == b'{"operator":"TRUE"}'

    full = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "acme"},
        ],
    }
    result = run_policy_operation("hook_expression_validate", full)
    assert result["accepted"] is True
    assert policy_expr_digest(full).startswith("sha256:")

    rejected = run_policy_operation("hook_expression_validate", {"operator": "EQ"})
    assert rejected == {
        "canonical_hex": None,
        "digest": None,
        "accepted": False,
        "error_code": "invalid_request",
    }


def test_manifest_accepts_legacy_true_and_full_hook_expression(repository_root: Path) -> None:
    manifest_vectors = json.loads(
        (repository_root / "contract/generated/vectors/manifest.json").read_text(encoding="utf-8")
    )["vectors"]
    by_id = {vector["vector_id"]: vector for vector in manifest_vectors}
    base = copy.deepcopy(by_id["manifest.accept.base"]["input"]["value"])
    action = base["actions"][0]["action"]
    hook = {
        "hook_id": "policy-hook",
        "point": "PRE_DECISION",
        "actions": [action],
        "approval_template_id": None,
        "approval_template_revision": None,
        "expression": {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
                {"kind": "LITERAL", "type": "STRING", "value": "acme"},
            ],
        },
        "output_schema": {"fields": []},
    }
    full = copy.deepcopy(base)
    full["hooks"] = [hook]
    full["manifest_digest"] = manifest_digest(full)
    assert validate_manifest(full).digest == full["manifest_digest"]

    legacy = copy.deepcopy(base)
    legacy_hook = copy.deepcopy(hook)
    legacy_hook["expression"] = {"operator": "TRUE"}
    legacy["hooks"] = [legacy_hook]
    legacy["manifest_digest"] = manifest_digest(legacy)
    assert validate_manifest(legacy).digest == legacy["manifest_digest"]

    invalid = copy.deepcopy(full)
    invalid["hooks"][0]["expression"] = {"operator": "EQ"}
    invalid["manifest_digest"] = manifest_digest(invalid)
    try:
        validate_manifest(invalid)
    except ContractError as error:
        assert error.error_code == "invalid_request"
    else:  # pragma: no cover - the invalid operator must not be accepted
        raise AssertionError("non-TRUE legacy Hook operator was accepted")


def test_delegation_grant_digest_accepts_non_null_policy_constraints(
    repository_root: Path,
) -> None:
    identity = json.loads(
        (repository_root / "contract/generated/vectors/identity-context.json").read_text(encoding="utf-8")
    )
    policy = _policy_vectors(repository_root)
    grant = copy.deepcopy(
        next(
            vector for vector in identity["vectors"]
            if vector["vector_id"] == "identity.delegation.accept.two-hop"
        )["input"]["grants"][0]
    )
    constraints = next(
        vector for vector in policy if vector["vector_id"] == "policy.delegation.accept.constraints"
    )["input"]["value"]
    grant["resource_constraints"] = copy.deepcopy(constraints["resource_constraints"])
    grant["data_scope"] = copy.deepcopy(constraints["data_scope"])
    grant["data_scope_digest"] = grant["data_scope"]["scope_digest"]
    body = {key: value for key, value in grant.items() if key not in {"grant_digest", "proofs"}}
    signed = sign_delegation_grant(
        body,
        private_key_jwk=_private_jwk(),
        kid="policy-delegation-test",
        typ="omni-foundation-delegation-grant+jws",
    )
    assert delegation_grant_digest(signed) == signed["grant_digest"]


def test_data_scope_pairing_is_rejected_by_the_dedicated_operation(repository_root: Path) -> None:
    vectors = {vector["vector_id"]: vector for vector in _policy_vectors(repository_root)}
    accepted = run_policy_operation(
        "delegation_constraints_validate",
        vectors["policy.delegation.accept.constraints"]["input"]["value"],
    )
    assert accepted["accepted"] is True
    rejected = run_policy_operation(
        "delegation_constraints_validate",
        vectors["policy.delegation.reject-null-pair"]["input"]["value"],
    )
    assert rejected["accepted"] is False
    assert rejected["error_code"] == "invalid_request"


def test_data_scope_attenuation_requires_direct_and_parent_member(repository_root: Path) -> None:
    vectors = {vector["vector_id"]: vector for vector in _policy_vectors(repository_root)}
    parent = copy.deepcopy(vectors["policy.ds.accept.digest"]["input"]["value"])
    extra = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "u1"},
        ],
    }
    child = copy.deepcopy(parent)
    child["expression"] = {
        "op": "AND",
        "args": sorted([copy.deepcopy(parent["expression"]), extra], key=canonicalize),
    }
    child["required_features"] = ["resource-attributes-v1"]
    body = {key: value for key, value in child.items() if key != "scope_digest"}
    child["scope_digest"] = "sha256:" + hashlib.sha256(
        DATA_SCOPE_DIGEST_DOMAIN.encode("ascii") + b"\x00" + canonicalize(body)
    ).hexdigest()
    narrowed = attenuate_data_scope(
        parent, child, resource_attribute_types={"owner_id": "STRING"}
    )
    assert narrowed == child

    widened = copy.deepcopy(child)
    widened["expression"]["op"] = "OR"
    body = {key: value for key, value in widened.items() if key != "scope_digest"}
    widened["scope_digest"] = "sha256:" + hashlib.sha256(
        DATA_SCOPE_DIGEST_DOMAIN.encode("ascii") + b"\x00" + canonicalize(body)
    ).hexdigest()
    try:
        attenuate_data_scope(parent, widened, resource_attribute_types={"owner_id": "STRING"})
    except ContractError as error:
        assert error.error_code == "forbidden"
    else:  # pragma: no cover - OR cannot wrap a parent DataScope
        raise AssertionError("OR-wrapped parent DataScope was accepted")


def test_data_scope_resolver_compiles_before_any_operation(repository_root: Path) -> None:
    values = next(
        vector for vector in _policy_vectors(repository_root)
        if vector["vector_id"] == "policy.ds.compile.accept"
    )["input"]["value"]
    calls: list[tuple[str, str]] = []

    def executor(plan: dict, operation: str) -> dict:
        calls.append((plan["scope_digest"], operation))
        return {"operation": operation, "accepted": True}

    result = resolve_data_scope(**values, executor=executor)
    assert [operation for _, operation in calls] == ["count", "get", "list"]
    assert set(result["results"]) == {"count", "get", "list"}
    assert len({digest for digest, _ in calls}) == 1

    calls.clear()
    broken = copy.deepcopy(values)
    broken["field_mapping"]["digest"] = "sha256:" + "0" * 64
    try:
        resolve_data_scope(**broken, executor=executor)
    except ContractError as error:
        assert error.error_code == "integrity_error"
    else:  # pragma: no cover - mapping mismatch must fail closed
        raise AssertionError("DataScope mapping mismatch was accepted")
    assert calls == []


def test_sdk_policy_implementation_does_not_import_the_contract_package() -> None:
    source = (Path(__file__).parents[1] / "src/foundation_sdk/policy.py").read_text(encoding="utf-8")
    assert "foundation_contract" not in source
    result = run_policy_operation("not_a_policy_operation", {})
    assert result["accepted"] is False
    assert result["error_code"] == "invalid_request"


def test_rbac_duplicate_identity_and_scope_binding_are_closed(repository_root: Path) -> None:
    accepted = _vector(repository_root, "policy.rbac.compile.accept")["input"]["value"]
    bundle_input = copy.deepcopy(_vector(repository_root, "policy.bundle.accept.compile")["input"]["value"])
    reordered = copy.deepcopy(bundle_input)
    reordered["rbac_inputs"].reverse()
    for rbac_input in reordered["rbac_inputs"]:
        rbac_input["role_definitions"].reverse()
        rbac_input["role_bindings"].reverse()
        for role in rbac_input["role_definitions"]:
            role["permissions"].reverse()
            for permission in role["permissions"]:
                permission["actions"].reverse()
                permission["resource_types"].reverse()
    assert run_policy_operation("policy_bundle_compile", reordered) == run_policy_operation(
        "policy_bundle_compile", bundle_input
    )

    duplicate_role = copy.deepcopy(accepted)
    duplicate_role["role_definitions"].append(copy.deepcopy(duplicate_role["role_definitions"][0]))
    assert run_policy_operation("policy_rbac_compile", duplicate_role) == {
        "canonical_hex": None,
        "digest": None,
        "accepted": False,
        "error_code": "invalid_request",
    }

    conflicting_role = copy.deepcopy(accepted)
    conflict = copy.deepcopy(conflicting_role["role_definitions"][0])
    conflict["state"] = "DISABLED"
    conflicting_role["role_definitions"].append(conflict)
    assert run_policy_operation("policy_rbac_compile", conflicting_role)["error_code"] == "invalid_request"

    duplicate_binding = copy.deepcopy(accepted)
    duplicate_binding["role_bindings"].append(copy.deepcopy(duplicate_binding["role_bindings"][0]))
    assert run_policy_operation("policy_rbac_compile", duplicate_binding)["error_code"] == "invalid_request"

    cross_scope = copy.deepcopy(accepted)
    cross_scope["role_bindings"][0]["scope"] = {
        "scope_type": "GLOBAL",
        "tenant_id": None,
        "caller_id": None,
        "scope_key": "global",
    }
    assert run_policy_operation("policy_rbac_compile", cross_scope)["error_code"] == "integrity_error"


def test_policy_fragment_digest_rejects_duplicate_rule_identities(
    repository_root: Path,
) -> None:
    accepted = _vector(repository_root, "policy.rbac.compile.accept")["input"]["value"]
    fragment = run_policy_operation("policy_rbac_compile", accepted)
    parsed = json.loads(bytes.fromhex(fragment["canonical_hex"]))
    assert policy_fragment_digest(parsed) == fragment["digest"]
    routed = run_policy_operation("policy_fragment_digest", parsed)
    assert routed["accepted"] is True
    assert bytes.fromhex(routed["canonical_hex"]) == canonicalize(parsed)
    assert routed["digest"] == fragment["digest"]
    assert len(parsed["rules"]) == 1

    exact_duplicate = copy.deepcopy(parsed)
    exact_duplicate["rules"].append(copy.deepcopy(exact_duplicate["rules"][0]))
    conflicting_duplicate = copy.deepcopy(parsed)
    conflict = copy.deepcopy(conflicting_duplicate["rules"][0])
    conflict["effect"] = "DENY"
    conflicting_duplicate["rules"].append(conflict)

    for duplicate in (exact_duplicate, conflicting_duplicate):
        with pytest.raises(ContractError) as caught:
            policy_fragment_digest(duplicate)
        assert caught.value.error_code == "invalid_request"


@pytest.mark.parametrize("state", ["DISABLED", "REVOKED"])
@pytest.mark.parametrize("missing_role", [False, True])
def test_inactive_binding_remains_in_history_without_compiling(
    repository_root: Path,
    state: str,
    missing_role: bool,
) -> None:
    value = copy.deepcopy(_vector(repository_root, "policy.rbac.compile.accept")["input"]["value"])
    value["role_bindings"][0]["state"] = state
    value["role_bindings"][0]["role_definition_revision"] = "999"
    if missing_role:
        value["role_definitions"] = []

    assert rbac_input_digest(
        scope=value["scope"],
        role_definitions=value["role_definitions"],
        role_bindings=value["role_bindings"],
    ).startswith("sha256:")
    result = run_policy_operation("policy_rbac_compile", value)
    assert result["accepted"] is True
    fragment = json.loads(bytes.fromhex(result["canonical_hex"]))
    assert fragment["rules"] == []


def test_active_binding_with_stale_role_revision_is_rejected(repository_root: Path) -> None:
    value = copy.deepcopy(_vector(repository_root, "policy.rbac.compile.accept")["input"]["value"])
    value["role_bindings"][0]["role_definition_revision"] = "999"
    result = run_policy_operation("policy_rbac_compile", value)
    assert result == {
        "canonical_hex": None,
        "digest": None,
        "accepted": False,
        "error_code": "invalid_request",
    }


@pytest.mark.parametrize(
    "values",
    [
        ["Z", "\n"],
        ["a-z", "a_z", "a0"],
        ["é", "e\u0301", "中", "😀", "👩‍💻", "\u0000"],
    ],
)
def test_string_set_element_order_is_normalized_before_validation_and_digest(
    values: list[str],
) -> None:
    def expression(items: list[str]) -> dict:
        return {
            "op": "IN",
            "args": [
                {"kind": "LITERAL", "type": "STRING", "value": values[0]},
                {"kind": "LITERAL", "type": "STRING_SET", "value": items},
            ],
        }

    canonical_values = sorted(values, key=canonicalize)
    canonical_expr = expression(canonical_values)
    reversed_expr = expression(list(reversed(canonical_values)))
    assert normalize_policy_expr(reversed_expr)["args"][1]["value"] == canonical_values
    assert run_policy_operation("policy_expr_validate", reversed_expr)["accepted"] is True
    assert policy_expr_digest(canonical_expr) == policy_expr_digest(reversed_expr)

    duplicate = copy.deepcopy(reversed_expr)
    duplicate["args"][1]["value"].append(duplicate["args"][1]["value"][0])
    assert run_policy_operation("policy_expr_validate", duplicate)["error_code"] == "invalid_request"


@pytest.mark.parametrize("operator", ["AND", "OR"])
def test_boolean_set_operators_still_require_sorted_unique_arguments(operator: str) -> None:
    def comparison(source: str, field: str, value: str) -> dict:
        return {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": source, "name": field},
                {"kind": "LITERAL", "type": "STRING", "value": value},
            ],
        }

    ordered = sorted(
        [comparison("TENANT", "tenant_id", "acme"), comparison("CALLER", "caller_id", "portal")],
        key=canonicalize,
    )
    unsorted_expr = {"op": operator, "args": [ordered[1], ordered[0]]}
    duplicate_expr = {"op": operator, "args": [ordered[0], ordered[0]]}
    environment = {"tenant": {"tenant_id": "acme"}, "caller": {"caller_id": "portal"}}

    assert run_policy_operation("policy_expr_validate", {"op": operator, "args": ordered})["accepted"] is True
    for invalid in (unsorted_expr, duplicate_expr):
        assert run_policy_operation("policy_expr_validate", invalid)["error_code"] == "invalid_request"
        with pytest.raises(ContractError) as caught:
            evaluate_policy_expr(invalid, environment)
        assert caught.value.error_code == "invalid_request"


def test_manifest_set_digest_is_recomputed_and_external_map_is_exact(repository_root: Path) -> None:
    accepted = copy.deepcopy(_vector(repository_root, "policy.bundle.validate.accept")["input"]["value"])
    bundle = copy.deepcopy(accepted["value"])
    bundle["manifest_set_digest"] = "sha256:" + "0" * 64
    _rehash_bundle(bundle)
    with pytest.raises(ContractError) as caught:
        validate_policy_bundle(bundle)
    assert caught.value.error_code == "integrity_error"

    extra_map = copy.deepcopy(accepted["manifest_actions"])
    extra_map["urn:omni:action:acme.report:delete"] = "sha256:" + "5" * 64
    with pytest.raises(ContractError) as caught:
        validate_policy_bundle(**{**accepted, "manifest_actions": extra_map})
    assert caught.value.error_code == "integrity_error"


def test_runtime_org_unit_selector_requires_explicit_tenant_and_errors_deny(
    repository_root: Path,
) -> None:
    inputs = copy.deepcopy(
        _vector(repository_root, "policy.decision.accept.tenant-null-org-unit-deny")["input"]["value"]
    )
    decision = evaluate_policy_bundle(**inputs)
    assert decision.decision == "DENY"
    org_rule = next(
        rule for rule in inputs["value"]["rules"]
        if rule["principal_selector"]["kind"] == "ORG_UNIT_ID"
    )
    assert org_rule["rule_id"] not in decision.matched_rule_ids

    malformed = copy.deepcopy(inputs)
    malformed["environment"]["tenant"] = {"tenant_id": "acme"}
    malformed["environment"]["org_unit"]["not_before"] = "not-a-time"
    decision = evaluate_policy_bundle(**malformed)
    assert decision.decision == "DENY"
    assert decision.error is not None


def test_policy_head_dependency_and_update_time_cannot_regress(repository_root: Path) -> None:
    inputs = copy.deepcopy(_vector(repository_root, "policy.head.accept.transition")["input"]["value"])

    dependency_regression = copy.deepcopy(inputs)
    dependency_regression.pop("bundle", None)
    dependency_regression.pop("checkpoint", None)
    dependency_regression["value"]["policy_dependencies"][1]["revision"] = "0"
    _rehash_head(dependency_regression["value"])
    with pytest.raises(ContractError) as caught:
        validate_policy_head(**dependency_regression)
    assert caught.value.error_code == "revision_conflict"

    time_regression = copy.deepcopy(inputs)
    time_regression.pop("bundle", None)
    time_regression.pop("checkpoint", None)
    time_regression["value"]["updated_at"] = "2026-11-23T23:00:00.000Z"
    _rehash_head(time_regression["value"])
    with pytest.raises(ContractError) as caught:
        validate_policy_head(**time_regression)
    assert caught.value.error_code == "revision_conflict"


def test_data_scope_unknown_feature_is_rejected_independently(repository_root: Path) -> None:
    scope = copy.deepcopy(_vector(repository_root, "policy.ds.accept.digest")["input"]["value"])
    scope["required_features"] = ["unknown-policy-feature"]
    body = {key: value for key, value in scope.items() if key != "scope_digest"}
    scope["scope_digest"] = "sha256:" + hashlib.sha256(
        DATA_SCOPE_DIGEST_DOMAIN.encode("ascii") + b"\x00" + canonicalize(body)
    ).hexdigest()
    result = run_policy_operation("data_scope_digest", scope)
    assert result == {
        "canonical_hex": None,
        "digest": None,
        "accepted": False,
        "error_code": "invalid_request",
    }


def test_dispatcher_missing_fields_and_type_errors_have_no_partial_output(
    repository_root: Path,
) -> None:
    rbac = copy.deepcopy(_vector(repository_root, "policy.rbac.compile.accept")["input"]["value"])
    del rbac["effective_now"]
    for operation, value in (
        ("policy_rbac_compile", rbac),
        ("policy_rbac_compile", {**rbac, "effective_now": "2026-11-25T00:00:00.000Z", "role_definitions": None}),
        ("policy_head_validate", {"value": {}, "checkpoint": []}),
        ("policy_bundle_compile", {}),
        ("unknown", {}),
    ):
        assert run_policy_operation(operation, value) == {
            "canonical_hex": None,
            "digest": None,
            "accepted": False,
            "error_code": "invalid_request",
        }


def test_policy_bundle_compile_requires_dual_resource_type_fields(
    repository_root: Path,
) -> None:
    value = _bundle_compile_input(repository_root)
    result = run_policy_operation("policy_bundle_compile", value)
    assert result["accepted"] is True

    legacy = copy.deepcopy(value)
    legacy.pop("resource_attribute_type_map")
    assert run_policy_operation("policy_bundle_compile", legacy)["error_code"] == "invalid_request"


def test_policy_bundle_compile_resource_type_array_is_closed(repository_root: Path) -> None:
    value = _bundle_compile_input(repository_root)
    resource_type = value["resource_attribute_types"][0]
    invalid_values = [None, {}, resource_type, ["not-a-resource-urn"], [resource_type, resource_type]]
    for invalid in invalid_values:
        broken = copy.deepcopy(value)
        broken["resource_attribute_types"] = invalid
        assert run_policy_operation("policy_bundle_compile", broken)["error_code"] == "invalid_request"

    unknown = copy.deepcopy(value)
    unknown["resource_attribute_types"] = ["urn:omni:resource:acme.report:secret"]
    assert run_policy_operation("policy_bundle_compile", unknown)["error_code"] == "integrity_error"

    missing = copy.deepcopy(value)
    missing["resource_attribute_types"] = []
    assert run_policy_operation("policy_bundle_compile", missing)["error_code"] == "integrity_error"


def test_policy_bundle_compile_attribute_type_map_is_closed(repository_root: Path) -> None:
    value = _bundle_compile_input(repository_root)
    for invalid in (
        None,
        {"owner_id": []},
        {"owner_id": "OBJECT"},
        {"Owner": "STRING"},
    ):
        broken = copy.deepcopy(value)
        broken["resource_attribute_type_map"] = invalid
        assert run_policy_operation("policy_bundle_compile", broken)["error_code"] == "invalid_request"

    extra = copy.deepcopy(value)
    extra["resource_attribute_type_map"] = {"unused_attribute": "STRING"}
    assert run_policy_operation("policy_bundle_compile", extra)["error_code"] == "integrity_error"

    extra_field = copy.deepcopy(value)
    extra_field["unknown"] = True
    assert run_policy_operation("policy_bundle_compile", extra_field)["error_code"] == "invalid_request"


def test_standalone_policy_expr_keeps_attribute_type_parameter() -> None:
    expression = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "u1"},
        ],
    }
    assert validate_policy_expr(
        expression,
        resource_attribute_types={"owner_id": "STRING"},
    ) == expression
