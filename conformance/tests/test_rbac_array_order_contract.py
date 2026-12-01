from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from jsonschema import Draft202012Validator, ValidationError

REPOSITORY = Path(__file__).resolve().parents[2]
ORACLE = REPOSITORY / "conformance/policy/semantic_oracle"
MANIFEST_PATH = ORACLE / "array-order.json"
SCHEMA_PATH = ORACLE / "array-order.schema.json"
DESIGN_PATH = REPOSITORY / "docs/design/foundation/s05-rbac-array-order-design.md"
CONFORMANCE_README = REPOSITORY / "conformance/README.md"
ORACLE_README = ORACLE / "README.md"
WIRE_PATH = REPOSITORY / "docs/design/foundation/wire-contract.md"

BASELINE_COMMIT = "20a6cd4fd96d4f69ae731358bdf2115dd7c6ba14"
WIRE_SHA256 = "8e69cad0a841c12e9a1047057b9ee6ab78d2b5679d0e7dd5bd816108b26d440a"
MANIFEST_SHA256 = "8d5d998db2f097342a13eeab65634f5d9c9718d2b3793aa4da91a28e790c4390"
SCHEMA_SHA256 = "134d28fea8108d1ce7c9acf337df629031155bb9d55b295bf0d4066952d4997b"
INVENTORY_SHA256 = "581ee92a508298d69a5ab64413d018be8b3e5a984c66ac33d6be5e2e6bdc54c7"

ORDERED = "ORDERED_PRESERVE"
UNORDERED = "UNORDERED_SORT"
EXPECTED_CLASSIFICATIONS = {
    "rbac_compile.role_definitions": UNORDERED,
    "rbac_compile.role_bindings": UNORDERED,
    "role_definition.permissions": ORDERED,
    "role_permission.actions": ORDERED,
    "role_permission.resource_types": ORDERED,
    "role_permission.field_projection.fields": UNORDERED,
    "policy_expr.and_or.args": UNORDERED,
    "policy_expr.ordered.args": ORDERED,
    "policy_expr.string_set.value": UNORDERED,
    "data_scope.required_features": UNORDERED,
    "policy_rule.module_ids": ORDERED,
    "policy_rule.actions": ORDERED,
    "policy_rule.resource_types": ORDERED,
    "policy_rule.field_projection.fields": UNORDERED,
    "policy_rule.required_features": ORDERED,
    "policy_fragment.rules": UNORDERED,
    "policy_fragment.effective_actions": UNORDERED,
    "effective_action.approval_request_field_projection.fields": UNORDERED,
    "policy_bundle.policy_dependencies": ORDERED,
    "policy_bundle.rules": UNORDERED,
    "policy_bundle.effective_actions": UNORDERED,
    "policy_bundle.required_features": UNORDERED,
    "policy_bundle.content_signatures": ORDERED,
    "policy_rbac_inputs.entries": UNORDERED,
    "policy_rbac_input.role_definitions": UNORDERED,
    "policy_rbac_input.role_bindings": UNORDERED,
}


class ContractFailure(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class Observation:
    semantic_owner: str
    json_path: str
    parent: dict[str, Any]


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical_bytes(value: Any) -> bytes:
    return rfc8785.dumps(value)


def domain_digest(domain: str, value: Any) -> str:
    digest = hashlib.sha256(domain.encode("ascii") + b"\x00" + canonical_bytes(value))
    return "sha256:" + digest.hexdigest()


def inventory_digest(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_bytes(manifest["arrays"])).hexdigest()


def _source_line_text(lines: str) -> str:
    try:
        start_text, separator, end_text = lines.partition("-")
        start = int(start_text)
        end = int(end_text) if separator else start
    except ValueError as error:
        raise ContractFailure(
            "invalid_source_ref", f"invalid source line range: {lines}"
        ) from error
    if start < 1 or end < start:
        raise ContractFailure(
            "invalid_source_ref", f"invalid source line range: {lines}"
        )
    wire_lines = WIRE_PATH.read_text(encoding="utf-8").splitlines()
    if end > len(wire_lines):
        raise ContractFailure(
            "invalid_source_ref", f"source line range exceeds Wire: {lines}"
        )
    return "\n".join(wire_lines[start - 1 : end])


def validate_manifest(manifest: dict[str, Any], schema: dict[str, Any]) -> None:
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(manifest)
    if manifest["source"]["sha256"] != sha256_file(WIRE_PATH):
        raise ContractFailure(
            "source_anchor_mismatch", "Wire source hash differs from manifest"
        )
    if manifest["source"]["baseline_commit"] != BASELINE_COMMIT:
        raise ContractFailure("source_anchor_mismatch", "Wire baseline commit differs")
    rules = manifest["arrays"]
    path_ids = [rule["path_id"] for rule in rules]
    json_paths = [rule["json_path"] for rule in rules]
    if len(path_ids) != len(set(path_ids)):
        raise ContractFailure("duplicate_path", "duplicate path_id")
    if len(json_paths) != len(set(json_paths)):
        raise ContractFailure("duplicate_path", "duplicate json_path")
    if inventory_digest(manifest) != manifest["coverage"]["inventory_sha256"]:
        raise ContractFailure(
            "inventory_anchor_mismatch", "array inventory hash differs"
        )
    if set(path_ids) != set(EXPECTED_CLASSIFICATIONS):
        raise ContractFailure(
            "coverage_mismatch", "manifest path set differs from reviewed inventory"
        )
    for rule in rules:
        if rule["classification"] != EXPECTED_CLASSIFICATIONS[rule["path_id"]]:
            raise ContractFailure("classification_mismatch", rule["path_id"])
        if not rule["source_refs"]:
            raise ContractFailure("missing_source_ref", rule["path_id"])
        for source_ref in rule["source_refs"]:
            if not source_ref["quote"].strip():
                raise ContractFailure("missing_source_ref", rule["path_id"])
            if source_ref["quote"] not in _source_line_text(source_ref["lines"]):
                raise ContractFailure(
                    "source_quote_mismatch",
                    f"{rule['path_id']}: {source_ref['lines']}",
                )
        constraints = rule["constraints"]
        maximum = constraints["max_items"]
        if maximum is not None and constraints["min_items"] > maximum:
            raise ContractFailure("invalid_length_bound", rule["path_id"])
        if constraints["unique_by"] is not None and not constraints["unique"]:
            raise ContractFailure("invalid_unique_constraint", rule["path_id"])
        if rule["classification"] == ORDERED and rule["sort_key"] is not None:
            raise ContractFailure("ordered_sort_forbidden", rule["path_id"])
        if rule["classification"] == UNORDERED and rule["sort_key"] is None:
            raise ContractFailure("unordered_sort_required", rule["path_id"])
        if (
            rule["canonical_action"]
            == "SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE"
            and rule["sort_key"] != "SCOPE_PRECEDENCE"
        ):
            raise ContractFailure("sort_key_mismatch", rule["path_id"])

    ordered = sum(rule["classification"] == ORDERED for rule in rules)
    unordered = sum(rule["classification"] == UNORDERED for rule in rules)
    coverage = manifest["coverage"]
    if (
        coverage["total"] != len(rules)
        or coverage["ordered"] != ordered
        or coverage["unordered"] != unordered
        or ordered + unordered != len(rules)
    ):
        raise ContractFailure(
            "coverage_count_mismatch", "manifest coverage counters differ"
        )


def _selector_matches(selector: dict[str, Any], parent: dict[str, Any]) -> bool:
    kind = selector["kind"]
    if kind == "NONE":
        return True
    if kind in {"PROPERTY_IN", "PARENT_PROPERTY_IN"}:
        return parent.get(selector["property"]) in selector["values"]
    raise ContractFailure("unknown_selector", kind)


def select_rule(
    manifest: dict[str, Any],
    observation: Observation,
) -> dict[str, Any]:
    candidates = [
        rule
        for rule in manifest["arrays"]
        if rule["semantic_owner"] == observation.semantic_owner
        and rule["json_path"] == observation.json_path
        and _selector_matches(rule["selector"], observation.parent)
    ]
    if not candidates:
        raise ContractFailure(
            "unknown_array_path",
            f"{observation.semantic_owner}: {observation.json_path}",
        )
    if len(candidates) != 1:
        raise ContractFailure(
            "ambiguous_array_path",
            f"{observation.semantic_owner}: {observation.json_path}",
        )
    return candidates[0]


def validate_observations(
    manifest: dict[str, Any],
    observations: Iterable[Observation],
) -> set[str]:
    seen: set[str] = set()
    for observation in observations:
        rule = select_rule(manifest, observation)
        seen.add(rule["path_id"])
    expected = {rule["path_id"] for rule in manifest["arrays"]}
    if seen != expected:
        missing = sorted(expected - seen)
        raise ContractFailure("missing_array_path", ", ".join(missing))
    return seen


def _value_at(value: Any, dotted_path: str) -> Any:
    current = value
    for part in dotted_path.split("."):
        if not isinstance(current, dict) or part not in current:
            raise ContractFailure("invalid_unique_constraint", dotted_path)
        current = current[part]
    return current


def _canonical_keys(values: list[Any]) -> list[bytes]:
    return [canonical_bytes(value) for value in values]


def _reject_duplicates(values: list[Any], unique_by: str | None) -> None:
    keys = _canonical_keys(values)
    if unique_by is not None:
        identity_paths = unique_by.split(",")
        keys = [
            canonical_bytes([_value_at(value, path) for path in identity_paths])
            for value in values
        ]
    if len(keys) != len(set(keys)):
        raise ContractFailure("duplicate_array_value", unique_by or "complete element")


def normalize_array(
    manifest: dict[str, Any],
    observation: Observation,
    values: list[Any],
) -> list[Any]:
    rule = select_rule(manifest, observation)
    action = rule["canonical_action"]
    constraints = rule["constraints"]
    normalized = list(values)

    if rule["classification"] == ORDERED:
        if action in {
            "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES",
            "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY",
        }:
            _reject_duplicates(normalized, constraints["unique_by"])
        return _check_length(rule, normalized)

    if rule["sort_key"] == "SCOPE_PRECEDENCE":
        precedence = {"GLOBAL": 0, "TENANT": 1, "CALLER": 2}
        normalized.sort(
            key=lambda item: (
                precedence[_value_at(item, "scope.scope_type")],
                canonical_bytes(item),
            )
        )
    else:
        normalized.sort(key=canonical_bytes)

    if action == "SORT_AND_DEDUPE":
        deduplicated: list[Any] = []
        previous: bytes | None = None
        for value in normalized:
            key = canonical_bytes(value)
            if key != previous:
                deduplicated.append(value)
            previous = key
        normalized = deduplicated
        if constraints["unique_by"] is not None:
            _reject_duplicates(normalized, constraints["unique_by"])
    elif action in {
        "SORT_AND_REJECT_DUPLICATE_VALUES",
        "SORT_AND_REJECT_DUPLICATE_IDENTITY",
        "SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE",
    }:
        _reject_duplicates(
            normalized,
            "scope.scope_key"
            if action.endswith("DUPLICATE_SCOPE")
            else constraints["unique_by"],
        )
    else:
        raise ContractFailure("unknown_canonical_action", action)
    return _check_length(rule, normalized)


def _check_length(rule: dict[str, Any], values: list[Any]) -> list[Any]:
    constraints = rule["constraints"]
    if len(values) < constraints["min_items"]:
        raise ContractFailure("array_below_minimum", rule["path_id"])
    maximum = constraints["max_items"]
    if maximum is not None and len(values) > maximum:
        raise ContractFailure("array_above_maximum", rule["path_id"])
    return values


def complete_observations(manifest: dict[str, Any]) -> list[Observation]:
    selectors = {
        "policy_expr.and_or.args": {"op": "AND"},
        "policy_expr.ordered.args": {"op": "EQ"},
        "policy_expr.string_set.value": {"kind": "LITERAL", "type": "STRING_SET"},
        "policy_rbac_inputs.entries": {
            "scope": {"scope_type": "GLOBAL", "scope_key": "global"}
        },
    }
    return [
        Observation(
            rule["semantic_owner"],
            rule["json_path"],
            selectors.get(rule["path_id"], {}),
        )
        for rule in manifest["arrays"]
    ]


def test_manifest_schema_coverage_and_source_anchors_are_closed() -> None:
    manifest = load_json(MANIFEST_PATH)
    schema = load_json(SCHEMA_PATH)
    validate_manifest(manifest, schema)
    assert manifest["source"]["sha256"] == WIRE_SHA256
    assert sha256_file(MANIFEST_PATH) == MANIFEST_SHA256
    assert sha256_file(SCHEMA_PATH) == SCHEMA_SHA256
    assert manifest["coverage"] == {
        "total": 26,
        "ordered": 10,
        "unordered": 16,
        "inventory_sha256": INVENTORY_SHA256,
    }


def test_exact_rbac_inventory_has_one_clear_classification_per_array() -> None:
    manifest = load_json(MANIFEST_PATH)
    validate_manifest(manifest, load_json(SCHEMA_PATH))
    validate_observations(manifest, complete_observations(manifest))
    actual = {rule["path_id"]: rule["classification"] for rule in manifest["arrays"]}
    assert actual == EXPECTED_CLASSIFICATIONS


def test_actions_resource_types_and_permissions_preserve_source_order() -> None:
    manifest = load_json(MANIFEST_PATH)
    probes = {
        "role_definition.permissions": {
            "semantic_owner": "RoleDefinition",
            "json_path": "$.RoleDefinition.permissions",
            "parent": {},
        },
        "role_permission.actions": {
            "semantic_owner": "RolePermission",
            "json_path": "$.RoleDefinition.permissions[*].actions",
            "parent": {},
        },
        "role_permission.resource_types": {
            "semantic_owner": "RolePermission",
            "json_path": "$.RoleDefinition.permissions[*].resource_types",
            "parent": {},
        },
        "policy_rule.actions": {
            "semantic_owner": "PolicyRule",
            "json_path": "$.PolicyRule.actions",
            "parent": {},
        },
        "policy_rule.resource_types": {
            "semantic_owner": "PolicyRule",
            "json_path": "$.PolicyRule.resource_types",
            "parent": {},
        },
    }
    for path_id, probe in probes.items():
        rule = next(rule for rule in manifest["arrays"] if rule["path_id"] == path_id)
        assert rule["classification"] == ORDERED
        observation = Observation(**probe)
        values = [{"permission_id": "z"}, {"permission_id": "a"}]
        assert normalize_array(manifest, observation, values) == values


def test_policy_expr_and_string_set_selectors_distinguish_order_semantics() -> None:
    manifest = load_json(MANIFEST_PATH)
    and_observation = Observation(
        "PolicyExpr", "$.PolicyExpr[op=AND|OR].args", {"op": "AND"}
    )
    comparison_observation = Observation(
        "PolicyExpr",
        "$.PolicyExpr[op=NOT|EXISTS|EQ|NE|IN|NOT_IN|LT|LE|GT|GE|STARTS_WITH|ENDS_WITH|CONTAINS|TIME_BEFORE|TIME_AFTER].args",
        {"op": "EQ"},
    )
    string_set_observation = Observation(
        "PolicyExpr",
        "$.PolicyExpr.Operand[kind=LITERAL,type=STRING_SET].value",
        {"kind": "LITERAL", "type": "STRING_SET"},
    )
    assert select_rule(manifest, and_observation)["classification"] == UNORDERED
    assert select_rule(manifest, comparison_observation)["classification"] == ORDERED
    assert select_rule(manifest, string_set_observation)["classification"] == UNORDERED
    assert normalize_array(manifest, and_observation, ["b", "a"]) == ["a", "b"]
    assert normalize_array(manifest, comparison_observation, ["left", "right"]) == [
        "left",
        "right",
    ]
    assert normalize_array(manifest, string_set_observation, ["b", "a", "a"]) == [
        "a",
        "b",
    ]


def test_unknown_missing_duplicate_unknown_classification_and_bad_source_fail() -> None:
    manifest = load_json(MANIFEST_PATH)
    schema = load_json(SCHEMA_PATH)

    observations = complete_observations(manifest)
    observations.append(
        Observation(
            "RolePermission",
            "$.RoleDefinition.permissions[*].unexpected",
            {},
        )
    )
    with pytest.raises(ContractFailure, match="unknown_array_path"):
        validate_observations(manifest, observations)

    with pytest.raises(ContractFailure, match="missing_array_path"):
        validate_observations(manifest, complete_observations(manifest)[:-1])

    duplicate_path = json.loads(json.dumps(manifest))
    duplicate_path["arrays"].append(json.loads(json.dumps(duplicate_path["arrays"][0])))
    with pytest.raises(ContractFailure, match="duplicate path_id"):
        validate_manifest(duplicate_path, schema)

    unknown_classification = json.loads(json.dumps(manifest))
    unknown_classification["arrays"][0]["classification"] = "UNKNOWN"
    with pytest.raises(ValidationError):
        validate_manifest(unknown_classification, schema)

    missing_ref = json.loads(json.dumps(manifest))
    missing_ref["arrays"][0]["source_refs"] = []
    with pytest.raises(ValidationError):
        validate_manifest(missing_ref, schema)

    empty_quote = json.loads(json.dumps(manifest))
    empty_quote["arrays"][0]["source_refs"][0]["quote"] = ""
    with pytest.raises(ValidationError):
        validate_manifest(empty_quote, schema)

    contradictory = json.loads(json.dumps(manifest))
    contradictory["arrays"][3]["sort_key"] = "RFC8785_UTF8_BYTES"
    with pytest.raises(ValidationError):
        validate_manifest(contradictory, schema)


def test_duplicate_policy_separates_dedupe_from_identity_rejection() -> None:
    manifest = load_json(MANIFEST_PATH)
    fields = next(
        rule
        for rule in manifest["arrays"]
        if rule["path_id"] == "role_permission.field_projection.fields"
    )
    unordered_observation = Observation(
        fields["semantic_owner"], fields["json_path"], {}
    )
    assert normalize_array(
        manifest, unordered_observation, ["beta", "alpha", "alpha"]
    ) == [
        "alpha",
        "beta",
    ]

    roles = next(
        rule
        for rule in manifest["arrays"]
        if rule["path_id"] == "rbac_compile.role_definitions"
    )
    role_observation = Observation(roles["semantic_owner"], roles["json_path"], {})
    with pytest.raises(ContractFailure, match="duplicate_array_value"):
        normalize_array(
            manifest,
            role_observation,
            [
                {"role_id": "reader", "role_revision": 2},
                {"role_id": "reader", "role_revision": 1},
            ],
        )

    actions = next(
        rule
        for rule in manifest["arrays"]
        if rule["path_id"] == "role_permission.actions"
    )
    action_observation = Observation(
        actions["semantic_owner"], actions["json_path"], {}
    )
    with pytest.raises(ContractFailure, match="duplicate_array_value"):
        normalize_array(manifest, action_observation, ["urn:read", "urn:read"])


def test_source_provenance_does_not_collapse_after_sorting_rule_container() -> None:
    permission_a = {
        "permission_id": "reader",
        "actions": [
            "urn:omni:action:foundation:update",
            "urn:omni:action:foundation:read",
        ],
        "resource_types": [
            "urn:omni:resource:foundation:order",
            "urn:omni:resource:foundation:document",
        ],
    }
    permission_b = {
        "permission_id": "reader",
        "actions": list(reversed(permission_a["actions"])),
        "resource_types": list(reversed(permission_a["resource_types"])),
    }
    source_a = {"permission": permission_a}
    source_b = {"permission": permission_b}
    domain = "omni.foundation.policy-source.v1"
    assert domain_digest(domain, source_a) != domain_digest(domain, source_b)

    source_scope = {"scope_key": "global"}
    rule_a = {"rule_id": "rb-b", "source_scope": source_scope, **permission_a}
    rule_b = {"rule_id": "rb-a", "source_scope": source_scope, **permission_b}
    manifest = load_json(MANIFEST_PATH)
    fragment_rule = next(
        rule
        for rule in manifest["arrays"]
        if rule["path_id"] == "policy_fragment.rules"
    )
    fragment_observation = Observation(
        fragment_rule["semantic_owner"], fragment_rule["json_path"], {}
    )
    normalized_a = normalize_array(manifest, fragment_observation, [rule_a, rule_b])
    normalized_b = normalize_array(manifest, fragment_observation, [rule_b, rule_a])
    assert normalized_a == normalized_b
    domain = "omni.foundation.policy-fragment.v1"
    assert domain_digest(domain, {"rules": normalized_a}) == domain_digest(
        domain, {"rules": normalized_b}
    )


def test_scope_precedence_sort_is_semantic_not_lexical() -> None:
    manifest = load_json(MANIFEST_PATH)
    rule = next(
        rule
        for rule in manifest["arrays"]
        if rule["path_id"] == "policy_rbac_inputs.entries"
    )
    observation = Observation(rule["semantic_owner"], rule["json_path"], {})
    values = [
        {"scope": {"scope_type": "CALLER", "scope_key": "caller:a:b"}, "value": 3},
        {"scope": {"scope_type": "TENANT", "scope_key": "tenant:z"}, "value": 2},
        {"scope": {"scope_type": "GLOBAL", "scope_key": "global"}, "value": 1},
    ]
    normalized = normalize_array(manifest, observation, values)
    assert [item["scope"]["scope_type"] for item in normalized] == [
        "GLOBAL",
        "TENANT",
        "CALLER",
    ]


def test_generated_implementation_matrix_covers_each_array_path() -> None:
    manifest = load_json(MANIFEST_PATH)
    matrix = []
    for rule in manifest["arrays"]:
        matrix.append(
            {
                "path_id": rule["path_id"],
                "classification": rule["classification"],
                "permutation_assertion": (
                    "REORDER_MUST_CHANGE_SOURCE_BYTES"
                    if rule["classification"] == ORDERED
                    else "REORDER_MUST_BE_INVARIANT"
                ),
                "duplicate_assertion": {
                    "PRESERVE_ORDER": "RETAIN_VALID_DUPLICATES",
                    "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES": "REJECT",
                    "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY": "REJECT_IDENTITY",
                    "SORT_AND_DEDUPE": "DEDUPE_COMPLETE_ELEMENT",
                    "SORT_AND_REJECT_DUPLICATE_VALUES": "REJECT",
                    "SORT_AND_REJECT_DUPLICATE_IDENTITY": "REJECT_IDENTITY",
                    "SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE": "REJECT_SCOPE",
                }[rule["canonical_action"]],
                "digest_domains": rule["digest_domains"],
            }
        )
    assert len(matrix) == 26
    assert {item["path_id"] for item in matrix} == set(EXPECTED_CLASSIFICATIONS)
    assert {item["permutation_assertion"] for item in matrix} == {
        "REORDER_MUST_CHANGE_SOURCE_BYTES",
        "REORDER_MUST_BE_INVARIANT",
    }


def test_design_and_readmes_explain_the_same_manifest_and_boundaries() -> None:
    manifest = load_json(MANIFEST_PATH)
    design = DESIGN_PATH.read_text(encoding="utf-8")
    conformance_readme = CONFORMANCE_README.read_text(encoding="utf-8")
    oracle_readme = ORACLE_README.read_text(encoding="utf-8")
    for rule in manifest["arrays"]:
        assert rule["path_id"] in design
    for text in (design, conformance_readme, oracle_readme):
        assert "26" in text
        assert "10" in text
        assert "16" in text
    assert "array-order.json" in design
    assert "array-order.schema.json" in design
    assert "test_rbac_array_order_contract.py" in conformance_readme
    assert "test_rbac_array_order_contract.py" in oracle_readme
    assert "UNCOVERED" in design
    assert "UNCOVERED" in oracle_readme
    root_readme = (REPOSITORY / "README.md").read_text(encoding="utf-8")
    changelog = (REPOSITORY / "CHANGELOG.md").read_text(encoding="utf-8")
    assert not any(rule["path_id"] in root_readme for rule in manifest["arrays"])
    assert not any(rule["path_id"] in changelog for rule in manifest["arrays"])
