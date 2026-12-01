from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

from .canonical import canonical_bytes, domain_digest
from .errors import OracleError
from .jsonio import StrictJsonError, strict_json_loads
from .reference import (
    FeatureCatalog,
    _object,
    _revision,
    _time,
    derive_policy_expr_feature_trace,
    load_feature_catalog,
    validate_data_scope,
    validate_policy_expr,
    validate_policy_scope,
)

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[2]
ARRAY_ORDER_MANIFEST_PATH = HERE / "array-order.json"
ARRAY_ORDER_SCHEMA_PATH = HERE / "array-order.schema.json"

POLICY_FRAGMENT_DOMAIN = "omni.foundation.policy-fragment.v1"
POLICY_SOURCE_DOMAIN = "omni.foundation.policy-source.v1"
RBAC_INPUT_DOMAIN = "omni.foundation.rbac-input.v1"
RBAC_RULE_ID_DOMAIN = "omni.foundation.rbac-rule-id.v1"
RBAC_STRUCTURE_DEPTH_BUDGET = 24
RBAC_STRUCTURE_CONTAINER_BUDGET = 16384
RBAC_MAX_ROLE_PERMISSIONS = 1024
RBAC_MAX_RULES = 4096
RBAC_STATES = frozenset({"ACTIVE", "DISABLED", "REVOKED"})
RBAC_PRINCIPAL_KINDS = frozenset(
    {"PRINCIPAL_DIGEST", "USER_ID", "MEMBERSHIP_ID", "ORG_UNIT_ID"}
)
ACTION_URN = re.compile(
    r"urn:omni:action:(?:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*|"
    r"tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*):"
    r"[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*",
    re.ASCII,
)
RESOURCE_TYPE = re.compile(
    r"urn:omni:resource:(?:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*|"
    r"tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*):"
    r"[a-z][a-z0-9-]{0,62}(?:/[a-z][a-z0-9-]{0,62}){0,7}",
    re.ASCII,
)
FIELD_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}", re.ASCII)
ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)

_ACTION_SORT_KEYS = {
    "PRESERVE_ORDER": None,
    "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES": None,
    "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY": None,
    "SORT_AND_DEDUPE": "RFC8785_UTF8_BYTES",
    "SORT_AND_REJECT_DUPLICATE_VALUES": "RFC8785_UTF8_BYTES",
    "SORT_AND_REJECT_DUPLICATE_IDENTITY": "RFC8785_UTF8_BYTES",
    "SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE": "SCOPE_PRECEDENCE",
}
_VALUE_UNIQUE_ACTIONS = {
    "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES",
    "SORT_AND_REJECT_DUPLICATE_VALUES",
}
_IDENTITY_UNIQUE_ACTIONS = {
    "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY",
    "SORT_AND_REJECT_DUPLICATE_IDENTITY",
}


@dataclass(frozen=True)
class ArrayObservation:
    semantic_owner: str
    json_path: str
    parent: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ArrayOrderContract:
    arrays: tuple[Mapping[str, Any], ...]
    arrays_by_id: Mapping[str, Mapping[str, Any]]
    digest_projections: tuple[Mapping[str, Any], ...]

    def select(self, observation: ArrayObservation) -> Mapping[str, Any]:
        candidates = [
            rule
            for rule in self.arrays
            if rule["semantic_owner"] == observation.semantic_owner
            and rule["json_path"] == observation.json_path
            and _selector_matches(rule["selector"], observation.parent)
        ]
        if len(candidates) != 1:
            code = "unknown_array_path" if not candidates else "ambiguous_array_path"
            raise _fail(
                f"{code}: {observation.semantic_owner}: {observation.json_path}"
            )
        return candidates[0]

    def by_id(self, path_id: str) -> Mapping[str, Any]:
        if not isinstance(path_id, str) or path_id not in self.arrays_by_id:
            raise _fail(f"unknown_array_path: {path_id}")
        return self.arrays_by_id[path_id]


@dataclass(frozen=True)
class RbacCompilation:
    projection: dict[str, Any]
    fragment: dict[str, Any]
    fragment_digest: str
    rbac_input_digest: str
    normalized_input: dict[str, Any]


def _fail(message: str, code: str = "invalid_request") -> OracleError:
    return OracleError(code, message)


def _contract_fail(message: str) -> OracleError:
    return _fail(message, "integrity_error")


def _require_fields(
    value: Any,
    fields: set[str],
    label: str,
) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise _fail(f"{label} must be an object")
    missing = fields - set(value)
    if missing:
        raise _fail(f"{label} is missing {sorted(missing)}")
    return value


def _selector_matches(selector: Mapping[str, Any], parent: Mapping[str, Any]) -> bool:
    kind = selector.get("kind")
    if kind == "NONE":
        return True
    if kind in {"PROPERTY_IN", "PARENT_PROPERTY_IN"}:
        property_name = selector.get("property")
        if not isinstance(property_name, str):
            raise _contract_fail("array-order selector has no property")
        return parent.get(property_name) in selector.get("values", [])
    raise _contract_fail(f"unknown array-order selector: {kind}")


def _validate_contract_integrity(manifest: Mapping[str, Any]) -> None:
    try:
        rules = manifest["arrays"]
        projections = manifest["digest_projections"]
        path_ids = [rule["path_id"] for rule in rules]
        path_id_set = set(path_ids)
        if len(path_ids) != len(path_id_set):
            raise _contract_fail(
                "array-order manifest contains duplicate path_id values"
            )
        json_paths = [rule["json_path"] for rule in rules]
        if len(json_paths) != len(set(json_paths)):
            raise _contract_fail(
                "array-order manifest contains duplicate json_path values"
            )

        coverage = manifest["coverage"]
        ordered = sum(rule["classification"] == "ORDERED_PRESERVE" for rule in rules)
        unordered = sum(rule["classification"] == "UNORDERED_SORT" for rule in rules)
        if ordered + unordered != len(rules):
            raise _contract_fail(
                "array-order manifest contains an unknown classification"
            )
        if coverage != {
            "total": len(rules),
            "ordered": ordered,
            "unordered": unordered,
            "inventory_sha256": coverage["inventory_sha256"],
            "digest_projections": len(projections),
        }:
            raise _contract_fail(
                "array-order coverage counters do not match the inventory"
            )

        for rule in rules:
            action = rule["canonical_action"]
            if action not in _ACTION_SORT_KEYS:
                raise _contract_fail(f"unknown canonical action: {action}")
            if rule["sort_key"] != _ACTION_SORT_KEYS[action]:
                raise _contract_fail(
                    f"unknown action/sort pair: {action}/{rule['sort_key']}"
                )
            constraints = rule["constraints"]
            unique_by = constraints["unique_by"]
            if action in _VALUE_UNIQUE_ACTIONS and (
                not constraints["unique"] or unique_by is not None
            ):
                raise _contract_fail(
                    f"{rule['path_id']}: values-only uniqueness requires unique_by=null"
                )
            if action in _IDENTITY_UNIQUE_ACTIONS and (
                not constraints["unique"]
                or not isinstance(unique_by, str)
                or not unique_by
            ):
                raise _contract_fail(
                    f"{rule['path_id']}: identity uniqueness requires unique_by"
                )

        domains_by_path: dict[str, list[str]] = {path_id: [] for path_id in path_ids}
        projection_ids: set[str] = set()
        projection_domains: set[str] = set()
        for projection in projections:
            projection_id = projection["projection_id"]
            domain = projection["domain"]
            if projection_id in projection_ids or domain in projection_domains:
                raise _contract_fail("array-order manifest repeats a digest projection")
            projection_ids.add(projection_id)
            projection_domains.add(domain)
            included = projection["included_path_ids"]
            derived = projection["derived_path_ids"]
            if len(included) != len(set(included)) or len(derived) != len(set(derived)):
                raise _contract_fail(
                    f"{projection_id}: repeat within digest projection"
                )
            if set(included) & set(derived):
                raise _contract_fail(f"{projection_id}: overlapping digest members")
            unknown = (set(included) | set(derived)) - path_id_set
            if unknown:
                raise _contract_fail(
                    f"{projection_id}: missing projection path(s): {sorted(unknown)}"
                )
            for path_id in included + derived:
                domains_by_path[path_id].append(domain)
        for rule in rules:
            if list(rule["digest_domains"]) != domains_by_path[rule["path_id"]]:
                raise _contract_fail(
                    f"{rule['path_id']}: digest domain closure mismatch"
                )

        inventory = hashlib.sha256(
            canonical_bytes(
                {
                    "arrays": rules,
                    "digest_projections": projections,
                    "coverage_boundary": sorted(
                        manifest["source"]["coverage_boundary"]
                    ),
                }
            )
        ).hexdigest()
        if inventory != coverage["inventory_sha256"]:
            raise _contract_fail("array-order inventory digest differs")

        source_document = manifest["source"]["document"]
        if not isinstance(source_document, str):
            raise _contract_fail("array-order source document is missing")
        source_path = (REPOSITORY / source_document).resolve()
        if not source_path.is_relative_to(REPOSITORY) or not source_path.is_file():
            raise _contract_fail(
                "array-order source document is outside the repository"
            )
        source_digest = hashlib.sha256(source_path.read_bytes()).hexdigest()
        if source_digest != manifest["source"]["sha256"]:
            raise _contract_fail("array-order source anchor differs from Wire")
    except OracleError:
        raise
    except (KeyError, TypeError, ValueError, OSError) as error:
        raise _contract_fail(
            "array-order contract is structurally incomplete"
        ) from error


def load_array_order_contract(
    manifest_path: Path | None = None,
    schema_path: Path | None = None,
) -> ArrayOrderContract:
    manifest_file = (manifest_path or ARRAY_ORDER_MANIFEST_PATH).resolve()
    schema_file = (schema_path or ARRAY_ORDER_SCHEMA_PATH).resolve()
    try:
        manifest = strict_json_loads(manifest_file.read_bytes())
        schema = strict_json_loads(schema_file.read_bytes())
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema).validate(manifest)
    except (OSError, StrictJsonError, SchemaError, ValidationError) as error:
        raise _contract_fail("array-order manifest/schema validation failed") from error
    if not isinstance(manifest, dict):
        raise _contract_fail("array-order manifest must be an object")
    _validate_contract_integrity(manifest)
    arrays = tuple(manifest["arrays"])
    projections = tuple(manifest["digest_projections"])
    return ArrayOrderContract(
        arrays=arrays,
        arrays_by_id={rule["path_id"]: rule for rule in arrays},
        digest_projections=projections,
    )


def _value_at(value: Any, dotted_path: str) -> Any:
    current = value
    for part in dotted_path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            raise _fail(f"invalid array item for identity key: {dotted_path}")
        current = current[part]
    return current


def _reject_duplicates(values: list[Any], unique_by: str | None) -> None:
    if unique_by is not None:
        keys = [
            canonical_bytes([_value_at(value, part) for part in unique_by.split(",")])
            for value in values
        ]
    else:
        keys = [canonical_bytes(value) for value in values]
    if len(keys) != len(set(keys)):
        raise _fail(f"duplicate_array_value: {unique_by or 'complete element'}")


def _check_length(rule: Mapping[str, Any], values: list[Any]) -> list[Any]:
    constraints = rule["constraints"]
    if len(values) < constraints["min_items"]:
        raise _fail(f"array_below_minimum: {rule['path_id']}")
    maximum = constraints["max_items"]
    if maximum is not None and len(values) > maximum:
        raise _fail(f"array_above_maximum: {rule['path_id']}")
    return values


def _check_ordered_guard(rule: Mapping[str, Any], values: list[Any]) -> None:
    guard = rule["guard"]
    if guard == "SCOPE_PRECEDENCE":
        precedence = {"GLOBAL": 0, "TENANT": 1, "CALLER": 2}
        ranks: list[int] = []
        for value in values:
            scope_type = _value_at(value, "scope.scope_type")
            if scope_type not in precedence:
                raise _fail(f"{rule['path_id']} contains an unknown scope type")
            ranks.append(precedence[scope_type])
        if ranks != sorted(ranks):
            raise _fail(f"{rule['path_id']} must use GLOBAL -> TENANT -> CALLER order")


def _normalize_selected_array(
    rule: Mapping[str, Any],
    values: Any,
) -> list[Any]:
    if not isinstance(values, list):
        raise _fail(f"{rule['path_id']} must be an array")
    action = rule["canonical_action"]
    constraints = rule["constraints"]
    normalized = list(values)
    if rule["classification"] == "ORDERED_PRESERVE":
        if action in {
            "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES",
            "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY",
        }:
            _reject_duplicates(normalized, constraints["unique_by"])
        _check_ordered_guard(rule, normalized)
        return _check_length(rule, normalized)

    if rule["sort_key"] == "RFC8785_UTF8_BYTES":
        normalized.sort(key=canonical_bytes)
    elif rule["sort_key"] == "SCOPE_PRECEDENCE":
        precedence = {"GLOBAL": 0, "TENANT": 1, "CALLER": 2}
        try:
            normalized.sort(
                key=lambda item: (
                    precedence[_value_at(item, "scope.scope_type")],
                    canonical_bytes(item),
                )
            )
        except KeyError as error:
            raise _fail("array item has an unknown scope type") from error
    else:
        raise _fail(f"unknown sort_key: {rule['sort_key']}")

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
        unique_by = (
            "scope.scope_key"
            if action.endswith("DUPLICATE_SCOPE")
            else constraints["unique_by"]
        )
        _reject_duplicates(normalized, unique_by)
    else:
        raise _fail(f"unknown canonical action: {action}")
    return _check_length(rule, normalized)


def normalize_array(
    contract: ArrayOrderContract,
    observation: ArrayObservation,
    values: Any,
) -> list[Any]:
    return _normalize_selected_array(contract.select(observation), values)


def normalize_array_path(
    contract: ArrayOrderContract,
    path_id: str,
    values: Any,
    *,
    parent: Mapping[str, Any] | None = None,
) -> list[Any]:
    rule = contract.by_id(path_id)
    if not _selector_matches(rule["selector"], parent or {}):
        raise _fail(f"array selector mismatch: {path_id}")
    return _normalize_selected_array(rule, values)


def _preflight_structure(value: Any) -> None:
    if not isinstance(value, (dict, list)):
        return
    stack: list[tuple[Any, int]] = [(value, 0)]
    seen: set[int] = set()
    containers = 0
    while stack:
        node, depth = stack.pop()
        if depth > RBAC_STRUCTURE_DEPTH_BUDGET:
            raise _fail("RBAC input exceeds the raw container depth budget")
        if not isinstance(node, (dict, list)):
            continue
        identity = id(node)
        if identity in seen:
            raise _fail("RBAC input contains a repeated or cyclic container")
        seen.add(identity)
        containers += 1
        if containers > RBAC_STRUCTURE_CONTAINER_BUDGET:
            raise _fail("RBAC input exceeds the raw container node budget")
        children = node.items() if isinstance(node, dict) else enumerate(node)
        for _, child in children:
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1))


def _id(value: Any, label: str) -> str:
    if not isinstance(value, str) or ID.fullmatch(value) is None:
        raise _fail(f"{label} is invalid")
    return value


def _state(value: Any, label: str) -> str:
    if not isinstance(value, str) or value not in RBAC_STATES:
        raise _fail(f"{label} is not a supported RBAC state")
    return value


def _nullable_time(value: Any, label: str) -> datetime | None:
    return None if value is None else _time(value, label)


def _validate_interval(
    not_before: Any,
    expires_at: Any,
    label: str,
) -> tuple[str | None, str | None]:
    start = _nullable_time(not_before, f"{label}.not_before")
    end = _nullable_time(expires_at, f"{label}.expires_at")
    if start is not None and end is not None and start >= end:
        raise _fail(f"{label} validity interval is empty")
    return not_before, expires_at


def _effective(
    evaluated_at: datetime,
    not_before: str | None,
    expires_at: str | None,
) -> bool:
    start = _nullable_time(not_before, "not_before")
    end = _nullable_time(expires_at, "expires_at")
    return (start is None or start <= evaluated_at) and (
        end is None or evaluated_at < end
    )


def _ordered_strings(
    contract: ArrayOrderContract,
    path_id: str,
    value: Any,
    pattern: re.Pattern[str],
    label: str,
) -> list[str]:
    values = normalize_array_path(contract, path_id, value)
    for item in values:
        if (
            not isinstance(item, str)
            or len(item.encode("utf-8")) > 512
            or pattern.fullmatch(item) is None
        ):
            raise _fail(f"{label} contains an invalid value")
    return values


def _expression_rule(
    contract: ArrayOrderContract,
    suffix: str,
    parent: Mapping[str, Any],
) -> Mapping[str, Any]:
    candidates = [
        rule
        for rule in contract.arrays
        if rule["semantic_owner"] == "PolicyExpr"
        and rule["json_path"].endswith(suffix)
        and _selector_matches(rule["selector"], parent)
    ]
    if len(candidates) != 1:
        raise _fail("unknown PolicyExpr array path/action selector")
    return candidates[0]


def _normalize_policy_expr(
    value: Any,
    contract: ArrayOrderContract,
) -> dict[str, Any]:
    expression = _object(value, {"op", "args"}, "PolicyExpr expression")
    raw_args = expression["args"]
    if not isinstance(raw_args, list):
        raise _fail("PolicyExpr args must be an array")
    operands: list[Any] = []
    for operand in raw_args:
        if isinstance(operand, dict) and set(operand) == {"op", "args"}:
            operands.append(_normalize_policy_expr(operand, contract))
            continue
        if (
            isinstance(operand, dict)
            and operand.get("kind") == "LITERAL"
            and operand.get("type") == "STRING_SET"
        ):
            literal = deepcopy(operand)
            rule = _expression_rule(contract, ".value", literal)
            literal["value"] = _normalize_selected_array(rule, literal.get("value"))
            operands.append(literal)
            continue
        operands.append(deepcopy(operand))
    rule = _expression_rule(contract, ".args", expression)
    return {
        "op": expression["op"],
        "args": _normalize_selected_array(rule, operands),
    }


def _normalize_conditions(
    value: Any,
    contract: ArrayOrderContract,
) -> dict[str, Any] | None:
    if value is None:
        return None
    return validate_policy_expr(_normalize_policy_expr(value, contract))


def _normalize_projection(
    value: Any,
    contract: ArrayOrderContract,
) -> dict[str, Any] | None:
    if value is None:
        return None
    projection = _object(value, {"fields"}, "field_projection")
    fields = normalize_array_path(
        contract,
        "role_permission.field_projection.fields",
        projection["fields"],
    )
    if any(
        not isinstance(item, str) or FIELD_NAME.fullmatch(item) is None
        for item in fields
    ):
        raise _fail("field_projection.fields contains an invalid field")
    return {"fields": fields}


def _normalize_data_scope(
    value: Any,
    contract: ArrayOrderContract,
    feature_catalog: FeatureCatalog,
) -> dict[str, Any] | None:
    if value is None:
        return None
    scope = deepcopy(
        _object(
            value,
            {
                "scope_id",
                "resource_type",
                "expression",
                "required_features",
                "attribute_schema_digest",
                "policy_revision",
                "scope_digest",
            },
            "DataScope",
        )
    )
    scope["expression"] = _normalize_policy_expr(scope["expression"], contract)
    scope["required_features"] = normalize_array_path(
        contract,
        "data_scope.required_features",
        scope["required_features"],
    )
    return validate_data_scope(scope, feature_catalog=feature_catalog)


def _normalize_permission(
    value: Any,
    *,
    contract: ArrayOrderContract,
    feature_catalog: FeatureCatalog,
) -> dict[str, Any]:
    permission = _object(
        value,
        {
            "permission_id",
            "actions",
            "resource_types",
            "conditions",
            "data_scope",
            "field_projection",
        },
        "RolePermission",
    )
    conditions = _normalize_conditions(permission["conditions"], contract)
    data_scope = _normalize_data_scope(
        permission["data_scope"], contract, feature_catalog
    )
    return {
        "permission_id": _id(permission["permission_id"], "permission_id"),
        "actions": _ordered_strings(
            contract,
            "role_permission.actions",
            permission["actions"],
            ACTION_URN,
            "actions",
        ),
        "resource_types": _ordered_strings(
            contract,
            "role_permission.resource_types",
            permission["resource_types"],
            RESOURCE_TYPE,
            "resource_types",
        ),
        "conditions": conditions,
        "data_scope": data_scope,
        "field_projection": _normalize_projection(
            permission["field_projection"], contract
        ),
    }


def _normalize_role(
    value: Any,
    *,
    contract: ArrayOrderContract,
    scope: dict[str, Any],
    feature_catalog: FeatureCatalog,
) -> dict[str, Any]:
    role = _object(
        value,
        {
            "role_id",
            "role_revision",
            "scope",
            "state",
            "permissions",
            "not_before",
            "expires_at",
        },
        "RoleDefinition",
    )
    role_scope = validate_policy_scope(role["scope"])
    if role_scope != scope:
        raise _fail("RoleDefinition scope differs from the compilation scope")
    raw_permissions = normalize_array_path(
        contract, "role_definition.permissions", role["permissions"]
    )
    permissions = [
        _normalize_permission(item, contract=contract, feature_catalog=feature_catalog)
        for item in raw_permissions
    ]
    permissions = normalize_array_path(
        contract, "role_definition.permissions", permissions
    )
    not_before, expires_at = _validate_interval(
        role["not_before"], role["expires_at"], "RoleDefinition"
    )
    return {
        "role_id": _id(role["role_id"], "role_id"),
        "role_revision": _revision(role["role_revision"]),
        "scope": role_scope,
        "state": _state(role["state"], "RoleDefinition.state"),
        "permissions": permissions,
        "not_before": not_before,
        "expires_at": expires_at,
    }


def _normalize_selector(value: Any) -> dict[str, str]:
    selector = _object(value, {"kind", "value"}, "principal_selector")
    kind = selector["kind"]
    principal = selector["value"]
    if not isinstance(kind, str) or kind not in RBAC_PRINCIPAL_KINDS:
        raise _fail("principal_selector.kind is not supported")
    if (
        not isinstance(principal, str)
        or not principal
        or len(principal.encode("utf-8")) > 2048
    ):
        raise _fail("principal_selector.value must be a bounded non-empty string")
    return {"kind": kind, "value": principal}


def _normalize_binding(
    value: Any,
    *,
    scope: dict[str, Any],
) -> dict[str, Any]:
    binding = _object(
        value,
        {
            "role_binding_id",
            "role_binding_revision",
            "role_id",
            "role_definition_revision",
            "scope",
            "state",
            "principal_selector",
            "not_before",
            "expires_at",
        },
        "RoleBinding",
    )
    binding_scope = validate_policy_scope(binding["scope"])
    if binding_scope != scope:
        raise _fail("RoleBinding scope differs from the compilation scope")
    not_before, expires_at = _validate_interval(
        binding["not_before"], binding["expires_at"], "RoleBinding"
    )
    return {
        "role_binding_id": _id(binding["role_binding_id"], "role_binding_id"),
        "role_binding_revision": _revision(binding["role_binding_revision"]),
        "role_id": _id(binding["role_id"], "role_id"),
        "role_definition_revision": _revision(binding["role_definition_revision"]),
        "scope": binding_scope,
        "state": _state(binding["state"], "RoleBinding.state"),
        "principal_selector": _normalize_selector(binding["principal_selector"]),
        "not_before": not_before,
        "expires_at": expires_at,
    }


def _rule_id(
    scope_key: str,
    binding: Mapping[str, Any],
    role: Mapping[str, Any],
    permission: Mapping[str, Any],
) -> str:
    preimage = {
        "scope_key": scope_key,
        "role_binding_id": binding["role_binding_id"],
        "role_binding_revision": binding["role_binding_revision"],
        "role_id": role["role_id"],
        "role_definition_revision": role["role_revision"],
        "permission_id": permission["permission_id"],
    }
    digest = hashlib.sha256(
        RBAC_RULE_ID_DOMAIN.encode("ascii") + b"\x00" + canonical_bytes(preimage)
    ).hexdigest()
    return "rb-" + digest


def _normalize_policy_rule(
    rule: dict[str, Any],
    contract: ArrayOrderContract,
) -> dict[str, Any]:
    normalized = deepcopy(
        _require_fields(
            rule,
            {
                "actions",
                "resource_types",
                "field_projection",
                "required_features",
            },
            "PolicyRule",
        )
    )
    if "module_ids" in normalized:
        normalized["module_ids"] = normalize_array_path(
            contract, "policy_rule.module_ids", normalized["module_ids"]
        )
    normalized["actions"] = normalize_array_path(
        contract, "policy_rule.actions", normalized["actions"]
    )
    normalized["resource_types"] = normalize_array_path(
        contract, "policy_rule.resource_types", normalized["resource_types"]
    )
    projection = normalized["field_projection"]
    if projection is not None:
        projection = _require_fields(
            projection, {"fields"}, "PolicyRule.field_projection"
        )
        normalized["field_projection"] = {
            "fields": normalize_array_path(
                contract,
                "policy_rule.field_projection.fields",
                projection["fields"],
            )
        }
    normalized["required_features"] = normalize_array_path(
        contract,
        "policy_rule.required_features",
        normalized["required_features"],
    )
    return normalized


def _rule(
    scope: dict[str, Any],
    role: Mapping[str, Any],
    binding: Mapping[str, Any],
    permission: Mapping[str, Any],
    feature_catalog: FeatureCatalog,
    contract: ArrayOrderContract,
) -> dict[str, Any]:
    source = {
        "scope": scope,
        "role_definition": role,
        "role_binding": binding,
        "permission": permission,
    }
    source_features: set[str] = set()
    if permission["data_scope"] is not None:
        source_features.update(permission["data_scope"]["required_features"])
    if permission["conditions"] is not None:
        source_features.update(
            derive_policy_expr_feature_trace(
                permission["conditions"], feature_catalog
            ).required
        )
    rule = {
        "rule_id": _rule_id(scope["scope_key"], binding, role, permission),
        "rule_revision": binding["role_binding_revision"],
        "rule_origin": "ROLE_BINDING",
        "effect": "ALLOW",
        "principal_selector": binding["principal_selector"],
        "actions": permission["actions"],
        "resource_types": permission["resource_types"],
        "conditions": permission["conditions"],
        "data_scope": permission["data_scope"],
        "field_projection": permission["field_projection"],
        "approval_template_id": None,
        "approval_template_revision": None,
        "source_role_binding_id": binding["role_binding_id"],
        "source_role_binding_revision": binding["role_binding_revision"],
        "source_role_definition_revision": role["role_revision"],
        "source_permission_id": permission["permission_id"],
        "source_scope": scope,
        "source_revision": binding["role_binding_revision"],
        "source_digest": domain_digest(POLICY_SOURCE_DOMAIN, source),
        "not_before": binding["not_before"],
        "expires_at": binding["expires_at"],
        "required_features": sorted(source_features, key=canonical_bytes),
    }
    return _normalize_policy_rule(rule, contract)


def normalize_effective_action_descriptor(
    value: dict[str, Any],
    contract: ArrayOrderContract,
) -> dict[str, Any]:
    _require_fields(value, set(), "EffectiveActionDescriptor")
    normalized = deepcopy(value)
    projection = normalized.get("approval_request_field_projection")
    if projection is not None:
        projection = _require_fields(
            projection,
            {"fields"},
            "EffectiveActionDescriptor.approval_request_field_projection",
        )
        normalized["approval_request_field_projection"] = {
            "fields": normalize_array_path(
                contract,
                "effective_action.approval_request_field_projection.fields",
                projection["fields"],
            )
        }
    return normalized


def normalize_policy_fragment(
    value: dict[str, Any],
    contract: ArrayOrderContract,
) -> dict[str, Any]:
    normalized = deepcopy(
        _require_fields(value, {"rules", "effective_actions"}, "PolicyFragment")
    )
    normalized["rules"] = [
        _normalize_policy_rule(rule, contract) for rule in normalized["rules"]
    ]
    normalized["rules"] = normalize_array_path(
        contract, "policy_fragment.rules", normalized["rules"]
    )
    normalized["effective_actions"] = [
        normalize_effective_action_descriptor(descriptor, contract)
        for descriptor in normalized["effective_actions"]
    ]
    normalized["effective_actions"] = normalize_array_path(
        contract,
        "policy_fragment.effective_actions",
        normalized["effective_actions"],
    )
    return normalized


def normalize_policy_bundle(
    value: dict[str, Any],
    contract: ArrayOrderContract,
) -> dict[str, Any]:
    normalized = deepcopy(
        _require_fields(
            value,
            {
                "policy_dependencies",
                "rules",
                "effective_actions",
                "required_features",
                "content_signatures",
            },
            "PolicyBundle",
        )
    )
    normalized["policy_dependencies"] = normalize_array_path(
        contract,
        "policy_bundle.policy_dependencies",
        normalized["policy_dependencies"],
    )
    normalized["rules"] = [
        _normalize_policy_rule(rule, contract) for rule in normalized["rules"]
    ]
    normalized["rules"] = normalize_array_path(
        contract, "policy_bundle.rules", normalized["rules"]
    )
    normalized["effective_actions"] = [
        normalize_effective_action_descriptor(descriptor, contract)
        for descriptor in normalized["effective_actions"]
    ]
    normalized["effective_actions"] = normalize_array_path(
        contract,
        "policy_bundle.effective_actions",
        normalized["effective_actions"],
    )
    normalized["required_features"] = normalize_array_path(
        contract,
        "policy_bundle.required_features",
        normalized["required_features"],
    )
    normalized["content_signatures"] = normalize_array_path(
        contract,
        "policy_bundle.content_signatures",
        normalized["content_signatures"],
    )
    return normalized


def normalize_policy_rbac_input(
    value: dict[str, Any],
    contract: ArrayOrderContract,
) -> dict[str, Any]:
    normalized = deepcopy(
        _require_fields(value, {"role_definitions", "role_bindings"}, "PolicyRbacInput")
    )
    normalized["role_definitions"] = normalize_array_path(
        contract,
        "policy_rbac_input.role_definitions",
        normalized["role_definitions"],
    )
    normalized["role_bindings"] = normalize_array_path(
        contract,
        "policy_rbac_input.role_bindings",
        normalized["role_bindings"],
    )
    return normalized


def normalize_policy_rbac_inputs(
    value: list[dict[str, Any]],
    contract: ArrayOrderContract,
) -> list[dict[str, Any]]:
    normalized = [normalize_policy_rbac_input(item, contract) for item in value]
    return normalize_array_path(contract, "policy_rbac_inputs.entries", normalized)


def compile_rbac(
    payload: Any,
    *,
    feature_catalog: FeatureCatalog | None = None,
    contract: ArrayOrderContract | None = None,
) -> RbacCompilation:
    _preflight_structure(payload)
    root = _object(
        payload,
        {
            "scope",
            "policy_revision",
            "evaluated_at",
            "role_definitions",
            "role_bindings",
        },
        "rbac_compile input",
    )
    array_contract = contract or load_array_order_contract()
    catalog = feature_catalog or load_feature_catalog()
    scope = validate_policy_scope(root["scope"])
    policy_revision = _revision(root["policy_revision"])
    evaluated_at = _time(root["evaluated_at"], "evaluated_at")

    raw_roles = normalize_array_path(
        array_contract,
        "rbac_compile.role_definitions",
        root["role_definitions"],
    )
    raw_bindings = normalize_array_path(
        array_contract,
        "rbac_compile.role_bindings",
        root["role_bindings"],
    )
    roles = [
        _normalize_role(
            item,
            contract=array_contract,
            scope=scope,
            feature_catalog=catalog,
        )
        for item in raw_roles
    ]
    bindings = [_normalize_binding(item, scope=scope) for item in raw_bindings]
    roles = normalize_array_path(array_contract, "rbac_compile.role_definitions", roles)
    bindings = normalize_array_path(
        array_contract, "rbac_compile.role_bindings", bindings
    )
    role_index = {item["role_id"]: item for item in roles}

    rules: list[dict[str, Any]] = []
    for binding in bindings:
        role = role_index.get(binding["role_id"])
        if role is None:
            raise _fail("RoleBinding references a missing RoleDefinition")
        if (
            role["scope"] != binding["scope"]
            or role["role_revision"] != binding["role_definition_revision"]
        ):
            raise _fail("RoleBinding has a RoleDefinition relationship mismatch")
        role_start = _nullable_time(role["not_before"], "RoleDefinition.not_before")
        role_end = _nullable_time(role["expires_at"], "RoleDefinition.expires_at")
        binding_start = _nullable_time(binding["not_before"], "RoleBinding.not_before")
        binding_end = _nullable_time(binding["expires_at"], "RoleBinding.expires_at")
        if role_start is not None and (
            binding_start is None or binding_start < role_start
        ):
            raise _fail("RoleBinding starts before its RoleDefinition")
        if role_end is not None and (binding_end is None or binding_end > role_end):
            raise _fail("RoleBinding ends after its RoleDefinition")
        if binding["state"] != "ACTIVE" or not _effective(
            evaluated_at, binding["not_before"], binding["expires_at"]
        ):
            continue
        if role["state"] != "ACTIVE" or not _effective(
            evaluated_at, role["not_before"], role["expires_at"]
        ):
            continue
        for permission in role["permissions"]:
            rules.append(
                _rule(
                    scope,
                    role,
                    binding,
                    permission,
                    catalog,
                    array_contract,
                )
            )

    if len(rules) > RBAC_MAX_RULES:
        raise _fail(f"RBAC compilation exceeds the {RBAC_MAX_RULES}-rule budget")
    rules = normalize_array_path(array_contract, "policy_fragment.rules", rules)
    fragment = {
        "scope": scope,
        "policy_revision": policy_revision,
        "rules": rules,
        "effective_actions": [],
    }
    fragment_digest = domain_digest(POLICY_FRAGMENT_DOMAIN, fragment)
    normalized_input = {
        "scope": scope,
        "role_definitions": roles,
        "role_bindings": bindings,
    }
    rbac_input_digest = domain_digest(RBAC_INPUT_DOMAIN, [normalized_input])
    return RbacCompilation(
        projection={
            "fragment": fragment,
            "rbac_input_digest": rbac_input_digest,
        },
        fragment=fragment,
        fragment_digest=fragment_digest,
        rbac_input_digest=rbac_input_digest,
        normalized_input=normalized_input,
    )
