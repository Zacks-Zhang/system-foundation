from __future__ import annotations

import copy
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from .canonical import canonical_bytes, domain_digest
from .errors import OracleError


POLICY_SCOPE_DOMAIN = "omni.foundation.policy-scope.v1"
POLICY_EXPR_DOMAIN = "omni.foundation.policy-expr.v1"
DATA_SCOPE_DOMAIN = "omni.foundation.data-scope.v1"
DATA_SCOPE_PLAN_DOMAIN = "omni.foundation.data-scope-plan.v1"

KNOWN_FEATURES = frozenset(
    {
        "approval-grant-v1",
        "policy-ast-v1",
        "policy-rbac-v1",
        "resource-attributes-v1",
        "resource-instance-digest-v1",
    }
)
POLICY_VALUE_TYPES = frozenset({"STRING", "NUMBER", "BOOLEAN", "TIME", "STRING_SET"})
POLICY_SOURCES = {
    "ACTOR": {
        "actor_kind": "STRING",
        "user_id": "STRING",
        "membership_id": "STRING",
        "org_unit_ids": "STRING_SET",
    },
    "DELEGATION": {
        "leaf_delegation_id": "STRING",
        "root_delegation_id": "STRING",
        "remaining_depth": "NUMBER",
        "chain_digest": "STRING",
    },
    "TENANT": {"tenant_id": "STRING"},
    "CALLER": {"caller_id": "STRING", "client_id": "STRING"},
    "REQUEST": {
        "action": "STRING",
        "resource_type": "STRING",
        "operation_digest": "STRING",
        "request_id": "STRING",
    },
    "RESOURCE_INSTANCE": {"digest": "STRING"},
}
POLICY_OPERATORS = frozenset(
    {
        "AND",
        "OR",
        "NOT",
        "EQ",
        "NE",
        "IN",
        "NOT_IN",
        "LT",
        "LE",
        "GT",
        "GE",
        "STARTS_WITH",
        "ENDS_WITH",
        "CONTAINS",
        "EXISTS",
        "TIME_BEFORE",
        "TIME_AFTER",
    }
)
DATA_SCOPE_OPERATORS = POLICY_OPERATORS - {"EXISTS", "TIME_BEFORE", "TIME_AFTER"}
DATA_SCOPE_SOURCES = {"TENANT", "CALLER", "RESOURCE_ATTRIBUTE", "RESOURCE_INSTANCE", "REQUEST"}
DATA_SCOPE_SOURCE_FEATURES = {
    "TENANT": frozenset(),
    "CALLER": frozenset(),
    "RESOURCE_ATTRIBUTE": frozenset({"resource-attributes-v1"}),
    "RESOURCE_INSTANCE": frozenset({"resource-instance-digest-v1"}),
    "REQUEST": frozenset(),
}
DATA_SCOPE_OPERATOR_FEATURES = {operator: frozenset() for operator in DATA_SCOPE_OPERATORS}
RESOURCE_ATTRIBUTE_NAME = re.compile(r"[a-z][a-z0-9_.-]{0,127}", re.ASCII)
FEATURE_NAME = re.compile(r"[a-z][a-z0-9._-]{0,127}", re.ASCII)
TENANT_ID = re.compile(r"[a-z][a-z0-9-]{0,55}", re.ASCII)
CALLER_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
TIME_VALUE = re.compile(
    r"(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",
    re.ASCII,
)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
RESOURCE_TYPE = re.compile(
    r"urn:omni:resource:(?:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*|"
    r"tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*):"
    r"[a-z][a-z0-9-]{0,62}(?:/[a-z][a-z0-9-]{0,62}){0,7}",
    re.ASCII,
)
DATA_SCOPE_OPERATIONS = frozenset({"list", "count", "aggregate", "sort", "export", "get"})


@dataclass(frozen=True)
class ReferenceResult:
    accepted: bool
    canonical: bytes | None
    digest: str | None
    error_code: str | None
    material: Any = None
    side_effect_count: int = 0


def _invalid(message: str, code: str = "invalid_request") -> OracleError:
    return OracleError(code, message)


def _object(value: Any, fields: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise _invalid(f"{label} must contain exactly {sorted(fields)}")
    return value


def _string(value: Any, label: str, *, maximum: int = 2048) -> str:
    if not isinstance(value, str) or len(value.encode("utf-8")) > maximum:
        raise _invalid(f"{label} must be a bounded string")
    return value


def _digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or DIGEST.fullmatch(value) is None:
        raise _invalid(f"{label} must be a sha256 digest")
    return value


def _revision(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]*", value, re.ASCII):
        raise _invalid("policy_revision must be a canonical uint64 string")
    if int(value) > 18446744073709551615:
        raise _invalid("policy_revision exceeds uint64")
    return value


def _time(value: Any, label: str) -> None:
    if not isinstance(value, str) or TIME_VALUE.fullmatch(value) is None:
        raise _invalid(f"{label} must be exact UTC RFC 3339 with milliseconds")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise _invalid(f"{label} is outside the representable calendar") from error


def validate_policy_scope(value: Any) -> dict[str, Any]:
    scope = _object(value, {"scope_type", "tenant_id", "caller_id", "scope_key"}, "PolicyScope")
    scope_type = scope["scope_type"]
    tenant_id = scope["tenant_id"]
    caller_id = scope["caller_id"]
    scope_key = scope["scope_key"]
    if scope_type == "GLOBAL":
        if tenant_id is not None or caller_id is not None or scope_key != "global":
            raise _invalid("GLOBAL PolicyScope has non-null identifiers or a noncanonical key")
    elif scope_type == "TENANT":
        if not isinstance(tenant_id, str) or TENANT_ID.fullmatch(tenant_id) is None:
            raise _invalid("TENANT PolicyScope requires a valid tenant_id")
        if caller_id is not None or scope_key != f"tenant:{tenant_id}":
            raise _invalid("TENANT PolicyScope fields are inconsistent with scope_key")
    elif scope_type == "CALLER":
        if not isinstance(tenant_id, str) or TENANT_ID.fullmatch(tenant_id) is None:
            raise _invalid("CALLER PolicyScope requires a valid tenant_id")
        if not isinstance(caller_id, str) or CALLER_ID.fullmatch(caller_id) is None:
            raise _invalid("CALLER PolicyScope requires a valid caller_id")
        if scope_key != f"caller:{tenant_id}:{caller_id}":
            raise _invalid("CALLER PolicyScope fields are inconsistent with scope_key")
    else:
        raise _invalid("PolicyScope type is not supported")
    return copy.deepcopy(scope)


def _resource_attribute_types(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        raise _invalid("resource_attribute_types must be an object")
    normalized: dict[str, str] = {}
    for name, declared_type in value.items():
        if not isinstance(name, str) or RESOURCE_ATTRIBUTE_NAME.fullmatch(name) is None:
            raise _invalid("resource_attribute_types contains an invalid name")
        if not isinstance(declared_type, str) or declared_type not in POLICY_VALUE_TYPES:
            raise _invalid("resource_attribute_types contains an unsupported type")
        normalized[name] = declared_type
    return {name: normalized[name] for name in sorted(normalized, key=lambda item: canonical_bytes(item))}


def _attribute_type(
    source: str,
    name: str,
    resource_attribute_types: Mapping[str, str],
    *,
    scope_mode: bool,
) -> str:
    if not isinstance(source, str) or not isinstance(name, str):
        raise _invalid("attribute source and name must be strings")
    if source not in POLICY_SOURCES and source != "RESOURCE_ATTRIBUTE":
        raise _invalid(f"unknown attribute source: {source}")
    if scope_mode and source not in DATA_SCOPE_SOURCES:
        raise _invalid(f"DataScope source is not allowed: {source}")
    if source == "RESOURCE_ATTRIBUTE":
        if name not in resource_attribute_types:
            raise _invalid(f"RESOURCE_ATTRIBUTE is not declared: {name}")
        return resource_attribute_types[name]
    if scope_mode and source == "REQUEST" and name != "operation_digest":
        raise _invalid("DataScope REQUEST may reference only operation_digest")
    if scope_mode and source == "RESOURCE_INSTANCE" and name != "digest":
        raise _invalid("DataScope RESOURCE_INSTANCE may reference only digest")
    if name not in POLICY_SOURCES[source]:
        raise _invalid(f"attribute is not allowed: {source}.{name}")
    return POLICY_SOURCES[source][name]


def _literal_type(value: dict[str, Any]) -> str:
    literal_type = value["type"]
    literal = value["value"]
    if literal_type == "STRING":
        _string(literal, "STRING literal")
    elif literal_type == "NUMBER":
        if isinstance(literal, bool) or not isinstance(literal, (int, float)) or not math.isfinite(literal):
            raise _invalid("NUMBER literal must be a finite JSON number")
    elif literal_type == "BOOLEAN":
        if not isinstance(literal, bool):
            raise _invalid("BOOLEAN literal must be a JSON boolean")
    elif literal_type == "TIME":
        _time(literal, "TIME literal")
    elif literal_type == "STRING_SET":
        if not isinstance(literal, list) or not literal:
            raise _invalid("STRING_SET literal must be a non-empty array")
        if any(not isinstance(item, str) or len(item.encode("utf-8")) > 2048 for item in literal):
            raise _invalid("STRING_SET literal elements must be bounded strings")
        if len(set(literal)) != len(literal):
            raise _invalid("STRING_SET literal must contain unique strings")
    else:
        raise _invalid("literal type is not supported")
    return literal_type


def _expr_operand_type(
    operand: dict[str, Any],
    resource_attribute_types: Mapping[str, str],
    *,
    scope_mode: bool,
) -> str:
    if not isinstance(operand, dict):
        raise _invalid("operand is not one of the closed PolicyExpr forms")
    if set(operand) == {"op", "args"}:
        return _expr_type(operand, resource_attribute_types, scope_mode=scope_mode)
    if operand.get("kind") == "ATTR":
        _object(operand, {"kind", "source", "name"}, "ATTR")
        return _attribute_type(
            operand["source"],
            operand["name"],
            resource_attribute_types,
            scope_mode=scope_mode,
        )
    if operand.get("kind") == "LITERAL":
        _object(operand, {"kind", "type", "value"}, "LITERAL")
        return _literal_type(operand)
    raise _invalid("operand is not one of the closed PolicyExpr forms")


def _expr_type(
    expression: dict[str, Any],
    resource_attribute_types: Mapping[str, str],
    *,
    scope_mode: bool,
) -> str:
    operator = expression["op"]
    operands = expression["args"]
    operand_types = [
        _expr_operand_type(item, resource_attribute_types, scope_mode=scope_mode) for item in operands
    ]
    if operator in {"AND", "OR"}:
        if any(item != "BOOLEAN" for item in operand_types):
            raise _invalid(f"{operator} operands must be BOOLEAN")
        return "BOOLEAN"
    if operator == "NOT":
        if operand_types != ["BOOLEAN"]:
            raise _invalid("NOT requires one BOOLEAN")
        return "BOOLEAN"
    if operator == "EXISTS":
        if len(operands) != 1 or operands[0].get("kind") != "ATTR":
            raise _invalid("EXISTS requires one ATTR")
        return "BOOLEAN"
    if operator in {"EQ", "NE"}:
        if len(operand_types) != 2 or operand_types[0] != operand_types[1]:
            raise _invalid(f"{operator} requires two same-type operands")
        return "BOOLEAN"
    if operator in {"IN", "NOT_IN"}:
        if operand_types != ["STRING", "STRING_SET"]:
            raise _invalid(f"{operator} requires STRING and STRING_SET")
        return "BOOLEAN"
    if operator in {"LT", "LE", "GT", "GE"}:
        if len(operand_types) != 2 or operand_types[0] != operand_types[1]:
            raise _invalid(f"{operator} requires two same-type operands")
        if operand_types[0] not in {"NUMBER", "TIME"}:
            raise _invalid(f"{operator} requires NUMBER or TIME")
        return "BOOLEAN"
    if operator in {"STARTS_WITH", "ENDS_WITH"}:
        if operand_types != ["STRING", "STRING"]:
            raise _invalid(f"{operator} requires two STRING operands")
        return "BOOLEAN"
    if operator == "CONTAINS":
        if operand_types not in (["STRING", "STRING"], ["STRING_SET", "STRING"]):
            raise _invalid("CONTAINS operand types are incompatible")
        return "BOOLEAN"
    if operator in {"TIME_BEFORE", "TIME_AFTER"}:
        if operand_types != ["TIME", "TIME"]:
            raise _invalid(f"{operator} requires two TIME operands")
        return "BOOLEAN"
    raise _invalid(f"operator is not supported: {operator}")


def validate_policy_expr(
    value: Any,
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
    scope_mode: bool = False,
) -> dict[str, Any]:
    attribute_types = _resource_attribute_types(resource_attribute_types or {})
    allowed_operators = DATA_SCOPE_OPERATORS if scope_mode else POLICY_OPERATORS
    node_budget = 128 if scope_mode else 256
    depth_budget = 8 if scope_mode else 16
    fanout_budget = 32 if scope_mode else 64
    attribute_budget = 32 if scope_mode else 64
    serialized_budget = 32768 if scope_mode else 65536

    class State:
        nodes = 0
        attributes = 0

    def visit(raw: Any, depth: int) -> dict[str, Any]:
        State.nodes += 1
        if depth > depth_budget:
            raise _invalid("PolicyExpr exceeds the nesting-depth budget")
        expression = _object(raw, {"op", "args"}, "PolicyExpr expression")
        operator = expression["op"]
        args = expression["args"]
        if not isinstance(operator, str) or operator not in allowed_operators:
            raise _invalid("PolicyExpr operator is not allowed")
        if not isinstance(args, list):
            raise _invalid("PolicyExpr args must be an array")
        minimum = 1 if operator in {"NOT", "EXISTS"} else 2
        maximum = fanout_budget if operator in {"AND", "OR"} else 2
        if not minimum <= len(args) <= maximum:
            raise _invalid(f"{operator} has an invalid argument count")

        normalized_args: list[dict[str, Any]] = []
        for child in args:
            if isinstance(child, dict) and set(child) == {"op", "args"}:
                normalized_args.append(visit(child, depth + 1))
                continue
            State.nodes += 1
            child_type = _expr_operand_type(child, attribute_types, scope_mode=scope_mode)
            if child_type == "ATTR":
                raise AssertionError("attribute operands never return ATTR as a value type")
            if child.get("kind") == "ATTR":
                State.attributes += 1
            normalized = copy.deepcopy(child)
            if normalized.get("kind") == "LITERAL" and normalized.get("type") == "STRING_SET":
                normalized["value"] = sorted(
                    normalized["value"],
                    key=canonical_bytes,
                )
            normalized_args.append(normalized)

        normalized = {"op": operator, "args": normalized_args}
        if operator in {"AND", "OR"}:
            keys = [canonical_bytes(item) for item in normalized_args]
            if keys != sorted(keys) or len(keys) != len(set(keys)):
                raise _invalid(f"{operator} arguments must be canonical, sorted, and unique")
        _expr_type(normalized, attribute_types, scope_mode=scope_mode)
        return normalized

    normalized = visit(value, 1)
    if _expr_type(normalized, attribute_types, scope_mode=scope_mode) != "BOOLEAN":
        raise _invalid("top-level PolicyExpr must evaluate to BOOLEAN")
    if State.nodes > node_budget:
        raise _invalid("PolicyExpr exceeds the node budget")
    if State.attributes > attribute_budget:
        raise _invalid("PolicyExpr exceeds the attribute-reference budget")
    if len(canonical_bytes(normalized)) > serialized_budget:
        raise _invalid("PolicyExpr exceeds the serialized-size budget")
    return normalized


def _derived_features(expression: dict[str, Any]) -> set[str]:
    features = set(DATA_SCOPE_OPERATOR_FEATURES[expression["op"]])
    for operand in expression["args"]:
        if set(operand) == {"op", "args"}:
            features.update(_derived_features(operand))
        elif operand.get("kind") == "ATTR":
            features.update(DATA_SCOPE_SOURCE_FEATURES[operand["source"]])
    return features


def _feature_list(value: Any, label: str) -> list[str]:
    if not isinstance(value, list):
        raise _invalid(f"{label} must be an array")
    if len(value) != len(set(value)):
        raise _invalid(f"{label} must not contain duplicates")
    for feature in value:
        if not isinstance(feature, str) or FEATURE_NAME.fullmatch(feature) is None:
            raise _invalid(f"{label} contains an invalid feature name")
        if feature not in KNOWN_FEATURES:
            raise _invalid(f"{label} contains an unknown feature: {feature}")
    return sorted(value, key=canonical_bytes)


def validate_data_scope(
    value: Any,
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    scope = copy.deepcopy(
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
    if not isinstance(scope["scope_id"], str) or ID.fullmatch(scope["scope_id"]) is None:
        raise _invalid("DataScope scope_id is invalid")
    if not isinstance(scope["resource_type"], str) or RESOURCE_TYPE.fullmatch(scope["resource_type"]) is None:
        raise _invalid("DataScope resource_type is invalid")
    scope["expression"] = validate_policy_expr(
        scope["expression"],
        resource_attribute_types=resource_attribute_types or {},
        scope_mode=True,
    )
    declared_features = _feature_list(scope["required_features"], "required_features")
    expected_features = _derived_features(scope["expression"])
    if set(declared_features) != expected_features:
        raise _invalid(
            "DataScope required_features do not match actual source/operator semantics",
            "integrity_error",
        )
    scope["required_features"] = declared_features
    _digest(scope["attribute_schema_digest"], "attribute_schema_digest")
    _revision(scope["policy_revision"])
    supplied_digest = _digest(scope["scope_digest"], "scope_digest")
    body = {key: item for key, item in scope.items() if key != "scope_digest"}
    expected_digest = domain_digest(DATA_SCOPE_DOMAIN, body)
    if supplied_digest != expected_digest:
        raise _invalid("DataScope scope_digest does not match its body", "integrity_error")
    return scope


def _operation_list(value: Any) -> list[str]:
    if not isinstance(value, list) or not value or any(not isinstance(item, str) for item in value):
        raise _invalid("DataScope operations must be a non-empty unique array")
    if len(value) != len(set(value)):
        raise _invalid("DataScope operations must be a non-empty unique array")
    if any(not isinstance(item, str) or item not in DATA_SCOPE_OPERATIONS for item in value):
        raise _invalid("DataScope contains an unsupported operation")
    return sorted(value, key=canonical_bytes)


def compile_data_scope(payload: dict[str, Any]) -> dict[str, Any]:
    _object(
        payload,
        {
            "value",
            "resource_attribute_types",
            "field_mapping",
            "available_features",
            "expected_resource_type",
            "expected_policy_revision",
            "operations",
        },
        "data_scope_compile input",
    )
    attribute_types = _resource_attribute_types(payload["resource_attribute_types"])
    scope = validate_data_scope(
        payload["value"],
        resource_attribute_types=attribute_types,
    )
    if scope["resource_type"] != payload["expected_resource_type"]:
        raise _invalid("DataScope resource_type differs from the target action")
    if scope["policy_revision"] != payload["expected_policy_revision"]:
        raise _invalid("DataScope policy_revision differs from the target policy")
    field_mapping = _object(payload["field_mapping"], {"digest", "fields"}, "field_mapping")
    if field_mapping["digest"] != scope["attribute_schema_digest"]:
        raise _invalid("field_mapping digest differs from attribute_schema_digest", "integrity_error")
    if not isinstance(field_mapping["fields"], dict) or field_mapping["fields"] != attribute_types:
        raise _invalid(
            "field_mapping fields must exactly match declared resource attributes",
            "integrity_error",
        )
    available_features = _feature_list(payload["available_features"], "available_features")
    if not set(scope["required_features"]).issubset(available_features):
        raise _invalid("DataScope requires an unavailable feature")
    operations = _operation_list(payload["operations"])
    plan = {
        "schema": "omni.foundation.data-scope-plan.v1",
        "scope_digest": scope["scope_digest"],
        "resource_type": scope["resource_type"],
        "policy_revision": scope["policy_revision"],
        "predicate": scope["expression"],
        "operations": operations,
    }
    return plan


def evaluate(operation: str, payload: Any) -> ReferenceResult:
    try:
        if operation == "policy_scope_validate":
            _object(payload, {"value"}, "policy_scope_validate input")
            material = validate_policy_scope(payload["value"])
            canonical = canonical_bytes(material)
            digest = domain_digest(POLICY_SCOPE_DOMAIN, material)
        elif operation == "policy_expr_validate":
            _object(
                payload,
                {"value", "resource_attribute_types"},
                "policy_expr_validate input",
            )
            material = validate_policy_expr(
                payload["value"],
                resource_attribute_types=payload["resource_attribute_types"],
            )
            canonical = canonical_bytes(material)
            digest = domain_digest(POLICY_EXPR_DOMAIN, material)
        elif operation == "data_scope_validate":
            _object(
                payload,
                {"value", "resource_attribute_types"},
                "data_scope_validate input",
            )
            material = validate_data_scope(
                payload["value"],
                resource_attribute_types=payload["resource_attribute_types"],
            )
            canonical = canonical_bytes(material)
            digest = domain_digest(DATA_SCOPE_DOMAIN, material)
        elif operation == "data_scope_compile":
            material = compile_data_scope(payload)
            canonical = canonical_bytes(material)
            digest = domain_digest(DATA_SCOPE_PLAN_DOMAIN, material)
        else:
            raise _invalid(f"unsupported operation: {operation}")
    except OracleError as error:
        return ReferenceResult(
            accepted=False,
            canonical=None,
            digest=None,
            error_code=error.code,
        )
    return ReferenceResult(
        accepted=True,
        canonical=canonical,
        digest=digest,
        error_code=None,
        material=material,
    )
