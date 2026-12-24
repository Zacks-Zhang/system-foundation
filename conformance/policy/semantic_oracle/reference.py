from __future__ import annotations

import copy
import math
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .canonical import canonical_bytes, domain_digest, sha256_bytes
from .errors import OracleError
from .jsonio import JSON_SAFE_INTEGER_MAX, StrictJsonError, strict_json_loads

POLICY_SCOPE_DOMAIN = "omni.foundation.policy-scope.v1"
POLICY_EXPR_DOMAIN = "omni.foundation.policy-expr.v1"
DATA_SCOPE_DOMAIN = "omni.foundation.data-scope.v1"
DATA_SCOPE_PLAN_DOMAIN = "omni.foundation.data-scope-plan.v1"
DEFAULT_CATALOG = (
    Path(__file__).resolve().parents[3] / "contract/generated/catalog.json"
)
POLICY_EXPR_MAX_INSTRUCTIONS = 4096
DATA_SCOPE_MAX_INSTRUCTIONS = 2048
POLICY_EXPR_MAX_FANOUT = 64
DATA_SCOPE_MAX_FANOUT = 32
MAX_DURATION_MS = 10
DATA_SCOPE_EXPRESSION_DEPTH_BUDGET = 8
DATA_SCOPE_EXPRESSION_CONTAINER_BUDGET = 512
POLICY_EXPRESSION_DEPTH_BUDGET = 16
POLICY_EXPRESSION_CONTAINER_BUDGET = 1024

POLICY_VALUE_TYPES = frozenset({"STRING", "NUMBER", "BOOLEAN", "TIME", "STRING_SET"})
RESOURCE_ATTRIBUTE_UNBOUND = "UNBOUND"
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
DATA_SCOPE_SOURCES = {
    "TENANT",
    "CALLER",
    "RESOURCE_ATTRIBUTE",
    "RESOURCE_INSTANCE",
    "REQUEST",
}
DATA_SCOPE_SOURCE_FEATURES = {
    "TENANT": frozenset(),
    "CALLER": frozenset(),
    "RESOURCE_ATTRIBUTE": frozenset({"resource-attributes-v1"}),
    "RESOURCE_INSTANCE": frozenset({"resource-instance-digest-v1"}),
    "REQUEST": frozenset(),
}
DATA_SCOPE_OPERATOR_FEATURES = {
    operator: frozenset() for operator in DATA_SCOPE_OPERATORS
}
POLICY_EXPR_SOURCE_FEATURES = {
    "ACTOR": frozenset(),
    "DELEGATION": frozenset(),
    "TENANT": frozenset(),
    "CALLER": frozenset(),
    "REQUEST": frozenset(),
    "RESOURCE_INSTANCE": frozenset({"resource-instance-digest-v1"}),
    "RESOURCE_ATTRIBUTE": frozenset({"resource-attributes-v1"}),
}
POLICY_EXPR_OPERATOR_FEATURES = {operator: frozenset() for operator in POLICY_OPERATORS}
RESOURCE_ATTRIBUTE_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}", re.ASCII)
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
DATA_SCOPE_OPERATIONS = frozenset(
    {"list", "count", "aggregate", "sort", "export", "get"}
)


@dataclass(frozen=True)
class ReferenceResult:
    accepted: bool
    canonical: bytes | None
    digest: str | None
    error_code: str | None
    material: Any = None
    side_effect_count: int = 0


@dataclass(frozen=True)
class FeatureCatalog:
    path: str
    sha256: str
    contract_version: str
    supported_features: frozenset[str]


@dataclass(frozen=True)
class RuntimeEvaluation:
    value: bool
    instructions: int


@dataclass(frozen=True)
class FeatureDerivation:
    required: frozenset[str]
    operators: frozenset[str]
    sources: frozenset[str]


def _invalid(message: str, code: str = "invalid_request") -> OracleError:
    return OracleError(code, message)


def _object(value: Any, fields: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise _invalid(f"{label} must contain exactly {sorted(fields)}")
    return value


def _utf8_size(value: str, label: str) -> int:
    try:
        return len(value.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise _invalid(f"{label} contains an unpaired Unicode surrogate") from error


def load_feature_catalog(path: Path | None = None) -> FeatureCatalog:
    catalog_path = (path or DEFAULT_CATALOG).resolve()
    try:
        raw = catalog_path.read_bytes()
        catalog = strict_json_loads(raw)
    except (OSError, StrictJsonError) as error:
        raise _invalid(
            f"cannot load authoritative feature catalog: {catalog_path}"
        ) from error
    if not isinstance(catalog, dict):
        raise _invalid("authoritative catalog must be an object")
    contract_version = catalog.get("contract_version")
    features = catalog.get("features")
    if not isinstance(contract_version, str) or not contract_version:
        raise _invalid("authoritative catalog has no contract_version")
    if (
        not isinstance(features, list)
        or any(
            not isinstance(item, str) or FEATURE_NAME.fullmatch(item) is None
            for item in features
        )
        or len(features) != len(set(features))
    ):
        raise _invalid("authoritative catalog features must be unique canonical names")
    return FeatureCatalog(
        path=str(catalog_path),
        sha256=sha256_bytes(raw),
        contract_version=contract_version,
        supported_features=frozenset(features),
    )


def _string(value: Any, label: str, *, maximum: int = 2048) -> str:
    if not isinstance(value, str) or _utf8_size(value, label) > maximum:
        raise _invalid(f"{label} must be a bounded string")
    return value


def _digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or DIGEST.fullmatch(value) is None:
        raise _invalid(f"{label} must be a sha256 digest")
    return value


def _revision(value: Any) -> str:
    if (
        not isinstance(value, str)
        or len(value) > 20
        or not re.fullmatch(r"0|[1-9][0-9]*", value, re.ASCII)
    ):
        raise _invalid("policy_revision must be a canonical uint64 string")
    if int(value) > 18446744073709551615:
        raise _invalid("policy_revision exceeds uint64")
    return value


def _time(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or TIME_VALUE.fullmatch(value) is None:
        raise _invalid(f"{label} must be exact UTC RFC 3339 with milliseconds")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError as error:
        raise _invalid(f"{label} is outside the representable calendar") from error


def validate_policy_scope(value: Any) -> dict[str, Any]:
    scope = _object(
        value, {"scope_type", "tenant_id", "caller_id", "scope_key"}, "PolicyScope"
    )
    scope_type = scope["scope_type"]
    tenant_id = scope["tenant_id"]
    caller_id = scope["caller_id"]
    scope_key = scope["scope_key"]
    if scope_type == "GLOBAL":
        if tenant_id is not None or caller_id is not None or scope_key != "global":
            raise _invalid(
                "GLOBAL PolicyScope has non-null identifiers or a noncanonical key"
            )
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
        if (
            not isinstance(declared_type, str)
            or declared_type not in POLICY_VALUE_TYPES
        ):
            raise _invalid("resource_attribute_types contains an unsupported type")
        normalized[name] = declared_type
    return {
        name: normalized[name]
        for name in sorted(normalized, key=lambda item: canonical_bytes(item))
    }


def _attribute_type(
    source: str,
    name: str,
    resource_attribute_types: Mapping[str, str] | None,
    *,
    scope_mode: bool,
    allow_unbound_resource_attributes: bool = False,
) -> str:
    if not isinstance(source, str) or not isinstance(name, str):
        raise _invalid("attribute source and name must be strings")
    if source not in POLICY_SOURCES and source != "RESOURCE_ATTRIBUTE":
        raise _invalid(f"unknown attribute source: {source}")
    if scope_mode and source not in DATA_SCOPE_SOURCES:
        raise _invalid(f"DataScope source is not allowed: {source}")
    if source == "RESOURCE_ATTRIBUTE":
        if RESOURCE_ATTRIBUTE_NAME.fullmatch(name) is None:
            raise _invalid("RESOURCE_ATTRIBUTE name does not match the Wire grammar")
        if allow_unbound_resource_attributes:
            return RESOURCE_ATTRIBUTE_UNBOUND
        if resource_attribute_types is None or name not in resource_attribute_types:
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
        _safe_json_number(literal, "NUMBER literal")
    elif literal_type == "BOOLEAN":
        if not isinstance(literal, bool):
            raise _invalid("BOOLEAN literal must be a JSON boolean")
    elif literal_type == "TIME":
        _time(literal, "TIME literal")
    elif literal_type == "STRING_SET":
        if not isinstance(literal, list) or not literal:
            raise _invalid("STRING_SET literal must be a non-empty array")
        if any(
            not isinstance(item, str) or _utf8_size(item, "STRING_SET literal") > 2048
            for item in literal
        ):
            raise _invalid(
                "STRING_SET literal elements must be bounded Unicode scalar strings"
            )
        if len(set(literal)) != len(literal):
            raise _invalid("STRING_SET literal must contain unique strings")
    else:
        raise _invalid("literal type is not supported")
    return literal_type


def _safe_json_number(value: Any, label: str) -> int | float:
    if isinstance(value, bool):
        raise _invalid(f"{label} must be a JSON number")
    if isinstance(value, int):
        if not -JSON_SAFE_INTEGER_MAX <= value <= JSON_SAFE_INTEGER_MAX:
            raise _invalid(f"{label} is outside the JSON safe integer range")
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _invalid(f"{label} must be finite")
        return value
    raise _invalid(f"{label} must be a JSON number")


def _expr_operand_type(
    operand: dict[str, Any],
    resource_attribute_types: Mapping[str, str] | None,
    *,
    scope_mode: bool,
    allow_unbound_resource_attributes: bool = False,
) -> str:
    if not isinstance(operand, dict):
        raise _invalid("operand is not one of the closed PolicyExpr forms")
    if set(operand) == {"op", "args"}:
        return _expr_type(
            operand,
            resource_attribute_types,
            scope_mode=scope_mode,
            allow_unbound_resource_attributes=allow_unbound_resource_attributes,
        )
    if operand.get("kind") == "ATTR":
        _object(operand, {"kind", "source", "name"}, "ATTR")
        return _attribute_type(
            operand["source"],
            operand["name"],
            resource_attribute_types,
            scope_mode=scope_mode,
            allow_unbound_resource_attributes=allow_unbound_resource_attributes,
        )
    if operand.get("kind") == "LITERAL":
        _object(operand, {"kind", "type", "value"}, "LITERAL")
        return _literal_type(operand)
    raise _invalid("operand is not one of the closed PolicyExpr forms")


def _expr_type(
    expression: dict[str, Any],
    resource_attribute_types: Mapping[str, str] | None,
    *,
    scope_mode: bool,
    allow_unbound_resource_attributes: bool = False,
) -> str:
    operator = expression["op"]
    operands = expression["args"]
    operand_types = [
        _expr_operand_type(
            item,
            resource_attribute_types,
            scope_mode=scope_mode,
            allow_unbound_resource_attributes=allow_unbound_resource_attributes,
        )
        for item in operands
    ]

    def matches(patterns: set[tuple[str, ...]]) -> bool:
        candidates = [
            pattern
            for pattern in patterns
            if len(operand_types) == len(pattern)
            and all(
                actual == expected or actual == RESOURCE_ATTRIBUTE_UNBOUND
                for actual, expected in zip(operand_types, pattern)
            )
        ]
        return len(candidates) == 1

    if operator in {"AND", "OR"}:
        if not matches({("BOOLEAN",) * len(operand_types)}):
            raise _invalid(f"{operator} operands must be BOOLEAN")
        return "BOOLEAN"
    if operator == "NOT":
        if not matches({("BOOLEAN",)}):
            raise _invalid("NOT requires one BOOLEAN")
        return "BOOLEAN"
    if operator == "EXISTS":
        if len(operands) != 1 or operands[0].get("kind") != "ATTR":
            raise _invalid("EXISTS requires one ATTR")
        return "BOOLEAN"
    if operator in {"EQ", "NE"}:
        if len(operand_types) != 2 or not matches(
            {(value_type, value_type) for value_type in POLICY_VALUE_TYPES}
        ):
            raise _invalid(f"{operator} requires two same-type operands")
        return "BOOLEAN"
    if operator in {"IN", "NOT_IN"}:
        patterns = {("STRING", "STRING_SET")}
        if allow_unbound_resource_attributes and scope_mode:
            patterns.add(("STRING_SET", "STRING_SET"))
        if not matches(patterns):
            raise _invalid(f"{operator} requires STRING and STRING_SET")
        return "BOOLEAN"
    if operator in {"LT", "LE", "GT", "GE"}:
        if len(operand_types) != 2 or not matches(
            {(value_type, value_type) for value_type in {"NUMBER", "TIME"}}
        ):
            raise _invalid(f"{operator} requires two same-type NUMBER or TIME operands")
        return "BOOLEAN"
    if operator in {"STARTS_WITH", "ENDS_WITH"}:
        if not matches({("STRING", "STRING")}):
            raise _invalid(f"{operator} requires two STRING operands")
        return "BOOLEAN"
    if operator == "CONTAINS":
        if not matches({("STRING", "STRING"), ("STRING_SET", "STRING")}):
            raise _invalid("CONTAINS operand types are incompatible")
        return "BOOLEAN"
    if operator in {"TIME_BEFORE", "TIME_AFTER"}:
        if not matches({("TIME", "TIME")}):
            raise _invalid(f"{operator} requires two TIME operands")
        return "BOOLEAN"
    raise _invalid(f"operator is not supported: {operator}")


def _preflight_expression_structure(
    value: Any, max_depth: int, max_containers: int
) -> None:
    if not isinstance(value, (dict, list)):
        return
    stack: list[tuple[Any, int]] = [(value, 0)]
    seen: set[int] = set()
    containers = 0
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise _invalid("expression exceeds the raw container depth budget")
        if not isinstance(node, (dict, list)):
            continue
        identity = id(node)
        if identity in seen:
            raise _invalid("expression contains a repeated or cyclic container")
        seen.add(identity)
        containers += 1
        if containers > max_containers:
            raise _invalid("expression exceeds the raw container node budget")
        children = node.items() if isinstance(node, dict) else enumerate(node)
        for _, child in children:
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1))


def validate_policy_expr(
    value: Any,
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
    scope_mode: bool = False,
    allow_unbound_resource_attributes: bool = False,
) -> dict[str, Any]:
    allowed_operators = DATA_SCOPE_OPERATORS if scope_mode else POLICY_OPERATORS
    node_budget = 128 if scope_mode else 256
    depth_budget = (
        DATA_SCOPE_EXPRESSION_DEPTH_BUDGET
        if scope_mode
        else POLICY_EXPRESSION_DEPTH_BUDGET
    )
    container_budget = (
        DATA_SCOPE_EXPRESSION_CONTAINER_BUDGET
        if scope_mode
        else POLICY_EXPRESSION_CONTAINER_BUDGET
    )
    fanout_budget = DATA_SCOPE_MAX_FANOUT if scope_mode else POLICY_EXPR_MAX_FANOUT
    attribute_budget = 32 if scope_mode else 64
    serialized_budget = 32768 if scope_mode else 65536
    _preflight_expression_structure(value, depth_budget, container_budget)
    attribute_types = (
        None
        if allow_unbound_resource_attributes
        else _resource_attribute_types(resource_attribute_types or {})
    )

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
            child_type = _expr_operand_type(
                child,
                attribute_types,
                scope_mode=scope_mode,
                allow_unbound_resource_attributes=allow_unbound_resource_attributes,
            )
            if child_type == "ATTR":
                raise AssertionError(
                    "attribute operands never return ATTR as a value type"
                )
            if child.get("kind") == "ATTR":
                State.attributes += 1
            normalized = copy.deepcopy(child)
            if (
                normalized.get("kind") == "LITERAL"
                and normalized.get("type") == "STRING_SET"
            ):
                normalized["value"] = sorted(
                    normalized["value"],
                    key=canonical_bytes,
                )
            normalized_args.append(normalized)

        normalized = {"op": operator, "args": normalized_args}
        if operator in {"AND", "OR"}:
            keys = [canonical_bytes(item) for item in normalized_args]
            if keys != sorted(keys) or len(keys) != len(set(keys)):
                raise _invalid(
                    f"{operator} arguments must be canonical, sorted, and unique"
                )
        _expr_type(
            normalized,
            attribute_types,
            scope_mode=scope_mode,
            allow_unbound_resource_attributes=allow_unbound_resource_attributes,
        )
        return normalized

    normalized = visit(value, 1)
    if (
        _expr_type(
            normalized,
            attribute_types,
            scope_mode=scope_mode,
            allow_unbound_resource_attributes=allow_unbound_resource_attributes,
        )
        != "BOOLEAN"
    ):
        raise _invalid("top-level PolicyExpr must evaluate to BOOLEAN")
    if State.nodes > node_budget:
        raise _invalid("PolicyExpr exceeds the node budget")
    if State.attributes > attribute_budget:
        raise _invalid("PolicyExpr exceeds the attribute-reference budget")
    if len(canonical_bytes(normalized)) > serialized_budget:
        raise _invalid("PolicyExpr exceeds the serialized-size budget")
    return normalized


def resource_attribute_names(expression: Any) -> set[str]:
    names: set[str] = set()
    if not isinstance(expression, dict):
        return names
    if (
        expression.get("kind") == "ATTR"
        and expression.get("source") == "RESOURCE_ATTRIBUTE"
    ):
        name = expression.get("name")
        if isinstance(name, str):
            names.add(name)
        return names
    args = expression.get("args")
    if isinstance(args, list):
        for operand in args:
            names.update(resource_attribute_names(operand))
    return names


def require_exact_attribute_mapping(
    expression: dict[str, Any],
    resource_attribute_types: Mapping[str, str],
) -> set[str]:
    referenced = resource_attribute_names(expression)
    if set(resource_attribute_types) != referenced:
        raise _invalid(
            "resource_attribute_types must exactly match the attributes used by the expression",
            "integrity_error",
        )
    return referenced


def derive_feature_trace(
    expression: dict[str, Any], catalog: FeatureCatalog
) -> FeatureDerivation:
    operator = expression["op"]
    features = set(DATA_SCOPE_OPERATOR_FEATURES[operator])
    operators = {operator}
    sources: set[str] = set()
    for operand in expression["args"]:
        if set(operand) == {"op", "args"}:
            child = derive_feature_trace(operand, catalog)
            features.update(child.required)
            operators.update(child.operators)
            sources.update(child.sources)
        elif operand.get("kind") == "ATTR":
            source = operand["source"]
            sources.add(source)
            features.update(DATA_SCOPE_SOURCE_FEATURES[source])
    missing = features - catalog.supported_features
    if missing:
        raise _invalid(
            "DataScope derivation requires features absent from the authoritative catalog: "
            + ", ".join(sorted(missing, key=canonical_bytes))
        )
    return FeatureDerivation(
        required=frozenset(features),
        operators=frozenset(operators),
        sources=frozenset(sources),
    )


def derive_policy_expr_feature_trace(
    expression: Any,
    catalog: FeatureCatalog,
) -> FeatureDerivation:
    if not isinstance(expression, dict) or set(expression) != {"op", "args"}:
        raise _invalid("PolicyExpr feature derivation requires a closed expression")
    operator = expression["op"]
    if not isinstance(operator, str) or operator not in POLICY_EXPR_OPERATOR_FEATURES:
        raise _invalid("PolicyExpr feature derivation encountered an unknown operator")
    operands = expression["args"]
    if not isinstance(operands, list):
        raise _invalid("PolicyExpr feature derivation requires an argument array")
    minimum = 1 if operator in {"NOT", "EXISTS"} else 2
    maximum = POLICY_EXPR_MAX_FANOUT if operator in {"AND", "OR"} else 2
    if not minimum <= len(operands) <= maximum:
        raise _invalid(
            "PolicyExpr feature derivation encountered an invalid argument count"
        )

    features = set(POLICY_EXPR_OPERATOR_FEATURES[operator])
    operators = {operator}
    sources: set[str] = set()
    for operand in operands:
        if not isinstance(operand, dict):
            raise _invalid(
                "PolicyExpr feature derivation encountered an invalid operand"
            )
        if set(operand) == {"op", "args"}:
            child = derive_policy_expr_feature_trace(operand, catalog)
            features.update(child.required)
            operators.update(child.operators)
            sources.update(child.sources)
            continue
        kind = operand.get("kind")
        if kind == "LITERAL":
            if set(operand) != {"kind", "type", "value"}:
                raise _invalid(
                    "PolicyExpr feature derivation encountered an invalid literal"
                )
            continue
        if kind != "ATTR":
            raise _invalid(
                "PolicyExpr feature derivation encountered an invalid operand"
            )
        if set(operand) != {"kind", "source", "name"}:
            raise _invalid(
                "PolicyExpr feature derivation encountered an invalid attribute"
            )
        source = operand.get("source")
        name = operand.get("name")
        if not isinstance(source, str) or not isinstance(name, str):
            raise _invalid(
                "PolicyExpr feature derivation encountered an invalid attribute"
            )
        if source not in POLICY_EXPR_SOURCE_FEATURES:
            raise _invalid(
                "PolicyExpr feature derivation encountered an unknown source"
            )
        if source != "RESOURCE_ATTRIBUTE" and name not in POLICY_SOURCES[source]:
            raise _invalid(
                "PolicyExpr feature derivation encountered an unknown attribute"
            )
        sources.add(source)
        features.update(POLICY_EXPR_SOURCE_FEATURES[source])

    missing = features - catalog.supported_features
    if missing:
        raise _invalid(
            "PolicyExpr derivation requires features absent from the authoritative catalog: "
            + ", ".join(sorted(missing, key=canonical_bytes))
        )
    return FeatureDerivation(
        required=frozenset(features),
        operators=frozenset(operators),
        sources=frozenset(sources),
    )


def derived_features(expression: dict[str, Any], catalog: FeatureCatalog) -> set[str]:
    return set(derive_feature_trace(expression, catalog).required)


def _feature_list(value: Any, label: str, catalog: FeatureCatalog) -> list[str]:
    if not isinstance(value, list):
        raise _invalid(f"{label} must be an array")
    for feature in value:
        if not isinstance(feature, str) or FEATURE_NAME.fullmatch(feature) is None:
            raise _invalid(f"{label} contains an invalid feature name")
        if feature not in catalog.supported_features:
            raise _invalid(f"{label} contains an unknown feature: {feature}")
    if len(value) != len(set(value)):
        raise _invalid(f"{label} must not contain duplicates")
    return sorted(value, key=canonical_bytes)


def validate_data_scope(
    value: Any,
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
    feature_catalog: FeatureCatalog | None = None,
    allow_unbound_resource_attributes: bool = False,
) -> dict[str, Any]:
    catalog = feature_catalog or load_feature_catalog()
    attribute_types = None if allow_unbound_resource_attributes else _resource_attribute_types(resource_attribute_types or {})
    raw_scope = _object(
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
    _preflight_expression_structure(
        raw_scope.get("expression"),
        DATA_SCOPE_EXPRESSION_DEPTH_BUDGET,
        DATA_SCOPE_EXPRESSION_CONTAINER_BUDGET,
    )
    scope = copy.deepcopy(raw_scope)
    if (
        not isinstance(scope["scope_id"], str)
        or ID.fullmatch(scope["scope_id"]) is None
    ):
        raise _invalid("DataScope scope_id is invalid")
    if (
        not isinstance(scope["resource_type"], str)
        or RESOURCE_TYPE.fullmatch(scope["resource_type"]) is None
    ):
        raise _invalid("DataScope resource_type is invalid")
    if not allow_unbound_resource_attributes and not resource_attribute_names(scope["expression"]).issubset(attribute_types):
        raise _invalid(
            "resource_attribute_types omits an attribute used by the expression",
            "integrity_error",
        )
    scope["expression"] = validate_policy_expr(
        scope["expression"],
        resource_attribute_types=attribute_types,
        scope_mode=True,
        allow_unbound_resource_attributes=allow_unbound_resource_attributes,
    )
    if not allow_unbound_resource_attributes:
        require_exact_attribute_mapping(scope["expression"], attribute_types)
    declared_features = _feature_list(
        scope["required_features"], "required_features", catalog
    )
    expected_features = derived_features(scope["expression"], catalog)
    if set(declared_features) != expected_features:
        raise _invalid(
            "DataScope required_features do not match actual source/operator semantics",
            "integrity_error",
        )
    scope["required_features"] = declared_features
    _digest(scope["attribute_schema_digest"], "attribute_schema_digest")
    _revision(scope["policy_revision"])
    supplied_digest = _digest(scope["scope_digest"], "scope_digest")
    if not allow_unbound_resource_attributes:
        body = {key: item for key, item in scope.items() if key != "scope_digest"}
        expected_digest = domain_digest(DATA_SCOPE_DOMAIN, body)
        if supplied_digest != expected_digest:
            raise _invalid(
                "DataScope scope_digest does not match its body", "integrity_error"
            )
    return scope


def _operation_list(value: Any) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or any(not isinstance(item, str) for item in value)
    ):
        raise _invalid("DataScope operations must be a non-empty unique array")
    if len(value) != len(set(value)):
        raise _invalid("DataScope operations must be a non-empty unique array")
    if any(
        not isinstance(item, str) or item not in DATA_SCOPE_OPERATIONS for item in value
    ):
        raise _invalid("DataScope contains an unsupported operation")
    return sorted(value, key=canonical_bytes)


def compile_data_scope(
    payload: dict[str, Any],
    *,
    feature_catalog: FeatureCatalog | None = None,
) -> dict[str, Any]:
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
    catalog = feature_catalog or load_feature_catalog()
    attribute_types = _resource_attribute_types(payload["resource_attribute_types"])
    scope = validate_data_scope(
        payload["value"],
        resource_attribute_types=attribute_types,
        feature_catalog=catalog,
    )
    referenced_attributes = require_exact_attribute_mapping(
        scope["expression"], attribute_types
    )
    if scope["resource_type"] != payload["expected_resource_type"]:
        raise _invalid("DataScope resource_type differs from the target action")
    if scope["policy_revision"] != payload["expected_policy_revision"]:
        raise _invalid("DataScope policy_revision differs from the target policy")
    field_mapping = _object(
        payload["field_mapping"], {"digest", "fields"}, "field_mapping"
    )
    if field_mapping["digest"] != scope["attribute_schema_digest"]:
        raise _invalid(
            "field_mapping digest differs from attribute_schema_digest",
            "integrity_error",
        )
    if (
        not isinstance(field_mapping["fields"], dict)
        or set(field_mapping["fields"]) != referenced_attributes
        or field_mapping["fields"] != attribute_types
    ):
        raise _invalid(
            "field_mapping fields must exactly match the attributes used by the expression",
            "integrity_error",
        )
    available_features = _feature_list(
        payload["available_features"],
        "available_features",
        catalog,
    )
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


def _runtime_value(value: Any, declared_type: str, label: str) -> Any:
    if declared_type == "STRING":
        if not isinstance(value, str) or _utf8_size(value, label) > 2048:
            raise _invalid(f"{label} is not a bounded STRING")
        return value
    if declared_type == "NUMBER":
        return _safe_json_number(value, label)
    if declared_type == "BOOLEAN":
        if not isinstance(value, bool):
            raise _invalid(f"{label} is not a BOOLEAN")
        return value
    if declared_type == "TIME":
        _time(value, label)
        return value
    if declared_type == "STRING_SET":
        if (
            not isinstance(value, list)
            or not value
            or any(
                not isinstance(item, str) or _utf8_size(item, label) > 2048
                for item in value
            )
            or len(value) != len(set(value))
        ):
            raise _invalid(f"{label} is not a canonical STRING_SET")
        return tuple(sorted(value, key=canonical_bytes))
    raise _invalid(f"{label} has an unsupported declared type")


def _runtime_attribute(environment: Mapping[str, Any], operand: dict[str, Any]) -> Any:
    section = environment.get(operand["source"].lower())
    if not isinstance(section, Mapping) or operand["name"] not in section:
        raise _invalid(
            f"attribute value is missing: {operand['source']}.{operand['name']}"
        )
    value = section[operand["name"]]
    if value is None:
        raise _invalid(
            f"attribute value is null: {operand['source']}.{operand['name']}"
        )
    return copy.deepcopy(value)


def _validate_runtime_budget(
    max_instructions: int,
    max_duration_ms: float,
    instruction_limit: int,
) -> None:
    if (
        isinstance(max_instructions, bool)
        or not isinstance(max_instructions, int)
        or not 1 <= max_instructions <= instruction_limit
    ):
        raise _invalid(
            f"max_instructions must be an integer from 1 through {instruction_limit}"
        )
    if (
        isinstance(max_duration_ms, bool)
        or not isinstance(max_duration_ms, (int, float))
        or not math.isfinite(max_duration_ms)
        or not 0 < max_duration_ms <= MAX_DURATION_MS
    ):
        raise _invalid(
            f"max_duration_ms must be greater than 0 and at most {MAX_DURATION_MS}"
        )


def _evaluate_expression(
    expression: dict[str, Any],
    environment: Mapping[str, Any],
    resource_attribute_types: Mapping[str, str],
    *,
    scope_mode: bool,
    instruction_limit: int,
    max_instructions: int,
    max_duration_ms: float,
    clock: Callable[[], int],
) -> RuntimeEvaluation:
    _validate_runtime_budget(max_instructions, max_duration_ms, instruction_limit)
    if not isinstance(environment, Mapping):
        raise _invalid("PolicyExpr environment must be an object")
    started = clock()
    deadline_ns = started + int(max_duration_ms * 1_000_000)
    instructions = 0

    def tick() -> None:
        nonlocal instructions
        instructions += 1
        if instructions > max_instructions:
            raise _invalid("PolicyExpr exceeded the runtime instruction budget")
        if clock() > deadline_ns:
            raise _invalid("PolicyExpr exceeded the runtime time budget")

    attribute_types = _resource_attribute_types(resource_attribute_types)

    def eval_operand(operand: dict[str, Any]) -> tuple[Any, str]:
        tick()
        if set(operand) == {"op", "args"}:
            return eval_expression(operand), "BOOLEAN"
        if operand.get("kind") == "ATTR":
            declared_type = _attribute_type(
                operand["source"],
                operand["name"],
                attribute_types,
                scope_mode=scope_mode,
            )
            return _runtime_value(
                _runtime_attribute(environment, operand),
                declared_type,
                f"{operand['source']}.{operand['name']}",
            ), declared_type
        declared_type = _literal_type(operand)
        return _runtime_value(operand["value"], declared_type, "literal"), declared_type

    def eval_expression(node: dict[str, Any]) -> bool:
        tick()
        operator = node["op"]
        operands = node["args"]
        if operator == "AND":
            values = [eval_operand(item)[0] for item in operands]
            return all(values)
        if operator == "OR":
            values = [eval_operand(item)[0] for item in operands]
            return any(values)
        if operator == "NOT":
            return not eval_operand(operands[0])[0]
        if operator == "EXISTS":
            tick()
            try:
                _runtime_attribute(environment, operands[0])
                return True
            except OracleError:
                return False
        left, left_type = eval_operand(operands[0])
        right, _right_type = eval_operand(operands[1])
        if operator == "EQ":
            return left == right
        if operator == "NE":
            return left != right
        if operator in {"IN", "NOT_IN"}:
            present = left in right
            return present if operator == "IN" else not present
        if operator in {"LT", "LE", "GT", "GE"}:
            if left_type == "TIME":
                left = _time(left, "left TIME")
                right = _time(right, "right TIME")
            return {
                "LT": left < right,
                "LE": left <= right,
                "GT": left > right,
                "GE": left >= right,
            }[operator]
        if operator == "TIME_BEFORE":
            return _time(left, "left TIME") < _time(right, "right TIME")
        if operator == "TIME_AFTER":
            return _time(left, "left TIME") > _time(right, "right TIME")
        if operator == "STARTS_WITH":
            return left.startswith(right)
        if operator == "ENDS_WITH":
            return left.endswith(right)
        if operator == "CONTAINS":
            return right in left
        raise _invalid(f"operator is not evaluable: {operator}")

    value = eval_expression(expression)
    return RuntimeEvaluation(value=value, instructions=instructions)


def evaluate_policy_expr(
    value: Any,
    environment: Mapping[str, Any],
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
    max_instructions: int = POLICY_EXPR_MAX_INSTRUCTIONS,
    max_duration_ms: float = MAX_DURATION_MS,
    clock: Callable[[], int] = time.monotonic_ns,
) -> RuntimeEvaluation:
    normalized = validate_policy_expr(
        value,
        resource_attribute_types=resource_attribute_types,
        scope_mode=False,
    )
    return _evaluate_expression(
        normalized,
        environment,
        resource_attribute_types or {},
        scope_mode=False,
        instruction_limit=POLICY_EXPR_MAX_INSTRUCTIONS,
        max_instructions=max_instructions,
        max_duration_ms=max_duration_ms,
        clock=clock,
    )


def evaluate_data_scope(
    value: Any,
    environment: Mapping[str, Any],
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
    feature_catalog: FeatureCatalog | None = None,
    max_instructions: int = DATA_SCOPE_MAX_INSTRUCTIONS,
    max_duration_ms: float = MAX_DURATION_MS,
    clock: Callable[[], int] = time.monotonic_ns,
) -> RuntimeEvaluation:
    catalog = feature_catalog or load_feature_catalog()
    scope = validate_data_scope(
        value,
        resource_attribute_types=resource_attribute_types,
        feature_catalog=catalog,
    )
    return _evaluate_expression(
        scope["expression"],
        environment,
        resource_attribute_types or {},
        scope_mode=True,
        instruction_limit=DATA_SCOPE_MAX_INSTRUCTIONS,
        max_instructions=max_instructions,
        max_duration_ms=max_duration_ms,
        clock=clock,
    )


def evaluate(
    operation: str,
    payload: Any,
    *,
    feature_catalog: FeatureCatalog | None = None,
) -> ReferenceResult:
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
                feature_catalog=feature_catalog,
            )
            canonical = canonical_bytes(material)
            digest = material["scope_digest"]
        elif operation == "data_scope_digest":
            _object(
                payload,
                {"value", "resource_attribute_types"},
                "data_scope_digest input",
            )
            material = validate_data_scope(
                payload["value"],
                resource_attribute_types=payload["resource_attribute_types"],
                feature_catalog=feature_catalog,
            )
            canonical = canonical_bytes(material)
            digest = material["scope_digest"]
        elif operation == "data_scope_compile":
            material = compile_data_scope(payload, feature_catalog=feature_catalog)
            canonical = canonical_bytes(material)
            digest = domain_digest(DATA_SCOPE_PLAN_DOMAIN, material)
        elif operation == "rbac_compile":
            from .rbac import compile_rbac

            compilation = compile_rbac(payload, feature_catalog=feature_catalog)
            material = compilation.projection
            canonical = canonical_bytes(material)
            digest = compilation.fragment_digest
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
