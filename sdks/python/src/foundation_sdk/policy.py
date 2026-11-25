from __future__ import annotations

import copy
import hashlib
import math
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from jsonschema import Draft202012Validator, FormatChecker

from ._generated._constants import FEATURES, SCHEMA_PATHS
from .contract import (
    ContractError,
    _catalog as _packaged_catalog,
    _resource,
    canonicalize,
    parse_json,
)

SCOPE_RANK = {"GLOBAL": 0, "TENANT": 1, "CALLER": 2}
CATEGORY_RANK = {
    "PUBLIC_NONSECURITY": 0,
    "LOCAL_READ": 1,
    "LOCAL_WRITE": 2,
    "FRESH_SENSITIVE": 3,
    "CRITICAL_APPROVAL": 4,
}
EFFECTS = {"ALLOW", "DENY", "APPROVAL_REQUIRED"}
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
POLICY_OPERATORS = {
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
DATA_SCOPE_OPERATORS = POLICY_OPERATORS - {"EXISTS", "TIME_BEFORE", "TIME_AFTER"}
DATA_SCOPE_SOURCES = {"TENANT", "CALLER", "RESOURCE_ATTRIBUTE", "RESOURCE_INSTANCE", "REQUEST"}
DATA_SCOPE_REQUEST_FIELDS = {"operation_digest"}
DATA_SCOPE_INSTANCE_FIELDS = {"digest"}
LOWERCASE_FEATURE = re.compile(r"[a-z][a-z0-9._-]{0,127}", re.ASCII)
IDENTIFIER = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
TIME_VALUE = re.compile(
    r"(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",
    re.ASCII,
)
REVOCATION_CURSOR = re.compile(
    r"rev:(?:global|tenant:[a-z][a-z0-9-]{0,55}|caller:[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9_-]{0,127}):(0|[1-9][0-9]*)",
    re.ASCII,
)
POLICY_VALUE_TYPES = {"STRING", "NUMBER", "BOOLEAN", "TIME", "STRING_SET"}
RESOURCE_ATTRIBUTE_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}", re.ASCII)
KNOWN_FEATURES = frozenset(FEATURES)


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _catalog(path: Path | None) -> dict[str, Any]:
    value = _packaged_catalog() if path is None else parse_json(path.read_bytes())
    if not isinstance(value, dict):
        raise _invalid("catalog must be an object")
    return value


def _domain(name: str, catalog_path: Path | None) -> str:
    value = _catalog(catalog_path).get(name)
    if not isinstance(value, str) or not value:
        raise _invalid(f"catalog is missing digest domain {name}")
    return value


def _schema(name: str, catalog_path: Path | None) -> dict[str, Any]:
    if catalog_path is None:
        return parse_json(_resource(SCHEMA_PATHS[name]))
    root = catalog_path.parent
    for path in sorted((root / "json-schema").glob("*.json")):
        value = parse_json(path.read_bytes())
        if isinstance(value, dict) and value.get("title") == name:
            return value
    raise _invalid(f"generated schema not found: {name}")


def _validate_schema(value: Any, name: str, catalog_path: Path | None) -> dict[str, Any]:
    parsed = parse_json(value) if isinstance(value, bytes) else copy.deepcopy(value)
    if not isinstance(parsed, dict):
        raise _invalid(f"{name} must be an object")
    canonicalize(parsed)
    errors = sorted(
        Draft202012Validator(
            _schema(name, catalog_path), format_checker=FormatChecker()
        ).iter_errors(parsed),
        key=lambda error: list(error.absolute_path),
    )
    if errors:
        path = ".".join(str(part) for part in errors[0].absolute_path) or "<root>"
        raise _invalid(f"{name} validation failed at {path}: {errors[0].message}")
    return parsed


def _digest(domain: str, value: Any) -> str:
    if not isinstance(domain, str) or not domain or not domain.isascii() or "\x00" in domain:
        raise _invalid("digest domain must be non-empty ASCII without NUL")
    return "sha256:" + hashlib.sha256(domain.encode("ascii") + b"\x00" + canonicalize(value)).hexdigest()


def _ordered_unique(values: Iterable[Any]) -> list[Any]:
    unique = {canonicalize(value): value for value in values}
    return [unique[key] for key in sorted(unique)]


def _bytes(value: str) -> int:
    return len(value.encode("utf-8"))


def _time(value: str, label: str) -> datetime:
    if not isinstance(value, str) or not TIME_VALUE.fullmatch(value):
        raise _invalid(f"{label} must be exact UTC RFC 3339 with milliseconds")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise _invalid(f"{label} is outside the representable UTC calendar") from error


def _revision(value: str, label: str) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]*", value, re.ASCII):
        raise _invalid(f"{label} is not a canonical uint64 string")
    parsed = int(value)
    if parsed > 18446744073709551615:
        raise _invalid(f"{label} exceeds uint64")
    return parsed


def _feature(value: str) -> str:
    if (
        not isinstance(value, str)
        or not LOWERCASE_FEATURE.fullmatch(value)
        or value not in KNOWN_FEATURES
    ):
        raise _invalid("required_features must contain lowercase canonical feature names")
    return value


def _attribute_types(value: Mapping[str, str] | None) -> dict[str, str] | None:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise _invalid("resource_attribute_types must be an object")
    normalized: dict[str, str] = {}
    for name, declared_type in value.items():
        if not isinstance(name, str) or RESOURCE_ATTRIBUTE_NAME.fullmatch(name) is None:
            raise _invalid("resource_attribute_types contains an invalid attribute name")
        if not isinstance(declared_type, str) or declared_type not in POLICY_VALUE_TYPES:
            raise _invalid("resource_attribute_types contains an unsupported type")
        normalized[name] = declared_type
    return {name: normalized[name] for name in sorted(normalized, key=canonicalize)}


def _resource_type_urns(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise _invalid("resource_attribute_types must be an array of resource URNs")
    if len(value) > 4096:
        raise _invalid("resource_attribute_types exceeds 4096 entries")
    from .manifest import validate_urn

    normalized: list[str] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str):
            raise _invalid("resource_attribute_types entries must be resource URNs")
        try:
            validate_urn("resource", item)
        except ContractError as error:
            raise _invalid("resource_attribute_types entries must be resource URNs") from error
        if item in seen:
            raise _invalid("resource_attribute_types entries must be unique")
        seen.add(item)
        normalized.append(item)
    return sorted(normalized, key=canonicalize)


@dataclass(frozen=True)
class PolicyMaterial:
    value: dict[str, Any]
    canonical: bytes
    digest: str


@dataclass(frozen=True)
class PolicyDecision:
    decision: str
    output: dict[str, Any]
    canonical: bytes
    digest: str
    matched_rule_ids: tuple[str, ...]
    error: str | None


def validate_policy_scope(value: Any, *, catalog_path: Path | None = None) -> dict[str, Any]:
    scope = _validate_schema(value, "PolicyScope", catalog_path)
    kind = scope["scope_type"]
    tenant = scope["tenant_id"]
    caller = scope["caller_id"]
    if kind == "GLOBAL":
        if tenant is not None or caller is not None or scope["scope_key"] != "global":
            raise _invalid("GLOBAL PolicyScope has non-null tenant/caller or a noncanonical scope_key")
    elif kind == "TENANT":
        if tenant is None or caller is not None or scope["scope_key"] != f"tenant:{tenant}":
            raise _invalid("TENANT PolicyScope fields or scope_key are inconsistent")
    elif kind == "CALLER":
        if tenant is None or caller is None or scope["scope_key"] != f"caller:{tenant}:{caller}":
            raise _invalid("CALLER PolicyScope fields or scope_key are inconsistent")
    else:
        raise _invalid("PolicyScope type is not supported")
    return copy.deepcopy(scope)


def policy_scope_rank(value: Any, *, catalog_path: Path | None = None) -> int:
    return SCOPE_RANK[validate_policy_scope(value, catalog_path=catalog_path)["scope_type"]]


def _scope_is_member(source: dict[str, Any], target: dict[str, Any]) -> bool:
    if source["scope_type"] == "GLOBAL":
        return True
    if source["scope_type"] == "TENANT":
        return target["scope_type"] in {"TENANT", "CALLER"} and source["tenant_id"] == target["tenant_id"]
    return (
        target["scope_type"] == "CALLER"
        and source["tenant_id"] == target["tenant_id"]
        and source["caller_id"] == target["caller_id"]
    )


def _expected_dependencies(scope: dict[str, Any]) -> tuple[str, ...]:
    if scope["scope_type"] == "GLOBAL":
        return ("GLOBAL",)
    if scope["scope_type"] == "TENANT":
        return ("GLOBAL", "TENANT")
    return ("GLOBAL", "TENANT", "CALLER")


def _validate_attribute_reference(
    source: str,
    name: str,
    resource_attribute_types: Mapping[str, str] | None,
    *,
    scope_mode: bool,
) -> str:
    if source == "RESOURCE_ATTRIBUTE":
        if resource_attribute_types is None or name not in resource_attribute_types:
            raise _invalid(f"RESOURCE_ATTRIBUTE is not declared: {name}")
        value_type = resource_attribute_types[name]
        if value_type not in {"STRING", "NUMBER", "BOOLEAN", "TIME", "STRING_SET"}:
            raise _invalid(f"RESOURCE_ATTRIBUTE has unsupported type: {name}")
        return value_type
    if source not in POLICY_SOURCES or name not in POLICY_SOURCES[source]:
        raise _invalid(f"attribute source/name is not whitelisted: {source}.{name}")
    if scope_mode:
        if source not in DATA_SCOPE_SOURCES:
            raise _invalid(f"DataScope source is not whitelisted: {source}")
        if source == "REQUEST" and name not in DATA_SCOPE_REQUEST_FIELDS:
            raise _invalid("DataScope may reference only REQUEST.operation_digest")
        if source == "RESOURCE_INSTANCE" and name not in DATA_SCOPE_INSTANCE_FIELDS:
            raise _invalid("DataScope may reference only RESOURCE_INSTANCE.digest")
    return POLICY_SOURCES[source][name]


def _literal_type(value: dict[str, Any]) -> str:
    kind = value["type"]
    literal = value["value"]
    if kind == "STRING":
        if not isinstance(literal, str) or _bytes(literal) > 2048:
            raise _invalid("STRING literal is missing or exceeds 2048 UTF-8 bytes")
    elif kind == "NUMBER":
        if isinstance(literal, bool) or not isinstance(literal, (int, float)) or not math.isfinite(literal):
            raise _invalid("NUMBER literal must be a finite JSON number")
    elif kind == "BOOLEAN":
        if not isinstance(literal, bool):
            raise _invalid("BOOLEAN literal must be a JSON boolean")
    elif kind == "TIME":
        _time(literal, "TIME literal")
    elif kind == "STRING_SET":
        if (
            not isinstance(literal, list)
            or not literal
            or not all(isinstance(item, str) and _bytes(item) <= 2048 for item in literal)
            or len(set(literal)) != len(literal)
        ):
            raise _invalid("STRING_SET literal must be a non-empty unique string array")
    else:
        raise _invalid("literal type is not whitelisted")
    return kind


def _expr_type(
    expression: dict[str, Any],
    resource_attribute_types: Mapping[str, str] | None,
    *,
    scope_mode: bool,
) -> str:
    op = expression["op"]
    operands = expression["args"]
    operand_types: list[str] = []
    for operand in operands:
        if "op" in operand:
            operand_types.append(_expr_type(operand, resource_attribute_types, scope_mode=scope_mode))
        elif operand.get("kind") == "ATTR":
            operand_types.append(
                _validate_attribute_reference(
                    operand["source"],
                    operand["name"],
                    resource_attribute_types,
                    scope_mode=scope_mode,
                )
            )
        elif operand.get("kind") == "LITERAL":
            operand_types.append(_literal_type(operand))
        else:
            raise _invalid("Operand is not one of the closed forms")

    if op in {"AND", "OR"}:
        if any(item != "BOOLEAN" for item in operand_types):
            raise _invalid(f"{op} operands must evaluate to BOOLEAN")
        return "BOOLEAN"
    if op == "NOT":
        if operand_types != ["BOOLEAN"]:
            raise _invalid("NOT requires one BOOLEAN")
        return "BOOLEAN"
    if op == "EXISTS":
        if len(operands) != 1 or operands[0].get("kind") != "ATTR":
            raise _invalid("EXISTS requires exactly one ATTR operand")
        return "BOOLEAN"
    if op in {"EQ", "NE"}:
        if len(operand_types) != 2 or operand_types[0] != operand_types[1]:
            raise _invalid(f"{op} requires two operands of the same type")
        return "BOOLEAN"
    if op in {"IN", "NOT_IN"}:
        if operand_types != ["STRING", "STRING_SET"]:
            raise _invalid(f"{op} requires STRING and STRING_SET")
        return "BOOLEAN"
    if op in {"LT", "LE", "GT", "GE", "TIME_BEFORE", "TIME_AFTER"}:
        allowed = {"TIME"} if op.startswith("TIME_") else {"NUMBER", "TIME"}
        if len(operand_types) != 2 or operand_types[0] != operand_types[1] or operand_types[0] not in allowed:
            raise _invalid(f"{op} operands have incompatible types")
        return "BOOLEAN"
    if op in {"STARTS_WITH", "ENDS_WITH"}:
        if operand_types != ["STRING", "STRING"]:
            raise _invalid(f"{op} requires two STRING operands")
        return "BOOLEAN"
    if op == "CONTAINS":
        if operand_types not in (["STRING", "STRING"], ["STRING_SET", "STRING"]):
            raise _invalid("CONTAINS operand types are incompatible")
        return "BOOLEAN"
    raise _invalid(f"Policy operator is not whitelisted: {op}")


def _normalize_expr(
    value: Any,
    resource_attribute_types: Mapping[str, str] | None,
    *,
    scope_mode: bool,
) -> dict[str, Any]:
    parsed = _validate_schema(value, "PolicyExpr", None)
    op = parsed["op"]
    if scope_mode and op not in DATA_SCOPE_OPERATORS:
        raise _invalid(f"DataScope operator is not whitelisted: {op}")
    if not scope_mode and op not in POLICY_OPERATORS:
        raise _invalid(f"Policy operator is not whitelisted: {op}")
    args: list[dict[str, Any]] = []
    for raw in parsed["args"]:
        if "op" in raw:
            args.append(_normalize_expr(raw, resource_attribute_types, scope_mode=scope_mode))
        elif raw.get("kind") == "ATTR":
            _validate_attribute_reference(
                raw["source"], raw["name"], resource_attribute_types, scope_mode=scope_mode
            )
            args.append(copy.deepcopy(raw))
        elif raw.get("kind") == "LITERAL":
            _literal_type(raw)
            normalized = copy.deepcopy(raw)
            if normalized["type"] == "STRING_SET":
                normalized["value"] = sorted(normalized["value"], key=canonicalize)
            args.append(normalized)
        else:
            raise _invalid("Operand is not one of the closed forms")
    if op in {"AND", "OR"}:
        args = _ordered_unique(args)
    return {"op": op, "args": args}


def _normalize_string_set_order(value: Any) -> Any:
    if isinstance(value, list):
        return [_normalize_string_set_order(item) for item in value]
    if not isinstance(value, dict):
        return value
    normalized = {
        key: _normalize_string_set_order(item)
        for key, item in value.items()
    }
    if (
        normalized.get("kind") == "LITERAL"
        and normalized.get("type") == "STRING_SET"
        and isinstance(normalized.get("value"), list)
    ):
        normalized["value"] = sorted(normalized["value"], key=canonicalize)
    return normalized


def _walk_expr(
    expression: dict[str, Any],
    resource_attribute_types: Mapping[str, str] | None,
    *,
    scope_mode: bool,
    enforce_canonical: bool,
) -> int:
    node_budget = 128 if scope_mode else 256
    depth_budget = 8 if scope_mode else 16
    fanout_budget = 32 if scope_mode else 64
    attribute_budget = 32 if scope_mode else 64
    serialized_budget = 32768 if scope_mode else 65536
    nodes = 0
    attribute_refs = 0
    max_depth = 0

    def visit(value: dict[str, Any], depth: int) -> str:
        nonlocal nodes, attribute_refs, max_depth
        nodes += 1
        max_depth = max(max_depth, depth)
        if depth > depth_budget:
            raise _invalid("PolicyExpr exceeds the nesting-depth budget")
        op = value["op"]
        args = value["args"]
        minimum = 1 if op in {"NOT", "EXISTS"} else 2 if op != "CONTAINS" else 2
        maximum = fanout_budget if op in {"AND", "OR"} else 2
        if minimum <= len(args) <= maximum:
            pass
        else:
            raise _invalid(f"{op} has an invalid argument count")
        if op in {"AND", "OR"} and enforce_canonical:
            keys = [canonicalize(item) for item in args]
            if keys != sorted(keys) or len(keys) != len(set(keys)):
                raise _invalid(f"{op} arguments must be sorted and unique")
        child_types: list[str] = []
        for child in args:
            if "op" in child:
                child_types.append(visit(child, depth + 1))
            elif child.get("kind") == "ATTR":
                nodes += 1
                attribute_refs += 1
                child_types.append(
                    _validate_attribute_reference(
                        child["source"], child["name"], resource_attribute_types, scope_mode=scope_mode
                    )
                )
            elif child.get("kind") == "LITERAL":
                nodes += 1
                child_types.append(_literal_type(child))
            else:
                raise _invalid("Operand is not one of the closed forms")
        return _expr_type(value, resource_attribute_types, scope_mode=scope_mode)

    result = visit(expression, 1)
    if result != "BOOLEAN":
        raise _invalid("top-level PolicyExpr must evaluate to BOOLEAN")
    if nodes > node_budget:
        raise _invalid("PolicyExpr exceeds the node budget")
    if max_depth > depth_budget:
        raise _invalid("PolicyExpr exceeds the nesting-depth budget")
    if attribute_refs > attribute_budget:
        raise _invalid("PolicyExpr exceeds the attribute-reference budget")
    if len(canonicalize(expression)) > serialized_budget:
        raise _invalid("PolicyExpr exceeds the serialized-size budget")
    return nodes


def normalize_policy_expr(
    value: Any,
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    attribute_types = _attribute_types(resource_attribute_types)
    normalized = _normalize_expr(value, attribute_types, scope_mode=False)
    _walk_expr(
        normalized,
        attribute_types,
        scope_mode=False,
        enforce_canonical=True,
    )
    return normalized


def validate_policy_expr(
    value: Any,
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
    enforce_canonical: bool = True,
) -> dict[str, Any]:
    attribute_types = _attribute_types(resource_attribute_types)
    parsed = _normalize_expr(value, attribute_types, scope_mode=False)
    _walk_expr(
        parsed,
        attribute_types,
        scope_mode=False,
        enforce_canonical=enforce_canonical,
    )
    if (
        enforce_canonical
        and canonicalize(_normalize_string_set_order(value)) != canonicalize(parsed)
    ):
        raise _invalid("PolicyExpr is not canonical")
    return parsed


def policy_expr_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    parsed = validate_policy_expr(value)
    return _digest(_domain("policy_expr_digest_domain", catalog_path), parsed)


def validate_hook_expression(
    value: Any,
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    if value == {"operator": "TRUE"}:
        return copy.deepcopy(value)
    return validate_policy_expr(value, resource_attribute_types=resource_attribute_types)


def _attribute_value(environment: Mapping[str, Any], operand: dict[str, Any]) -> Any:
    source = operand["source"]
    name = operand["name"]
    section = environment.get(source.lower())
    if not isinstance(section, Mapping) or name not in section:
        raise _invalid(f"attribute value is missing: {source}.{name}")
    value = section[name]
    if value is None:
        raise _invalid(f"attribute value is null: {source}.{name}")
    return copy.deepcopy(value)


def _literal_value(operand: dict[str, Any]) -> Any:
    kind = _literal_type(operand)
    value = copy.deepcopy(operand["value"])
    if kind == "STRING_SET":
        value = tuple(sorted(value, key=canonicalize))
    return value


def _value_type(value: Any, declared: str) -> str:
    if declared == "STRING":
        if not isinstance(value, str):
            raise _invalid("attribute value does not match declared STRING")
    elif declared == "NUMBER":
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise _invalid("attribute value does not match declared NUMBER")
    elif declared == "BOOLEAN":
        if not isinstance(value, bool):
            raise _invalid("attribute value does not match declared BOOLEAN")
    elif declared == "TIME":
        _time(value, "attribute TIME value")
    elif declared == "STRING_SET":
        if (
            not isinstance(value, (list, tuple))
            or not value
            or not all(isinstance(item, str) for item in value)
            or len(set(value)) != len(value)
        ):
            raise _invalid("attribute value does not match declared STRING_SET")
        value = tuple(sorted(value, key=canonicalize))
    else:
        raise _invalid("attribute declared type is unsupported")
    return declared


def evaluate_policy_expr(
    value: Any,
    environment: Mapping[str, Any],
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
    max_instructions: int = 4096,
    max_duration_ms: float = 10.0,
) -> bool:
    attribute_types = _attribute_types(resource_attribute_types)
    expression = validate_policy_expr(
        value, resource_attribute_types=attribute_types, enforce_canonical=True
    )
    if not isinstance(environment, Mapping):
        raise _invalid("PolicyExpr environment must be an object")
    if (
        isinstance(max_instructions, bool)
        or not isinstance(max_instructions, int)
        or not 1 <= max_instructions <= 4096
        or isinstance(max_duration_ms, bool)
        or not isinstance(max_duration_ms, (int, float))
        or not math.isfinite(max_duration_ms)
        or not 0 < max_duration_ms <= 10
    ):
        raise _invalid("PolicyExpr runtime budgets are invalid or exceed the Contract maximum")
    started = time.monotonic_ns()
    instructions = 0

    def tick() -> None:
        nonlocal instructions
        instructions += 1
        if instructions > max_instructions:
            raise _invalid("PolicyExpr exceeded the runtime instruction budget")
        if (time.monotonic_ns() - started) / 1_000_000 > max_duration_ms:
            raise _invalid("PolicyExpr exceeded the runtime time budget")

    def eval_operand(operand: dict[str, Any]) -> tuple[Any, str]:
        tick()
        if "op" in operand:
            result = eval_expr(operand)
            _value_type(result, "BOOLEAN")
            return result, "BOOLEAN"
        if operand.get("kind") == "ATTR":
            declared = _validate_attribute_reference(
                operand["source"], operand["name"], attribute_types, scope_mode=False
            )
            raw = _attribute_value(environment, operand)
            _value_type(raw, declared)
            return (tuple(sorted(raw, key=canonicalize)) if isinstance(raw, list) else raw), declared
        raw = _literal_value(operand)
        return raw, operand["type"]

    def eval_expr(expr: dict[str, Any]) -> bool:
        tick()
        op = expr["op"]
        if op == "AND":
            result = True
            for child in expr["args"]:
                child_value, child_type = eval_operand(child)
                _value_type(child_value, "BOOLEAN")
                if child_type != "BOOLEAN":
                    raise _invalid("AND operand is not BOOLEAN")
                result = result and bool(child_value)
            return result
        if op == "OR":
            result = False
            for child in expr["args"]:
                child_value, child_type = eval_operand(child)
                if child_type != "BOOLEAN":
                    raise _invalid("OR operand is not BOOLEAN")
                result = result or bool(child_value)
            return result
        if op == "NOT":
            child_value, child_type = eval_operand(expr["args"][0])
            if child_type != "BOOLEAN":
                raise _invalid("NOT operand is not BOOLEAN")
            return not child_value
        if op == "EXISTS":
            operand = expr["args"][0]
            try:
                _attribute_value(environment, operand)
                return True
            except ContractError:
                return False
        left, left_type = eval_operand(expr["args"][0])
        right, right_type = eval_operand(expr["args"][1])
        if left_type != right_type and op not in {"IN", "NOT_IN"}:
            raise _invalid("comparison operand types differ")
        if op == "EQ":
            return left == right
        if op == "NE":
            return left != right
        if op in {"IN", "NOT_IN"}:
            if left_type != "STRING" or right_type != "STRING_SET":
                raise _invalid(f"{op} operand types are invalid")
            present = left in right
            return present if op == "IN" else not present
        if op in {"LT", "LE", "GT", "GE"}:
            if left_type == "TIME":
                left, right = _time(left, "left TIME"), _time(right, "right TIME")
            elif left_type != "NUMBER":
                raise _invalid(f"{op} requires NUMBER or TIME")
            return {"LT": left < right, "LE": left <= right, "GT": left > right, "GE": left >= right}[op]
        if op in {"TIME_BEFORE", "TIME_AFTER"}:
            if left_type != "TIME" or right_type != "TIME":
                raise _invalid(f"{op} requires TIME operands")
            left_time, right_time = _time(left, "left TIME"), _time(right, "right TIME")
            return left_time < right_time if op == "TIME_BEFORE" else left_time > right_time
        if op in {"STARTS_WITH", "ENDS_WITH"}:
            if left_type != "STRING" or right_type != "STRING":
                raise _invalid(f"{op} requires STRING operands")
            return left.startswith(right) if op == "STARTS_WITH" else left.endswith(right)
        if op == "CONTAINS":
            return right in left
        raise _invalid(f"Policy operator is not whitelisted: {op}")

    return bool(eval_expr(expression))


def _normalize_data_scope(
    value: Any,
    *,
    resource_attribute_types: Mapping[str, str] | None,
) -> dict[str, Any]:
    attribute_types = _attribute_types(resource_attribute_types)
    scope = _validate_schema(value, "DataScope", None)
    strict_expression = copy.deepcopy(scope["expression"])
    _walk_expr(
        strict_expression,
        attribute_types,
        scope_mode=True,
        enforce_canonical=True,
    )
    expression = _normalize_expr(
        scope["expression"], attribute_types, scope_mode=True
    )
    _walk_expr(
        expression,
        attribute_types,
        scope_mode=True,
        enforce_canonical=True,
    )
    scope["expression"] = expression
    scope["required_features"] = sorted(scope["required_features"], key=canonicalize)
    for feature in scope["required_features"]:
        _feature(feature)
    expected_features = _features_in_expr(expression)
    if set(scope["required_features"]) != expected_features:
        raise _invalid(
            "DataScope required_features do not match its actual expression semantics",
            "integrity_error",
        )
    body = {key: copy.deepcopy(item) for key, item in scope.items() if key != "scope_digest"}
    expected = _digest("omni.foundation.data-scope.v1", body)
    if scope["scope_digest"] != expected:
        raise ContractError("integrity_error", "DataScope scope_digest does not match its body")
    return scope


def validate_data_scope(
    value: Any,
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
    enforce_canonical: bool = True,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    scope = _normalize_data_scope(value, resource_attribute_types=resource_attribute_types)
    if (
        enforce_canonical
        and canonicalize(_normalize_string_set_order(value)) != canonicalize(scope)
    ):
        raise _invalid("DataScope is not canonical")
    return scope


def data_scope_digest(
    value: Any,
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
    catalog_path: Path | None = None,
) -> str:
    scope = validate_data_scope(
        value,
        resource_attribute_types=resource_attribute_types,
        catalog_path=catalog_path,
    )
    return scope["scope_digest"]


def _expr_has_parent_child(parent: dict[str, Any], child: dict[str, Any]) -> bool:
    if canonicalize(parent) == canonicalize(child):
        return True
    if child.get("op") != "AND":
        return False
    return canonicalize(parent) in {canonicalize(item) for item in child["args"]}


def attenuate_data_scope(parent: Any, child: Any, *, resource_attribute_types: Mapping[str, str] | None = None) -> dict[str, Any] | None:
    if parent is None:
        return None if child is None else validate_data_scope(child, resource_attribute_types=resource_attribute_types)
    parsed_parent = validate_data_scope(parent, resource_attribute_types=resource_attribute_types)
    if child is None:
        raise _invalid("child DataScope cannot remove a parent DataScope", "forbidden")
    parsed_child = validate_data_scope(child, resource_attribute_types=resource_attribute_types)
    if parsed_parent["scope_id"] != parsed_child["scope_id"]:
        raise _invalid("child DataScope changes the scope_id", "forbidden")
    if parsed_parent["resource_type"] != parsed_child["resource_type"]:
        raise _invalid("child DataScope changes the resource_type", "forbidden")
    if parsed_parent["policy_revision"] != parsed_child["policy_revision"]:
        raise _invalid("child DataScope changes the policy_revision", "forbidden")
    if not set(parsed_parent["required_features"]).issubset(parsed_child["required_features"]):
        raise _invalid("child DataScope removes a required feature", "forbidden")
    if parsed_parent["attribute_schema_digest"] != parsed_child["attribute_schema_digest"]:
        raise _invalid("child DataScope changes attribute mapping", "forbidden")
    if not _expr_has_parent_child(parsed_parent["expression"], parsed_child["expression"]):
        raise _invalid("child DataScope must equal parent or AND[parent,extra]", "forbidden")
    return parsed_child


def compile_data_scope(
    value: Any,
    *,
    field_mapping: Mapping[str, Any],
    resource_attribute_types: Mapping[str, str],
    available_features: Iterable[str],
    expected_resource_type: str,
    expected_policy_revision: str,
    operations: Iterable[str],
) -> PolicyMaterial:
    attribute_types = _attribute_types(resource_attribute_types)
    if attribute_types is None:
        raise _invalid("DataScope compiler requires resource_attribute_types")
    if not isinstance(field_mapping, Mapping) or set(field_mapping) != {"digest", "fields"}:
        raise _invalid("DataScope field_mapping must contain exactly digest and fields")
    if not isinstance(field_mapping["fields"], Mapping):
        raise _invalid("DataScope field_mapping.fields must be an object")
    if set(field_mapping["fields"]) != set(attribute_types):
        raise ContractError("integrity_error", "DataScope field mapping is not the exact declared attribute closure")
    scope = validate_data_scope(value, resource_attribute_types=attribute_types)
    if scope["resource_type"] != expected_resource_type:
        raise _invalid("DataScope resource_type differs from the target action")
    if scope["policy_revision"] != expected_policy_revision:
        raise _invalid("DataScope policy_revision differs from the target policy")
    if scope["attribute_schema_digest"] != field_mapping["digest"]:
        raise ContractError("integrity_error", "DataScope attribute_schema_digest differs from the deployed mapping")
    if not set(scope["required_features"]).issubset(set(available_features)):
        raise _invalid("DataScope requires an unavailable feature")
    for name, declared_type in attribute_types.items():
        if name not in field_mapping["fields"] or field_mapping["fields"][name] != declared_type:
            raise ContractError("integrity_error", f"DataScope field mapping differs for {name}")
    requested = sorted(set(operations), key=canonicalize)
    allowed_operations = {"list", "count", "aggregate", "sort", "export", "get"}
    if not requested or not set(requested).issubset(allowed_operations):
        raise _invalid("DataScope operations are empty or unsupported")
    plan = {
        "schema": "omni.foundation.data-scope-plan.v1",
        "scope_digest": scope["scope_digest"],
        "resource_type": scope["resource_type"],
        "policy_revision": scope["policy_revision"],
        "predicate": scope["expression"],
        "operations": requested,
    }
    return PolicyMaterial(
        plan,
        canonicalize(plan),
        _digest("omni.foundation.data-scope-plan.v1", plan),
    )


def resolve_data_scope(
    value: Any,
    *,
    field_mapping: Mapping[str, Any],
    resource_attribute_types: Mapping[str, str],
    available_features: Iterable[str],
    expected_resource_type: str,
    expected_policy_revision: str,
    operations: Iterable[str],
    executor: Any,
) -> dict[str, Any]:
    """Compile a DataScope completely before invoking any business operation."""

    plan = compile_data_scope(
        value,
        field_mapping=field_mapping,
        resource_attribute_types=resource_attribute_types,
        available_features=available_features,
        expected_resource_type=expected_resource_type,
        expected_policy_revision=expected_policy_revision,
        operations=operations,
    )
    if not callable(executor):
        raise _invalid("DataScope executor must be callable")
    return {
        "plan": plan.value,
        "results": {
            operation: executor(copy.deepcopy(plan.value), operation)
            for operation in plan.value["operations"]
        },
    }


def policy_source_material(
    *,
    scope: Any,
    source_kind: str,
    role_definition: Any = None,
    role_binding: Any = None,
    permission: Any = None,
    direct_rule: Any = None,
    resource_attribute_types: Mapping[str, str] | None = None,
) -> PolicyMaterial:
    parsed_scope = validate_policy_scope(scope)
    if source_kind == "ROLE_BINDING":
        if role_definition is None or role_binding is None or permission is None or direct_rule is not None:
            raise _invalid("ROLE_BINDING source requires role_definition, role_binding and permission")
        parsed_role = validate_role_definition(
            role_definition, resource_attribute_types=resource_attribute_types
        )
        parsed_binding = validate_role_binding(role_binding)
        parsed_permission = validate_role_permission(
            permission, resource_attribute_types=resource_attribute_types
        )
        if parsed_role["scope"] != parsed_scope or parsed_binding["scope"] != parsed_scope:
            raise _invalid("RBAC source objects do not match the declared scope", "integrity_error")
        if (
            parsed_binding["role_id"] != parsed_role["role_id"]
            or parsed_binding["role_definition_revision"] != parsed_role["role_revision"]
            or not any(
                canonicalize(candidate) == canonicalize(parsed_permission)
                for candidate in parsed_role["permissions"]
            )
        ):
            raise _invalid("RBAC source role, binding and permission identities do not match", "integrity_error")
        body = {
            "scope": parsed_scope,
            "role_definition": parsed_role,
            "role_binding": parsed_binding,
            "permission": parsed_permission,
        }
    elif source_kind == "DIRECT":
        if not isinstance(direct_rule, Mapping) or any(
            value is not None for value in (role_definition, role_binding, permission)
        ):
            raise _invalid("DIRECT source requires only a direct rule body")
        direct_body = copy.deepcopy(dict(direct_rule))
        if direct_body.get("rule_origin") not in {None, "DIRECT"}:
            raise _invalid("DIRECT source body has another rule_origin")
        if "source_scope" in direct_body and validate_policy_scope(direct_body["source_scope"]) != parsed_scope:
            raise _invalid("DIRECT rule source_scope differs from its source scope", "integrity_error")
        if (
            direct_body.get("rule_revision") is not None
            and direct_body.get("source_revision") is not None
            and direct_body["rule_revision"] != direct_body["source_revision"]
        ):
            raise _invalid("DIRECT rule revision fields differ")
        body = {"scope": parsed_scope, "direct_rule": direct_body}
    else:
        raise _invalid("policy source_kind is not supported")
    return PolicyMaterial(
        body,
        canonicalize(body),
        _digest("omni.foundation.policy-source.v1", body),
    )


def policy_source_digest(
    *,
    scope: Any,
    source_kind: str,
    role_definition: Any = None,
    role_binding: Any = None,
    permission: Any = None,
    direct_rule: Any = None,
    resource_attribute_types: Mapping[str, str] | None = None,
) -> str:
    return policy_source_material(
        scope=scope,
        source_kind=source_kind,
        role_definition=role_definition,
        role_binding=role_binding,
        permission=permission,
        direct_rule=direct_rule,
        resource_attribute_types=resource_attribute_types,
    ).digest

def policy_composition_material(
    *,
    scope: Any,
    rbac_compiler_owner: str,
    rbac_compiler_version: str,
    rbac_compiler_revision: str,
    policy_dependencies: Sequence[Any],
) -> PolicyMaterial:
    parsed_scope = validate_policy_scope(scope)
    if not isinstance(rbac_compiler_owner, str) or IDENTIFIER.fullmatch(rbac_compiler_owner) is None:
        raise _invalid("rbac_compiler_owner must be a canonical id")
    dependencies = _validate_dependencies(parsed_scope, policy_dependencies)
    body = {
        "scope": parsed_scope,
        "rbac_compiler_owner": rbac_compiler_owner,
        "rbac_compiler_version": rbac_compiler_version,
        "rbac_compiler_revision": rbac_compiler_revision,
        "policy_dependencies": dependencies,
    }
    if rbac_compiler_version != "rbac-to-policy.v1":
        raise _invalid("rbac_compiler_version must equal rbac-to-policy.v1")
    _revision(rbac_compiler_revision, "rbac_compiler_revision")
    return PolicyMaterial(
        body,
        canonicalize(body),
        _digest("omni.foundation.policy-composition.v1", body),
    )


def policy_composition_digest(
    *,
    scope: Any,
    rbac_compiler_owner: str,
    rbac_compiler_version: str,
    rbac_compiler_revision: str,
    policy_dependencies: Sequence[Any],
) -> str:
    return policy_composition_material(
        scope=scope,
        rbac_compiler_owner=rbac_compiler_owner,
        rbac_compiler_version=rbac_compiler_version,
        rbac_compiler_revision=rbac_compiler_revision,
        policy_dependencies=policy_dependencies,
    ).digest

def validate_role_permission(
    value: Any,
    *,
    catalog_path: Path | None = None,
    resource_attribute_types: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    attribute_types = _attribute_types(resource_attribute_types)
    permission = _validate_schema(value, "RolePermission", catalog_path)
    permission["actions"] = sorted(permission["actions"], key=canonicalize)
    permission["resource_types"] = sorted(permission["resource_types"], key=canonicalize)
    if permission["conditions"] is not None:
        validate_policy_expr(
            permission["conditions"],
            resource_attribute_types=attribute_types,
            enforce_canonical=True,
        )
        permission["conditions"] = normalize_policy_expr(
            permission["conditions"], resource_attribute_types=attribute_types
        )
    if permission["data_scope"] is not None:
        permission["data_scope"] = validate_data_scope(
            permission["data_scope"], resource_attribute_types=attribute_types
        )
    if permission["field_projection"] is not None:
        permission["field_projection"]["fields"] = sorted(
            permission["field_projection"]["fields"], key=canonicalize
        )
    return permission


def validate_role_definition(
    value: Any,
    *,
    catalog_path: Path | None = None,
    resource_attribute_types: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    attribute_types = _attribute_types(resource_attribute_types)
    role = _validate_schema(value, "RoleDefinition", catalog_path)
    role["scope"] = validate_policy_scope(role["scope"], catalog_path=catalog_path)
    _revision(role["role_revision"], "role_revision")
    role["permissions"] = sorted(
        (
            validate_role_permission(
                item,
                catalog_path=catalog_path,
                resource_attribute_types=attribute_types,
            )
            for item in role["permissions"]
        ),
        key=canonicalize,
    )
    permission_ids = [item["permission_id"] for item in role["permissions"]]
    if len(permission_ids) != len(set(permission_ids)):
        raise _invalid("RoleDefinition permission_id values must be unique")
    if role["not_before"] is not None:
        _time(role["not_before"], "role.not_before")
    if role["expires_at"] is not None:
        _time(role["expires_at"], "role.expires_at")
    if (
        role["not_before"] is not None
        and role["expires_at"] is not None
        and _time(role["not_before"], "role.not_before") >= _time(role["expires_at"], "role.expires_at")
    ):
        raise _invalid("RoleDefinition time window is empty")
    return role


def validate_role_binding(value: Any, *, catalog_path: Path | None = None) -> dict[str, Any]:
    binding = _validate_schema(value, "RoleBinding", catalog_path)
    binding["scope"] = validate_policy_scope(binding["scope"], catalog_path=catalog_path)
    _revision(binding["role_binding_revision"], "role_binding_revision")
    _revision(binding["role_definition_revision"], "role_definition_revision")
    if binding["not_before"] is not None:
        _time(binding["not_before"], "binding.not_before")
    if binding["expires_at"] is not None:
        _time(binding["expires_at"], "binding.expires_at")
    if (
        binding["not_before"] is not None
        and binding["expires_at"] is not None
        and _time(binding["not_before"], "binding.not_before") >= _time(binding["expires_at"], "binding.expires_at")
    ):
        raise _invalid("RoleBinding time window is empty")
    return binding


def _unique_versioned_objects(
    values: Iterable[dict[str, Any]],
    id_fields: tuple[str, ...],
    label: str,
) -> list[dict[str, Any]]:
    ordered = sorted(values, key=canonicalize)
    seen: set[tuple[Any, ...]] = set()
    for value in ordered:
        identity = tuple(value[field] for field in id_fields)
        if identity in seen:
            raise _invalid(f"{label} identity is duplicated or conflicting")
        seen.add(identity)
    return ordered


def _validate_rbac_graph(
    scope: dict[str, Any],
    roles: list[dict[str, Any]],
    bindings: list[dict[str, Any]],
) -> None:
    if any(canonicalize(item["scope"]) != canonicalize(scope) for item in [*roles, *bindings]):
        raise _invalid("RBAC input contains a role or binding outside its source scope", "integrity_error")
    revisions = {
        (role["role_id"], role["role_revision"])
        for role in roles
    }
    for binding in bindings:
        if binding["state"] != "ACTIVE":
            continue
        if (binding["role_id"], binding["role_definition_revision"]) not in revisions:
            raise _invalid(
                "RoleBinding does not reference one exact RoleDefinition revision"
            )


def rbac_input_digest(
    *,
    scope: Any,
    role_definitions: Sequence[Any],
    role_bindings: Sequence[Any],
    resource_attribute_types: Mapping[str, str] | None = None,
) -> str:
    attribute_types = _attribute_types(resource_attribute_types)
    parsed_scope = validate_policy_scope(scope)
    roles = _unique_versioned_objects(
        (
            validate_role_definition(
                item, resource_attribute_types=attribute_types
            )
            for item in role_definitions
        ),
        ("role_id", "role_revision"),
        "RoleDefinition",
    )
    bindings = _unique_versioned_objects(
        (validate_role_binding(item) for item in role_bindings),
        ("role_binding_id", "role_binding_revision"),
        "RoleBinding",
    )
    _validate_rbac_graph(parsed_scope, roles, bindings)
    body = {"role_definitions": roles, "role_bindings": bindings}
    return _digest("omni.foundation.rbac-input.v1", body)


def policy_rbac_inputs_material(
    inputs: Sequence[Any],
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
) -> PolicyMaterial:
    attribute_types = _attribute_types(resource_attribute_types)
    if not isinstance(inputs, (list, tuple)) or not 1 <= len(inputs) <= 3:
        raise _invalid("PolicyRBACInputs must contain 1..3 scoped inputs")
    parsed: list[dict[str, Any]] = []
    for item in inputs:
        value = _validate_schema(item, "PolicyRBACInput", None)
        scope = validate_policy_scope(value["scope"])
        roles = _unique_versioned_objects(
            (
            validate_role_definition(
                role, resource_attribute_types=attribute_types
            )
            for role in value["role_definitions"]
            ),
            ("role_id", "role_revision"),
            "RoleDefinition",
        )
        bindings = _unique_versioned_objects(
            (validate_role_binding(binding) for binding in value["role_bindings"]),
            ("role_binding_id", "role_binding_revision"),
            "RoleBinding",
        )
        _validate_rbac_graph(scope, roles, bindings)
        parsed.append(
            {
                "scope": scope,
                "role_definitions": roles,
                "role_bindings": bindings,
            }
        )
    parsed.sort(key=lambda item: SCOPE_RANK[item["scope"]["scope_type"]])
    if len({item["scope"]["scope_key"] for item in parsed}) != len(parsed):
        raise _invalid("PolicyRBACInputs contains duplicate scopes")
    scope_types = tuple(item["scope"]["scope_type"] for item in parsed)
    if scope_types != ("GLOBAL", "TENANT", "CALLER")[: len(scope_types)]:
        raise _invalid("PolicyRBACInputs scopes are not a complete scope prefix")
    return PolicyMaterial(
        {"inputs": parsed},
        canonicalize(parsed),
        _digest("omni.foundation.policy-rbac-inputs.v1", parsed),
    )


def policy_rbac_inputs_digest(
    inputs: Sequence[Any],
    *,
    resource_attribute_types: Mapping[str, str] | None = None,
) -> str:
    return policy_rbac_inputs_material(
        inputs, resource_attribute_types=resource_attribute_types
    ).digest

def _iana_valid(binding: dict[str, Any], role: dict[str, Any]) -> bool:
    if role["state"] != "ACTIVE" or binding["state"] != "ACTIVE":
        return False
    role_start = _time(role["not_before"], "role.not_before") if role["not_before"] else None
    role_end = _time(role["expires_at"], "role.expires_at") if role["expires_at"] else None
    binding_start = _time(binding["not_before"], "binding.not_before") if binding["not_before"] else None
    binding_end = _time(binding["expires_at"], "binding.expires_at") if binding["expires_at"] else None
    if role_start is not None and binding_start is not None and binding_start < role_start:
        raise _invalid("RoleBinding starts before its RoleDefinition")
    if role_end is not None and binding_end is not None and binding_end > role_end:
        raise _invalid("RoleBinding expires after its RoleDefinition")
    return True


def _expr_nodes(value: Any) -> Iterable[dict[str, Any]]:
    if isinstance(value, dict):
        if value.get("kind") == "ATTR":
            yield value
            return
        if "op" in value:
            for child in value["args"]:
                yield from _expr_nodes(child)
    elif isinstance(value, list):
        for child in value:
            yield from _expr_nodes(child)


def _resource_attribute_names(value: Any) -> set[str]:
    return {
        node["name"]
        for node in _expr_nodes(value)
        if node.get("source") == "RESOURCE_ATTRIBUTE"
    }


def _features_in_expr(expr: dict[str, Any] | None) -> set[str]:
    if expr is None:
        return set()
    features: set[str] = set()
    for node in _expr_nodes(expr):
        if node.get("source") == "RESOURCE_ATTRIBUTE":
            features.add("resource-attributes-v1")
        elif node.get("source") == "RESOURCE_INSTANCE":
            features.add("resource-instance-digest-v1")
    return features


def _required_features_for_rule(rule: Mapping[str, Any]) -> set[str]:
    features = _features_in_expr(rule.get("conditions"))
    data_scope = rule.get("data_scope")
    if rule.get("conditions") is not None or data_scope is not None:
        features.add("policy-ast-v1")
    if isinstance(data_scope, Mapping):
        expression = data_scope.get("expression")
        features.update(_features_in_expr(expression if isinstance(expression, dict) else None))
        required = data_scope.get("required_features", [])
        if isinstance(required, list):
            features.update(required)
    if rule.get("rule_origin") == "ROLE_BINDING":
        features.add("policy-rbac-v1")
    if rule.get("effect") == "APPROVAL_REQUIRED":
        features.add("approval-grant-v1")
    return features


def compile_policy_fragment(
    *,
    scope: Any,
    policy_revision: str,
    role_definitions: Sequence[Any],
    role_bindings: Sequence[Any],
    effective_actions: Sequence[Any] = (),
    effective_now: str,
    resource_attribute_types: Mapping[str, str] | None = None,
) -> PolicyMaterial:
    attribute_types = _attribute_types(resource_attribute_types)
    parsed_scope = validate_policy_scope(scope)
    _revision(policy_revision, "policy_revision")
    now = _time(effective_now, "effective_now")
    roles = _unique_versioned_objects(
        (
            validate_role_definition(item, resource_attribute_types=attribute_types)
            for item in role_definitions
        ),
        ("role_id", "role_revision"),
        "RoleDefinition",
    )
    bindings = _unique_versioned_objects(
        (validate_role_binding(item) for item in role_bindings),
        ("role_binding_id", "role_binding_revision"),
        "RoleBinding",
    )
    _validate_rbac_graph(parsed_scope, roles, bindings)
    roles_by_id: dict[str, list[dict[str, Any]]] = {}
    for role in roles:
        roles_by_id.setdefault(role["role_id"], []).append(role)
    rules: list[dict[str, Any]] = []
    for binding in bindings:
        candidates = roles_by_id.get(binding["role_id"], [])
        role = next(
            (item for item in candidates if item["role_revision"] == binding["role_definition_revision"]),
            None,
        )
        if role is None:
            if binding["state"] == "ACTIVE":
                raise _invalid("ACTIVE RoleBinding references a missing role revision")
            continue
        if not _iana_valid(binding, role):
            continue
        if role["not_before"] and now < _time(role["not_before"], "role.not_before"):
            continue
        if role["expires_at"] and now >= _time(role["expires_at"], "role.expires_at"):
            continue
        if binding["not_before"] and now < _time(binding["not_before"], "binding.not_before"):
            continue
        if binding["expires_at"] and now >= _time(binding["expires_at"], "binding.expires_at"):
            continue
        for permission in role["permissions"]:
            identity = {
                "scope_key": parsed_scope["scope_key"],
                "role_binding_id": binding["role_binding_id"],
                "role_binding_revision": binding["role_binding_revision"],
                "role_id": role["role_id"],
                "role_definition_revision": role["role_revision"],
                "permission_id": permission["permission_id"],
            }
            rule_id = "rb-" + _digest("omni.foundation.rbac-rule-id.v1", identity)[len("sha256:"):]
            source_digest = policy_source_digest(
                scope=parsed_scope,
                source_kind="ROLE_BINDING",
                role_definition=role,
                role_binding=binding,
                permission=permission,
                resource_attribute_types=attribute_types,
            )
            start_candidates = [binding["not_before"], role["not_before"]]
            end_candidates = [binding["expires_at"], role["expires_at"]]
            not_before = max((value for value in start_candidates if value is not None), default=None)
            expires_at = min((value for value in end_candidates if value is not None), default=None)
            required_features = {"policy-rbac-v1"}
            if permission["conditions"] is not None or permission["data_scope"] is not None:
                required_features.add("policy-ast-v1")
            required_features.update(_features_in_expr(permission["conditions"]))
            if permission["data_scope"] is not None:
                required_features.update(_features_in_expr(permission["data_scope"]["expression"]))
            rules.append(
                {
                    "rule_id": rule_id,
                    "rule_revision": binding["role_binding_revision"],
                    "rule_origin": "ROLE_BINDING",
                    "effect": "ALLOW",
                    "principal_selector": copy.deepcopy(binding["principal_selector"]),
                    "module_ids": [],
                    "actions": permission["actions"],
                    "resource_types": permission["resource_types"],
                    "conditions": copy.deepcopy(permission["conditions"]),
                    "data_scope": copy.deepcopy(permission["data_scope"]),
                    "field_projection": copy.deepcopy(permission["field_projection"]),
                    "approval_template_id": None,
                    "approval_template_revision": None,
                    "source_role_binding_id": binding["role_binding_id"],
                    "source_role_binding_revision": binding["role_binding_revision"],
                    "source_role_definition_revision": role["role_revision"],
                    "source_permission_id": permission["permission_id"],
                    "source_scope": copy.deepcopy(parsed_scope),
                    "source_revision": binding["role_binding_revision"],
                    "source_digest": source_digest,
                    "not_before": not_before,
                    "expires_at": expires_at,
                    "required_features": sorted(required_features, key=canonicalize),
                }
            )
    rules.sort(key=canonicalize)
    fragment = {
        "scope": parsed_scope,
        "policy_revision": policy_revision,
        "rules": rules,
        "effective_actions": sorted(
            [copy.deepcopy(item) for item in effective_actions], key=canonicalize
        ),
    }
    return PolicyMaterial(
        fragment,
        canonicalize(fragment),
        _digest("omni.foundation.policy-fragment.v1", fragment),
    )


def _policy_fragment_material(value: Any) -> PolicyMaterial:
    fragment = _validate_schema(value, "PolicyFragment", None)
    normalized = copy.deepcopy(fragment)
    normalized["scope"] = validate_policy_scope(fragment["scope"])
    normalized["rules"] = sorted(fragment["rules"], key=canonicalize)
    normalized["effective_actions"] = sorted(fragment["effective_actions"], key=canonicalize)
    rule_keys = [
        (rule["source_scope"]["scope_key"], rule["rule_id"])
        for rule in normalized["rules"]
    ]
    if len(rule_keys) != len(set(rule_keys)):
        raise _invalid("PolicyFragment contains duplicate rule identities")
    return PolicyMaterial(
        normalized,
        canonicalize(normalized),
        _digest("omni.foundation.policy-fragment.v1", normalized),
    )


def policy_fragment_digest(value: Any) -> str:
    return _policy_fragment_material(value).digest


def _merge_effective_actions(values: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    by_action: dict[str, dict[str, Any]] = {}
    for descriptor in values:
        action = descriptor["action"]
        existing = by_action.get(action)
        if existing is None:
            by_action[action] = copy.deepcopy(descriptor)
            continue
        if (
            descriptor["manifest_digest"] != existing["manifest_digest"]
            or descriptor["approval_template_id"] != existing["approval_template_id"]
            or descriptor["approval_template_revision"] != existing["approval_template_revision"]
        ):
            raise _invalid("one action maps to conflicting Manifest or approval bindings")
        selected = copy.deepcopy(existing)
        base = existing if CATEGORY_RANK[existing["effective_category"]] >= CATEGORY_RANK[descriptor["effective_category"]] else descriptor
        selected = copy.deepcopy(base)
        selected["effective_category"] = max(
            (existing["effective_category"], descriptor["effective_category"]),
            key=CATEGORY_RANK.__getitem__,
        )
        selected["effective_max_stale_ms"] = min(
            existing["effective_max_stale_ms"], descriptor["effective_max_stale_ms"]
        )
        by_action[action] = selected
    result = sorted(by_action.values(), key=canonicalize)
    for descriptor in result:
        if descriptor["effective_category"] == "CRITICAL_APPROVAL":
            required = (
                "approval_template_id",
                "approval_template_revision",
                "oa_capability",
                "approval_request_action",
                "approval_request_field_projection",
            )
            if any(descriptor[field] is None for field in required):
                raise _invalid("CRITICAL_APPROVAL promotion lacks an approval binding")
        body = {key: copy.deepcopy(value) for key, value in descriptor.items() if key != "action_descriptor_digest"}
        descriptor["action_descriptor_digest"] = _digest(
            "omni.foundation.effective-action-descriptor.v1", body
        )
    return result


def _manifest_set_digest(
    rules: Sequence[dict[str, Any]],
    effective_actions: Sequence[dict[str, Any]],
    manifest_actions: Mapping[str, str] | None = None,
) -> str:
    mapped = {item["action"]: item["manifest_digest"] for item in effective_actions}
    referenced = {action for rule in rules for action in rule["actions"]}
    for action in referenced:
        if action not in mapped:
            raise _invalid("rule action does not have one matching EffectiveActionDescriptor and Manifest")
    if manifest_actions is not None:
        if not isinstance(manifest_actions, Mapping) or set(manifest_actions) != set(mapped):
            raise _invalid(
                "manifest_actions must exactly match the PolicyBundle action set",
                "integrity_error",
            )
        if any(manifest_actions[action] != digest for action, digest in mapped.items()):
            raise _invalid("manifest_actions does not match PolicyBundle descriptors", "integrity_error")
    body = [
        {"manifest_digest": mapped[action], "action": action}
        for action in mapped
    ]
    body.sort(key=canonicalize)
    return _digest("omni.foundation.manifest-set.v1", body)


def _validate_dependencies(scope: dict[str, Any], values: Sequence[Any]) -> list[dict[str, Any]]:
    if not isinstance(values, (list, tuple)) or len(values) != len(_expected_dependencies(scope)):
        raise _invalid("policy_dependencies do not match the complete target scope")
    parsed: list[dict[str, Any]] = []
    for raw in values:
        dependency = _validate_schema(raw, "PolicyDependency", None)
        source = validate_policy_scope(dependency["scope"])
        dependency["scope"] = source
        _revision(dependency["revision"], "PolicyDependency.revision")
        if not _scope_is_member(source, scope):
            raise _invalid("PolicyDependency leaks another tenant/caller scope", "integrity_error")
        parsed.append(dependency)
    expected_types = _expected_dependencies(scope)
    if tuple(item["scope"]["scope_type"] for item in parsed) != expected_types:
        raise _invalid("policy_dependencies are missing, duplicated, or out of GLOBAL/TENANT/CALLER order")
    if len({item["scope"]["scope_key"] for item in parsed}) != len(parsed):
        raise _invalid("policy_dependencies contain duplicate scopes")
    return parsed


def compile_policy_bundle(payload: Any) -> PolicyMaterial:
    if not isinstance(payload, dict):
        raise _invalid("PolicyBundle compile input must be an object")
    required = {
        "schema",
        "contract_version",
        "bundle_id",
        "scope",
        "policy_revision",
        "created_at",
        "not_before",
        "valid_until",
        "max_stale_ms",
        "rbac_compiler_owner",
        "rbac_compiler_version",
        "rbac_compiler_revision",
        "fragments",
        "policy_dependencies",
        "rbac_inputs",
        "input_windows",
        "manifest_actions",
        "resource_attribute_types",
        "resource_attribute_type_map",
        "content_signatures",
    }
    if set(payload) != required:
        raise _invalid("PolicyBundle compile input is not closed")
    if payload["schema"] != "omni.foundation.policy-compile-input.v1" or payload["contract_version"] != "1.0":
        raise _invalid("PolicyBundle compile input schema or contract_version is invalid")
    resource_type_urns = _resource_type_urns(payload["resource_attribute_types"])
    attribute_types = _attribute_types(payload["resource_attribute_type_map"])
    if attribute_types is None:
        raise _invalid("PolicyBundle compilation requires resource_attribute_type_map")
    scope = validate_policy_scope(payload["scope"])
    dependencies = _validate_dependencies(scope, payload["policy_dependencies"])
    fragments = [_validate_schema(item, "PolicyFragment", None) for item in payload["fragments"]]
    if len(fragments) != len(dependencies):
        raise _invalid("fragments and dependencies must correspond one-to-one")
    for fragment, dependency in zip(fragments, dependencies, strict=True):
        fragment_scope = validate_policy_scope(fragment["scope"])
        if fragment_scope != dependency["scope"]:
            raise _invalid("fragment scope does not match dependency scope", "integrity_error")
        if fragment["policy_revision"] != dependency["revision"]:
            raise _invalid("fragment revision differs from dependency", "integrity_error")
        if policy_fragment_digest(fragment) != dependency["digest"]:
            raise _invalid("fragment digest differs from dependency", "integrity_error")
    rbac_inputs = payload["rbac_inputs"]
    if not isinstance(rbac_inputs, list) or len(rbac_inputs) != len(dependencies):
        raise _invalid("rbac_inputs must correspond exactly to policy_dependencies")
    parsed_inputs: list[dict[str, Any]] = []
    for raw_input in rbac_inputs:
        parsed_input = _validate_schema(raw_input, "PolicyRBACInput", None)
        parsed_input["scope"] = validate_policy_scope(parsed_input["scope"])
        parsed_input["role_definitions"] = _unique_versioned_objects(
            [
            validate_role_definition(
                role, resource_attribute_types=attribute_types
            )
            for role in parsed_input["role_definitions"]
            ],
            ("role_id", "role_revision"),
            "RoleDefinition",
        )
        parsed_input["role_bindings"] = _unique_versioned_objects(
            [validate_role_binding(binding) for binding in parsed_input["role_bindings"]],
            ("role_binding_id", "role_binding_revision"),
            "RoleBinding",
        )
        source_scope = parsed_input["scope"]
        if any(item["scope"] != source_scope for item in parsed_input["role_definitions"]):
            raise _invalid("RoleDefinition leaks another tenant/caller scope", "integrity_error")
        if any(item["scope"] != source_scope for item in parsed_input["role_bindings"]):
            raise _invalid("RoleBinding leaks another tenant/caller scope", "integrity_error")
        parsed_inputs.append(parsed_input)
    parsed_inputs.sort(key=lambda item: SCOPE_RANK[item["scope"]["scope_type"]])
    if [item["scope"] for item in parsed_inputs] != [item["scope"] for item in dependencies]:
        raise _invalid("rbac_inputs scopes differ from policy_dependencies", "integrity_error")
    for item, dependency in zip(parsed_inputs, dependencies, strict=True):
        digest = rbac_input_digest(
            scope=item["scope"],
            role_definitions=item["role_definitions"],
            role_bindings=item["role_bindings"],
            resource_attribute_types=attribute_types,
        )
        if digest != dependency["rbac_input_digest"]:
            raise _invalid("PolicyDependency rbac_input_digest does not match its source inputs", "integrity_error")
    windows = payload["input_windows"]
    if not isinstance(windows, list) or not windows:
        raise _invalid("input_windows must be a nonempty array")
    parsed_windows: list[dict[str, Any]] = []
    for window in windows:
        if not isinstance(window, dict) or set(window) != {"not_before", "valid_until", "max_stale_ms"}:
            raise _invalid("input_windows entries must be closed time/staleness objects")
        not_before = _time(window["not_before"], "input.not_before")
        valid_until = _time(window["valid_until"], "input.valid_until")
        stale = window["max_stale_ms"]
        if not_before >= valid_until or isinstance(stale, bool) or not isinstance(stale, int) or not 0 <= stale <= 300000:
            raise _invalid("an input window is empty or has an invalid stale budget")
        parsed_windows.append(copy.deepcopy(window))
    computed_not_before = max(item["not_before"] for item in parsed_windows)
    computed_valid_until = min(item["valid_until"] for item in parsed_windows)
    computed_max_stale = min(item["max_stale_ms"] for item in parsed_windows)
    if (
        payload["not_before"] != computed_not_before
        or payload["valid_until"] != computed_valid_until
        or payload["max_stale_ms"] > computed_max_stale
        or _time(computed_not_before, "computed.not_before") >= _time(computed_valid_until, "computed.valid_until")
    ):
        raise _invalid("PolicyBundle time/staleness window is not the input intersection")
    rules = sorted(
        (copy.deepcopy(rule) for item in fragments for rule in item["rules"]),
        key=canonicalize,
    )
    if len(rules) > 4096 or len({(rule["source_scope"]["scope_key"], rule["rule_id"]) for rule in rules}) != len(rules):
        raise _invalid("PolicyBundle rules exceed the limit or contain duplicate source-scope identities")
    effective_actions = _merge_effective_actions(
        [copy.deepcopy(item) for fragment in fragments for item in fragment["effective_actions"]]
    )
    if len(effective_actions) > 4096:
        raise _invalid("PolicyBundle effective_actions exceed 4096")
    actual_resource_types = {
        resource_type
        for rule in rules
        for resource_type in rule["resource_types"]
    }
    actual_resource_types.update(item["resource_type"] for item in effective_actions)
    if set(resource_type_urns) != actual_resource_types:
        raise _invalid(
            "resource_attribute_types must exactly cover fragment and action resource types",
            "integrity_error",
        )
    referenced_attribute_names: set[str] = set()
    for fragment in fragments:
        for rule in fragment["rules"]:
            referenced_attribute_names.update(_resource_attribute_names(rule["conditions"]))
            if rule["data_scope"] is not None:
                referenced_attribute_names.update(
                    _resource_attribute_names(rule["data_scope"]["expression"])
                )
    for role in (role for item in parsed_inputs for role in item["role_definitions"]):
        for permission in role["permissions"]:
            referenced_attribute_names.update(
                _resource_attribute_names(permission["conditions"])
            )
            if permission["data_scope"] is not None:
                referenced_attribute_names.update(
                    _resource_attribute_names(permission["data_scope"]["expression"])
                )
    if set(attribute_types) != referenced_attribute_names:
        raise _invalid(
            "resource_attribute_type_map must exactly cover referenced resource attributes",
            "integrity_error",
        )
    manifest_actions = payload["manifest_actions"]
    if not isinstance(manifest_actions, Mapping) or not all(isinstance(k, str) and isinstance(v, str) for k, v in manifest_actions.items()):
        raise _invalid("manifest_actions must map action URNs to Manifest digests")
    required_feature_set = {
        feature for rule in rules for feature in rule["required_features"]
    }
    if any(
        item["effective_category"] == "CRITICAL_APPROVAL"
        for item in effective_actions
    ):
        required_feature_set.add("approval-grant-v1")
    required_features = sorted(required_feature_set, key=canonicalize)
    for feature in required_features:
        _feature(feature)
    rbac_inputs_digest = policy_rbac_inputs_digest(
        parsed_inputs, resource_attribute_types=attribute_types
    )
    bundle: dict[str, Any] = {
        "schema": "omni.foundation.policy-bundle.v1",
        "contract_version": "1.0",
        "bundle_id": payload["bundle_id"],
        "scope": scope,
        "policy_revision": payload["policy_revision"],
        "created_at": payload["created_at"],
        "not_before": payload["not_before"],
        "valid_until": payload["valid_until"],
        "max_stale_ms": payload["max_stale_ms"],
        "default_effect": "DENY",
        "rbac_compiler_owner": payload["rbac_compiler_owner"],
        "rbac_compiler_version": payload["rbac_compiler_version"],
        "rbac_compiler_revision": payload["rbac_compiler_revision"],
        "rbac_input_digest": rbac_inputs_digest,
        "policy_dependencies": dependencies,
        "composition_digest": policy_composition_digest(
            scope=scope,
            rbac_compiler_owner=payload["rbac_compiler_owner"],
            rbac_compiler_version=payload["rbac_compiler_version"],
            rbac_compiler_revision=payload["rbac_compiler_revision"],
            policy_dependencies=dependencies,
        ),
        "rules": rules,
        "effective_actions": effective_actions,
        "required_features": required_features,
        "manifest_set_digest": _manifest_set_digest(rules, effective_actions, manifest_actions),
        "content_signatures": copy.deepcopy(payload["content_signatures"]),
    }
    body = {key: value for key, value in bundle.items() if key != "content_signatures"}
    bundle["content_digest"] = _digest("omni.foundation.policy-bundle.v1", body)
    return validate_policy_bundle(
        bundle,
        fragments=fragments,
        rbac_inputs=parsed_inputs,
        manifest_actions=manifest_actions,
        resource_attribute_types=attribute_types,
    )


def validate_policy_bundle(
    value: Any,
    *,
    fragments: Sequence[Any] | None = None,
    rbac_inputs: Sequence[Any] | None = None,
    manifest_actions: Mapping[str, str] | None = None,
    resource_attribute_types: Mapping[str, str] | None = None,
) -> PolicyMaterial:
    attribute_types = _attribute_types(resource_attribute_types)
    bundle = _validate_schema(value, "PolicyBundle", None)
    scope = validate_policy_scope(bundle["scope"])
    dependencies = _validate_dependencies(scope, bundle["policy_dependencies"])
    if bundle["default_effect"] != "DENY" or bundle["rbac_compiler_version"] != "rbac-to-policy.v1":
        raise _invalid("PolicyBundle defaults or compiler version are invalid")
    _revision(bundle["policy_revision"], "policy_revision")
    _revision(bundle["rbac_compiler_revision"], "rbac_compiler_revision")
    for field in ("created_at", "not_before", "valid_until"):
        _time(bundle[field], field)
    if _time(bundle["not_before"], "not_before") >= _time(bundle["valid_until"], "valid_until"):
        raise _invalid("PolicyBundle time window is empty")
    dependency_by_scope = {item["scope"]["scope_key"]: item for item in dependencies}
    normalized_rules: list[dict[str, Any]] = []
    for raw_rule in bundle["rules"]:
        rule = _validate_schema(raw_rule, "PolicyRule", None)
        rule_scope = validate_policy_scope(rule["source_scope"])
        dependency = dependency_by_scope.get(rule_scope["scope_key"])
        if dependency is None:
            raise _invalid("PolicyRule source scope is not a target bundle dependency", "integrity_error")
        rule["source_scope"] = rule_scope
        _revision(rule["rule_revision"], "PolicyRule.rule_revision")
        _revision(rule["source_revision"], "PolicyRule.source_revision")
        if rule["effect"] not in EFFECTS:
            raise _invalid("PolicyRule effect is unsupported")
        if rule["rule_origin"] == "ROLE_BINDING":
            required_source = (
                "principal_selector",
                "source_role_binding_id",
                "source_role_binding_revision",
                "source_role_definition_revision",
                "source_permission_id",
            )
            if any(rule[field] is None for field in required_source):
                raise _invalid("ROLE_BINDING rule omits source role/binding/permission identity")
            if rule["source_revision"] != rule["source_role_binding_revision"] or rule["rule_revision"] != rule["source_revision"]:
                raise _invalid("compiled PolicyRule revision fields must equal the RoleBinding revision")
        elif rule["rule_origin"] == "DIRECT":
            if any(
                rule[field] is not None
                for field in (
                    "source_role_binding_id",
                    "source_role_binding_revision",
                    "source_role_definition_revision",
                    "source_permission_id",
                )
            ):
                raise _invalid("DIRECT rule cannot carry RoleBinding source identities")
            if rule["rule_revision"] != rule["source_revision"]:
                raise _invalid("DIRECT rule revision fields differ")
        else:
            raise _invalid("PolicyRule origin is unsupported")
        if rule["effect"] == "APPROVAL_REQUIRED":
            if rule["approval_template_id"] is None or rule["approval_template_revision"] is None:
                raise _invalid("APPROVAL_REQUIRED rule requires a template and revision")
        elif rule["approval_template_id"] is not None or rule["approval_template_revision"] is not None:
            raise _invalid("non-approval PolicyRule cannot bind an approval template")
        if rule["conditions"] is not None:
            rule["conditions"] = validate_policy_expr(
                rule["conditions"], resource_attribute_types=attribute_types
            )
        if rule["data_scope"] is not None:
            rule["data_scope"] = validate_data_scope(
                rule["data_scope"], resource_attribute_types=attribute_types
            )
            if rule["data_scope"]["policy_revision"] != dependency["revision"]:
                raise _invalid("PolicyRule DataScope policy_revision differs from its source fragment")
        if rule["field_projection"] is not None:
            rule["field_projection"]["fields"] = sorted(
                rule["field_projection"]["fields"], key=canonicalize
            )
        if rule["not_before"] is not None and _time(rule["not_before"], "rule.not_before") < _time(bundle["not_before"], "bundle.not_before"):
            raise _invalid("PolicyRule starts before its PolicyBundle")
        if rule["expires_at"] is not None and _time(bundle["valid_until"], "bundle.valid_until") < _time(rule["expires_at"], "rule.expires_at"):
            raise _invalid("PolicyRule expires after its PolicyBundle")
        rule["actions"] = sorted(rule["actions"], key=canonicalize)
        rule["resource_types"] = sorted(rule["resource_types"], key=canonicalize)
        rule["module_ids"] = sorted(rule["module_ids"], key=canonicalize)
        expected_rule_features = _required_features_for_rule(rule)
        if set(rule["required_features"]) != expected_rule_features:
            raise _invalid(
                "PolicyRule required_features do not match its actual semantics",
                "integrity_error",
            )
        rule["required_features"] = sorted(rule["required_features"], key=canonicalize)
        if rule["rule_origin"] == "DIRECT":
            direct_body = {
                key: copy.deepcopy(item)
                for key, item in rule.items()
                if key != "source_digest"
            }
            expected_source = policy_source_digest(
                scope=rule_scope,
                source_kind="DIRECT",
                direct_rule=direct_body,
                resource_attribute_types=attribute_types,
            )
            if rule["source_digest"] != expected_source:
                raise _invalid("DIRECT PolicyRule source_digest mismatch", "integrity_error")
        normalized_rules.append(rule)
    normalized_rules.sort(key=canonicalize)
    identities = [(rule["source_scope"]["scope_key"], rule["rule_id"]) for rule in normalized_rules]
    if len(identities) != len(set(identities)):
        raise _invalid("PolicyBundle rule identities are duplicated")
    normalized_actions = [_validate_schema(item, "EffectiveActionDescriptor", None) for item in bundle["effective_actions"]]
    for descriptor in normalized_actions:
        body = {key: copy.deepcopy(item) for key, item in descriptor.items() if key != "action_descriptor_digest"}
        if descriptor["action_descriptor_digest"] != _digest("omni.foundation.effective-action-descriptor.v1", body):
            raise _invalid("EffectiveActionDescriptor self digest mismatch", "integrity_error")
        if CATEGORY_RANK[descriptor["effective_category"]] < CATEGORY_RANK[descriptor["declared_category"]]:
            raise _invalid("EffectiveActionDescriptor lowers declared risk")
        if descriptor["effective_category"] == "CRITICAL_APPROVAL" and any(
            descriptor[field] is None
            for field in (
                "approval_template_id",
                "approval_template_revision",
                "oa_capability",
                "approval_request_action",
                "approval_request_field_projection",
            )
        ):
            raise _invalid("CRITICAL_APPROVAL descriptor lacks an approval binding")
    normalized_actions.sort(key=canonicalize)
    action_identities = [item["action"] for item in normalized_actions]
    if len(action_identities) != len(set(action_identities)):
        raise _invalid("PolicyBundle effective_actions contain duplicate actions")
    descriptors = {item["action"]: item for item in normalized_actions}
    for rule in normalized_rules:
        for action in rule["actions"]:
            if action not in descriptors:
                raise _invalid("PolicyRule action has no EffectiveActionDescriptor")
    expected_feature_set = {
        feature for rule in normalized_rules for feature in rule["required_features"]
    }
    if any(
        descriptor["effective_category"] == "CRITICAL_APPROVAL"
        for descriptor in normalized_actions
    ):
        expected_feature_set.add("approval-grant-v1")
    for feature in bundle["required_features"]:
        _feature(feature)
    if set(bundle["required_features"]) != expected_feature_set:
        raise _invalid("PolicyBundle required_features differs from the rule union", "integrity_error")
    expected_features = sorted(expected_feature_set, key=canonicalize)
    bundle["rules"] = normalized_rules
    bundle["effective_actions"] = normalized_actions
    bundle["required_features"] = expected_features
    composition = policy_composition_digest(
        scope=scope,
        rbac_compiler_owner=bundle["rbac_compiler_owner"],
        rbac_compiler_version=bundle["rbac_compiler_version"],
        rbac_compiler_revision=bundle["rbac_compiler_revision"],
        policy_dependencies=dependencies,
    )
    if bundle["composition_digest"] != composition:
        raise _invalid("PolicyBundle composition_digest mismatch", "integrity_error")
    body = {key: copy.deepcopy(item) for key, item in bundle.items() if key not in {"content_digest", "content_signatures"}}
    if bundle["content_digest"] != _digest("omni.foundation.policy-bundle.v1", body):
        raise _invalid("PolicyBundle content_digest mismatch", "integrity_error")
    if fragments is not None:
        if len(fragments) != len(dependencies):
            raise _invalid("fragments and dependencies must correspond one-to-one")
        for fragment, dependency in zip(fragments, dependencies, strict=True):
            parsed = _validate_schema(fragment, "PolicyFragment", None)
            if validate_policy_scope(parsed["scope"]) != dependency["scope"] or parsed["policy_revision"] != dependency["revision"] or policy_fragment_digest(parsed) != dependency["digest"]:
                raise _invalid("PolicyFragment does not match its dependency", "integrity_error")
            if parsed["rules"] != [item for item in bundle["rules"] if item["source_scope"] == dependency["scope"]]:
                raise _invalid("PolicyBundle rules differ from their PolicyFragment", "integrity_error")
    if rbac_inputs is not None:
        normalized_inputs = policy_rbac_inputs_material(
            rbac_inputs, resource_attribute_types=attribute_types
        ).value["inputs"]
        if bundle["rbac_input_digest"] != policy_rbac_inputs_digest(
            normalized_inputs, resource_attribute_types=attribute_types
        ):
            raise _invalid("PolicyBundle rbac_input_digest mismatch", "integrity_error")
        if [item["scope"] for item in normalized_inputs] != [item["scope"] for item in dependencies]:
            raise _invalid("RBAC inputs do not exactly match PolicyBundle dependencies", "integrity_error")
        for dependency, rbac_input in zip(dependencies, normalized_inputs, strict=True):
            if rbac_input_digest(
                scope=rbac_input["scope"],
                role_definitions=rbac_input["role_definitions"],
                role_bindings=rbac_input["role_bindings"],
                resource_attribute_types=attribute_types,
            ) != dependency["rbac_input_digest"]:
                raise _invalid("PolicyDependency rbac_input_digest mismatch", "integrity_error")
            if fragments is not None:
                fragment = next(item for item in fragments if validate_policy_scope(item["scope"]) == dependency["scope"])
                compiled = compile_policy_fragment(
                    scope=rbac_input["scope"],
                    policy_revision=dependency["revision"],
                    role_definitions=rbac_input["role_definitions"],
                    role_bindings=rbac_input["role_bindings"],
                    effective_actions=fragment["effective_actions"],
                    effective_now=bundle["created_at"],
                    resource_attribute_types=attribute_types,
                ).value
                actual_role_rules = [rule for rule in fragment["rules"] if rule["rule_origin"] == "ROLE_BINDING"]
                if actual_role_rules != compiled["rules"]:
                    raise _invalid("PolicyBundle RBAC rules do not match a deterministic recompile", "integrity_error")
    expected_manifest_set_digest = _manifest_set_digest(
        bundle["rules"], bundle["effective_actions"]
    )
    if manifest_actions is not None:
        _manifest_set_digest(bundle["rules"], bundle["effective_actions"], manifest_actions)
    if bundle["manifest_set_digest"] != expected_manifest_set_digest:
        raise _invalid("PolicyBundle manifest_set_digest mismatch", "integrity_error")
    return PolicyMaterial(bundle, canonicalize(bundle), bundle["content_digest"])


def _selector_matches(selector: dict[str, Any] | None, environment: Mapping[str, Any]) -> bool:
    if selector is None:
        return True
    kind = selector["kind"]
    value = selector["value"]
    actor = environment.get("actor")
    if not isinstance(actor, Mapping):
        return False
    if kind == "PRINCIPAL_DIGEST":
        principal = environment.get("principal")
        return isinstance(principal, Mapping) and principal.get("principal_digest") == value
    if kind == "USER_ID":
        return actor.get("user_id") == value
    if kind == "MEMBERSHIP_ID":
        return actor.get("membership_id") == value and actor.get("membership_active") is True
    if kind == "ORG_UNIT_ID":
        units = actor.get("org_unit_ids")
        org_unit = environment.get("org_unit")
        tenant = environment.get("tenant")
        if not isinstance(tenant, Mapping):
            return False
        tenant_id = tenant.get("tenant_id")
        if not isinstance(tenant_id, str) or not tenant_id:
            return False
        return (
            actor.get("membership_active") is True
            and isinstance(units, list)
            and value in units
            and isinstance(org_unit, Mapping)
            and org_unit.get("org_unit_id") == value
            and org_unit.get("state") == "ACTIVE"
            and org_unit.get("tenant_id") == tenant_id
            and isinstance(org_unit.get("not_before"), str)
            and isinstance(org_unit.get("expires_at"), str)
            and _time(org_unit["not_before"], "org_unit.not_before") <= _time(environment.get("effective_now"), "effective_now") < _time(org_unit["expires_at"], "org_unit.expires_at")
        )
    return False


def _intersect_projections(rules: Sequence[dict[str, Any]]) -> dict[str, Any] | None:
    restricted = [set(rule["field_projection"]["fields"]) for rule in rules if rule["field_projection"] is not None]
    if not restricted:
        return None
    fields = set.intersection(*restricted)
    return {"fields": sorted(fields, key=canonicalize)}


def evaluate_policy_bundle(
    value: Any,
    *,
    environment: Mapping[str, Any],
    effective_now: str,
    resource_attribute_types: Mapping[str, str] | None = None,
    max_instructions: int = 4096,
    max_duration_ms: float = 10.0,
) -> PolicyDecision:
    attribute_types = _attribute_types(resource_attribute_types)
    material = validate_policy_bundle(
        value, resource_attribute_types=attribute_types
    )
    bundle = material.value
    now = _time(effective_now, "effective_now")
    if now < _time(bundle["not_before"], "not_before") or now >= _time(bundle["valid_until"], "valid_until"):
        raise _invalid("PolicyBundle is outside its validity window", "snapshot_stale")
    request = environment.get("request")
    if not isinstance(request, Mapping) or not isinstance(request.get("action"), str) or not isinstance(request.get("resource_type"), str):
        raise _invalid("policy environment request must carry action and resource_type")
    descriptor = next(
        (item for item in bundle["effective_actions"] if item["action"] == request["action"]), None
    )
    if descriptor is None:
        applicable: list[dict[str, Any]] = []
        decision = "DENY"
        error = "no EffectiveActionDescriptor"
    else:
        if descriptor["resource_type"] != request["resource_type"]:
            raise _invalid("policy request resource_type differs from EffectiveActionDescriptor")
        scoped_environment = dict(environment)
        scoped_environment["effective_now"] = effective_now
        if not isinstance(environment, Mapping):
            raise _invalid("policy environment must be an object")
        matches: list[dict[str, Any]] = []
        error: str | None = None
        for rule in bundle["rules"]:
            if request["action"] not in rule["actions"] or request["resource_type"] not in rule["resource_types"]:
                continue
            try:
                if not _selector_matches(rule["principal_selector"], scoped_environment):
                    continue
                if rule["not_before"] and now < _time(rule["not_before"], "rule.not_before"):
                    continue
                if rule["expires_at"] and now >= _time(rule["expires_at"], "rule.expires_at"):
                    continue
                matches.append(rule)
            except ContractError as caught:
                error = str(caught)
                break
        applicable = []
        for rule in matches:
            try:
                if rule["conditions"] is not None and not evaluate_policy_expr(
                    rule["conditions"],
                    scoped_environment,
                    resource_attribute_types=attribute_types,
                    max_instructions=max_instructions,
                    max_duration_ms=max_duration_ms,
                ):
                    continue
                applicable.append(rule)
            except ContractError as caught:
                error = str(caught)
                break
        if error is not None or any(rule["effect"] == "DENY" for rule in applicable):
            decision = "DENY"
        elif (
            any(rule["effect"] == "APPROVAL_REQUIRED" for rule in applicable)
            or (applicable and descriptor["effective_category"] == "CRITICAL_APPROVAL")
        ):
            decision = "APPROVAL_REQUIRED"
        elif applicable and all(rule["effect"] == "ALLOW" for rule in applicable):
            decision = "ALLOW"
        else:
            decision = "DENY"
    matched_ids = tuple(sorted((rule["rule_id"] for rule in applicable), key=canonicalize))
    output = {
        "decision": decision,
        "policy_revision": bundle["policy_revision"],
        "content_digest": bundle["content_digest"],
        "composition_digest": bundle["composition_digest"],
        "effective_category": None if descriptor is None else descriptor["effective_category"],
        "approval_required": decision == "APPROVAL_REQUIRED",
        "matched_rule_ids": list(matched_ids),
        "data_scopes": [copy.deepcopy(rule["data_scope"]) for rule in applicable if rule["data_scope"] is not None],
        "field_projection": _intersect_projections(applicable) if decision in {"ALLOW", "APPROVAL_REQUIRED"} else None,
        "error": error,
    }
    return PolicyDecision(
        decision,
        output,
        canonicalize(output),
        _digest("omni.foundation.policy-decision.v1", output),
        matched_ids,
        error,
    )

def validate_policy_head(
    value: Any,
    *,
    bundle: Any | None = None,
    checkpoint: Mapping[str, Any] | None = None,
    previous: Any | None = None,
) -> PolicyMaterial:
    if checkpoint is not None and not isinstance(checkpoint, Mapping):
        raise _invalid("PolicyHead recovery checkpoint must be an object")
    head = _validate_schema(value, "PolicyHead", None)
    scope = validate_policy_scope(head["scope"])
    dependencies = _validate_dependencies(scope, head["policy_dependencies"])
    _revision(head["head_revision"], "head_revision")
    _revision(head["policy_revision"], "policy_revision")
    _revision(head["rbac_compiler_revision"], "rbac_compiler_revision")
    cursor_match = REVOCATION_CURSOR.fullmatch(head["revocation_cursor"])
    if cursor_match is None or not head["revocation_cursor"].startswith(f"rev:{scope['scope_key']}:"):
        raise _invalid("PolicyHead revocation_cursor does not bind its scope")
    body = {key: copy.deepcopy(item) for key, item in head.items() if key not in {"head_digest", "head_signatures"}}
    if head["head_digest"] != _digest("omni.foundation.policy-head.v1", body):
        raise _invalid("PolicyHead head_digest mismatch", "integrity_error")
    composition = policy_composition_digest(
        scope=scope,
        rbac_compiler_owner=head["rbac_compiler_owner"],
        rbac_compiler_version=head["rbac_compiler_version"],
        rbac_compiler_revision=head["rbac_compiler_revision"],
        policy_dependencies=dependencies,
    )
    if head["composition_digest"] != composition:
        raise _invalid("PolicyHead composition_digest mismatch", "integrity_error")
    if bundle is not None:
        stated = validate_policy_bundle(bundle).value
        for field in (
            "scope",
            "policy_revision",
            "content_digest",
            "rbac_compiler_owner",
            "rbac_compiler_version",
            "rbac_compiler_revision",
            "composition_digest",
            "policy_dependencies",
        ):
            if head[field] != stated[field]:
                raise _invalid(f"PolicyHead {field} differs from its PolicyBundle", "integrity_error")
    if checkpoint is not None:
        for field in (
            "scope",
            "policy_revision",
            "content_digest",
            "rbac_compiler_owner",
            "rbac_compiler_version",
            "rbac_compiler_revision",
            "composition_digest",
            "policy_dependencies",
        ):
            if checkpoint.get(field) != head[field]:
                raise _invalid(f"recovery checkpoint {field} differs from PolicyHead", "integrity_error")
    if previous is not None:
        prior = validate_policy_head(previous).value
        previous_head = int(prior["head_revision"])
        current_head = int(head["head_revision"])
        if current_head != previous_head + 1:
            raise _invalid("PolicyHead revision must advance by exactly one", "revision_conflict")
        if scope != validate_policy_scope(prior["scope"]):
            raise _invalid("PolicyHead scope changed", "revision_conflict")
        if int(head["policy_revision"]) < int(prior["policy_revision"]):
            raise _invalid("PolicyHead policy_revision moved backwards", "revision_conflict")
        if head["rbac_compiler_owner"] != prior["rbac_compiler_owner"]:
            raise _invalid("PolicyHead rbac_compiler_owner changed", "revision_conflict")
        if head["rbac_compiler_version"] != prior["rbac_compiler_version"]:
            raise _invalid("PolicyHead rbac_compiler_version changed", "revision_conflict")
        if int(head["rbac_compiler_revision"]) < int(prior["rbac_compiler_revision"]):
            raise _invalid("PolicyHead rbac_compiler_revision moved backwards", "revision_conflict")
        prior_dependencies = {
            dependency["scope"]["scope_key"]: dependency
            for dependency in prior["policy_dependencies"]
        }
        for dependency in dependencies:
            previous_dependency = prior_dependencies.get(dependency["scope"]["scope_key"])
            if (
                previous_dependency is None
                or int(dependency["revision"]) < int(previous_dependency["revision"])
            ):
                raise _invalid(
                    "PolicyHead dependency scope set or revision moved backwards",
                    "revision_conflict",
                )
        if _time(head["updated_at"], "updated_at") < _time(prior["updated_at"], "prior.updated_at"):
            raise _invalid("PolicyHead updated_at moved backwards", "revision_conflict")
        if head["policy_revision"] == prior["policy_revision"]:
            for field in (
                "content_digest",
                "composition_digest",
                "policy_dependencies",
                "rbac_compiler_owner",
                "rbac_compiler_version",
                "rbac_compiler_revision",
            ):
                if head[field] != prior[field]:
                    raise _invalid(f"same policy_revision changed {field}", "revision_conflict")
        elif head["content_digest"] == prior["content_digest"]:
            raise _invalid("advanced policy_revision retained the previous content_digest", "revision_conflict")
        current_cursor = REVOCATION_CURSOR.fullmatch(head["revocation_cursor"])
        previous_cursor = REVOCATION_CURSOR.fullmatch(prior["revocation_cursor"])
        assert current_cursor is not None and previous_cursor is not None
        if int(current_cursor.group(1)) < int(previous_cursor.group(1)):
            raise _invalid("PolicyHead revocation_cursor moved backwards", "revision_conflict")
    return PolicyMaterial(head, canonicalize(head), head["head_digest"])


def validate_delegation_constraints(
    resource_constraints: Any,
    data_scope: Any,
    data_scope_digest: Any,
    *,
    parent_resource_constraints: Any = None,
    parent_data_scope: Any = None,
    resource_attribute_types: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    constraints = None if resource_constraints is None else normalize_policy_expr(
        resource_constraints, resource_attribute_types=resource_attribute_types
    )
    scope = None if data_scope is None else validate_data_scope(
        data_scope, resource_attribute_types=resource_attribute_types
    )
    if (scope is None) != (data_scope_digest is None):
        raise _invalid("data_scope and data_scope_digest must be null together")
    if scope is not None and data_scope_digest != scope["scope_digest"]:
        raise _invalid("data_scope_digest differs from the embedded DataScope", "integrity_error")
    if parent_resource_constraints is not None:
        if constraints is None or not _expr_has_parent_child(
            normalize_policy_expr(parent_resource_constraints, resource_attribute_types=resource_attribute_types),
            constraints,
        ):
            raise _invalid("DelegationGrant cannot expand parent resource_constraints", "forbidden")
    if parent_data_scope is not None:
        if scope is None:
            raise _invalid("DelegationGrant cannot remove parent DataScope", "forbidden")
        attenuate_data_scope(
            parent_data_scope,
            scope,
            resource_attribute_types=resource_attribute_types,
        )
    return constraints, scope


def run_policy_operation(operation: str, value: dict[str, Any]) -> dict[str, Any]:
    """Execute one policy operation through the public SDK semantics."""

    result: dict[str, Any] = {
        "canonical_hex": None,
        "digest": None,
        "accepted": False,
        "error_code": None,
    }
    try:
        if not isinstance(operation, str) or not isinstance(value, dict):
            raise _invalid("policy operation and value must be an object input")
        if operation == "policy_scope_validate":
            material = PolicyMaterial(parsed := validate_policy_scope(value), canonicalize(parsed), "")
        elif operation == "policy_expr_validate":
            material = PolicyMaterial(
                parsed := validate_policy_expr(
                    value, resource_attribute_types=value.get("resource_attribute_types")
                ),
                canonicalize(parsed),
                "",
            )
        elif operation == "hook_expression_validate":
            material = PolicyMaterial(
                parsed := validate_hook_expression(
                    value, resource_attribute_types=value.get("resource_attribute_types")
                ),
                canonicalize(parsed),
                "",
            )
        elif operation == "data_scope_validate":
            material = PolicyMaterial(
                parsed := validate_data_scope(
                    value, resource_attribute_types=value.get("resource_attribute_types")
                ),
                canonicalize(parsed),
                parsed["scope_digest"],
            )
        elif operation == "data_scope_digest":
            material = PolicyMaterial(
                parsed := validate_data_scope(
                    value, resource_attribute_types=value.get("resource_attribute_types")
                ),
                canonicalize(parsed),
                data_scope_digest(
                    value, resource_attribute_types=value.get("resource_attribute_types")
                ),
            )
        elif operation == "data_scope_compile":
            material = compile_data_scope(**value)
        elif operation == "policy_source_digest":
            material = policy_source_material(**value)
        elif operation == "policy_fragment_digest":
            material = _policy_fragment_material(value)
        elif operation == "policy_composition_digest":
            material = policy_composition_material(**value)
        elif operation == "policy_rbac_inputs_digest":
            material = policy_rbac_inputs_material(**value)
        elif operation == "policy_rbac_compile":
            material = compile_policy_fragment(**value)
        elif operation == "policy_bundle_compile":
            material = compile_policy_bundle(value)
        elif operation == "policy_bundle_validate":
            material = validate_policy_bundle(**value)
        elif operation == "policy_decision":
            decision = evaluate_policy_bundle(**value)
            material = PolicyMaterial(decision.output, decision.canonical, decision.digest)
        elif operation == "policy_head_validate":
            material = validate_policy_head(**value)
        elif operation == "delegation_constraints_validate":
            constraints, scope = validate_delegation_constraints(**value)
            body = {"resource_constraints": constraints, "data_scope": scope}
            material = PolicyMaterial(body, canonicalize(body), "")
        elif operation == "authorization_data_scope_validate":
            from .context_envelope import validate_authorization_scope

            material = validate_authorization_scope(**value)
        else:
            raise _invalid(f"unsupported policy vector operation: {operation}")
        result["canonical_hex"] = material.canonical.hex()
        result["digest"] = material.digest or None
        result["accepted"] = True
    except ContractError as error:
        result["canonical_hex"] = None
        result["digest"] = None
        result["accepted"] = False
        result["error_code"] = error.error_code
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        result["canonical_hex"] = None
        result["digest"] = None
        result["accepted"] = False
        result["error_code"] = "invalid_request"
    return result


__all__ = [
    "PolicyDecision",
    "PolicyMaterial",
    "attenuate_data_scope",
    "compile_data_scope",
    "compile_policy_bundle",
    "compile_policy_fragment",
    "data_scope_digest",
    "evaluate_policy_bundle",
    "evaluate_policy_expr",
    "normalize_policy_expr",
    "policy_composition_digest",
    "policy_composition_material",
    "policy_expr_digest",
    "policy_fragment_digest",
    "policy_rbac_inputs_digest",
    "policy_rbac_inputs_material",
    "policy_scope_rank",
    "policy_source_digest",
    "policy_source_material",
    "rbac_input_digest",
    "resolve_data_scope",
    "run_policy_operation",
    "validate_data_scope",
    "validate_delegation_constraints",
    "validate_hook_expression",
    "validate_policy_bundle",
    "validate_policy_expr",
    "validate_policy_head",
    "validate_policy_scope",
    "validate_role_binding",
    "validate_role_definition",
    "validate_role_permission",
]
