from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import time
from functools import lru_cache
from importlib.resources import files
from typing import Any, Callable, Iterable, Mapping

from jsonschema import Draft202012Validator, FormatChecker

from .errors import ContractError
from .jsonio import NUMBER_TOKEN, canonicalize, contains_unsafe_number, parse_json

GENERATED = files("foundation_contract").joinpath("..", "..", "generated")
CURRENT_STAGE = "S05-02"
REJECTED_EFFECTS = [
    "business_write",
    "grant_consumption",
    "permit_issuance",
    "success_audit",
    "external_send",
]
POLICY_VALUE_TYPES = {"STRING", "NUMBER", "BOOLEAN", "TIME", "STRING_SET"}
RESOURCE_ATTRIBUTE_UNBOUND = "RESOURCE_ATTRIBUTE_UNBOUND"
UNKNOWN_OPERATION = "unknown"
JSON_WHITESPACE = " \t\n\r"
# Clock injection hook for deterministic exercises of the public raw-byte
# dispatcher. Production keeps the real monotonic clock; a fixed clock may be
# installed to make the local deadline deterministic. Module-private, never
# exported, and the None path is byte-for-byte the production call.
_TEST_CLOCK: Callable[[], float] | None = None
LOCAL_BUDGETS = {
    "PolicyExpr": {"instructions": 4096, "deadline_ms": 10},
    "DataScope": {"instructions": 2048, "deadline_ms": 10},
}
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
DATA_SCOPE_SOURCES = {
    "TENANT",
    "CALLER",
    "RESOURCE_ATTRIBUTE",
    "RESOURCE_INSTANCE",
    "REQUEST",
}
DATA_SCOPE_REQUEST_FIELDS = {"operation_digest"}
DATA_SCOPE_INSTANCE_FIELDS = {"digest"}
DATA_SCOPE_OPERATORS = {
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
}
DATA_SCOPE_FEATURE_SOURCES = {
    "RESOURCE_ATTRIBUTE": "resource-attributes-v1",
    "RESOURCE_INSTANCE": "resource-instance-digest-v1",
}
RESOURCE_ATTRIBUTE_NAME = re.compile(r"[a-z][a-z0-9_.-]{0,127}", re.ASCII)
FEATURE = re.compile(r"[a-z][a-z0-9._-]{0,127}", re.ASCII)
TIME_VALUE = re.compile(
    r"(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",
    re.ASCII,
)


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _skip_json_whitespace(text: str, index: int) -> int:
    while index < len(text) and text[index] in JSON_WHITESPACE:
        index += 1
    return index


def _string_token(text: str, start: int) -> tuple[str, int] | None:
    """Decode one strict JSON string that starts at text[start] == '"'."""

    index = start + 1
    escaped = False
    while index < len(text):
        character = text[index]
        if escaped:
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == '"':
            try:
                value = json.loads(text[start : index + 1])
            except (TypeError, ValueError):
                return None
            return value, index + 1
        elif ord(character) < 0x20:
            return None
        index += 1
    return None


def _skip_json_value(text: str, start: int) -> int | None:
    """Return the index after one complete JSON value, or None when malformed.

    Containers are skipped by bracket matching with strings honoured. Scalar
    values must be a strict JSON string, number, true, false or null; anything
    else (NaN, Infinity, a raw NUL, an unterminated value) is undeterminable.
    """

    if start >= len(text):
        return None
    character = text[start]
    if character == '"':
        parsed = _string_token(text, start)
        return parsed[1] if parsed else None
    if character in "[{":
        stack: list[str] = []
        index = start
        while index < len(text):
            character = text[index]
            if character == '"':
                parsed = _string_token(text, index)
                if parsed is None:
                    return None
                index = parsed[1]
                continue
            if character in "[{":
                stack.append(character)
            elif character in "]}":
                if not stack:
                    return None
                opening = stack.pop()
                if (opening, character) not in (("{", "}"), ("[", "]")):
                    return None
                if not stack:
                    return index + 1
            index += 1
        return None
    for literal in ("true", "false", "null"):
        if text.startswith(literal, start):
            return start + len(literal)
    match = NUMBER_TOKEN.match(text, start)
    if match is None:
        return None
    return match.end()


def _top_level_operation_identity(raw: bytes) -> str | None:
    """Resolve the first top-level "operation" member from a bounded raw prefix.

    The scan is one forward pass over the decoded text that stops at the first
    "operation" member and never routes or interprets the request. Invalid
    UTF-8, a leading BOM, a non-object root, a non-string operation value or a
    value it cannot skip leave the identity undetermined, so the caller reports
    the "unknown" sentinel instead of an operation outside the result schema.
    """

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text.startswith("\ufeff"):
        return None
    index = _skip_json_whitespace(text, 0)
    if index >= len(text) or text[index] != "{":
        return None
    index += 1
    while True:
        index = _skip_json_whitespace(text, index)
        while index < len(text) and text[index] == ",":
            index = _skip_json_whitespace(text, index + 1)
        if index >= len(text) or text[index] == "}":
            return None
        if text[index] != '"':
            return None
        key_token = _string_token(text, index)
        if key_token is None:
            return None
        key, index = key_token
        index = _skip_json_whitespace(text, index)
        if index >= len(text) or text[index] != ":":
            return None
        index = _skip_json_whitespace(text, index + 1)
        if key == "operation":
            if index < len(text) and text[index] == '"':
                operation = _string_token(text, index)
                return operation[0] if operation else None
            return None
        index = _skip_json_value(text, index)
        if index is None:
            return None


def _result_operation(identity: str | None) -> str:
    """Map a raw identity to the operation reported in a rejected result.

    Identities in the generated inventory keep their name; everything else is
    reported through the "unknown" result sentinel so no result ever carries an
    operation outside PolicyOperationResult.
    """

    if identity is not None and identity in _known_operations():
        return identity
    return UNKNOWN_OPERATION


@lru_cache(maxsize=1)
def _catalog() -> dict[str, Any]:
    value = parse_json(GENERATED.joinpath("catalog.json").read_bytes())
    if not isinstance(value, dict):
        raise _invalid("generated catalog must be an object")
    return value


@lru_cache(maxsize=1)
def _stage_operations() -> frozenset[str]:
    operations = _catalog()["policy_operation_registry"]["stage_allowlists"][
        CURRENT_STAGE
    ]
    return frozenset(operations)


@lru_cache(maxsize=1)
def _known_operations() -> frozenset[str]:
    return frozenset(
        item["operation"] for item in _catalog()["policy_operation_inventory"]
    )


@lru_cache(maxsize=None)
def _schema(title: str) -> dict[str, Any]:
    for artifact in _catalog()["artifacts"]:
        if artifact["kind"] != "json-schema":
            continue
        value = parse_json(GENERATED.joinpath(*artifact["path"].split("/")).read_bytes())
        if isinstance(value, dict) and value.get("title") == title:
            return value
    raise _invalid(f"generated schema not found: {title}")


def _validate_schema(value: Any, title: str) -> None:
    validator = Draft202012Validator(_schema(title), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(value), key=lambda error: list(error.absolute_path))
    if errors:
        path = ".".join(str(part) for part in errors[0].absolute_path) or "<root>"
        raise _invalid(f"{title} validation failed at {path}")


def _digest(domain: str, value: Any) -> str:
    canonical = canonicalize(value)
    return "sha256:" + hashlib.sha256(domain.encode("ascii") + b"\x00" + canonical).hexdigest()


def _canonical_sorted(values: Iterable[Any]) -> list[Any]:
    return sorted(values, key=canonicalize)


def _finite_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


def _literal_type(operand: dict[str, Any]) -> str:
    kind = operand["type"]
    value = operand["value"]
    if kind == "STRING":
        if not isinstance(value, str) or len(value.encode("utf-8")) > 2048:
            raise _invalid("STRING literal exceeds its byte bound")
    elif kind == "NUMBER":
        if not _finite_number(value):
            raise _invalid("NUMBER literal must be finite")
    elif kind == "BOOLEAN":
        if not isinstance(value, bool):
            raise _invalid("BOOLEAN literal must be a boolean")
    elif kind == "TIME":
        if not isinstance(value, str) or TIME_VALUE.fullmatch(value) is None:
            raise _invalid("TIME literal is not canonical UTC milliseconds")
    elif kind == "STRING_SET":
        if (
            not isinstance(value, list)
            or not value
            or not all(isinstance(item, str) and len(item.encode("utf-8")) <= 2048 for item in value)
            or len(value) != len(set(value))
        ):
            raise _invalid("STRING_SET literal must be a non-empty unique string array")
    else:
        raise _invalid("literal type is not whitelisted")
    return kind


def _attribute_type(
    operand: dict[str, Any],
    resource_attribute_types: Mapping[str, str] | None,
    *,
    data_scope: bool,
) -> str:
    source = operand["source"]
    name = operand["name"]
    if source == "RESOURCE_ATTRIBUTE":
        if not data_scope and resource_attribute_types is None:
            return RESOURCE_ATTRIBUTE_UNBOUND
        if resource_attribute_types is None or name not in resource_attribute_types:
            raise _invalid(f"RESOURCE_ATTRIBUTE is not declared: {name}")
        value_type = resource_attribute_types[name]
        if value_type not in POLICY_VALUE_TYPES:
            raise _invalid("RESOURCE_ATTRIBUTE type is unsupported")
        return value_type
    if data_scope and source not in DATA_SCOPE_SOURCES:
        raise _invalid(f"DataScope source is not whitelisted: {source}")
    if data_scope and source == "REQUEST" and name not in DATA_SCOPE_REQUEST_FIELDS:
        raise _invalid("DataScope REQUEST references are restricted to operation_digest")
    if data_scope and source == "RESOURCE_INSTANCE" and name not in DATA_SCOPE_INSTANCE_FIELDS:
        raise _invalid("DataScope RESOURCE_INSTANCE references are restricted to digest")
    if source not in POLICY_SOURCES or name not in POLICY_SOURCES[source]:
        raise _invalid(f"attribute source/name is not whitelisted: {source}.{name}")
    return POLICY_SOURCES[source][name]


def _normalize_expr(
    value: Any,
    resource_attribute_types: Mapping[str, str] | None,
    *,
    data_scope: bool,
) -> dict[str, Any]:
    parsed = copy.deepcopy(value)
    if data_scope and parsed["op"] not in DATA_SCOPE_OPERATORS:
        raise _invalid(f"DataScope operator is not whitelisted: {parsed['op']}")
    args: list[dict[str, Any]] = []
    for raw in parsed["args"]:
        if "op" in raw:
            args.append(
                _normalize_expr(
                    raw,
                    resource_attribute_types,
                    data_scope=data_scope,
                )
            )
        elif raw.get("kind") == "ATTR":
            _attribute_type(raw, resource_attribute_types, data_scope=data_scope)
            args.append(copy.deepcopy(raw))
        elif raw.get("kind") == "LITERAL":
            _literal_type(raw)
            normalized = copy.deepcopy(raw)
            if normalized["type"] == "STRING_SET":
                normalized["value"] = _canonical_sorted(normalized["value"])
            args.append(normalized)
        else:
            raise _invalid("operand is not one of the closed forms")
    if parsed["op"] in {"AND", "OR"}:
        keys = [canonicalize(item) for item in args]
        if keys != sorted(keys) or len(keys) != len(set(keys)):
            raise _invalid(f"{parsed['op']} arguments must be sorted and unique")
    return {"op": parsed["op"], "args": args}


def _expr_type(
    expression: dict[str, Any],
    resource_attribute_types: Mapping[str, str] | None,
    *,
    data_scope: bool,
) -> str:
    op = expression["op"]
    operand_types: list[str] = []
    for operand in expression["args"]:
        if "op" in operand:
            operand_types.append(
                _expr_type(operand, resource_attribute_types, data_scope=data_scope)
            )
        elif operand.get("kind") == "ATTR":
            operand_types.append(
                _attribute_type(operand, resource_attribute_types, data_scope=data_scope)
            )
        else:
            operand_types.append(_literal_type(operand))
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

    if op in {"AND", "OR"}:
        if not matches({("BOOLEAN",) * len(operand_types)}):
            raise _invalid(f"{op} operands must be BOOLEAN")
        return "BOOLEAN"
    if op == "NOT":
        if not matches({("BOOLEAN",)}):
            raise _invalid("NOT requires one BOOLEAN operand")
        return "BOOLEAN"
    if op == "EXISTS":
        if len(operand_types) != 1 or expression["args"][0].get("kind") != "ATTR":
            raise _invalid("EXISTS requires one ATTR operand")
        return "BOOLEAN"
    if op in {"EQ", "NE"}:
        if len(operand_types) != 2 or not matches(
            {(value_type, value_type) for value_type in POLICY_VALUE_TYPES}
        ):
            raise _invalid(f"{op} requires equal operand types")
        return "BOOLEAN"
    if op in {"IN", "NOT_IN"}:
        patterns = {("STRING", "STRING_SET")}
        if data_scope:
            patterns.add(("STRING_SET", "STRING_SET"))
        if not matches(patterns):
            raise _invalid(f"{op} requires STRING and STRING_SET")
        return "BOOLEAN"
    if op in {"LT", "LE", "GT", "GE", "TIME_BEFORE", "TIME_AFTER"}:
        allowed = {"TIME"} if op.startswith("TIME_") else {"NUMBER", "TIME"}
        if not matches({(value_type, value_type) for value_type in allowed}):
            raise _invalid(f"{op} operands are incompatible")
        return "BOOLEAN"
    if op in {"STARTS_WITH", "ENDS_WITH"}:
        if not matches({("STRING", "STRING")}):
            raise _invalid(f"{op} requires two STRING operands")
        return "BOOLEAN"
    if op == "CONTAINS":
        if not matches({("STRING", "STRING"), ("STRING_SET", "STRING")}):
            raise _invalid("CONTAINS operand types are incompatible")
        return "BOOLEAN"
    raise _invalid(f"Policy operator is not whitelisted: {op}")


def _walk_expr(
    expression: dict[str, Any],
    resource_attribute_types: Mapping[str, str] | None,
    *,
    data_scope: bool,
) -> int:
    node_budget = 128 if data_scope else 256
    depth_budget = 8 if data_scope else 16
    fanout_budget = 32 if data_scope else 64
    attribute_budget = 32 if data_scope else 64
    serialized_budget = 32768 if data_scope else 65536
    nodes = 0
    attributes = 0
    max_depth = 0

    def visit(value: dict[str, Any], depth: int) -> str:
        nonlocal nodes, attributes, max_depth
        nodes += 1
        max_depth = max(max_depth, depth)
        if depth > depth_budget:
            raise _invalid("PolicyExpr exceeds its nesting-depth budget")
        op = value["op"]
        args = value["args"]
        required = 1 if op in {"NOT", "EXISTS"} else 2
        maximum = fanout_budget if op in {"AND", "OR"} else 2
        if required <= len(args) <= maximum:
            pass
        else:
            raise _invalid(f"{op} has an invalid argument count")
        for operand in args:
            if "op" in operand:
                visit(operand, depth + 1)
            else:
                nodes += 1
                if operand.get("kind") == "ATTR":
                    attributes += 1
        return _expr_type(value, resource_attribute_types, data_scope=data_scope)

    if visit(expression, 1) != "BOOLEAN":
        raise _invalid("top-level PolicyExpr must evaluate to BOOLEAN")
    if nodes > node_budget:
        raise _invalid("PolicyExpr exceeds its node budget")
    if max_depth > depth_budget:
        raise _invalid("PolicyExpr exceeds its nesting-depth budget")
    if attributes > attribute_budget:
        raise _invalid("PolicyExpr exceeds its attribute-reference budget")
    if len(canonicalize(expression)) > serialized_budget:
        raise _invalid("PolicyExpr exceeds its serialized-size budget")
    return nodes


def _instruction_count(value: Any) -> int:
    if not isinstance(value, dict):
        return 1
    if "op" in value:
        return 2 + len(value.get("args", [])) + sum(
            _instruction_count(item) for item in value.get("args", [])
        )
    if value.get("kind") == "LITERAL" and value.get("type") == "STRING_SET":
        return 1 + len(value.get("value", []))
    return 1


def _elapsed_ms(start: float, clock: Callable[[], float]) -> float:
    return (clock() - start) * 1000.0


def _enforce_local_budget(
    profile: str,
    instructions: int,
    elapsed_ms: float,
) -> None:
    budget = LOCAL_BUDGETS[profile]
    if instructions > budget["instructions"]:
        raise _invalid(f"{profile} exceeds its instruction budget")
    if elapsed_ms > budget["deadline_ms"]:
        raise _invalid(f"{profile} exceeds its local deadline budget")


def _normalize_policy_expr(
    value: Any,
    resource_attribute_types: Mapping[str, str] | None = None,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    started = clock()
    normalized = _normalize_expr(value, resource_attribute_types, data_scope=False)
    _walk_expr(normalized, resource_attribute_types, data_scope=False)
    _enforce_local_budget(
        "PolicyExpr",
        _instruction_count(normalized),
        _elapsed_ms(started, clock),
    )
    return normalized


def _normalize_type_map(value: Any) -> dict[str, str]:
    if not isinstance(value, Mapping):
        raise _invalid("resource_attribute_type_map must be an object")
    normalized: dict[str, str] = {}
    for name, declared_type in value.items():
        if not isinstance(name, str) or RESOURCE_ATTRIBUTE_NAME.fullmatch(name) is None:
            raise _invalid("resource_attribute_type_map has an invalid key")
        if not isinstance(declared_type, str) or declared_type not in POLICY_VALUE_TYPES:
            raise _invalid("resource_attribute_type_map has an unsupported type")
        normalized[name] = declared_type
    return normalized


def _resource_attribute_names(expression: Any) -> set[str]:
    if not isinstance(expression, dict):
        return set()
    if expression.get("kind") == "ATTR":
        return {expression["name"]} if expression.get("source") == "RESOURCE_ATTRIBUTE" else set()
    names: set[str] = set()
    for operand in expression.get("args", []):
        names.update(_resource_attribute_names(operand))
    return names


def _source_features(expression: Any) -> set[str]:
    if not isinstance(expression, dict):
        return set()
    if expression.get("kind") == "ATTR":
        feature = DATA_SCOPE_FEATURE_SOURCES.get(expression.get("source"))
        return {feature} if feature else set()
    features: set[str] = set()
    for operand in expression.get("args", []):
        features.update(_source_features(operand))
    return features


def _supported_features() -> set[str]:
    # The generated catalog is the only feature authority. The source-to-feature
    # table above derives required_features from expression sources; it is not an
    # allowlist and never widens the catalog.
    return set(_catalog().get("features", []))


def _normalize_data_scope(
    value: Any,
    resource_attribute_type_map: Mapping[str, Any],
    *,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    started = clock()
    scope = copy.deepcopy(value)
    # Feature names are checked against the generated catalog before any type-map,
    # source or digest relation work, so an unknown feature is always invalid_request.
    required = _canonical_sorted(scope["required_features"])
    if len(required) != len(set(required)):
        raise _invalid("required_features must be unique")
    if any(FEATURE.fullmatch(item) is None or item not in _supported_features() for item in required):
        raise _invalid("required_features contains an unsupported feature")
    type_map = _normalize_type_map(resource_attribute_type_map)
    expression = _normalize_expr(scope["expression"], type_map, data_scope=True)
    _walk_expr(expression, type_map, data_scope=True)
    names = _resource_attribute_names(expression)
    if set(type_map) != names:
        raise _invalid(
            "resource_attribute_type_map keys must exactly equal RESOURCE_ATTRIBUTE names",
            "integrity_error",
        )
    derived = _source_features(expression)
    if set(required) != derived:
        raise _invalid(
            "DataScope required_features do not match expression semantics",
            "integrity_error",
        )
    scope["expression"] = expression
    scope["required_features"] = required
    body = {key: copy.deepcopy(item) for key, item in scope.items() if key != "scope_digest"}
    expected = _digest("omni.foundation.data-scope.v1", body)
    if scope["scope_digest"] != expected:
        raise _invalid("DataScope scope_digest does not match its body", "integrity_error")
    _enforce_local_budget(
        "DataScope",
        _instruction_count(expression),
        _elapsed_ms(started, clock),
    )
    return scope


def _compile_data_scope(
    request: dict[str, Any],
    *,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[dict[str, Any], bytes, str]:
    started = clock()
    # available_features is validated against the catalog before any type-map,
    # digest or field-mapping relation work; an unknown feature never yields a plan.
    available = request["available_features"]
    if any(item not in _supported_features() for item in available):
        raise _invalid("available_features contains an unsupported feature")
    scope = _normalize_data_scope(
        request["value"],
        request["resource_attribute_types"],
        clock=clock,
    )
    if scope["resource_type"] != request["expected_resource_type"]:
        raise _invalid("DataScope resource_type differs from the expected target")
    if scope["policy_revision"] != request["expected_policy_revision"]:
        raise _invalid("DataScope policy_revision differs from the expected target")
    if scope["attribute_schema_digest"] != request["field_mapping"]["digest"]:
        raise _invalid("DataScope attribute schema digest differs from field mapping", "integrity_error")
    if not set(scope["required_features"]).issubset(available):
        raise _invalid("DataScope requires an unavailable feature")
    names = _resource_attribute_names(scope["expression"])
    if set(request["resource_attribute_types"]) != names or set(request["field_mapping"]["fields"]) != names:
        raise _invalid("DataScope resource attribute mapping is not an exact key set", "integrity_error")
    for name in names:
        if request["field_mapping"]["fields"][name] != request["resource_attribute_types"][name]:
            raise _invalid(f"DataScope field mapping differs for {name}", "integrity_error")
    plan = {
        "schema": "omni.foundation.data-scope-plan.v1",
        "scope_digest": scope["scope_digest"],
        "resource_type": scope["resource_type"],
        "policy_revision": scope["policy_revision"],
        "predicate": scope["expression"],
        "operations": _canonical_sorted(request["operations"]),
    }
    _enforce_local_budget(
        "DataScope",
        _instruction_count(scope["expression"]),
        _elapsed_ms(started, clock),
    )
    return plan, canonicalize(plan), _digest("omni.foundation.data-scope-plan.v1", plan)


def _success(
    operation: str,
    subject: dict[str, Any],
    *,
    digest: str | None = None,
) -> dict[str, Any]:
    return {
        "operation": operation,
        "accepted": True,
        "error_code": None,
        "canonical_hex": canonicalize(subject).hex(),
        "digest": digest,
        "value": None,
        "proof_kind": None,
        "provenance_proof": None,
        "decision": None,
        "matched_rule_ids": [],
        "suppressed_effects": [],
    }


def _rejected(operation: str, error_code: str) -> dict[str, Any]:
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
        "suppressed_effects": list(REJECTED_EFFECTS),
    }


def _node_count(value: Any) -> int:
    if isinstance(value, dict):
        return 1 + sum(_node_count(item) for item in value.values())
    if isinstance(value, list):
        return 1 + sum(_node_count(item) for item in value)
    return 1


def _expr_nodes(value: Any) -> int:
    if not isinstance(value, dict):
        return 0
    return (1 if "op" in value else 0) + sum(_expr_nodes(item) for item in value.get("args", []))


def _enforce_budget(raw: bytes, request: dict[str, Any], elapsed_ms: int) -> None:
    limits = _catalog()["policy_budget_profiles"]["S05_OPERATION_BUDGET_V1"]["limits"]
    json_nodes = _node_count(request)
    expr_nodes = _expr_nodes(request.get("value"))
    if len(raw) > limits["request_bytes"]:
        raise _invalid("request exceeds request_bytes budget")
    if json_nodes > limits["json_nodes"]:
        raise _invalid("request exceeds json_nodes budget")
    if json_nodes + expr_nodes > limits["work_units"]:
        raise _invalid("request exceeds work_units budget")
    if elapsed_ms > limits["deadline_ms"]:
        raise _invalid("request exceeds deadline budget")


def _execute_policy_operation(
    raw: bytes,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    started = clock()
    operation = _result_operation(_top_level_operation_identity(raw))

    def finish(result: dict[str, Any]) -> dict[str, Any]:
        limits = _catalog()["policy_budget_profiles"]["S05_OPERATION_BUDGET_V1"]["limits"]
        if _elapsed_ms(started, clock) > limits["deadline_ms"]:
            raise _invalid("request exceeds aggregate deadline budget")
        return result

    try:
        if contains_unsafe_number(raw):
            raise _invalid("JSON number exceeds the RFC 8785 safe range")
        request = parse_json(raw)
        if not isinstance(request, dict):
            raise _invalid("PolicyOperationRequest must be an object")
        candidate = request.get("operation")
        if not isinstance(candidate, str):
            raise _invalid("PolicyOperationRequest.operation must be a string")
        # An unrouted candidate keeps the identity-derived operation (or the
        # "unknown" sentinel); only a routed request adopts the parsed name.
        if candidate not in _stage_operations():
            raise _invalid(f"Policy operation is not routed in {CURRENT_STAGE}")
        operation = candidate
        _validate_schema(request, "PolicyOperationRequest")
        _enforce_budget(raw, request, _elapsed_ms(started, clock))
        value = request["value"]
        if operation == "policy_scope_validate":
            scope = copy.deepcopy(value)
            expected_key = {
                "GLOBAL": lambda: "global",
                "TENANT": lambda: f"tenant:{scope['tenant_id']}",
                "CALLER": lambda: f"caller:{scope['tenant_id']}:{scope['caller_id']}",
            }[scope["scope_type"]]()
            expected_fields = {
                "GLOBAL": (None, None),
                "TENANT": (scope["tenant_id"], None),
                "CALLER": (scope["tenant_id"], scope["caller_id"]),
            }[scope["scope_type"]]
            if (scope["tenant_id"], scope["caller_id"]) != expected_fields or scope["scope_key"] != expected_key:
                raise _invalid("PolicyScope fields and scope_key disagree")
            return finish(_success(operation, scope))
        if operation == "policy_expr_validate":
            return finish(
                _success(operation, _normalize_policy_expr(value, clock=clock))
            )
        if operation == "hook_expression_validate":
            if value is True:
                return finish(_success(operation, True))
            return finish(
                _success(operation, _normalize_policy_expr(value, clock=clock))
            )
        if operation == "data_scope_validate":
            scope = _normalize_data_scope(
                value,
                request["resource_attribute_type_map"],
                clock=clock,
            )
            return finish(_success(operation, scope, digest=scope["scope_digest"]))
        if operation == "data_scope_digest":
            scope = _normalize_data_scope(
                value,
                request["resource_attribute_type_map"],
                clock=clock,
            )
            return finish(_success(operation, scope, digest=scope["scope_digest"]))
        if operation == "data_scope_compile":
            plan, _, digest = _compile_data_scope(request, clock=clock)
            return finish(_success(operation, plan, digest=digest))
        raise _invalid("routed operation has no implementation")
    except ContractError as error:
        result = _rejected(operation, error.error_code)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        result = _rejected(operation, "invalid_request")
    except Exception:
        result = _rejected(operation, "internal")
    _validate_schema(result, "PolicyOperationResult")
    return result


def execute_policy_operation(raw_bytes: bytes) -> dict[str, Any]:
    """Execute one routed Policy operation from raw UTF-8 JSON bytes."""

    if not isinstance(raw_bytes, bytes):
        raise TypeError("execute_policy_operation accepts raw UTF-8 bytes only")
    if _TEST_CLOCK is None:
        return _execute_policy_operation(raw_bytes)
    return _execute_policy_operation(raw_bytes, clock=_TEST_CLOCK)


# Loading static generated validators is initialization, not request work. Keep
# their one-time I/O outside the per-operation monotic deadline.
_schema("PolicyOperationRequest")
_schema("PolicyOperationResult")
_known_operations()


__all__ = ["execute_policy_operation"]
