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
CURRENT_STAGE = "S05-03"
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
SCOPE_RANK = {"GLOBAL": 0, "TENANT": 1, "CALLER": 2}
SCOPE_FIELDS = ("scope_type", "tenant_id", "caller_id", "scope_key")
POLICY_SOURCE_DOMAIN = "omni.foundation.policy-source.v1"
POLICY_COMPOSITION_DOMAIN = "omni.foundation.policy-composition.v1"
POLICY_RBAC_INPUTS_DOMAIN = "omni.foundation.policy-rbac-inputs.v1"
POLICY_FRAGMENT_DOMAIN = "omni.foundation.policy-fragment.v1"
RBAC_RULE_ID_DOMAIN = "omni.foundation.rbac-rule-id.v1"
EFFECTIVE_ACTION_DESCRIPTOR_DOMAIN = "omni.foundation.effective-action-descriptor.v1"
RBAC_RULE_FEATURE = "policy-rbac-v1"
RBAC_AST_FEATURE = "policy-ast-v1"
DIRECT_RULE_SOURCE_FIELDS = (
    "source_role_binding_id",
    "source_role_binding_revision",
    "source_role_definition_revision",
    "source_permission_id",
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


def _scope_key(scope: Mapping[str, Any]) -> str:
    if scope["scope_type"] == "GLOBAL":
        return "global"
    if scope["scope_type"] == "TENANT":
        return f"tenant:{scope['tenant_id']}"
    return f"caller:{scope['tenant_id']}:{scope['caller_id']}"


def _require_scope_key(scope: Mapping[str, Any]) -> None:
    """Reject a PolicyScope whose nullable fields disagree with its scope_key."""

    expected_tenant, expected_caller = {
        "GLOBAL": (None, None),
        "TENANT": (scope["tenant_id"], None),
        "CALLER": (scope["tenant_id"], scope["caller_id"]),
    }[scope["scope_type"]]
    if (
        scope["tenant_id"] != expected_tenant
        or scope["caller_id"] != expected_caller
        or scope["scope_key"] != _scope_key(scope)
    ):
        raise _invalid("PolicyScope fields and scope_key disagree")


def _same_scope(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    return all(left[field] == right[field] for field in SCOPE_FIELDS)


def _require_scope(source: Mapping[str, Any], target: Mapping[str, Any], label: str) -> None:
    if not _same_scope(source, target):
        raise _invalid(f"{label} scope differs from the request scope", "integrity_error")


def _scope_sort_key(scope: Mapping[str, Any]) -> tuple[int, str]:
    return SCOPE_RANK[scope["scope_type"]], scope["scope_key"]


def _time_valid(value: Mapping[str, Any], effective_now: str) -> bool:
    """Half-open validity not_before <= effective_now < expires_at.

    Both sides are canonical UTC millisecond strings, so lexical order is time
    order and no wall clock is involved.
    """

    not_before = value["not_before"]
    expires_at = value["expires_at"]
    if not_before is not None and not_before > effective_now:
        return False
    return expires_at is None or effective_now < expires_at


def _reject_duplicate_elements(
    items: list[dict[str, Any]],
    identity: str,
    label: str,
) -> None:
    """Reject byte-identical elements and identity collisions in one array."""

    bodies: dict[str, bytes] = {}
    for item in items:
        key = item[identity]
        body = canonicalize(item)
        if key in bodies:
            if bodies[key] == body:
                raise _invalid(f"{label} contains duplicate elements: {key}")
            raise _invalid(f"{label} contains conflicting elements for one identity: {key}")
        bodies[key] = body


def _reject_role_binding_conflicts(
    role_definitions: list[dict[str, Any]],
    role_bindings: list[dict[str, Any]],
) -> None:
    _reject_duplicate_elements(role_definitions, "role_id", "role_definitions")
    _reject_duplicate_elements(role_bindings, "role_binding_id", "role_bindings")
    for role in role_definitions:
        _reject_duplicate_elements(
            role["permissions"],
            "permission_id",
            f"permissions of role {role['role_id']}",
        )


def _normalize_projection(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    return {"fields": _canonical_sorted(value["fields"])}


def _normalize_data_scope_view(
    value: Any,
    resource_attribute_type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    # The request-level map is shared by every expression in the request, so it
    # may declare names this DataScope does not use. The S05-02 exact-key rule
    # applies to the DataScope's own view; an undeclared name still fails inside
    # _normalize_data_scope with invalid_request.
    names = _resource_attribute_names(value["expression"])
    return _normalize_data_scope(
        value,
        {
            name: resource_attribute_type_map[name]
            for name in names
            if name in resource_attribute_type_map
        },
        clock=clock,
    )


def _normalize_rule_body(
    value: Mapping[str, Any],
    resource_attribute_type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    """Normalize the unordered arrays and nested expressions shared by permissions and rules."""

    normalized = copy.deepcopy(value)
    normalized["actions"] = _canonical_sorted(value["actions"])
    normalized["resource_types"] = _canonical_sorted(value["resource_types"])
    normalized["conditions"] = (
        _normalize_policy_expr(value["conditions"], resource_attribute_type_map, clock=clock)
        if value["conditions"] is not None
        else None
    )
    normalized["data_scope"] = (
        _normalize_data_scope_view(value["data_scope"], resource_attribute_type_map, clock=clock)
        if value["data_scope"] is not None
        else None
    )
    normalized["field_projection"] = _normalize_projection(value["field_projection"])
    return normalized


def _normalize_role(
    value: Mapping[str, Any],
    resource_attribute_type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    role = copy.deepcopy(value)
    # Only arrays the generated schema marks x-unordered are sorted before a
    # digest; RoleDefinition.permissions carries no marker, so it keeps its
    # input order while each member normalizes its own unordered arrays.
    role["permissions"] = [
        _normalize_rule_body(permission, resource_attribute_type_map, clock=clock)
        for permission in value["permissions"]
    ]
    return role


def _normalize_direct_rule(
    value: Mapping[str, Any],
    resource_attribute_type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    rule = _normalize_rule_body(value, resource_attribute_type_map, clock=clock)
    # module_ids is the only optional Rule member in the source schema; an
    # omitted list normalizes to an explicit empty list in the preimage.
    rule["module_ids"] = _canonical_sorted(value.get("module_ids", []))
    rule["required_features"] = _canonical_sorted(value["required_features"])
    return rule


def _normalize_effective_action(value: Mapping[str, Any]) -> dict[str, Any]:
    action = copy.deepcopy(value)
    projection = action["approval_request_field_projection"]
    if projection is not None:
        projection["fields"] = _canonical_sorted(projection["fields"])
    body = {key: item for key, item in action.items() if key != "action_descriptor_digest"}
    if action["action_descriptor_digest"] != _digest(EFFECTIVE_ACTION_DESCRIPTOR_DOMAIN, body):
        raise _invalid(
            "EffectiveActionDescriptor action_descriptor_digest does not match its body",
            "integrity_error",
        )
    return action


def _require_rbac_scopes(
    scope: Mapping[str, Any],
    role_definitions: list[dict[str, Any]],
    role_bindings: list[dict[str, Any]],
) -> None:
    for role in role_definitions:
        _require_scope(role["scope"], scope, "RoleDefinition")
    for binding in role_bindings:
        _require_scope(binding["scope"], scope, "RoleBinding")


def _active_role_bindings(
    role_definitions: list[dict[str, Any]],
    role_bindings: list[dict[str, Any]],
    *,
    effective_now: str | None,
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Return (binding, role) pairs for ACTIVE bindings.

    With effective_now only bindings valid at that time take part. Each live
    binding must reference a role in the same input and its exact revision.
    OBJECT_RELATION is settled for every live binding before any revision is
    examined, so the outcome never depends on the array order.
    """

    roles = {role["role_id"]: role for role in role_definitions}
    resolved: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for binding in role_bindings:
        if binding["state"] != "ACTIVE" or (
            effective_now is not None and not _time_valid(binding, effective_now)
        ):
            continue
        role = roles.get(binding["role_id"])
        if role is None:
            raise _invalid("ACTIVE RoleBinding references an unknown RoleDefinition", "integrity_error")
        resolved.append((binding, role))
    for binding, role in resolved:
        if binding["role_definition_revision"] != role["role_revision"]:
            raise _invalid("ACTIVE RoleBinding must reference the exact RoleDefinition revision")
    return resolved


def _rbac_rule(
    scope: Mapping[str, Any],
    binding: Mapping[str, Any],
    role: Mapping[str, Any],
    permission: Mapping[str, Any],
) -> dict[str, Any]:
    features = {RBAC_RULE_FEATURE}
    if permission["conditions"] is not None or permission["data_scope"] is not None:
        features.add(RBAC_AST_FEATURE)
    if permission["data_scope"] is not None:
        features.update(permission["data_scope"]["required_features"])
    rule_id_preimage = {
        "scope_key": scope["scope_key"],
        "role_binding_id": binding["role_binding_id"],
        "role_binding_revision": binding["role_binding_revision"],
        "role_id": binding["role_id"],
        "role_definition_revision": binding["role_definition_revision"],
        "permission_id": permission["permission_id"],
    }
    return {
        "actions": permission["actions"],
        "approval_template_id": None,
        "approval_template_revision": None,
        "conditions": permission["conditions"],
        "data_scope": permission["data_scope"],
        "effect": "ALLOW",
        "expires_at": None,
        "field_projection": permission["field_projection"],
        "module_ids": [],
        "not_before": None,
        "principal_selector": copy.deepcopy(binding["principal_selector"]),
        "required_features": _canonical_sorted(features),
        "resource_types": permission["resource_types"],
        "rule_id": "rb-"
        + hashlib.sha256(
            RBAC_RULE_ID_DOMAIN.encode("ascii") + b"\x00" + canonicalize(rule_id_preimage)
        ).hexdigest(),
        "rule_origin": "ROLE_BINDING",
        "rule_revision": binding["role_binding_revision"],
        "source_digest": _digest(
            POLICY_SOURCE_DOMAIN,
            {
                "permission": permission,
                "role_binding": binding,
                "role_definition": role,
                "scope": scope,
            },
        ),
        "source_permission_id": permission["permission_id"],
        "source_revision": binding["role_binding_revision"],
        "source_role_binding_id": binding["role_binding_id"],
        "source_role_binding_revision": binding["role_binding_revision"],
        "source_role_definition_revision": binding["role_definition_revision"],
        "source_scope": copy.deepcopy(binding["scope"]),
    }


def _policy_source_digest(
    request: dict[str, Any],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    scope = request["scope"]
    _require_scope_key(scope)
    role_definition = request["role_definition"]
    role_binding = request["role_binding"]
    permission = request["permission"]
    direct_rule = request["direct_rule"]
    if request["source_kind"] == "ROLE_BINDING":
        if role_definition is None or role_binding is None or permission is None or direct_rule is not None:
            raise _invalid(
                "ROLE_BINDING source requires role_definition, role_binding and permission without direct_rule"
            )
    elif direct_rule is None or role_definition is not None or role_binding is not None or permission is not None:
        raise _invalid("DIRECT source requires direct_rule without role_definition, role_binding or permission")
    type_map = request["resource_attribute_type_map"]
    if direct_rule is not None:
        _require_scope(direct_rule["source_scope"], scope, "direct_rule.source_scope")
        rule = _normalize_direct_rule(direct_rule, type_map, clock=clock)
        # A direct rule cannot carry its own digest: the supplied value is
        # excluded from the preimage and the result digest is the authority.
        rule["source_digest"] = None
        if (
            rule["rule_origin"] != "DIRECT"
            or any(rule[field] is not None for field in DIRECT_RULE_SOURCE_FIELDS)
            or rule["source_revision"] != rule["rule_revision"]
        ):
            raise _invalid("DIRECT rule source fields are not self-consistent", "integrity_error")
        preimage: dict[str, Any] = {"direct_rule": rule, "scope": scope}
    else:
        _reject_duplicate_elements(role_definition["permissions"], "permission_id", "role_definition.permissions")
        _require_scope(role_definition["scope"], scope, "RoleDefinition")
        _require_scope(role_binding["scope"], scope, "RoleBinding")
        normalized_permission = _normalize_rule_body(permission, type_map, clock=clock)
        normalized_role = _normalize_role(role_definition, type_map, clock=clock)
        if role_binding["role_id"] != role_definition["role_id"]:
            raise _invalid("RoleBinding does not reference the source RoleDefinition", "integrity_error")
        member = next(
            (
                item
                for item in normalized_role["permissions"]
                if item["permission_id"] == permission["permission_id"]
            ),
            None,
        )
        if member is None or canonicalize(member) != canonicalize(normalized_permission):
            raise _invalid(
                "permission is not a member of role_definition.permissions",
                "integrity_error",
            )
        if role_binding["role_definition_revision"] != role_definition["role_revision"]:
            raise _invalid("RoleBinding must reference the exact RoleDefinition revision")
        preimage = {
            "permission": normalized_permission,
            "role_binding": copy.deepcopy(role_binding),
            "role_definition": normalized_role,
            "scope": scope,
        }
    return _success(
        "policy_source_digest",
        preimage,
        digest=_digest(POLICY_SOURCE_DOMAIN, preimage),
    )


def _require_dependency_scope(
    dependency_scope: Mapping[str, Any],
    target_scope: Mapping[str, Any],
) -> None:
    kind = dependency_scope["scope_type"]
    target_kind = target_scope["scope_type"]
    same_tenant = dependency_scope["tenant_id"] == target_scope["tenant_id"]
    applicable = kind == "GLOBAL" or (
        kind == "TENANT" and target_kind != "GLOBAL" and same_tenant
    ) or (
        kind == "CALLER"
        and target_kind == "CALLER"
        and same_tenant
        and dependency_scope["caller_id"] == target_scope["caller_id"]
    )
    if not applicable:
        raise _invalid(
            "policy dependency scope is not applicable to the target scope",
            "integrity_error",
        )


def _policy_composition_digest(request: dict[str, Any]) -> dict[str, Any]:
    scope = request["scope"]
    _require_scope_key(scope)
    dependencies = request["policy_dependencies"]
    for dependency in dependencies:
        _require_scope_key(dependency["scope"])
    keys = [_scope_sort_key(dependency["scope"]) for dependency in dependencies]
    if any(left >= right for left, right in zip(keys, keys[1:])):
        raise _invalid("policy_dependencies must be strictly ordered by scope rank and scope_key")
    for dependency in dependencies:
        _require_dependency_scope(dependency["scope"], scope)
    preimage = {
        "policy_dependencies": dependencies,
        "rbac_compiler_owner": request["rbac_compiler_owner"],
        "rbac_compiler_revision": request["rbac_compiler_revision"],
        "rbac_compiler_version": request["rbac_compiler_version"],
        "scope": scope,
    }
    return _success(
        "policy_composition_digest",
        preimage,
        digest=_digest(POLICY_COMPOSITION_DOMAIN, preimage),
    )


def _policy_rbac_inputs_digest(
    request: dict[str, Any],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    type_map = request["resource_attribute_type_map"]
    normalized_inputs: list[dict[str, Any]] = []
    seen_scopes: list[dict[str, Any]] = []
    for item in request["inputs"]:
        scope = item["scope"]
        _require_scope_key(scope)
        if any(_same_scope(scope, seen) for seen in seen_scopes):
            raise _invalid("inputs must not repeat a scope")
        seen_scopes.append(scope)
        role_definitions = item["role_definitions"]
        role_bindings = item["role_bindings"]
        _reject_role_binding_conflicts(role_definitions, role_bindings)
        _require_rbac_scopes(scope, role_definitions, role_bindings)
        normalized_roles = [
            _normalize_role(role, type_map, clock=clock) for role in role_definitions
        ]
        _active_role_bindings(normalized_roles, role_bindings, effective_now=None)
        normalized_inputs.append(
            {
                "role_bindings": _canonical_sorted(role_bindings),
                "role_definitions": _canonical_sorted(normalized_roles),
                "scope": scope,
            }
        )
    normalized_inputs.sort(key=lambda item: _scope_sort_key(item["scope"]))
    return _success(
        "policy_rbac_inputs_digest",
        normalized_inputs,
        digest=_digest(POLICY_RBAC_INPUTS_DOMAIN, normalized_inputs),
    )


def _policy_rbac_compile(
    request: dict[str, Any],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    scope = request["scope"]
    _require_scope_key(scope)
    effective_now = request["effective_now"]
    role_definitions = request["role_definitions"]
    role_bindings = request["role_bindings"]
    _reject_role_binding_conflicts(role_definitions, role_bindings)
    _require_rbac_scopes(scope, role_definitions, role_bindings)
    _reject_duplicate_elements(request["effective_actions"], "action", "effective_actions")
    effective_actions = _canonical_sorted(
        _normalize_effective_action(action) for action in request["effective_actions"]
    )
    normalized_roles = [
        _normalize_role(role, request["resource_attribute_type_map"], clock=clock)
        for role in role_definitions
    ]
    rules = []
    for binding, role in _active_role_bindings(
        normalized_roles,
        role_bindings,
        effective_now=effective_now,
    ):
        if role["state"] != "ACTIVE" or not _time_valid(role, effective_now):
            continue
        rules.extend(_rbac_rule(scope, binding, role, permission) for permission in role["permissions"])
    fragment = {
        "effective_actions": effective_actions,
        "policy_revision": request["policy_revision"],
        "rules": _canonical_sorted(rules),
        "scope": scope,
    }
    return _success(
        "policy_rbac_compile",
        fragment,
        digest=_digest(POLICY_FRAGMENT_DOMAIN, fragment),
    )


def _node_count(value: Any) -> int:
    if isinstance(value, dict):
        return 1 + sum(_node_count(item) for item in value.values())
    if isinstance(value, list):
        return 1 + sum(_node_count(item) for item in value)
    return 1


def _policy_expr_nodes(value: Any) -> int:
    """Count every object node carrying an "op" member anywhere in the request."""

    if isinstance(value, dict):
        return (1 if "op" in value else 0) + sum(_policy_expr_nodes(item) for item in value.values())
    if isinstance(value, list):
        return sum(_policy_expr_nodes(item) for item in value)
    return 0


def _relation_edges(operation: str, request: dict[str, Any]) -> int:
    if operation == "policy_source_digest":
        present = sum(
            request[field] is not None
            for field in ("role_definition", "role_binding", "permission", "direct_rule")
        )
        return present + (1 if request["role_binding"] is not None else 0)
    if operation == "policy_rbac_inputs_digest":
        return sum(
            len(item["role_definitions"]) + 2 * len(item["role_bindings"])
            for item in request["inputs"]
        )
    if operation == "policy_rbac_compile":
        return len(request["role_definitions"]) + 2 * len(request["role_bindings"])
    if operation == "policy_composition_digest":
        return len(request["policy_dependencies"])
    return 0


def _work_units(operation: str, request: dict[str, Any]) -> int:
    rule_count = 0
    effective_action_count = 0
    if operation == "policy_source_digest":
        rule_count = 1 if request["direct_rule"] is not None else 0
    elif operation == "policy_rbac_compile":
        permission_counts = {
            role["role_id"]: len(role["permissions"])
            for role in request["role_definitions"]
        }
        rule_count = sum(
            permission_counts.get(binding["role_id"], 0)
            for binding in request["role_bindings"]
        )
        effective_action_count = len(request["effective_actions"])
    return (
        _node_count(request)
        + _policy_expr_nodes(request)
        + 2 * rule_count
        + 2 * effective_action_count
        + _relation_edges(operation, request)
    )


def _enforce_budget(raw: bytes, operation: str, request: dict[str, Any], elapsed_ms: int) -> None:
    limits = _catalog()["policy_budget_profiles"]["S05_OPERATION_BUDGET_V1"]["limits"]
    json_nodes = _node_count(request)
    if len(raw) > limits["request_bytes"]:
        raise _invalid("request exceeds request_bytes budget")
    if json_nodes > limits["json_nodes"]:
        raise _invalid("request exceeds json_nodes budget")
    if _work_units(operation, request) > limits["work_units"]:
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
        _enforce_budget(raw, operation, request, _elapsed_ms(started, clock))
        if operation == "policy_scope_validate":
            scope = copy.deepcopy(request["value"])
            _require_scope_key(scope)
            return finish(_success(operation, scope))
        if operation == "policy_expr_validate":
            return finish(
                _success(operation, _normalize_policy_expr(request["value"], clock=clock))
            )
        if operation == "hook_expression_validate":
            value = request["value"]
            if value is True:
                return finish(_success(operation, True))
            return finish(
                _success(operation, _normalize_policy_expr(value, clock=clock))
            )
        if operation == "data_scope_validate":
            scope = _normalize_data_scope(
                request["value"],
                request["resource_attribute_type_map"],
                clock=clock,
            )
            return finish(_success(operation, scope, digest=scope["scope_digest"]))
        if operation == "data_scope_digest":
            scope = _normalize_data_scope(
                request["value"],
                request["resource_attribute_type_map"],
                clock=clock,
            )
            return finish(_success(operation, scope, digest=scope["scope_digest"]))
        if operation == "data_scope_compile":
            plan, _, digest = _compile_data_scope(request, clock=clock)
            return finish(_success(operation, plan, digest=digest))
        if operation == "policy_source_digest":
            return finish(_policy_source_digest(request, clock=clock))
        if operation == "policy_composition_digest":
            return finish(_policy_composition_digest(request))
        if operation == "policy_rbac_inputs_digest":
            return finish(_policy_rbac_inputs_digest(request, clock=clock))
        if operation == "policy_rbac_compile":
            return finish(_policy_rbac_compile(request, clock=clock))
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
