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
CURRENT_STAGE = "S05-06"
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
POLICY_BUNDLE_DOMAIN = "omni.foundation.policy-bundle.v1"
POLICY_PROVENANCE_PROOF_DOMAIN = "omni.foundation.policy-provenance-proof.v1"
RBAC_INPUT_DOMAIN = "omni.foundation.rbac-input.v1"
MANIFEST_SET_DOMAIN = "omni.foundation.manifest-set.v1"
RBAC_RULE_ID_DOMAIN = "omni.foundation.rbac-rule-id.v1"
EFFECTIVE_ACTION_DESCRIPTOR_DOMAIN = "omni.foundation.effective-action-descriptor.v1"
POLICY_DECISION_DOMAIN = "omni.foundation.policy-decision.v1"
POLICY_HEAD_DOMAIN = "omni.foundation.policy-head.v1"
DATA_SCOPE_DOMAIN = "omni.foundation.data-scope.v1"
CURSOR_SEQUENCE = re.compile(r"(?:0|[1-9][0-9]*)", re.ASCII)
RBAC_RULE_FEATURE = "policy-rbac-v1"
RBAC_AST_FEATURE = "policy-ast-v1"
APPROVAL_GRANT_FEATURE = "approval-grant-v1"
RESOURCE_ATTRIBUTE_FEATURE = "resource-attributes-v1"
RESOURCE_INSTANCE_FEATURE = "resource-instance-digest-v1"
CATEGORY_RANK = {
    "PUBLIC_NONSECURITY": 0,
    "LOCAL_READ": 1,
    "LOCAL_WRITE": 2,
    "FRESH_SENSITIVE": 3,
    "CRITICAL_APPROVAL": 4,
}
CRITICAL_APPROVAL_FIELDS = (
    "approval_template_id",
    "approval_template_revision",
    "oa_capability",
    "approval_request_action",
    "approval_request_field_projection",
)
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
        if resource_attribute_types is None:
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
    proof_kind: str | None = None,
    provenance_proof: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "operation": operation,
        "accepted": True,
        "error_code": None,
        "canonical_hex": canonicalize(subject).hex(),
        "digest": digest,
        "value": None,
        "proof_kind": proof_kind,
        "provenance_proof": provenance_proof,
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


def _expr_attribute_sources(expression: Any) -> set[str]:
    """Collect ATTR sources of one PolicyExpr, recursing only along args."""

    if not isinstance(expression, dict):
        return set()
    if expression.get("kind") == "ATTR":
        return {expression["source"]}
    sources: set[str] = set()
    for operand in expression.get("args", []):
        sources.update(_expr_attribute_sources(operand))
    return sources


def _require_feature_names(names: Iterable[str]) -> None:
    # The generated catalog is the only feature namespace. Unknown names are
    # rejected before any scope, dependency or digest relation is examined.
    supported = _supported_features()
    for name in names:
        if name not in supported:
            raise _invalid(f"feature is not in the generated catalog: {name}")


def _rule_identity(rule: Mapping[str, Any]) -> tuple[str, str]:
    return rule["source_scope"]["scope_key"], rule["rule_id"]


def _reject_identity_conflicts(
    items: list[dict[str, Any]],
    identity: Callable[[Mapping[str, Any]], Any],
    label: str,
    *,
    integrity: bool,
) -> None:
    """Reject byte-identical elements and identity collisions in one array.

    An identical duplicate is a structural invalid_request at every level; a
    conflicting body for one identity is invalid_request for a fragment and
    integrity_error once the array belongs to a bundle.
    """

    bodies: dict[Any, bytes] = {}
    for item in items:
        key = identity(item)
        body = canonicalize(item)
        if key in bodies:
            if bodies[key] == body:
                raise _invalid(f"{label} contains duplicate elements")
            raise _invalid(
                f"{label} contains conflicting elements for one identity",
                "integrity_error" if integrity else "invalid_request",
            )
        bodies[key] = body


def _rule_derived_features(rule: Mapping[str, Any]) -> set[str]:
    """Features a rule must declare under the S05-04 closure check.

    The marker part matches what the S05-03 compiler writes: every
    ROLE_BINDING rule carries the RBAC marker, a permission with an AST
    (conditions or data_scope) adds the AST marker, and a DIRECT rule derives
    neither marker, so declaring one breaks its closure. The DataScope
    features and the source features referenced by conditions or the DataScope
    expression are derived from the rule itself.

    Known gap, intentionally left as is (OP451): the compiler writes only the
    two markers and the DataScope required_features, never a source feature
    derived from conditions. A ROLE_BINDING permission whose conditions
    reference RESOURCE_ATTRIBUTE or RESOURCE_INSTANCE without a data_scope
    carrying the same source therefore compiles, and the compiled rule is
    rejected by this closure with integrity_error.
    """

    features: set[str] = set()
    expressions: list[Any] = []
    if rule["rule_origin"] == "ROLE_BINDING":
        features.add(RBAC_RULE_FEATURE)
        if rule["conditions"] is not None or rule["data_scope"] is not None:
            features.add(RBAC_AST_FEATURE)
    if rule["data_scope"] is not None:
        features.update(rule["data_scope"]["required_features"])
        expressions.append(rule["data_scope"]["expression"])
    if rule["conditions"] is not None:
        expressions.append(rule["conditions"])
    sources: set[str] = set()
    for expression in expressions:
        sources.update(_expr_attribute_sources(expression))
    if "RESOURCE_ATTRIBUTE" in sources:
        features.add(RESOURCE_ATTRIBUTE_FEATURE)
    if "RESOURCE_INSTANCE" in sources:
        features.add(RESOURCE_INSTANCE_FEATURE)
    if rule["effect"] == "APPROVAL_REQUIRED":
        features.add(APPROVAL_GRANT_FEATURE)
    return features


def _require_rule_feature_closure(rule: Mapping[str, Any]) -> None:
    _require_feature_names(rule["required_features"])
    if set(rule["required_features"]) != _rule_derived_features(rule):
        raise _invalid(
            "rule required_features do not match the rule semantics",
            "integrity_error",
        )


def _normalize_untyped_data_scope(value: Any, *, clock: Callable[[], float]) -> dict[str, Any]:
    """Normalize a rule DataScope when the request carries no attribute type map.

    Fragment digest and self validation have no schema to verify scope_digest
    against, so that digest is left unverified; the expression is still bounded,
    its feature names stay catalog-checked and its required_features must still
    equal the features derived from its expression sources.
    """

    started = clock()
    scope = copy.deepcopy(value)
    required = _canonical_sorted(scope["required_features"])
    if len(required) != len(set(required)):
        raise _invalid("required_features must be unique")
    if any(FEATURE.fullmatch(item) is None or item not in _supported_features() for item in required):
        raise _invalid("required_features contains an unsupported feature")
    expression = _normalize_expr(scope["expression"], None, data_scope=True)
    _walk_expr(expression, None, data_scope=True)
    if set(required) != _source_features(expression):
        raise _invalid(
            "DataScope required_features do not match expression semantics",
            "integrity_error",
        )
    scope["expression"] = expression
    scope["required_features"] = required
    _enforce_local_budget(
        "DataScope",
        _instruction_count(expression),
        _elapsed_ms(started, clock),
    )
    return scope


def _normalize_fragment_rule(
    rule: Mapping[str, Any],
    type_map: Mapping[str, str] | None,
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    """Normalize one PolicyRule for a fragment or bundle preimage.

    With a type map (compile/provenance) the S05-03 rule normalization applies
    and every DataScope digest is verified. Without one (fragment digest/self)
    RESOURCE_ATTRIBUTE operands stay unbound and scope_digest is not checked.
    """

    if type_map is not None:
        return _normalize_direct_rule(rule, type_map, clock=clock)
    normalized = copy.deepcopy(rule)
    normalized["actions"] = _canonical_sorted(rule["actions"])
    normalized["resource_types"] = _canonical_sorted(rule["resource_types"])
    normalized["conditions"] = (
        _normalize_policy_expr(rule["conditions"], None, clock=clock)
        if rule["conditions"] is not None
        else None
    )
    normalized["data_scope"] = (
        _normalize_untyped_data_scope(rule["data_scope"], clock=clock)
        if rule["data_scope"] is not None
        else None
    )
    normalized["field_projection"] = _normalize_projection(rule["field_projection"])
    normalized["module_ids"] = _canonical_sorted(rule.get("module_ids", []))
    normalized["required_features"] = _canonical_sorted(rule["required_features"])
    return normalized


def _normalize_effective_actions(
    actions: list[dict[str, Any]], *, integrity: bool
) -> list[dict[str, Any]]:
    # Identity is settled on projection-sorted bodies before any descriptor
    # digest is recomputed, so a structural duplicate stays invalid_request.
    ordered: list[dict[str, Any]] = []
    for action in actions:
        body = copy.deepcopy(action)
        body["approval_request_field_projection"] = _normalize_projection(
            action["approval_request_field_projection"]
        )
        ordered.append(body)
    _reject_identity_conflicts(
        ordered, lambda item: item["action"], "effective_actions", integrity=integrity
    )
    return _canonical_sorted(_normalize_effective_action(action) for action in ordered)


def _merge_effective_actions(
    fragment_actions: list[list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Merge per-fragment descriptors by action in dependency order."""

    merged: dict[str, dict[str, Any]] = {}
    for actions in fragment_actions:
        for action in actions:
            current = merged.get(action["action"])
            if current is None:
                merged[action["action"]] = copy.deepcopy(action)
                continue
            for field in ("manifest_digest", "approval_template_id", "approval_template_revision"):
                if current[field] != action[field]:
                    raise _invalid(
                        f"effective action has inconsistent {field} across fragments",
                        "integrity_error",
                    )
            current["effective_category"] = max(
                (current["effective_category"], action["effective_category"]),
                key=CATEGORY_RANK.__getitem__,
            )
            current["effective_max_stale_ms"] = min(
                current["effective_max_stale_ms"], action["effective_max_stale_ms"]
            )
    for action in merged.values():
        if action["effective_category"] == "CRITICAL_APPROVAL" and any(
            action[field] is None for field in CRITICAL_APPROVAL_FIELDS
        ):
            raise _invalid(
                "CRITICAL_APPROVAL effective action lacks its approval material",
                "integrity_error",
            )
        # The merged body may differ from every input, so its descriptor digest
        # is recomputed from the merged body without the stale digest.
        body = {key: item for key, item in action.items() if key != "action_descriptor_digest"}
        action["action_descriptor_digest"] = _digest(EFFECTIVE_ACTION_DESCRIPTOR_DOMAIN, body)
    return _canonical_sorted(merged.values())


def _manifest_pairs(
    rules: list[dict[str, Any]],
    effective_actions: list[dict[str, Any]],
) -> list[tuple[str, str]]:
    descriptors = {action["action"]: action for action in effective_actions}
    pairs = {(action["manifest_digest"], action["action"]) for action in effective_actions}
    for rule in rules:
        for action in rule["actions"]:
            descriptor = descriptors.get(action)
            if descriptor is None:
                raise _invalid(
                    f"rule references an action without an effective descriptor: {action}",
                    "integrity_error",
                )
            pairs.add((descriptor["manifest_digest"], action))
    return sorted(pairs)


def _manifest_action_pairs(manifest_actions: Mapping[str, str]) -> set[tuple[str, str]]:
    return {(manifest_digest, action) for action, manifest_digest in manifest_actions.items()}


def _manifest_set_digest(pairs: Iterable[tuple[str, str]]) -> str:
    elements = [
        {"manifest_digest": manifest_digest, "action": action}
        for manifest_digest, action in sorted(set(pairs))
    ]
    return _digest(MANIFEST_SET_DOMAIN, elements)


def _bundle_required_features(
    rules: list[dict[str, Any]],
    effective_actions: list[dict[str, Any]],
) -> list[str]:
    features: set[str] = set()
    for rule in rules:
        features.update(rule["required_features"])
    if any(action["effective_category"] == "CRITICAL_APPROVAL" for action in effective_actions):
        features.add(APPROVAL_GRANT_FEATURE)
    return _canonical_sorted(features)


def _require_dependency_layers(
    scope: Mapping[str, Any],
    dependencies: list[dict[str, Any]],
) -> None:
    expected = {"GLOBAL": 1, "TENANT": 2, "CALLER": 3}[scope["scope_type"]]
    if len(dependencies) != expected:
        raise _invalid(
            "policy_dependencies must list exactly the applicable scope layers",
            "integrity_error",
        )
    keys = [_scope_sort_key(dependency["scope"]) for dependency in dependencies]
    if any(left >= right for left, right in zip(keys, keys[1:])):
        raise _invalid(
            "policy_dependencies must be strictly ordered by scope rank and scope_key",
            "integrity_error",
        )
    for dependency in dependencies:
        _require_dependency_scope(dependency["scope"], scope)


def _composition_preimage(value: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "policy_dependencies": value["policy_dependencies"],
        "rbac_compiler_owner": value["rbac_compiler_owner"],
        "rbac_compiler_revision": value["rbac_compiler_revision"],
        "rbac_compiler_version": value["rbac_compiler_version"],
        "scope": value["scope"],
    }


def _require_rule_windows(
    rules: list[dict[str, Any]],
    not_before: str,
    valid_until: str,
) -> None:
    for rule in rules:
        if rule["not_before"] is not None and rule["not_before"] < not_before:
            raise _invalid("rule not_before precedes the bundle window", "integrity_error")
        if rule["expires_at"] is not None and rule["expires_at"] > valid_until:
            raise _invalid("rule expires_at exceeds the bundle window", "integrity_error")


def _self_validate_bundle(
    bundle: Mapping[str, Any],
    type_map: Mapping[str, str] | None,
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    """Run every structural, relation and digest check of one PolicyBundle.

    Returns the normalized bundle: unordered arrays sorted, every digest
    recomputed from its preimage and compared with the incoming value.
    """

    scope = bundle["scope"]
    _require_scope_key(scope)
    dependencies = bundle["policy_dependencies"]
    for dependency in dependencies:
        _require_scope_key(dependency["scope"])
    _require_dependency_layers(scope, dependencies)
    if bundle["composition_digest"] != _digest(
        POLICY_COMPOSITION_DOMAIN, _composition_preimage(bundle)
    ):
        raise _invalid("composition_digest does not match its preimage", "integrity_error")
    rules = [
        _normalize_fragment_rule(rule, type_map, clock=clock) for rule in bundle["rules"]
    ]
    _reject_identity_conflicts(rules, _rule_identity, "rules", integrity=True)
    dependency_scopes = [dependency["scope"] for dependency in dependencies]
    for rule in rules:
        if not any(_same_scope(rule["source_scope"], seen) for seen in dependency_scopes):
            raise _invalid(
                "rule source_scope is not a policy dependency of the bundle",
                "integrity_error",
            )
    for rule in rules:
        _require_rule_feature_closure(rule)
    effective_actions = _normalize_effective_actions(bundle["effective_actions"], integrity=True)
    if bundle["manifest_set_digest"] != _manifest_set_digest(
        _manifest_pairs(rules, effective_actions)
    ):
        raise _invalid("manifest_set_digest does not match its preimage", "integrity_error")
    required_features = _bundle_required_features(rules, effective_actions)
    if _canonical_sorted(bundle["required_features"]) != required_features:
        raise _invalid(
            "bundle required_features do not match the rule semantics",
            "integrity_error",
        )
    if not bundle["not_before"] < bundle["valid_until"]:
        raise _invalid("bundle validity window is empty", "integrity_error")
    _require_rule_windows(rules, bundle["not_before"], bundle["valid_until"])
    normalized = copy.deepcopy(bundle)
    normalized["rules"] = _canonical_sorted(rules)
    normalized["effective_actions"] = effective_actions
    normalized["required_features"] = required_features
    preimage = {
        key: item
        for key, item in normalized.items()
        if key not in ("content_digest", "content_signatures")
    }
    if bundle["content_digest"] != _digest(POLICY_BUNDLE_DOMAIN, preimage):
        raise _invalid("content_digest does not match its preimage", "integrity_error")
    return normalized


def _normalize_rbac_input(
    item: Mapping[str, Any],
    type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    scope = item["scope"]
    _require_scope_key(scope)
    role_definitions = item["role_definitions"]
    role_bindings = item["role_bindings"]
    _reject_role_binding_conflicts(role_definitions, role_bindings)
    _require_rbac_scopes(scope, role_definitions, role_bindings)
    normalized_roles = [
        _normalize_role(role, type_map, clock=clock) for role in role_definitions
    ]
    _active_role_bindings(normalized_roles, role_bindings, effective_now=None)
    return {
        "role_bindings": _canonical_sorted(role_bindings),
        "role_definitions": _canonical_sorted(normalized_roles),
        "scope": copy.deepcopy(scope),
    }


def _rbac_input_digest(normalized_input: Mapping[str, Any]) -> str:
    return _digest(
        RBAC_INPUT_DOMAIN,
        {
            "role_bindings": normalized_input["role_bindings"],
            "role_definitions": normalized_input["role_definitions"],
        },
    )


def _policy_rbac_inputs_digest_of(normalized_inputs: list[dict[str, Any]]) -> str:
    ordered = sorted(normalized_inputs, key=lambda item: _scope_sort_key(item["scope"]))
    return _digest(POLICY_RBAC_INPUTS_DOMAIN, ordered)


def _normalize_compile_fragment(
    fragment: Mapping[str, Any],
    type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    normalized = {
        "effective_actions": _normalize_effective_actions(
            fragment["effective_actions"], integrity=True
        ),
        "policy_revision": fragment["policy_revision"],
        "rules": _canonical_sorted(
            _normalize_fragment_rule(rule, type_map, clock=clock)
            for rule in fragment["rules"]
        ),
        "scope": copy.deepcopy(fragment["scope"]),
    }
    _require_scope_key(normalized["scope"])
    _reject_identity_conflicts(normalized["rules"], _rule_identity, "rules", integrity=True)
    return normalized


def _compile_inputs(
    fragments: list[dict[str, Any]],
    dependencies: list[dict[str, Any]],
    rbac_inputs: list[dict[str, Any]],
    type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Align fragments, dependencies and RBAC inputs one-to-one by position.

    Every dependency digest is recomputed from the normalized fragment or
    rbac_input and only compared with the incoming value.
    """

    if not len(fragments) == len(dependencies) == len(rbac_inputs):
        raise _invalid(
            "fragments, policy_dependencies and rbac_inputs must align one-to-one",
            "integrity_error",
        )
    normalized_fragments: list[dict[str, Any]] = []
    normalized_inputs: list[dict[str, Any]] = []
    for fragment, dependency, rbac_input in zip(fragments, dependencies, rbac_inputs):
        if not _same_scope(fragment["scope"], dependency["scope"]):
            raise _invalid(
                "fragment scope differs from its policy dependency", "integrity_error"
            )
        normalized_fragment = _normalize_compile_fragment(fragment, type_map, clock=clock)
        if normalized_fragment["policy_revision"] != dependency["revision"]:
            raise _invalid(
                "fragment policy_revision differs from its policy dependency",
                "integrity_error",
            )
        if _digest(POLICY_FRAGMENT_DOMAIN, normalized_fragment) != dependency["digest"]:
            raise _invalid(
                "policy dependency digest does not match its fragment", "integrity_error"
            )
        normalized_input = _normalize_rbac_input(rbac_input, type_map, clock=clock)
        if not _same_scope(rbac_input["scope"], dependency["scope"]):
            raise _invalid(
                "rbac_input scope differs from its policy dependency", "integrity_error"
            )
        if _rbac_input_digest(normalized_input) != dependency["rbac_input_digest"]:
            raise _invalid(
                "policy dependency rbac_input_digest does not match its rbac_input",
                "integrity_error",
            )
        normalized_fragments.append(normalized_fragment)
        normalized_inputs.append(normalized_input)
    return normalized_fragments, normalized_inputs


def _require_type_maps(
    resource_attribute_types: list[str],
    type_map: Mapping[str, str],
    rules: list[dict[str, Any]],
    effective_actions: list[dict[str, Any]],
    rbac_inputs: list[dict[str, Any]],
) -> None:
    used_types = {resource_type for rule in rules for resource_type in rule["resource_types"]}
    used_types.update(action["resource_type"] for action in effective_actions)
    if used_types - set(resource_attribute_types):
        raise _invalid("resource_attribute_types does not declare a used resource type")
    if set(resource_attribute_types) - used_types:
        raise _invalid(
            "resource_attribute_types declares an unused resource type",
            "integrity_error",
        )
    expressions: list[Any] = []
    for rule in rules:
        if rule["conditions"] is not None:
            expressions.append(rule["conditions"])
        if rule["data_scope"] is not None:
            expressions.append(rule["data_scope"]["expression"])
    for item in rbac_inputs:
        for role in item["role_definitions"]:
            for permission in role["permissions"]:
                if permission["conditions"] is not None:
                    expressions.append(permission["conditions"])
                if permission["data_scope"] is not None:
                    expressions.append(permission["data_scope"]["expression"])
    names: set[str] = set()
    for expression in expressions:
        names.update(_resource_attribute_names(expression))
    if names - set(type_map):
        raise _invalid("resource_attribute_type_map does not declare a used RESOURCE_ATTRIBUTE")
    if set(type_map) - names:
        raise _invalid(
            "resource_attribute_type_map declares an unused RESOURCE_ATTRIBUTE",
            "integrity_error",
        )


def _require_rule_source(
    rule: Mapping[str, Any],
    dependencies: list[dict[str, Any]],
    rbac_inputs: list[dict[str, Any]],
    type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> None:
    """Recompute one rule's identity and source digest from its declared origin."""

    if rule["rule_origin"] == "DIRECT":
        if (
            any(rule[field] is not None for field in DIRECT_RULE_SOURCE_FIELDS)
            or rule["source_revision"] != rule["rule_revision"]
        ):
            raise _invalid("DIRECT rule source fields are not self-consistent")
        direct_rule = copy.deepcopy(rule)
        direct_rule["source_digest"] = None
        if rule["source_digest"] != _digest(
            POLICY_SOURCE_DOMAIN, {"direct_rule": direct_rule, "scope": rule["source_scope"]}
        ):
            raise _invalid(
                "DIRECT rule source_digest does not match its preimage", "integrity_error"
            )
        return
    index = next(
        (
            position
            for position, dependency in enumerate(dependencies)
            if _same_scope(rule["source_scope"], dependency["scope"])
        ),
        None,
    )
    if index is None:
        raise _invalid(
            "ROLE_BINDING rule has no rbac_input for its source_scope", "integrity_error"
        )
    item = rbac_inputs[index]
    binding = next(
        (
            candidate
            for candidate in item["role_bindings"]
            if candidate["role_binding_id"] == rule["source_role_binding_id"]
        ),
        None,
    )
    if binding is None:
        raise _invalid(
            "ROLE_BINDING rule references an unknown RoleBinding", "integrity_error"
        )
    role = next(
        (
            candidate
            for candidate in item["role_definitions"]
            if candidate["role_id"] == binding["role_id"]
            and candidate["role_revision"] == rule["source_role_definition_revision"]
        ),
        None,
    )
    if role is None or binding["role_definition_revision"] != rule["source_role_definition_revision"]:
        raise _invalid(
            "ROLE_BINDING rule does not reference the binding's exact RoleDefinition revision",
            "integrity_error",
        )
    permission = next(
        (
            candidate
            for candidate in role["permissions"]
            if candidate["permission_id"] == rule["source_permission_id"]
        ),
        None,
    )
    if permission is None:
        raise _invalid(
            "ROLE_BINDING rule references a permission outside its RoleDefinition",
            "integrity_error",
        )
    if not (
        rule["rule_revision"]
        == rule["source_revision"]
        == rule["source_role_binding_revision"]
        == binding["role_binding_revision"]
    ):
        raise _invalid(
            "ROLE_BINDING rule revisions differ from the RoleBinding revision",
            "integrity_error",
        )
    # The compiled rule is rebuilt with the frozen S05-03 formulas from the
    # normalized permission, binding and role; only its identity and source
    # digest are compared with the incoming rule.
    compiled = _rbac_rule(
        rule["source_scope"],
        binding,
        role,
        _normalize_rule_body(permission, type_map, clock=clock),
    )
    if rule["rule_id"] != compiled["rule_id"]:
        raise _invalid(
            "ROLE_BINDING rule_id does not match its compiled identity", "integrity_error"
        )
    if rule["source_digest"] != compiled["source_digest"]:
        raise _invalid(
            "ROLE_BINDING rule source_digest does not match its compiled source",
            "integrity_error",
        )


def _policy_fragment_digest(
    request: dict[str, Any], *, clock: Callable[[], float]
) -> dict[str, Any]:
    value = request["value"]
    _require_feature_names(
        name for rule in value["rules"] for name in rule["required_features"]
    )
    scope = copy.deepcopy(value["scope"])
    _require_scope_key(scope)
    rules = [_normalize_fragment_rule(rule, None, clock=clock) for rule in value["rules"]]
    _reject_identity_conflicts(rules, _rule_identity, "rules", integrity=False)
    for rule in rules:
        _require_rule_feature_closure(rule)
    fragment = {
        "effective_actions": _normalize_effective_actions(
            value["effective_actions"], integrity=False
        ),
        "policy_revision": value["policy_revision"],
        "rules": _canonical_sorted(rules),
        "scope": scope,
    }
    return _success(
        "policy_fragment_digest", fragment, digest=_digest(POLICY_FRAGMENT_DOMAIN, fragment)
    )


def _policy_bundle_self_validate(
    request: dict[str, Any], *, clock: Callable[[], float]
) -> dict[str, Any]:
    bundle = request["value"]
    _require_feature_names(bundle["required_features"])
    _require_feature_names(
        name for rule in bundle["rules"] for name in rule["required_features"]
    )
    normalized = _self_validate_bundle(bundle, None, clock=clock)
    return _success(
        "policy_bundle_self_validate",
        normalized,
        digest=normalized["content_digest"],
        proof_kind="SELF_ONLY",
    )


def _policy_bundle_compile(
    request: dict[str, Any], *, clock: Callable[[], float]
) -> dict[str, Any]:
    value = request["value"]
    type_map = value["resource_attribute_type_map"]
    _require_feature_names(
        name
        for fragment in value["fragments"]
        for rule in fragment["rules"]
        for name in rule["required_features"]
    )
    scope = value["scope"]
    _require_scope_key(scope)
    dependencies = value["policy_dependencies"]
    for dependency in dependencies:
        _require_scope_key(dependency["scope"])
    _require_dependency_layers(scope, dependencies)
    fragments, rbac_inputs = _compile_inputs(
        value["fragments"],
        dependencies,
        value["rbac_inputs"],
        type_map,
        clock=clock,
    )
    effective_actions = _merge_effective_actions(
        [fragment["effective_actions"] for fragment in fragments]
    )
    rules = _canonical_sorted(
        rule for fragment in fragments for rule in fragment["rules"]
    )
    _require_type_maps(
        value["resource_attribute_types"], type_map, rules, effective_actions, rbac_inputs
    )
    _reject_identity_conflicts(rules, _rule_identity, "rules", integrity=True)
    for rule in rules:
        if not any(
            _same_scope(rule["source_scope"], dependency["scope"]) for dependency in dependencies
        ):
            raise _invalid(
                "rule source_scope is not a policy dependency of the target scope",
                "integrity_error",
            )
    for rule in rules:
        _require_rule_feature_closure(rule)
    pairs = _manifest_pairs(rules, effective_actions)
    if _manifest_action_pairs(value["manifest_actions"]) != set(pairs):
        raise _invalid(
            "manifest_actions must equal the action to manifest mapping of the bundle",
            "integrity_error",
        )
    manifest_set_digest = _manifest_set_digest(pairs)
    required_features = _bundle_required_features(rules, effective_actions)
    _require_feature_names(required_features)
    windows = value["input_windows"]
    if not windows or any(window["not_before"] >= window["valid_until"] for window in windows):
        raise _invalid("input_windows must be non-empty with non-empty windows")
    not_before = max(window["not_before"] for window in windows)
    valid_until = min(window["valid_until"] for window in windows)
    max_stale_ms = min(window["max_stale_ms"] for window in windows)
    if (
        value["not_before"] != not_before
        or value["valid_until"] != valid_until
        or value["max_stale_ms"] > max_stale_ms
        or not not_before < valid_until
    ):
        raise _invalid("bundle window must equal the intersection of the input windows")
    _require_rule_windows(rules, not_before, valid_until)
    if not _time_valid(
        {"not_before": not_before, "expires_at": valid_until}, value["effective_now"]
    ):
        raise _invalid("effective_now is outside the bundle validity window", "snapshot_stale")
    bundle: dict[str, Any] = {
        "schema": "omni.foundation.policy-bundle.v1",
        "contract_version": "1.0",
        "bundle_id": value["bundle_id"],
        "scope": copy.deepcopy(scope),
        "policy_revision": value["policy_revision"],
        "created_at": value["created_at"],
        "not_before": not_before,
        "valid_until": valid_until,
        "max_stale_ms": value["max_stale_ms"],
        "default_effect": "DENY",
        "rbac_compiler_owner": value["rbac_compiler_owner"],
        "rbac_compiler_version": value["rbac_compiler_version"],
        "rbac_compiler_revision": value["rbac_compiler_revision"],
        "rbac_input_digest": _policy_rbac_inputs_digest_of(rbac_inputs),
        "policy_dependencies": copy.deepcopy(dependencies),
        "composition_digest": _digest(
            POLICY_COMPOSITION_DOMAIN, _composition_preimage(value)
        ),
        "rules": rules,
        "effective_actions": effective_actions,
        "required_features": required_features,
        "manifest_set_digest": manifest_set_digest,
    }
    content_digest = _digest(POLICY_BUNDLE_DOMAIN, bundle)
    bundle["content_signatures"] = copy.deepcopy(value["content_signatures"])
    bundle["content_digest"] = content_digest
    return _success("policy_bundle_compile", bundle, digest=content_digest)


def _policy_bundle_provenance_validate(
    request: dict[str, Any],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    context = request["value"]
    type_map = context["resource_attribute_type_map"]
    available = context["available_features"]
    bundle = context["bundle"]
    _require_feature_names(available)
    _require_feature_names(bundle["required_features"])
    _require_feature_names(
        name for rule in bundle["rules"] for name in rule["required_features"]
    )
    _require_feature_names(
        name
        for fragment in context["fragments"]
        for rule in fragment["rules"]
        for name in rule["required_features"]
    )
    normalized = _self_validate_bundle(bundle, type_map, clock=clock)
    if not set(normalized["required_features"]).issubset(set(available)):
        raise _invalid("available_features lacks a required feature of the bundle")
    fragments, rbac_inputs = _compile_inputs(
        context["fragments"],
        normalized["policy_dependencies"],
        context["rbac_inputs"],
        type_map,
        clock=clock,
    )
    if normalized["rbac_input_digest"] != _policy_rbac_inputs_digest_of(rbac_inputs):
        raise _invalid(
            "bundle rbac_input_digest does not match its policy dependencies",
            "integrity_error",
        )
    fragment_rules = _canonical_sorted(
        rule for fragment in fragments for rule in fragment["rules"]
    )
    if normalized["rules"] != fragment_rules:
        raise _invalid(
            "bundle rules differ from the union of the fragment rules",
            "integrity_error",
        )
    merged_actions = _merge_effective_actions(
        [fragment["effective_actions"] for fragment in fragments]
    )
    if normalized["effective_actions"] != merged_actions:
        raise _invalid(
            "bundle effective_actions differ from the merged fragment descriptors",
            "integrity_error",
        )
    _require_type_maps(
        context["resource_attribute_types"],
        type_map,
        normalized["rules"],
        merged_actions,
        rbac_inputs,
    )
    for rule in normalized["rules"]:
        _require_rule_source(
            rule, normalized["policy_dependencies"], rbac_inputs, type_map, clock=clock
        )
    if _manifest_action_pairs(context["manifest_actions"]) != set(
        _manifest_pairs(normalized["rules"], merged_actions)
    ):
        raise _invalid(
            "manifest_actions must equal the action to manifest mapping of the bundle",
            "integrity_error",
        )
    windows = context["input_windows"]
    if not windows or any(window["not_before"] >= window["valid_until"] for window in windows):
        raise _invalid("input_windows must be non-empty with non-empty windows")
    not_before = max(window["not_before"] for window in windows)
    valid_until = min(window["valid_until"] for window in windows)
    max_stale_ms = min(window["max_stale_ms"] for window in windows)
    if (
        normalized["not_before"] != not_before
        or normalized["valid_until"] != valid_until
        or normalized["max_stale_ms"] > max_stale_ms
    ):
        raise _invalid(
            "bundle window differs from the intersection of the input windows",
            "integrity_error",
        )
    effective_now = context["effective_now"]
    if not _time_valid(
        {"not_before": normalized["not_before"], "expires_at": normalized["valid_until"]},
        effective_now,
    ):
        raise _invalid("effective_now is outside the bundle validity window", "snapshot_stale")
    source_digests: list[str] = []
    for dependency in normalized["policy_dependencies"]:
        if dependency["digest"] not in source_digests:
            source_digests.append(dependency["digest"])
    proof: dict[str, Any] = {
        "schema": "omni.foundation.policy-provenance-proof.v1",
        "contract_version": "1.0",
        "scope": copy.deepcopy(normalized["scope"]),
        "policy_revision": normalized["policy_revision"],
        "composition_digest": normalized["composition_digest"],
        "rbac_inputs_digest": normalized["rbac_input_digest"],
        "manifest_set_digest": normalized["manifest_set_digest"],
        "source_digests": source_digests,
        "available_features": _canonical_sorted(available),
        "effective_now": effective_now,
    }
    proof_digest = _digest(POLICY_PROVENANCE_PROOF_DOMAIN, proof)
    return _success(
        "policy_bundle_provenance_validate",
        proof,
        digest=proof_digest,
        proof_kind="PROVENANCE",
        provenance_proof={**copy.deepcopy(proof), "proof_digest": proof_digest},
    )


class _RuntimeEvaluationError(Exception):
    """Rank 12 failure raised while evaluating one applicable rule condition."""


def _normalize_data_scope_structure(
    value: Any,
    resource_attribute_type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    """Structurally normalize one DataScope without any relation or digest work.

    Every failure here is a rank 3-5 invalid_request: feature names against the
    generated catalog, expression shape, operator and source whitelists,
    declared attribute names and the local DataScope budget. The scope digest
    and the required_features relation are settled by
    _require_data_scope_relations, so a structural defect of one scope never
    loses to a digest defect of another scope of the same request.
    """

    started = clock()
    scope = copy.deepcopy(value)
    required = _canonical_sorted(scope["required_features"])
    if len(required) != len(set(required)):
        raise _invalid("required_features must be unique")
    if any(
        FEATURE.fullmatch(item) is None or item not in _supported_features()
        for item in required
    ):
        raise _invalid("required_features contains an unsupported feature")
    # The request-level map is shared by every expression of the request, so it
    # may declare names this DataScope does not use; an undeclared name still
    # fails inside _normalize_expr with invalid_request.
    names = _resource_attribute_names(scope["expression"])
    view = {
        name: resource_attribute_type_map[name]
        for name in names
        if name in resource_attribute_type_map
    }
    expression = _normalize_expr(scope["expression"], view, data_scope=True)
    _walk_expr(expression, view, data_scope=True)
    scope["expression"] = expression
    scope["required_features"] = required
    _enforce_local_budget(
        "DataScope",
        _instruction_count(expression),
        _elapsed_ms(started, clock),
    )
    return scope


def _require_data_scope_relations(scope: Mapping[str, Any]) -> None:
    """Settle the derived features and the scope digest of one normalized DataScope."""

    if set(scope["required_features"]) != _source_features(scope["expression"]):
        raise _invalid(
            "DataScope required_features do not match expression semantics",
            "integrity_error",
        )
    body = {key: copy.deepcopy(item) for key, item in scope.items() if key != "scope_digest"}
    if scope["scope_digest"] != _digest(DATA_SCOPE_DOMAIN, body):
        raise _invalid("DataScope scope_digest does not match its body", "integrity_error")


def _reject_byte_identical_elements(items: Iterable[Any], label: str) -> None:
    """Reject byte-identical array elements as a structural invalid_request."""

    bodies: set[bytes] = set()
    for item in items:
        body = canonicalize(item)
        if body in bodies:
            raise _invalid(f"{label} contains duplicate elements")
        bodies.add(body)


def _decision_rule(
    rule: Mapping[str, Any],
    type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    """Rank 3-5 structural normalization of one PolicyRule."""

    normalized = copy.deepcopy(rule)
    normalized["actions"] = _canonical_sorted(rule["actions"])
    normalized["resource_types"] = _canonical_sorted(rule["resource_types"])
    normalized["conditions"] = (
        _normalize_policy_expr(rule["conditions"], type_map, clock=clock)
        if rule["conditions"] is not None
        else None
    )
    normalized["data_scope"] = (
        _normalize_data_scope_structure(rule["data_scope"], type_map, clock=clock)
        if rule["data_scope"] is not None
        else None
    )
    normalized["field_projection"] = _normalize_projection(rule["field_projection"])
    normalized["module_ids"] = _canonical_sorted(rule.get("module_ids", []))
    normalized["required_features"] = _canonical_sorted(rule["required_features"])
    return normalized


def _decision_derived_features(rule: Mapping[str, Any]) -> set[str]:
    """Features a rule must declare for its conditions and its DataScope."""

    features: set[str] = set()
    expressions: list[Any] = []
    if rule["data_scope"] is not None:
        features.update(rule["data_scope"]["required_features"])
        expressions.append(rule["data_scope"]["expression"])
    if rule["conditions"] is not None:
        expressions.append(rule["conditions"])
    sources: set[str] = set()
    for expression in expressions:
        sources.update(_expr_attribute_sources(expression))
    if "RESOURCE_ATTRIBUTE" in sources:
        features.add(RESOURCE_ATTRIBUTE_FEATURE)
    if "RESOURCE_INSTANCE" in sources:
        features.add(RESOURCE_INSTANCE_FEATURE)
    return features


def _require_rule_feature_coverage(rule: Mapping[str, Any]) -> None:
    """The declared rule features must cover every derived feature (B1-B)."""

    if not _decision_derived_features(rule).issubset(set(rule["required_features"])):
        raise _invalid(
            "rule required_features do not cover the derived features",
            "integrity_error",
        )


def _require_decision_scope_key(scope: Mapping[str, Any]) -> None:
    """Reject a PolicyScope whose nullable fields disagree with its scope_key.

    CROSS_SCOPE_SOURCE is rank 6 for policy_decision, so the decision path
    reports integrity_error where the fourteen earlier operations keep their
    frozen invalid_request.
    """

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
        raise _invalid("PolicyScope fields and scope_key disagree", "integrity_error")


def _runtime_type_matches(value: Any, declared: str) -> bool:
    if declared == "STRING":
        return isinstance(value, str)
    if declared == "NUMBER":
        return _finite_number(value)
    if declared == "BOOLEAN":
        return isinstance(value, bool)
    if declared == "TIME":
        return isinstance(value, str) and TIME_VALUE.fullmatch(value) is not None
    if declared == "STRING_SET":
        return (
            isinstance(value, list)
            and bool(value)
            and all(isinstance(item, str) for item in value)
            and len(value) == len(set(value))
        )
    return False


def _attribute_operand(
    operand: Mapping[str, Any],
    environment: Mapping[str, Any],
    type_map: Mapping[str, str],
) -> tuple[Any, str]:
    """Resolve one ATTR operand to (value, label) or raise a rank 12 error."""

    source = operand["source"]
    name = operand["name"]
    label = f"{source}.{name}"
    if source == "RESOURCE_ATTRIBUTE":
        declared = type_map.get(name, RESOURCE_ATTRIBUTE_UNBOUND)
        attributes = environment.get("resource_attribute") or {}
        if name not in attributes:
            raise _RuntimeEvaluationError(f"attribute value is missing: {label}")
        value = attributes[name]
    elif source in {"ACTOR", "TENANT", "CALLER", "REQUEST"} and name in POLICY_SOURCES[source]:
        declared = POLICY_SOURCES[source][name]
        if source == "ACTOR":
            holder: Mapping[str, Any] = environment["actor"]
        elif source == "TENANT":
            tenant = environment.get("tenant")
            if tenant is None:
                raise _RuntimeEvaluationError(f"attribute value is missing: {label}")
            holder = tenant
        elif source == "CALLER":
            holder = environment["caller"]
        else:
            holder = environment["request"]
        if name not in holder:
            raise _RuntimeEvaluationError(f"attribute value is missing: {label}")
        value = holder[name]
    else:
        # DELEGATION and RESOURCE_INSTANCE are never carried by this request
        # shape, and an unknown source/name pair cannot reach evaluation.
        raise _RuntimeEvaluationError(f"attribute value is missing: {label}")
    if value is not None and not _runtime_type_matches(value, declared):
        raise _RuntimeEvaluationError(f"attribute value type mismatch: {label}")
    return value, label


def _operand_value(
    operand: Mapping[str, Any],
    environment: Mapping[str, Any],
    type_map: Mapping[str, str],
) -> tuple[Any, str | None]:
    if operand.get("kind") == "ATTR":
        return _attribute_operand(operand, environment, type_map)
    return operand["value"], None


def _values_equal(left: Any, right: Any) -> bool:
    if isinstance(left, list) and isinstance(right, list):
        return set(left) == set(right)
    if isinstance(left, bool) != isinstance(right, bool):
        return False
    return left == right


def _evaluate_expr(
    expression: Mapping[str, Any],
    environment: Mapping[str, Any],
    type_map: Mapping[str, str],
) -> bool:
    """Evaluate one normalized PolicyExpr against the request environment.

    AND and OR evaluate every argument: short-circuiting is a performance
    device only and must not change the error semantics of section 7.2.
    """

    op = expression["op"]
    args = expression["args"]
    if op in {"AND", "OR"}:
        results = [_evaluate_expr(arg, environment, type_map) for arg in args]
        return all(results) if op == "AND" else any(results)
    if op == "NOT":
        return not _evaluate_expr(args[0], environment, type_map)
    if op == "EXISTS":
        value, _ = _attribute_operand(args[0], environment, type_map)
        return value is not None
    values = [_operand_value(arg, environment, type_map) for arg in args]
    for value, label in values:
        if value is None:
            raise _RuntimeEvaluationError(f"null operand: {label}")
    left = values[0][0]
    right = values[1][0]
    if op == "EQ":
        return _values_equal(left, right)
    if op == "NE":
        return not _values_equal(left, right)
    if op == "IN":
        return left in right
    if op == "NOT_IN":
        return left not in right
    if op == "CONTAINS":
        return right in left
    if op in {"LT", "TIME_BEFORE"}:
        return left < right
    if op == "LE":
        return left <= right
    if op in {"GT", "TIME_AFTER"}:
        return left > right
    if op == "GE":
        return left >= right
    if op == "STARTS_WITH":
        return left.startswith(right)
    if op == "ENDS_WITH":
        return left.endswith(right)
    raise _RuntimeEvaluationError("operator is not evaluable")


def _selector_matches(
    selector: Mapping[str, Any] | None,
    environment: Mapping[str, Any],
    effective_now: str,
) -> bool:
    """Match one principal_selector against the signed identity of the request."""

    if selector is None:
        return True
    kind = selector["kind"]
    value = selector["value"]
    actor = environment["actor"]
    if kind == "USER_ID":
        return actor["user_id"] == value
    if kind in {"MEMBERSHIP_ID", "PRINCIPAL_DIGEST"}:
        # PolicyDecisionInput carries no membership or principal digest, so the
        # selector is a stable non-match and never an error.
        return False
    if kind != "ORG_UNIT_ID":
        return False
    if actor["membership_active"] is not True:
        return False
    if value not in (actor.get("org_unit_ids") or []):
        return False
    record = environment.get("org_unit")
    tenant = environment.get("tenant")
    if record is None or tenant is None:
        return False
    if record["org_unit_id"] != value or record["state"] != "ACTIVE":
        return False
    if record["tenant_id"] != tenant["tenant_id"]:
        return False
    return _time_valid(record, effective_now)


def _rule_applies(
    rule: Mapping[str, Any],
    environment: Mapping[str, Any],
    effective_now: str,
) -> bool:
    request = environment["request"]
    if request["action"] not in rule["actions"]:
        return False
    if request["resource_type"] not in rule["resource_types"]:
        return False
    if rule.get("module_ids"):
        # PolicyDecisionInput carries no module identity, so a module-scoped
        # rule can never match; it is a stable non-match and not an error.
        return False
    if not _time_valid(rule, effective_now):
        return False
    return _selector_matches(rule["principal_selector"], environment, effective_now)


def _is_expr_and_narrowing(
    child_expression: Mapping[str, Any],
    parent_expression: Mapping[str, Any],
) -> bool:
    """Section 5.1.2 AND-root narrowing of one expression against its parent."""

    if child_expression["op"] != "AND":
        return False
    parent_bytes = canonicalize(parent_expression)
    members = child_expression["args"]
    if sum(1 for member in members if canonicalize(member) == parent_bytes) != 1:
        return False
    # The parent must not be negated alongside its own conjunction.
    return not any(
        member.get("op") == "NOT" and canonicalize(member["args"][0]) == parent_bytes
        for member in members
    )


def _is_data_scope_narrowing(
    child: Mapping[str, Any],
    parent: Mapping[str, Any],
) -> bool:
    """AND-root narrowing plus the fail-closed non-expression field equality."""

    if not _is_expr_and_narrowing(child["expression"], parent["expression"]):
        return False
    return all(
        child[field] == parent[field]
        for field in (
            "resource_type",
            "required_features",
            "attribute_schema_digest",
            "policy_revision",
        )
    )


def _baseline_widened(
    rule: Mapping[str, Any],
    bundle: Mapping[str, Any],
    environment: Mapping[str, Any],
    baseline: Mapping[str, Any],
    baseline_scope: Mapping[str, Any] | None,
    baseline_projection: Mapping[str, Any] | None,
) -> bool:
    """Compare one matched ALLOW rule's effective authorization with the baseline."""

    if environment["request"]["action"] != baseline["action"]:
        return True
    if environment["request"]["resource_type"] != baseline["resource"]["resource_type"]:
        return True
    child_scope = rule["data_scope"]
    if baseline_scope is not None:
        if child_scope is None:
            return True
        if canonicalize(child_scope) != canonicalize(baseline_scope) and not _is_data_scope_narrowing(
            child_scope, baseline_scope
        ):
            return True
    if baseline_projection is not None:
        child_projection = rule["field_projection"]
        if child_projection is None or not set(child_projection["fields"]).issubset(
            set(baseline_projection["fields"])
        ):
            return True
    expires_at = rule["expires_at"]
    not_after = (
        bundle["valid_until"]
        if expires_at is None
        else min(bundle["valid_until"], expires_at)
    )
    return not_after > baseline["not_after"]


def _decision_success(
    subject: dict[str, Any], decision: str, matched_rule_ids: list[str]
) -> dict[str, Any]:
    return {
        "operation": "policy_decision",
        "accepted": True,
        "error_code": None,
        "canonical_hex": canonicalize(subject).hex(),
        "digest": _digest(POLICY_DECISION_DOMAIN, subject),
        "value": decision,
        "proof_kind": None,
        "provenance_proof": None,
        "decision": decision,
        "matched_rule_ids": matched_rule_ids,
        "suppressed_effects": [],
    }


def _decision_subject(
    bundle: Mapping[str, Any],
    descriptor: Mapping[str, Any],
    decision: str,
    data_scopes: list[dict[str, Any]],
    field_projection: dict[str, Any] | None,
    matched_rule_ids: list[str],
    error: str | None,
) -> dict[str, Any]:
    return {
        "approval_required": descriptor["effective_category"] == "CRITICAL_APPROVAL",
        "composition_digest": bundle["composition_digest"],
        "content_digest": bundle["content_digest"],
        "data_scopes": data_scopes,
        "decision": decision,
        "effective_category": descriptor["effective_category"],
        "error": error,
        "field_projection": field_projection,
        "matched_rule_ids": matched_rule_ids,
        "policy_revision": bundle["policy_revision"],
    }


def _read_injected_fault(reader: Callable[[], Any] | None) -> Any | None:
    """Read one explicitly injected fault without retaining any state."""

    if reader is None:
        return None
    try:
        return reader()
    except Exception:
        # The injection occurs after rank 11, so a throwing reader is an
        # injected rank-12 evaluation failure rather than a public error.
        return "injected runtime evaluation fault"


def _policy_decision(
    request: dict[str, Any],
    *,
    clock: Callable[[], float],
    fault_reader: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    bundle = request["value"]
    environment = request["environment"]
    effective_now = request["effective_now"]
    type_map = _normalize_type_map(request["resource_attribute_type_map"])
    baseline = request.get("authorization_baseline")

    # rank 3-5: catalog namespace first, then the structural normalization of
    # every rule, of the effective actions and of the optional baseline.
    _require_feature_names(bundle["required_features"])
    _require_feature_names(
        name for rule in bundle["rules"] for name in rule["required_features"]
    )
    rules = [_decision_rule(rule, type_map, clock=clock) for rule in bundle["rules"]]
    _reject_byte_identical_elements(rules, "rules")
    _reject_byte_identical_elements(
        [
            {
                **copy.deepcopy(action),
                "approval_request_field_projection": _normalize_projection(
                    action["approval_request_field_projection"]
                ),
            }
            for action in bundle["effective_actions"]
        ],
        "effective_actions",
    )
    baseline_scope = None
    baseline_projection = None
    if baseline is not None:
        # The baseline is an external scope: its attribute names are not
        # required to appear in this request's type map.
        baseline_scope = (
            _normalize_untyped_data_scope(baseline["data_scope"], clock=clock)
            if baseline["data_scope"] is not None
            else None
        )
        baseline_projection = _normalize_projection(baseline["field_projection"])

    # rank 6 CROSS_SCOPE_SOURCE: scope identity, dependency layers and the
    # source scope of every rule.
    scope = bundle["scope"]
    _require_decision_scope_key(scope)
    dependencies = bundle["policy_dependencies"]
    for dependency in dependencies:
        _require_decision_scope_key(dependency["scope"])
    _require_dependency_layers(scope, dependencies)
    dependency_scopes = [dependency["scope"] for dependency in dependencies]
    for rule in rules:
        if not any(_same_scope(rule["source_scope"], seen) for seen in dependency_scopes):
            raise _invalid(
                "rule source_scope is not a policy dependency of the bundle",
                "integrity_error",
            )

    # rank 7 DIGEST_PREIMAGE.
    if bundle["composition_digest"] != _digest(
        POLICY_COMPOSITION_DOMAIN, _composition_preimage(bundle)
    ):
        raise _invalid("composition_digest does not match its preimage", "integrity_error")
    for rule in rules:
        if rule["data_scope"] is not None:
            _require_data_scope_relations(rule["data_scope"])
    effective_actions = _normalize_effective_actions(bundle["effective_actions"], integrity=True)
    if bundle["manifest_set_digest"] != _manifest_set_digest(
        _manifest_pairs(rules, effective_actions)
    ):
        raise _invalid("manifest_set_digest does not match its preimage", "integrity_error")
    normalized = copy.deepcopy(bundle)
    normalized["rules"] = _canonical_sorted(rules)
    normalized["effective_actions"] = effective_actions
    normalized["required_features"] = _canonical_sorted(bundle["required_features"])
    preimage = {
        key: item
        for key, item in normalized.items()
        if key not in ("content_digest", "content_signatures")
    }
    if bundle["content_digest"] != _digest(POLICY_BUNDLE_DOMAIN, preimage):
        raise _invalid("content_digest does not match its preimage", "integrity_error")
    if baseline_scope is not None:
        body = {
            key: copy.deepcopy(item)
            for key, item in baseline_scope.items()
            if key != "scope_digest"
        }
        if baseline_scope["scope_digest"] != _digest(DATA_SCOPE_DOMAIN, body):
            raise _invalid(
                "baseline DataScope scope_digest does not match its body",
                "integrity_error",
            )
        if baseline["data_scope_digest"] != baseline_scope["scope_digest"]:
            raise _invalid(
                "baseline data_scope_digest does not match its DataScope",
                "integrity_error",
            )
    if baseline_projection is not None and baseline["field_projection_digest"] != _digest(
        _catalog()["field_projection_digest_domain"], baseline_projection
    ):
        raise _invalid(
            "baseline field_projection_digest does not match its projection",
            "integrity_error",
        )

    # rank 8 OBJECT_RELATION.
    _reject_identity_conflicts(rules, _rule_identity, "rules", integrity=True)
    for rule in rules:
        _require_rule_feature_coverage(rule)
    if _canonical_sorted(bundle["required_features"]) != _bundle_required_features(
        rules, effective_actions
    ):
        raise _invalid(
            "bundle required_features do not match the rule semantics",
            "integrity_error",
        )
    if not bundle["not_before"] < bundle["valid_until"]:
        raise _invalid("bundle validity window is empty", "integrity_error")
    _require_rule_windows(rules, bundle["not_before"], bundle["valid_until"])
    if baseline is not None:
        if (baseline["data_scope"] is None) != (baseline["data_scope_digest"] is None):
            raise _invalid(
                "baseline data_scope and data_scope_digest must be paired",
                "integrity_error",
            )
        if (baseline["field_projection"] is None) != (
            baseline["field_projection_digest"] is None
        ):
            raise _invalid(
                "baseline field_projection and field_projection_digest must be paired",
                "integrity_error",
            )
    descriptor = next(
        (action for action in effective_actions if action["action"] == environment["request"]["action"]),
        None,
    )
    if descriptor is None:
        raise _invalid(
            "request action has no effective action descriptor",
            "integrity_error",
        )

    # rank 9 REVISION_MONOTONICITY: DataScope provenance of every rule.
    for rule in rules:
        data_scope = rule["data_scope"]
        if data_scope is not None and data_scope["policy_revision"] != bundle["policy_revision"]:
            raise _invalid(
                "rule DataScope policy_revision differs from the bundle policy_revision",
                "revision_conflict",
            )

    # rank 10 MATERIAL_TIME_WINDOW.
    if not _time_valid(
        {"not_before": bundle["not_before"], "expires_at": bundle["valid_until"]},
        effective_now,
    ):
        raise _invalid(
            "effective_now is outside the bundle validity window", "snapshot_stale"
        )

    # Rule matching. Applicable rules are evaluated in canonical order; the
    # first evaluation error in that order is the rank 12 error string.
    canonical_rules = normalized["rules"]
    applicable = [
        rule for rule in canonical_rules if _rule_applies(rule, environment, effective_now)
    ]
    error: str | None = None
    matched: list[dict[str, Any]] = []
    instructions = 0
    started = clock()
    for rule in applicable:
        if rule["conditions"] is None:
            matched.append(rule)
        else:
            instructions += _instruction_count(rule["conditions"])
            if instructions > request["max_instructions"]:
                error = "evaluation instruction budget exceeded"
                break
            try:
                outcome = _evaluate_expr(rule["conditions"], environment, type_map)
            except _RuntimeEvaluationError as failure:
                if error is None:
                    error = str(failure)
            else:
                if outcome:
                    matched.append(rule)
        # Never truncate a rule expression. Once it completes, a duration
        # overrun stops before the next rule while rank 11 keeps this match.
        if _elapsed_ms(started, clock) > request["max_duration_ms"]:
            error = "evaluation duration budget exceeded"
            break
    if (
        error != "evaluation instruction budget exceeded"
        and _elapsed_ms(started, clock) > request["max_duration_ms"]
    ):
        # The final rule may complete before the overrun becomes observable.
        error = "evaluation duration budget exceeded"

    # rank 11 AUTHORIZATION_WIDENING: every matched ALLOW rule is compared with
    # the baseline in canonical order; one widening dimension rejects.
    if baseline is not None:
        for rule in matched:
            if rule["effect"] != "ALLOW":
                continue
            if _baseline_widened(
                rule, bundle, environment, baseline, baseline_scope, baseline_projection
            ):
                raise _invalid(
                    "effective authorization widens the authorization baseline",
                    "forbidden",
                )

    # Explicit injection point: after rank 11 and before rank 12.
    fault = _read_injected_fault(fault_reader)
    if fault:
        if isinstance(fault, Mapping) and fault.get("kind") == "authorization_widening":
            raise _invalid("injected authorization widening", "forbidden")
        error = "injected runtime evaluation fault"

    if error is not None:
        subject = _decision_subject(bundle, descriptor, "DENY", [], None, [], error)
        return _decision_success(subject, "DENY", [])

    matched_rule_ids = sorted(
        {rule["rule_id"] for rule in matched}, key=lambda value: value.encode("utf-8")
    )
    allow_rules = [rule for rule in matched if rule["effect"] == "ALLOW"]
    unique_scopes: dict[bytes, dict[str, Any]] = {}
    for rule in allow_rules:
        data_scope = rule["data_scope"]
        if data_scope is not None:
            unique_scopes[canonicalize(data_scope)] = data_scope
    data_scopes = [unique_scopes[key] for key in sorted(unique_scopes)]
    projections = [rule["field_projection"] for rule in allow_rules]
    limited = [projection for projection in projections if projection is not None]
    if not limited:
        field_projection = None
    else:
        fields = set(limited[0]["fields"])
        for projection in limited[1:]:
            fields &= set(projection["fields"])
        field_projection = {"fields": _canonical_sorted(fields)}
    effects = {rule["effect"] for rule in matched}
    if "DENY" in effects:
        decision = "DENY"
    elif "APPROVAL_REQUIRED" in effects:
        decision = "APPROVAL_REQUIRED"
    elif "ALLOW" in effects:
        decision = (
            "APPROVAL_REQUIRED"
            if descriptor["effective_category"] == "CRITICAL_APPROVAL"
            else "ALLOW"
        )
    else:
        decision = "DENY"
    subject = _decision_subject(
        bundle,
        descriptor,
        decision,
        data_scopes,
        field_projection,
        matched_rule_ids,
        None,
    )
    return _decision_success(subject, decision, matched_rule_ids)


def _delegation_constraints_validate(
    request: dict[str, Any], *, clock: Callable[[], float]
) -> dict[str, Any]:
    effective_now = request["effective_now"]
    type_map = _normalize_type_map(request["resource_attribute_type_map"])
    child_scope_value = request["data_scope"]
    parent_scope_value = request.get("parent_data_scope")
    child_constraints_value = request["resource_constraints"]
    parent_constraints_value = request.get("parent_resource_constraints")

    # rank 3-5: structural normalization of both scopes and both expressions,
    # the pairing of data_scope with its digest and the window contradiction.
    child_scope = (
        _normalize_data_scope_structure(child_scope_value, type_map, clock=clock)
        if child_scope_value is not None
        else None
    )
    parent_scope = (
        _normalize_data_scope_structure(parent_scope_value, type_map, clock=clock)
        if parent_scope_value is not None
        else None
    )
    child_constraints = (
        _normalize_policy_expr(child_constraints_value, type_map, clock=clock)
        if child_constraints_value is not None
        else None
    )
    parent_constraints = (
        _normalize_policy_expr(parent_constraints_value, type_map, clock=clock)
        if parent_constraints_value is not None
        else None
    )
    referenced: set[str] = set()
    for scope in (child_scope, parent_scope):
        if scope is not None:
            referenced.update(_resource_attribute_names(scope["expression"]))
    for expression in (child_constraints, parent_constraints):
        if expression is not None:
            referenced.update(_resource_attribute_names(expression))
    if referenced - set(type_map):
        raise _invalid(
            "resource_attribute_type_map does not declare a referenced attribute"
        )
    if (child_scope_value is None) != (request["data_scope_digest"] is None):
        raise _invalid("data_scope and data_scope_digest must be paired")
    not_before = request.get("not_before")
    expires_at = request.get("expires_at")
    if not_before is not None and expires_at is not None and not_before > expires_at:
        raise _invalid("delegation window is contradictory")
    if set(type_map) - referenced:
        raise _invalid(
            "resource_attribute_type_map declares an unreferenced attribute",
            "integrity_error",
        )

    # rank 6-8: DataScope relations and digests.
    if child_scope is not None:
        _require_data_scope_relations(child_scope)
        if request["data_scope_digest"] != child_scope["scope_digest"]:
            raise _invalid(
                "data_scope_digest does not match the DataScope scope_digest",
                "integrity_error",
            )
    if parent_scope is not None:
        _require_data_scope_relations(parent_scope)

    # rank 10 MATERIAL_TIME_WINDOW.
    if not _time_valid({"not_before": not_before, "expires_at": expires_at}, effective_now):
        raise _invalid(
            "effective_now is outside the delegation window", "snapshot_stale"
        )

    # rank 11 AUTHORIZATION_WIDENING: a missing or null parent still takes
    # part, and only a null parent leaves the child unconstrained.
    if parent_scope is not None:
        if child_scope is None:
            raise _invalid("child DataScope drops the parent DataScope", "forbidden")
        if canonicalize(child_scope) != canonicalize(parent_scope) and not _is_data_scope_narrowing(
            child_scope, parent_scope
        ):
            raise _invalid("child DataScope widens the parent DataScope", "forbidden")
    if parent_constraints is not None:
        if child_constraints is None:
            raise _invalid(
                "child resource_constraints drop the parent resource_constraints",
                "forbidden",
            )
        if canonicalize(child_constraints) != canonicalize(parent_constraints) and not _is_expr_and_narrowing(
            child_constraints, parent_constraints
        ):
            raise _invalid(
                "child resource_constraints widen the parent resource_constraints",
                "forbidden",
            )

    subject = {
        "data_scope": child_scope,
        "resource_constraints": child_constraints,
    }
    return _success("delegation_constraints_validate", subject)


def _require_head_digests(head: Mapping[str, Any]) -> None:
    body = {
        key: copy.deepcopy(item)
        for key, item in head.items()
        if key not in ("head_digest", "head_signatures")
    }
    if head["head_digest"] != _digest(POLICY_HEAD_DOMAIN, body):
        raise _invalid("head_digest does not match its preimage", "integrity_error")
    if head["composition_digest"] != _digest(
        POLICY_COMPOSITION_DOMAIN, _composition_preimage(head)
    ):
        raise _invalid("composition_digest does not match its preimage", "integrity_error")


def _cursor_sequence(head: Mapping[str, Any]) -> int:
    cursor = head["revocation_cursor"]
    prefix = f"rev:{head['scope']['scope_key']}:"
    if not cursor.startswith(prefix):
        raise _invalid(
            "revocation_cursor scope does not match the head scope", "integrity_error"
        )
    sequence = cursor[len(prefix) :]
    if CURSOR_SEQUENCE.fullmatch(sequence) is None:
        raise _invalid("revocation_cursor sequence is not canonical", "integrity_error")
    return int(sequence)


def _policy_head_validate(request: dict[str, Any]) -> dict[str, Any]:
    value = request["value"]
    bundle = request.get("bundle")
    checkpoint = request.get("checkpoint")
    previous = request.get("previous")

    # rank 3 extension: every PolicyScope of the request must be self-consistent.
    _require_scope_key(value["scope"])
    if previous is not None:
        _require_scope_key(previous["scope"])
    if bundle is not None:
        _require_scope_key(bundle["scope"])
    if checkpoint is not None and checkpoint.get("scope") is not None:
        _require_scope_key(checkpoint["scope"])

    # rank 6 CROSS_SCOPE_SOURCE: digests, dependency layers, revocation cursor
    # scope, the head/bundle binding and the recovery checkpoint.
    _require_head_digests(value)
    _require_dependency_layers(value["scope"], value["policy_dependencies"])
    _cursor_sequence(value)
    if previous is not None:
        _require_head_digests(previous)
        _require_dependency_layers(previous["scope"], previous["policy_dependencies"])
        _cursor_sequence(previous)
    if bundle is not None:
        for field in (
            "scope",
            "policy_revision",
            "content_digest",
            "composition_digest",
            "rbac_compiler_owner",
            "rbac_compiler_version",
            "rbac_compiler_revision",
            "policy_dependencies",
        ):
            if bundle[field] != value[field]:
                raise _invalid(
                    f"head {field} differs from the bundle", "integrity_error"
                )
    if checkpoint is not None:
        for field in (
            "composition_digest",
            "rbac_compiler_owner",
            "rbac_compiler_version",
            "rbac_compiler_revision",
            "policy_dependencies",
            "content_digest",
            "policy_revision",
            "scope",
        ):
            if field in checkpoint and checkpoint[field] != value[field]:
                raise _invalid(
                    f"checkpoint {field} differs from the head", "integrity_error"
                )

    # rank 9 REVISION_MONOTONICITY.
    if previous is not None:
        if not _same_scope(value["scope"], previous["scope"]):
            raise _invalid("head scope changed", "revision_conflict")
        current = int(value["head_revision"])
        prior = int(previous["head_revision"])
        if current == prior:
            # An idempotent replay is the complete canonical equality of both
            # heads; any difference at the same revision is a conflict.
            if canonicalize(value) != canonicalize(previous):
                raise _invalid(
                    "head differs from the previous head at the same revision",
                    "revision_conflict",
                )
        elif current != prior + 1:
            raise _invalid(
                "head_revision must strictly follow the previous head_revision",
                "revision_conflict",
            )
        if int(value["policy_revision"]) < int(previous["policy_revision"]):
            raise _invalid("policy_revision regressed", "revision_conflict")
        if value["policy_revision"] == previous["policy_revision"]:
            if value["content_digest"] != previous["content_digest"]:
                raise _invalid(
                    "content_digest changed at the same policy_revision",
                    "revision_conflict",
                )
            for field in (
                "composition_digest",
                "rbac_compiler_owner",
                "rbac_compiler_version",
                "rbac_compiler_revision",
                "policy_dependencies",
            ):
                if value[field] != previous[field]:
                    raise _invalid(
                        f"tombstone head changes {field}", "revision_conflict"
                    )
        if int(value["rbac_compiler_revision"]) < int(previous["rbac_compiler_revision"]):
            raise _invalid("rbac_compiler_revision regressed", "revision_conflict")
        if _cursor_sequence(value) < _cursor_sequence(previous):
            raise _invalid("revocation_cursor regressed", "revision_conflict")
        if value["updated_at"] < previous["updated_at"]:
            raise _invalid("updated_at regressed", "revision_conflict")

    return _success("policy_head_validate", copy.deepcopy(value), digest=value["head_digest"])


def _authorization_data_scope_validate(
    request: dict[str, Any], *, clock: Callable[[], float]
) -> dict[str, Any]:
    value = request["value"]
    effective_action = request["effective_action"]
    descriptor = request["resource_descriptor"]
    declared_fields = request["declared_fields"]
    expected_instance = request["expected_resource_instance_digest"]
    type_map = _normalize_type_map(request["resource_attribute_type_map"])
    effective_now = request["effective_now"]

    # rank 3-5: structural normalization of the DataScope and the projection.
    data_scope = (
        _normalize_data_scope_structure(value["data_scope"], type_map, clock=clock)
        if value["data_scope"] is not None
        else None
    )
    projection = _normalize_projection(value["field_projection"])

    # rank 6 CROSS_SCOPE_SOURCE: every cross-object binding of this request.
    action = _normalize_effective_action(effective_action)
    if value["action"] != action["action"]:
        raise _invalid(
            "AuthorizationScope action differs from the effective action",
            "integrity_error",
        )
    resource = value["resource"]
    if (
        resource["resource_type"] != action["resource_type"]
        or resource["resource_type"] != descriptor["resource_type"]
    ):
        raise _invalid(
            "resource_type differs across the scope, the effective action and the descriptor",
            "integrity_error",
        )
    selector = resource["selector"]
    if selector["kind"] == "COLLECTION":
        if selector["resource_instance_digest"] is not None or expected_instance is not None:
            raise _invalid(
                "COLLECTION selector cannot bind a resource instance", "integrity_error"
            )
    else:
        if selector["resource_instance_digest"] is None or expected_instance is None:
            raise _invalid(
                "INSTANCE selector requires a resource instance digest",
                "integrity_error",
            )
        if selector["resource_instance_digest"] != expected_instance:
            raise _invalid(
                "resource instance digest does not match the expected instance",
                "integrity_error",
            )
        if "resource-instance-digest-v1" not in descriptor["data_scope_features"]:
            raise _invalid(
                "INSTANCE selector requires resource-instance-digest-v1",
                "integrity_error",
            )
    if (value["data_scope"] is None) != (value["data_scope_digest"] is None):
        raise _invalid(
            "data_scope and data_scope_digest must be paired", "integrity_error"
        )
    if (value["field_projection"] is None) != (value["field_projection_digest"] is None):
        raise _invalid(
            "field_projection and field_projection_digest must be paired",
            "integrity_error",
        )
    if data_scope is not None:
        if set(type_map) != _resource_attribute_names(data_scope["expression"]):
            raise _invalid(
                "resource_attribute_type_map keys must exactly equal RESOURCE_ATTRIBUTE names",
                "integrity_error",
            )
        _require_data_scope_relations(data_scope)
        if value["data_scope_digest"] != data_scope["scope_digest"]:
            raise _invalid(
                "data_scope_digest does not match the DataScope scope_digest",
                "integrity_error",
            )
        if data_scope["resource_type"] != action["resource_type"]:
            raise _invalid(
                "DataScope resource_type differs from the effective action",
                "integrity_error",
            )
    if projection is not None:
        if value["field_projection_digest"] != _digest(
            _catalog()["field_projection_digest_domain"], projection
        ):
            raise _invalid(
                "field_projection_digest does not match the projection",
                "integrity_error",
            )
        if not set(projection["fields"]).issubset(set(declared_fields)):
            raise _invalid(
                "AuthorizationScope projects an undeclared field", "integrity_error"
            )

    # rank 10 MATERIAL_TIME_WINDOW.
    if not _time_valid({"not_before": None, "expires_at": value["not_after"]}, effective_now):
        raise _invalid(
            "effective_now is outside the authorization window", "snapshot_stale"
        )

    # rank 11 AUTHORIZATION_WIDENING: the scope must not be weaker than the
    # signed effective action it is evaluated against.
    if CATEGORY_RANK[value["effective_freshness_class"]] < CATEGORY_RANK[action["effective_category"]]:
        raise _invalid(
            "AuthorizationScope lowers the effective freshness class", "forbidden"
        )
    if action["effective_category"] == "CRITICAL_APPROVAL" and not value["approval_required"]:
        raise _invalid("CRITICAL_APPROVAL scope must require approval", "forbidden")

    subject = copy.deepcopy(value)
    subject["data_scope"] = data_scope
    subject["field_projection"] = projection
    return _success(
        "authorization_data_scope_validate",
        subject,
        digest=_digest(_catalog()["authorization_scope_digest_domain"], subject),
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


def _condition_expr_nodes(conditions: Any) -> int:
    """Count "op" nodes of one rule condition, recursing only along args."""

    if not isinstance(conditions, dict):
        return 0
    return (1 if "op" in conditions else 0) + sum(
        _condition_expr_nodes(item) for item in conditions.get("args", [])
    )


def _rbac_input_totals(rbac_inputs: list[dict[str, Any]]) -> tuple[int, int]:
    """Return flattened (permissions, bindings) totals over every rbac_input."""

    permissions = sum(
        len(role["permissions"]) for item in rbac_inputs for role in item["role_definitions"]
    )
    return permissions, sum(len(item["role_bindings"]) for item in rbac_inputs)


def _bundle_work_inputs(
    operation: str, request: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (rules, effective_actions) measured by the S05-04 work formula."""

    if operation in {"policy_bundle_self_validate", "policy_fragment_digest"}:
        subject = [request["value"]]
    else:
        # compile and provenance both measure the fragments of their input.
        subject = request["value"]["fragments"]
    rules = [rule for fragment in subject for rule in fragment["rules"]]
    actions = [action for fragment in subject for action in fragment["effective_actions"]]
    return rules, actions


def _bundle_rule_actions(operation: str, request: dict[str, Any]) -> int:
    rules, _ = _bundle_work_inputs(operation, request)
    return sum(len(rule["actions"]) for rule in rules)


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
    if operation == "policy_fragment_digest":
        # The frozen three-end formula counts every rule action as a relation
        # edge for all four S05-04 operations (dependencies, manifest actions
        # and RBAC inputs simply do not exist in a bare fragment).
        return _bundle_rule_actions(operation, request)
    if operation == "policy_bundle_self_validate":
        bundle = request["value"]
        return len(bundle["policy_dependencies"]) + _bundle_rule_actions(operation, request)
    if operation == "policy_decision":
        # The decision measures its bundle with the frozen S05-04 formula.
        bundle = request["value"]
        return len(bundle["policy_dependencies"]) + sum(
            len(rule["actions"]) for rule in bundle["rules"]
        )
    if operation == "policy_head_validate":
        # bundle.policy_dependencies must equal value.policy_dependencies and
        # is therefore never counted as a second set of relation edges.
        return len(request["value"]["policy_dependencies"]) + sum(
            len(request[member]["policy_dependencies"])
            for member in ("previous", "checkpoint")
            if request.get(member) is not None
        )
    if operation in {"policy_bundle_compile", "policy_bundle_provenance_validate"}:
        if operation == "policy_bundle_compile":
            dependencies = len(request["value"]["policy_dependencies"])
            manifest_actions = len(request["value"]["manifest_actions"])
            rbac_inputs = request["value"]["rbac_inputs"]
        else:
            context = request["value"]
            dependencies = len(context["bundle"]["policy_dependencies"])
            manifest_actions = len(context["manifest_actions"])
            rbac_inputs = context["rbac_inputs"]
        permissions, bindings = _rbac_input_totals(rbac_inputs)
        return (
            dependencies
            + _bundle_rule_actions(operation, request)
            + manifest_actions
            + permissions
            + bindings * permissions
        )
    return 0


def _work_units(operation: str, request: dict[str, Any]) -> int:
    rule_count = 0
    effective_action_count = 0
    expr_nodes = _policy_expr_nodes(request)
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
    elif operation in {
        "policy_fragment_digest",
        "policy_bundle_self_validate",
        "policy_bundle_compile",
        "policy_bundle_provenance_validate",
    }:
        rules, actions = _bundle_work_inputs(operation, request)
        rule_count = len(rules)
        effective_action_count = len(actions)
        expr_nodes = sum(
            _condition_expr_nodes(rule["conditions"])
            for rule in rules
            if rule["conditions"] is not None
        )
    elif operation == "policy_decision":
        # Only rule conditions count as policy expression nodes; the optional
        # authorization_baseline is measured by json_nodes alone.
        rules = request["value"]["rules"]
        rule_count = len(rules)
        effective_action_count = len(request["value"]["effective_actions"])
        expr_nodes = sum(
            _condition_expr_nodes(rule["conditions"])
            for rule in rules
            if rule["conditions"] is not None
        )
    elif operation == "policy_head_validate":
        bundle = request.get("bundle")
        if bundle is not None:
            rule_count = len(bundle["rules"])
            effective_action_count = len(bundle["effective_actions"])
    return (
        _node_count(request)
        + expr_nodes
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
    before_execution: Callable[[], None] | None = None,
    after_authorization: Callable[[], Any] | None = None,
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
        if operation != "policy_decision" and before_execution is not None:
            # Every predicate before RUNTIME_INTERNAL_FAILURE has passed, so a
            # callback exception maps to the rejected "internal" result.
            before_execution()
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
        if operation == "policy_fragment_digest":
            return finish(_policy_fragment_digest(request, clock=clock))
        if operation == "policy_bundle_self_validate":
            return finish(_policy_bundle_self_validate(request, clock=clock))
        if operation == "policy_bundle_compile":
            return finish(_policy_bundle_compile(request, clock=clock))
        if operation == "policy_bundle_provenance_validate":
            return finish(_policy_bundle_provenance_validate(request, clock=clock))
        if operation == "policy_decision":
            if after_authorization is not None:
                return finish(
                    _policy_decision(
                        request, clock=clock, fault_reader=after_authorization
                    )
                )
            if before_execution is not None:
                def deferred_before_execution() -> None:
                    before_execution()

                return finish(
                    _policy_decision(
                        request, clock=clock, fault_reader=deferred_before_execution
                    )
                )
            return finish(_policy_decision(request, clock=clock))
        if operation == "policy_head_validate":
            return finish(_policy_head_validate(request))
        if operation == "delegation_constraints_validate":
            return finish(_delegation_constraints_validate(request, clock=clock))
        if operation == "authorization_data_scope_validate":
            return finish(_authorization_data_scope_validate(request, clock=clock))
        raise _invalid("routed operation has no implementation")
    except ContractError as error:
        result = _rejected(operation, error.error_code)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        result = _rejected(operation, "invalid_request")
    except Exception:
        result = _rejected(operation, "internal")
    _validate_schema(result, "PolicyOperationResult")
    return result


def create_policy_operation_dispatcher(
    before_execution: Callable[[], None] | None = None,
    after_authorization: Callable[[], Any] | None = None,
) -> Callable[[bytes], dict[str, Any]]:
    """Build a stateless dispatcher with explicit per-instance hooks.

    `before_execution` runs after schema, aggregate-structure and budget checks
    and before semantic evaluation of a non-decision operation. For
    `policy_decision`, `after_authorization` (or a supplied `before_execution`
    fallback) runs after rank 11 and before rank 12. The package-root public
    entry is not changed and uses no hook or shared fault state.
    """

    def dispatch(raw_bytes: bytes) -> dict[str, Any]:
        if not isinstance(raw_bytes, bytes):
            raise TypeError("execute_policy_operation accepts raw UTF-8 bytes only")
        if _TEST_CLOCK is None:
            return _execute_policy_operation(
                raw_bytes,
                before_execution=before_execution,
                after_authorization=after_authorization,
            )
        return _execute_policy_operation(
            raw_bytes,
            clock=_TEST_CLOCK,
            before_execution=before_execution,
            after_authorization=after_authorization,
        )

    return dispatch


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
