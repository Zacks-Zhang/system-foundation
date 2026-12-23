from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import time
from functools import lru_cache
from typing import Any, Callable, Iterable, Mapping

from ._generated._constants import (
    AUTHORIZATION_SCOPE_DIGEST_DOMAIN,
    EFFECTIVE_ACTION_DIGEST_DOMAIN,
    FIELD_PROJECTION_DIGEST_DOMAIN,
    MANIFEST_SET_DIGEST_DOMAIN,
)
from .contract import (
    ContractError,
    _catalog,
    _validate_schema as _validate_packaged_schema,
    _validator as _packaged_validator,
    NUMBER_TOKEN,
    canonicalize,
    contains_unsafe_number,
    parse_json,
)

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
POLICY_SOURCE_DIGEST_DOMAIN = "omni.foundation.policy-source.v1"
POLICY_COMPOSITION_DIGEST_DOMAIN = "omni.foundation.policy-composition.v1"
POLICY_RBAC_INPUTS_DIGEST_DOMAIN = "omni.foundation.policy-rbac-inputs.v1"
POLICY_FRAGMENT_DIGEST_DOMAIN = "omni.foundation.policy-fragment.v1"
POLICY_BUNDLE_DIGEST_DOMAIN = "omni.foundation.policy-bundle.v1"
POLICY_PROVENANCE_PROOF_SCHEMA = "omni.foundation.policy-provenance-proof.v1"
POLICY_HEAD_DIGEST_DOMAIN = "omni.foundation.policy-head.v1"
POLICY_DECISION_DIGEST_DOMAIN = "omni.foundation.policy-decision.v1"
RBAC_INPUT_DIGEST_DOMAIN = "omni.foundation.rbac-input.v1"
RBAC_RULE_ID_DIGEST_DOMAIN = "omni.foundation.rbac-rule-id.v1"
CATEGORY_RANK = {
    "PUBLIC_NONSECURITY": 0,
    "LOCAL_READ": 1,
    "LOCAL_WRITE": 2,
    "FRESH_SENSITIVE": 3,
    "CRITICAL_APPROVAL": 4,
}
APPROVAL_FEATURE = "approval-grant-v1"
# Members that must agree before two descriptors of one action may merge.
DESCRIPTOR_BINDING_FIELDS = (
    "manifest_digest",
    "approval_template_id",
    "approval_template_revision",
)
# A merged CRITICAL_APPROVAL descriptor must carry a complete approval path.
CRITICAL_APPROVAL_FIELDS = (
    "approval_template_id",
    "approval_template_revision",
    "oa_capability",
    "approval_request_action",
    "approval_request_field_projection",
)
FRAGMENT_BUNDLE_OPERATIONS = (
    "policy_fragment_digest",
    "policy_bundle_self_validate",
    "policy_bundle_compile",
    "policy_bundle_provenance_validate",
)
SOURCE_MEMBERS = ("role_definition", "role_binding", "permission", "direct_rule")
DIRECT_SOURCE_FIELDS = (
    "source_role_binding_id",
    "source_role_binding_revision",
    "source_role_definition_revision",
    "source_permission_id",
)


class _DecisionEvaluationError(Exception):
    """A rank-12 condition evaluation failure with a closed error string."""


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


def _validate_schema(value: Any, title: str) -> None:
    _validate_packaged_schema(value, title)


def _domain_hex(domain: str, value: Any) -> str:
    canonical = canonicalize(value)
    return hashlib.sha256(domain.encode("ascii") + b"\x00" + canonical).hexdigest()


def _digest(domain: str, value: Any) -> str:
    return "sha256:" + _domain_hex(domain, value)


def _canonical_sorted(values: Iterable[Any]) -> list[Any]:
    return sorted(values, key=canonicalize)


def _scope_key(scope: dict[str, Any]) -> str:
    return {
        "GLOBAL": "global",
        "TENANT": f"tenant:{scope['tenant_id']}",
        "CALLER": f"caller:{scope['tenant_id']}:{scope['caller_id']}",
    }[scope["scope_type"]]


def _check_scope(scope: dict[str, Any]) -> dict[str, Any]:
    """Reject a PolicyScope whose fields and scope_key disagree."""

    expected_fields = {
        "GLOBAL": (None, None),
        "TENANT": (scope["tenant_id"], None),
        "CALLER": (scope["tenant_id"], scope["caller_id"]),
    }[scope["scope_type"]]
    if (
        (scope["tenant_id"], scope["caller_id"]) != expected_fields
        or scope["scope_key"] != _scope_key(scope)
    ):
        raise _invalid("PolicyScope fields and scope_key disagree")
    return scope


def _scope_equal(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    return all(
        left[key] == right[key]
        for key in ("scope_type", "tenant_id", "caller_id", "scope_key")
    )


def _scope_applies(source: Mapping[str, Any], target: Mapping[str, Any]) -> bool:
    """Whether a dependency scope may contribute to the target scope."""

    if source["scope_type"] == "GLOBAL":
        return True
    if source["scope_type"] == "TENANT":
        return target["scope_type"] != "GLOBAL" and source["tenant_id"] == target["tenant_id"]
    return (
        target["scope_type"] == "CALLER"
        and source["tenant_id"] == target["tenant_id"]
        and source["caller_id"] == target["caller_id"]
    )


def _time_valid(item: Mapping[str, Any], effective_now: str) -> bool:
    not_before = item["not_before"]
    expires_at = item["expires_at"]
    return (not_before is None or not_before <= effective_now) and (
        expires_at is None or effective_now < expires_at
    )


def _reject_duplicates(items: list[dict[str, Any]], identity: str, label: str) -> None:
    """Reject exact duplicates and same-identity conflicts inside one set."""

    bodies: dict[str, bytes] = {}
    for item in items:
        key = item[identity]
        body = canonicalize(item)
        if key in bodies:
            if bodies[key] == body:
                raise _invalid(f"duplicate {label} element: {key}")
            raise _invalid(f"conflicting {label} identity: {key}")
        bodies[key] = body


def _role_index(role_definitions: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {role["role_id"]: role for role in role_definitions}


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
        # Without a type map the attribute stays an unbound sentinel; the
        # signature matcher treats it as compatible with exactly one expected
        # operand type. Callers that own a map still require every name.
        if resource_attribute_types is None:
            return RESOURCE_ATTRIBUTE_UNBOUND
        if name not in resource_attribute_types:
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


def _normalize_data_scope_for_request(
    value: Any,
    type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    # S05-03 shares one resource_attribute_type_map across the whole request, so
    # unused keys are legal here; every referenced name must still be declared
    # or _normalize_data_scope rejects it as invalid_request.
    names = _resource_attribute_names(value["expression"])
    return _normalize_data_scope(
        value,
        {name: type_map[name] for name in names if name in type_map},
        clock=clock,
    )


def _normalize_permission(
    permission: dict[str, Any],
    type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    """Normalize the permission members shared by permissions and rules."""

    normalized = copy.deepcopy(permission)
    normalized["actions"] = _canonical_sorted(permission["actions"])
    normalized["resource_types"] = _canonical_sorted(permission["resource_types"])
    normalized["conditions"] = (
        None
        if permission["conditions"] is None
        else _normalize_policy_expr(permission["conditions"], type_map, clock=clock)
    )
    normalized["data_scope"] = (
        None
        if permission["data_scope"] is None
        else _normalize_data_scope_for_request(permission["data_scope"], type_map, clock=clock)
    )
    normalized["field_projection"] = (
        None
        if permission["field_projection"] is None
        else {"fields": _canonical_sorted(permission["field_projection"]["fields"])}
    )
    return normalized


def _normalize_role_definition(
    role_definition: dict[str, Any],
    type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    # permissions carries no x-unordered marker in the generated schema, so its
    # declared order is digest-significant; only the members inside each
    # permission (and their x-unordered arrays) are normalized.
    normalized = copy.deepcopy(role_definition)
    normalized["permissions"] = [
        _normalize_permission(permission, type_map, clock=clock)
        for permission in role_definition["permissions"]
    ]
    return normalized


def _normalize_data_scope_view(
    value: Any,
    type_map: Mapping[str, str] | None,
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    """Normalize one rule DataScope.

    Feature names and the source-derived feature closure always apply. The
    RESOURCE_ATTRIBUTE bindings and the scope_digest preimage are verified
    only when the operation carries a type map (compile/provenance); fragment
    digest and self validation have no reader type map, so attributes stay
    unbound and the scope digest is not recomputed.
    """

    started = clock()
    scope = copy.deepcopy(value)
    required = _canonical_sorted(scope["required_features"])
    if len(required) != len(set(required)):
        raise _invalid("required_features must be unique")
    if any(FEATURE.fullmatch(item) is None or item not in _supported_features() for item in required):
        raise _invalid("required_features contains an unsupported feature")
    expression = _normalize_expr(scope["expression"], type_map, data_scope=True)
    _walk_expr(expression, type_map, data_scope=True)
    if _source_features(expression) != set(required):
        raise _invalid(
            "DataScope required_features do not match expression semantics",
            "integrity_error",
        )
    scope["expression"] = expression
    scope["required_features"] = required
    if type_map is not None:
        body = {key: item for key, item in scope.items() if key != "scope_digest"}
        if scope["scope_digest"] != _digest("omni.foundation.data-scope.v1", body):
            raise _invalid("DataScope scope_digest does not match its body", "integrity_error")
    _enforce_local_budget(
        "DataScope",
        _instruction_count(expression),
        _elapsed_ms(started, clock),
    )
    return scope


def _normalize_projection(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    return {"fields": _canonical_sorted(value["fields"])}


def _normalize_rule(
    rule: dict[str, Any],
    type_map: Mapping[str, str] | None,
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    # A rule carries the permission members plus its own unordered sets. An
    # omitted optional module_ids is normalized to the explicit empty set, the
    # same shape compiled rules carry. A None type map leaves
    # RESOURCE_ATTRIBUTE references unbound (see _normalize_data_scope_view).
    normalized = copy.deepcopy(rule)
    normalized["actions"] = _canonical_sorted(rule["actions"])
    normalized["resource_types"] = _canonical_sorted(rule["resource_types"])
    normalized["module_ids"] = _canonical_sorted(rule.get("module_ids", []))
    normalized["required_features"] = _canonical_sorted(rule["required_features"])
    normalized["conditions"] = (
        None
        if rule["conditions"] is None
        else _normalize_policy_expr(rule["conditions"], type_map, clock=clock)
    )
    normalized["data_scope"] = (
        None
        if rule["data_scope"] is None
        else _normalize_data_scope_view(rule["data_scope"], type_map, clock=clock)
    )
    normalized["field_projection"] = _normalize_projection(rule["field_projection"])
    return normalized


def _normalize_effective_action(descriptor: dict[str, Any]) -> dict[str, Any]:
    """Normalize the unordered projection, then verify the descriptor digest."""

    normalized = copy.deepcopy(descriptor)
    projection = descriptor["approval_request_field_projection"]
    if projection is not None:
        normalized["approval_request_field_projection"] = {
            "fields": _canonical_sorted(projection["fields"])
        }
    body = {key: value for key, value in normalized.items() if key != "action_descriptor_digest"}
    if descriptor["action_descriptor_digest"] != _digest(EFFECTIVE_ACTION_DIGEST_DOMAIN, body):
        raise _invalid("action_descriptor_digest does not match its body", "integrity_error")
    return normalized


def _check_binding_relations(
    role_definitions: list[dict[str, Any]],
    bindings: list[dict[str, Any]],
) -> None:
    """OBJECT_RELATION precedes the revision check for the given bindings."""

    index = _role_index(role_definitions)
    for binding in bindings:
        if binding["role_id"] not in index:
            raise _invalid(
                f"role binding references an unknown role: {binding['role_id']}",
                "integrity_error",
            )
    for binding in bindings:
        if binding["role_definition_revision"] != index[binding["role_id"]]["role_revision"]:
            raise _invalid(
                f"role binding revision differs from its role definition: {binding['role_binding_id']}"
            )


def _check_cross_scope(scopes: list[dict[str, Any]], scope: Mapping[str, Any], label: str) -> None:
    """CROSS_SCOPE_SOURCE: every referenced scope must equal the request scope."""

    for item in scopes:
        if not _scope_equal(item, scope):
            raise _invalid(f"{label} differs from the request scope", "integrity_error")


def _policy_source_preimage(
    permission: dict[str, Any],
    role_binding: dict[str, Any],
    role_definition: dict[str, Any],
    scope: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "permission": permission,
        "role_binding": role_binding,
        "role_definition": role_definition,
        "scope": scope,
    }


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


def _policy_source_digest(
    request: dict[str, Any],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    operation = "policy_source_digest"
    scope = _check_scope(request["scope"])
    role_definition = request["role_definition"]
    role_binding = request["role_binding"]
    permission = request["permission"]
    direct_rule = request["direct_rule"]
    if request["source_kind"] == "ROLE_BINDING":
        if direct_rule is not None or any(
            item is None for item in (role_definition, role_binding, permission)
        ):
            raise _invalid("ROLE_BINDING source requires exactly role_definition, role_binding and permission")
        _reject_duplicates(role_definition["permissions"], "permission_id", "permission")
    elif any(item is not None for item in (role_definition, role_binding, permission)) or direct_rule is None:
        raise _invalid("DIRECT source requires exactly direct_rule")
    type_map = _normalize_type_map(request["resource_attribute_type_map"])
    if direct_rule is not None:
        _check_cross_scope([direct_rule["source_scope"]], scope, "direct_rule.source_scope")
        normalized_rule = _normalize_rule(direct_rule, type_map, clock=clock)
        # A DIRECT rule cannot carry its own digest: the supplied value is
        # neither digested nor compared, and the preimage always carries null.
        normalized_rule["source_digest"] = None
        if direct_rule["rule_origin"] != "DIRECT":
            raise _invalid("direct_rule.rule_origin must be DIRECT", "integrity_error")
        if any(direct_rule[key] is not None for key in DIRECT_SOURCE_FIELDS):
            raise _invalid("direct_rule must not carry ROLE_BINDING provenance", "integrity_error")
        if direct_rule["source_revision"] != direct_rule["rule_revision"]:
            raise _invalid("direct_rule.source_revision differs from rule_revision", "integrity_error")
        preimage = {"direct_rule": normalized_rule, "scope": scope}
        return _success(operation, preimage, digest=_digest(POLICY_SOURCE_DIGEST_DOMAIN, preimage))
    _check_cross_scope(
        [role_definition["scope"], role_binding["scope"]],
        scope,
        "role_definition/role_binding scope",
    )
    normalized_permission = _normalize_permission(permission, type_map, clock=clock)
    if role_binding["role_id"] != role_definition["role_id"]:
        raise _invalid("role_binding.role_id differs from role_definition.role_id", "integrity_error")
    member = next(
        (
            item
            for item in role_definition["permissions"]
            if item["permission_id"] == permission["permission_id"]
        ),
        None,
    )
    if member is None:
        raise _invalid("permission is not a member of role_definition.permissions", "integrity_error")
    if canonicalize(_normalize_permission(member, type_map, clock=clock)) != canonicalize(
        normalized_permission
    ):
        raise _invalid(
            "permission differs from the role_definition member with the same permission_id",
            "integrity_error",
        )
    if role_binding["role_definition_revision"] != role_definition["role_revision"]:
        raise _invalid("role_binding.role_definition_revision differs from role_definition.role_revision")
    preimage = _policy_source_preimage(
        normalized_permission,
        copy.deepcopy(role_binding),
        _normalize_role_definition(role_definition, type_map, clock=clock),
        scope,
    )
    return _success(operation, preimage, digest=_digest(POLICY_SOURCE_DIGEST_DOMAIN, preimage))


def _policy_composition_digest(request: dict[str, Any]) -> dict[str, Any]:
    operation = "policy_composition_digest"
    scope = _check_scope(request["scope"])
    dependencies = request["policy_dependencies"]
    for dependency in dependencies:
        _check_scope(dependency["scope"])
    ranks = [
        (SCOPE_RANK[item["scope"]["scope_type"]], item["scope"]["scope_key"])
        for item in dependencies
    ]
    if any(left >= right for left, right in zip(ranks, ranks[1:])):
        raise _invalid("policy_dependencies must be strictly ordered by scope rank then scope_key")
    for dependency in dependencies:
        if not _scope_applies(dependency["scope"], scope):
            raise _invalid(
                "policy dependency scope does not apply to the request scope",
                "integrity_error",
            )
    preimage = {
        "policy_dependencies": dependencies,
        "rbac_compiler_owner": request["rbac_compiler_owner"],
        "rbac_compiler_revision": request["rbac_compiler_revision"],
        "rbac_compiler_version": request["rbac_compiler_version"],
        "scope": scope,
    }
    return _success(operation, preimage, digest=_digest(POLICY_COMPOSITION_DIGEST_DOMAIN, preimage))


def _policy_rbac_inputs_digest(
    request: dict[str, Any],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    operation = "policy_rbac_inputs_digest"
    type_map = _normalize_type_map(request["resource_attribute_type_map"])
    normalized_inputs: list[dict[str, Any]] = []
    seen_scopes: list[dict[str, Any]] = []
    for source in request["inputs"]:
        scope = _check_scope(source["scope"])
        if any(_scope_equal(scope, seen) for seen in seen_scopes):
            raise _invalid("rbac inputs must have distinct scopes")
        seen_scopes.append(scope)
        normalized_inputs.append(_normalize_rbac_input(source, type_map, clock=clock))
    normalized_inputs.sort(
        key=lambda item: (SCOPE_RANK[item["scope"]["scope_type"]], item["scope"]["scope_key"])
    )
    return _success(
        operation,
        normalized_inputs,
        digest=_digest(POLICY_RBAC_INPUTS_DIGEST_DOMAIN, normalized_inputs),
    )


def _compile_rule(
    permission: dict[str, Any],
    role_binding: dict[str, Any],
    role_definition: dict[str, Any],
    scope: Mapping[str, Any],
) -> dict[str, Any]:
    rule_id_body = {
        "scope_key": scope["scope_key"],
        "role_binding_id": role_binding["role_binding_id"],
        "role_binding_revision": role_binding["role_binding_revision"],
        "role_id": role_binding["role_id"],
        "role_definition_revision": role_binding["role_definition_revision"],
        "permission_id": permission["permission_id"],
    }
    required_features = {"policy-rbac-v1"}
    if permission["conditions"] is not None or permission["data_scope"] is not None:
        required_features.add("policy-ast-v1")
    if permission["data_scope"] is not None:
        required_features.update(permission["data_scope"]["required_features"])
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
        "principal_selector": copy.deepcopy(role_binding["principal_selector"]),
        "required_features": _canonical_sorted(required_features),
        "resource_types": permission["resource_types"],
        "rule_id": "rb-" + _domain_hex(RBAC_RULE_ID_DIGEST_DOMAIN, rule_id_body),
        "rule_origin": "ROLE_BINDING",
        "rule_revision": role_binding["role_binding_revision"],
        "source_digest": _digest(
            POLICY_SOURCE_DIGEST_DOMAIN,
            _policy_source_preimage(permission, role_binding, role_definition, scope),
        ),
        "source_permission_id": permission["permission_id"],
        "source_revision": role_binding["role_binding_revision"],
        "source_role_binding_id": role_binding["role_binding_id"],
        "source_role_binding_revision": role_binding["role_binding_revision"],
        "source_role_definition_revision": role_binding["role_definition_revision"],
        "source_scope": copy.deepcopy(role_binding["scope"]),
    }


def _policy_rbac_compile(
    request: dict[str, Any],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    operation = "policy_rbac_compile"
    scope = _check_scope(request["scope"])
    role_definitions = request["role_definitions"]
    role_bindings = request["role_bindings"]
    _reject_duplicates(role_definitions, "role_id", "role definition")
    _reject_duplicates(role_bindings, "role_binding_id", "role binding")
    for role_definition in role_definitions:
        _reject_duplicates(role_definition["permissions"], "permission_id", "permission")
    _check_cross_scope(
        [item["scope"] for item in role_definitions], scope, "role_definition.scope"
    )
    _check_cross_scope(
        [item["scope"] for item in role_bindings], scope, "role_binding.scope"
    )
    type_map = _normalize_type_map(request["resource_attribute_type_map"])
    # Action uniqueness is structural (invalid_request) and is decided over the
    # whole list before any descriptor digest is recomputed (integrity_error).
    _reject_duplicates(request["effective_actions"], "action", "effective action")
    normalized_actions: list[dict[str, Any]] = []
    for descriptor in request["effective_actions"]:
        normalized_actions.append(_normalize_effective_action(descriptor))
    normalized_definitions = [
        _normalize_role_definition(role_definition, type_map, clock=clock)
        for role_definition in role_definitions
    ]
    effective_now = request["effective_now"]
    active_bindings = [
        binding
        for binding in role_bindings
        if binding["state"] == "ACTIVE" and _time_valid(binding, effective_now)
    ]
    _check_binding_relations(role_definitions, active_bindings)
    roles = _role_index(role_definitions)
    normalized_roles = {role["role_id"]: role for role in normalized_definitions}
    rules = []
    for binding in active_bindings:
        role = roles[binding["role_id"]]
        if role["state"] != "ACTIVE" or not _time_valid(role, effective_now):
            continue
        normalized_role = normalized_roles[binding["role_id"]]
        rules.extend(
            _compile_rule(permission, binding, normalized_role, scope)
            for permission in normalized_role["permissions"]
        )
    fragment = {
        "effective_actions": _canonical_sorted(normalized_actions),
        "policy_revision": request["policy_revision"],
        "rules": _canonical_sorted(rules),
        "scope": scope,
    }
    return _success(operation, fragment, digest=_digest(POLICY_FRAGMENT_DIGEST_DOMAIN, fragment))


def _normalize_rbac_input(
    source: dict[str, Any],
    type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    """Normalize one RBAC input with the S05-03 relation rules.

    Inactive, expired or revoked history is kept in the preimage; only ACTIVE
    bindings take part in the role/revision relation checks, and no time
    filter applies (the bundle compile carries its own effective_now).
    """

    scope = _check_scope(source["scope"])
    role_definitions = source["role_definitions"]
    role_bindings = source["role_bindings"]
    _reject_duplicates(role_definitions, "role_id", "role definition")
    _reject_duplicates(role_bindings, "role_binding_id", "role binding")
    for role_definition in role_definitions:
        _reject_duplicates(role_definition["permissions"], "permission_id", "permission")
    _check_cross_scope(
        [item["scope"] for item in role_definitions], scope, "role_definition.scope"
    )
    _check_cross_scope(
        [item["scope"] for item in role_bindings], scope, "role_binding.scope"
    )
    normalized_definitions = [
        _normalize_role_definition(role_definition, type_map, clock=clock)
        for role_definition in role_definitions
    ]
    _check_binding_relations(
        role_definitions,
        [binding for binding in role_bindings if binding["state"] == "ACTIVE"],
    )
    return {
        "role_bindings": _canonical_sorted(copy.deepcopy(role_bindings)),
        "role_definitions": _canonical_sorted(normalized_definitions),
        "scope": scope,
    }


def _reject_unknown_features(features: Iterable[str], label: str) -> None:
    # The generated catalog is the only feature namespace authority. Unknown
    # names are rejected before any scope, dependency or digest evaluation.
    if any(item not in _supported_features() for item in features):
        raise _invalid(f"{label} contains an unsupported feature")


def _derived_rule_features(rule: Mapping[str, Any]) -> set[str]:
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
    if rule["rule_origin"] == "ROLE_BINDING":
        features.add("policy-rbac-v1")
        if rule["conditions"] is not None or rule["data_scope"] is not None:
            features.add("policy-ast-v1")
    for expression in (
        rule["conditions"],
        rule["data_scope"]["expression"] if rule["data_scope"] is not None else None,
    ):
        features.update(_source_features(expression))
    if rule["data_scope"] is not None:
        features.update(rule["data_scope"]["required_features"])
    if rule["effect"] == "APPROVAL_REQUIRED":
        features.add(APPROVAL_FEATURE)
    return features


def _check_rule_features(rule: Mapping[str, Any]) -> None:
    _reject_unknown_features(rule["required_features"], "rule required_features")
    if set(rule["required_features"]) != _derived_rule_features(rule):
        raise _invalid(
            "rule required_features do not match rule semantics",
            "integrity_error",
        )


def _reject_identity_conflicts(
    items: list[dict[str, Any]],
    identity: Callable[[Mapping[str, Any]], Any],
    label: str,
    *,
    integrity: bool,
) -> None:
    """Reject exact duplicates and same-identity conflicts inside one set.

    An identical duplicate is a structural invalid_request at every level; a
    conflicting body for one identity is invalid_request for a fragment and
    integrity_error once the set belongs to a bundle.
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


def _rule_identity(rule: Mapping[str, Any]) -> tuple[str, str]:
    return (rule["source_scope"]["scope_key"], rule["rule_id"])


def _normalize_effective_actions(
    descriptors: list[dict[str, Any]],
    *,
    integrity: bool,
) -> list[dict[str, Any]]:
    # Identity is settled on projection-sorted bodies before any descriptor
    # digest is recomputed, so a structural duplicate stays invalid_request
    # (the S05-03 duplicate-action-before-digest precedent).
    ordered: list[dict[str, Any]] = []
    for descriptor in descriptors:
        body = copy.deepcopy(descriptor)
        body["approval_request_field_projection"] = _normalize_projection(
            descriptor["approval_request_field_projection"]
        )
        ordered.append(body)
    _reject_identity_conflicts(
        ordered,
        lambda descriptor: descriptor["action"],
        "effective_actions",
        integrity=integrity,
    )
    return _canonical_sorted(
        [_normalize_effective_action(descriptor) for descriptor in ordered]
    )


def _normalize_fragment(
    fragment: dict[str, Any],
    type_map: Mapping[str, str] | None,
    *,
    clock: Callable[[], float],
    check_features: bool,
) -> dict[str, Any]:
    """Normalize one PolicyFragment: scope, rules, effective actions.

    Rule identity is (source_scope.scope_key, rule_id) inside the fragment.
    The feature closure is checked here for fragment digest; compile and
    provenance settle it later, after their type-map relations.
    """

    scope = _check_scope(copy.deepcopy(fragment["scope"]))
    rules: list[dict[str, Any]] = []
    for rule in fragment["rules"]:
        normalized = _normalize_rule(rule, type_map, clock=clock)
        _check_scope(normalized["source_scope"])
        rules.append(normalized)
    _reject_identity_conflicts(rules, _rule_identity, "rules", integrity=False)
    if check_features:
        for rule in rules:
            _check_rule_features(rule)
    return {
        "scope": scope,
        "policy_revision": fragment["policy_revision"],
        "rules": _canonical_sorted(rules),
        "effective_actions": _normalize_effective_actions(
            fragment["effective_actions"],
            integrity=False,
        ),
    }


def _normalize_dependencies(
    dependencies: list[dict[str, Any]],
    scope: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Require the complete GLOBAL -> TENANT -> CALLER layer below the target."""

    normalized: list[dict[str, Any]] = []
    for dependency in dependencies:
        item = copy.deepcopy(dependency)
        item["scope"] = _check_scope(item["scope"])
        normalized.append(item)
    expected = SCOPE_RANK[scope["scope_type"]] + 1
    if len(normalized) != expected:
        raise _invalid(
            "policy_dependencies must list the complete target scope layer",
            "integrity_error",
        )
    if [item["scope"]["scope_type"] for item in normalized] != [
        "GLOBAL",
        "TENANT",
        "CALLER",
    ][:expected]:
        raise _invalid(
            "policy_dependencies must follow GLOBAL, TENANT, CALLER order",
            "integrity_error",
        )
    for item in normalized:
        if not _scope_applies(item["scope"], scope):
            raise _invalid(
                "policy dependency scope does not apply to the target scope",
                "integrity_error",
            )
    return normalized


def _composition_digest(
    dependencies: list[dict[str, Any]],
    compiler: Mapping[str, Any],
    scope: Mapping[str, Any],
) -> str:
    return _digest(
        POLICY_COMPOSITION_DIGEST_DOMAIN,
        {
            "policy_dependencies": dependencies,
            "rbac_compiler_owner": compiler["rbac_compiler_owner"],
            "rbac_compiler_revision": compiler["rbac_compiler_revision"],
            "rbac_compiler_version": compiler["rbac_compiler_version"],
            "scope": scope,
        },
    )


def _manifest_set_digest(
    rules: list[dict[str, Any]],
    descriptors: list[dict[str, Any]],
    external: Mapping[str, str] | None,
) -> str:
    """Digest the exact {manifest_digest, action} union of rules and actions."""

    mapped = {descriptor["action"]: descriptor["manifest_digest"] for descriptor in descriptors}
    referenced = {action for rule in rules for action in rule["actions"]}
    if not referenced <= set(mapped):
        raise _invalid("a rule action has no EffectiveActionDescriptor", "integrity_error")
    if external is not None and dict(external) != mapped:
        raise _invalid(
            "manifest_actions must exactly equal the action mapping",
            "integrity_error",
        )
    entries = sorted({(mapped[action], action) for action in set(mapped) | referenced})
    return _digest(
        MANIFEST_SET_DIGEST_DOMAIN,
        [{"manifest_digest": digest, "action": action} for digest, action in entries],
    )


def _bundle_features(
    rules: list[dict[str, Any]],
    descriptors: list[dict[str, Any]],
) -> list[str]:
    features = {
        feature for rule in rules for feature in rule["required_features"]
    }
    if any(descriptor["effective_category"] == "CRITICAL_APPROVAL" for descriptor in descriptors):
        features.add(APPROVAL_FEATURE)
    return _canonical_sorted(features)


def _normalize_bundle(bundle: dict[str, Any], *, clock: Callable[[], float]) -> dict[str, Any]:
    """Shared self validation: structure, canonical form and every digest.

    Returns the normalized bundle (the self-validation subject) or rejects.
    Rule feature names were already checked by the caller before this ran.
    """

    scope = _check_scope(copy.deepcopy(bundle["scope"]))
    dependencies = _normalize_dependencies(bundle["policy_dependencies"], scope)
    if bundle["composition_digest"] != _composition_digest(dependencies, bundle, scope):
        raise _invalid("composition_digest does not match its preimage", "integrity_error")
    rules: list[dict[str, Any]] = []
    for rule in bundle["rules"]:
        normalized = _normalize_rule(rule, None, clock=clock)
        _check_scope(normalized["source_scope"])
        rules.append(normalized)
    _reject_identity_conflicts(rules, _rule_identity, "rules", integrity=True)
    dependency_keys = {item["scope"]["scope_key"] for item in dependencies}
    if any(rule["source_scope"]["scope_key"] not in dependency_keys for rule in rules):
        raise _invalid("rule source scope is not a bundle dependency", "integrity_error")
    for rule in rules:
        _check_rule_features(rule)
    if not bundle["not_before"] < bundle["valid_until"]:
        raise _invalid("PolicyBundle time window is empty", "integrity_error")
    for rule in rules:
        if rule["not_before"] is not None and rule["not_before"] < bundle["not_before"]:
            raise _invalid("rule not_before precedes the bundle window", "integrity_error")
        if rule["expires_at"] is not None and rule["expires_at"] > bundle["valid_until"]:
            raise _invalid("rule expires_at exceeds the bundle window", "integrity_error")
    rules = _canonical_sorted(rules)
    descriptors = _normalize_effective_actions(
        bundle["effective_actions"],
        integrity=True,
    )
    if bundle["manifest_set_digest"] != _manifest_set_digest(rules, descriptors, None):
        raise _invalid(
            "manifest_set_digest does not match the referenced action set",
            "integrity_error",
        )
    required = _bundle_features(rules, descriptors)
    if _canonical_sorted(bundle["required_features"]) != required:
        raise _invalid(
            "bundle required_features do not match rule and action semantics",
            "integrity_error",
        )
    normalized = copy.deepcopy(bundle)
    normalized.update(
        {
            "scope": scope,
            "policy_dependencies": dependencies,
            "rules": rules,
            "effective_actions": descriptors,
            "required_features": required,
        }
    )
    body = {
        key: item
        for key, item in normalized.items()
        if key not in {"content_digest", "content_signatures"}
    }
    if bundle["content_digest"] != _digest(POLICY_BUNDLE_DIGEST_DOMAIN, body):
        raise _invalid("content_digest does not match the bundle body", "integrity_error")
    return normalized


def _merge_descriptors(descriptors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge same-action descriptors: highest risk, strictest staleness.

    Descriptors arrive normalized per fragment, in dependency order. A merged
    body gets a recomputed descriptor digest; an unchanged body keeps its
    verified digest because the recomputation yields the same bytes.
    """

    merged: dict[str, dict[str, Any]] = {}
    for descriptor in descriptors:
        action = descriptor["action"]
        if action not in merged:
            merged[action] = copy.deepcopy(descriptor)
            continue
        existing = merged[action]
        if any(descriptor[field] != existing[field] for field in DESCRIPTOR_BINDING_FIELDS):
            raise _invalid(
                "one action maps to conflicting Manifest or approval bindings",
                "integrity_error",
            )
        base = (
            descriptor
            if CATEGORY_RANK[descriptor["effective_category"]]
            > CATEGORY_RANK[existing["effective_category"]]
            else existing
        )
        selected = copy.deepcopy(base)
        selected["effective_category"] = max(
            (existing["effective_category"], descriptor["effective_category"]),
            key=CATEGORY_RANK.__getitem__,
        )
        selected["effective_max_stale_ms"] = min(
            existing["effective_max_stale_ms"],
            descriptor["effective_max_stale_ms"],
        )
        body = {
            key: item
            for key, item in selected.items()
            if key != "action_descriptor_digest"
        }
        selected["action_descriptor_digest"] = _digest(EFFECTIVE_ACTION_DIGEST_DOMAIN, body)
        merged[action] = selected
    result = _canonical_sorted(list(merged.values()))
    for descriptor in result:
        if descriptor["effective_category"] == "CRITICAL_APPROVAL" and any(
            descriptor[field] is None for field in CRITICAL_APPROVAL_FIELDS
        ):
            raise _invalid(
                "CRITICAL_APPROVAL lacks its approval binding",
                "integrity_error",
            )
    return result


def _check_type_maps(
    fragments: list[dict[str, Any]],
    inputs: list[dict[str, Any]],
    resource_types: list[str],
    type_map: Mapping[str, str],
) -> None:
    """Resource types and attribute names must be declared exactly.

    A used but undeclared entry is invalid_request; a declared but unused
    entry is integrity_error (the maps are closed over actual content).
    """

    actual_types = {
        resource_type
        for fragment in fragments
        for rule in fragment["rules"]
        for resource_type in rule["resource_types"]
    }
    actual_types.update(
        descriptor["resource_type"]
        for fragment in fragments
        for descriptor in fragment["effective_actions"]
    )
    actual_names: set[str] = set()
    for fragment in fragments:
        for rule in fragment["rules"]:
            actual_names.update(_resource_attribute_names(rule["conditions"]))
            if rule["data_scope"] is not None:
                actual_names.update(
                    _resource_attribute_names(rule["data_scope"]["expression"])
                )
    for source in inputs:
        for role in source["role_definitions"]:
            for permission in role["permissions"]:
                actual_names.update(_resource_attribute_names(permission["conditions"]))
                if permission["data_scope"] is not None:
                    actual_names.update(
                        _resource_attribute_names(permission["data_scope"]["expression"])
                    )
    if not actual_types <= set(resource_types):
        raise _invalid("resource_attribute_types do not declare every used resource type")
    if not actual_names <= set(type_map):
        raise _invalid("resource_attribute_type_map does not declare every used attribute")
    if set(resource_types) != actual_types:
        raise _invalid(
            "resource_attribute_types declare unused resource types",
            "integrity_error",
        )
    if set(type_map) != actual_names:
        raise _invalid(
            "resource_attribute_type_map declares unused attributes",
            "integrity_error",
        )


def _input_window(windows: list[dict[str, Any]]) -> tuple[str, str, int]:
    if not windows or any(item["not_before"] >= item["valid_until"] for item in windows):
        raise _invalid("input_windows must be non-empty with non-empty windows")
    return (
        max(item["not_before"] for item in windows),
        min(item["valid_until"] for item in windows),
        min(item["max_stale_ms"] for item in windows),
    )


def _check_rule_sources(
    rules: list[dict[str, Any]],
    inputs: list[dict[str, Any]],
    type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> None:
    """Verify every bundle rule against its DIRECT or ROLE_BINDING source."""

    inputs_by_scope = {item["scope"]["scope_key"]: item for item in inputs}
    for rule in rules:
        scope = rule["source_scope"]
        if rule["rule_origin"] == "DIRECT":
            # A DIRECT rule cannot carry its own digest: the preimage always
            # carries null, exactly like the S05-03 policy_source_digest.
            direct = {
                key: copy.deepcopy(item)
                for key, item in rule.items()
                if key != "source_digest"
            }
            direct["source_digest"] = None
            if any(rule[field] is not None for field in DIRECT_SOURCE_FIELDS) or (
                rule["source_revision"] != rule["rule_revision"]
            ):
                raise _invalid(
                    "DIRECT rule must not carry ROLE_BINDING provenance and its "
                    "source_revision must equal rule_revision"
                )
            if rule["source_digest"] != _digest(
                POLICY_SOURCE_DIGEST_DOMAIN,
                {"direct_rule": direct, "scope": scope},
            ):
                raise _invalid(
                    "DIRECT rule source_digest does not match its preimage",
                    "integrity_error",
                )
            continue
        source = inputs_by_scope.get(scope["scope_key"])
        bindings = source["role_bindings"] if source is not None else []
        roles = source["role_definitions"] if source is not None else []
        binding = next(
            (
                item
                for item in bindings
                if item["role_binding_id"] == rule["source_role_binding_id"]
            ),
            None,
        )
        role = next(
            (
                item
                for item in roles
                if binding is not None
                and item["role_id"] == binding["role_id"]
                and item["role_revision"] == rule["source_role_definition_revision"]
            ),
            None,
        )
        permission = next(
            (
                item
                for item in (role["permissions"] if role is not None else [])
                if item["permission_id"] == rule["source_permission_id"]
            ),
            None,
        )
        if binding is None or role is None or permission is None:
            raise _invalid(
                "ROLE_BINDING rule does not resolve to its binding, role and permission",
                "integrity_error",
            )
        if (
            rule["rule_revision"] != binding["role_binding_revision"]
            or rule["source_revision"] != rule["rule_revision"]
            or rule["source_role_binding_revision"] != rule["rule_revision"]
        ):
            raise _invalid(
                "ROLE_BINDING rule revisions differ from the binding revision",
                "integrity_error",
            )
        identity = {
            "scope_key": scope["scope_key"],
            "role_binding_id": binding["role_binding_id"],
            "role_binding_revision": binding["role_binding_revision"],
            "role_id": binding["role_id"],
            "role_definition_revision": rule["source_role_definition_revision"],
            "permission_id": permission["permission_id"],
        }
        if rule["rule_id"] != "rb-" + _domain_hex(RBAC_RULE_ID_DIGEST_DOMAIN, identity):
            raise _invalid(
                "ROLE_BINDING rule_id does not match its identity preimage",
                "integrity_error",
            )
        preimage = _policy_source_preimage(
            _normalize_permission(permission, type_map, clock=clock),
            copy.deepcopy(binding),
            _normalize_role_definition(role, type_map, clock=clock),
            scope,
        )
        if rule["source_digest"] != _digest(POLICY_SOURCE_DIGEST_DOMAIN, preimage):
            raise _invalid(
                "ROLE_BINDING rule source_digest does not match its source preimage",
                "integrity_error",
            )


def _policy_fragment_digest(
    value: dict[str, Any],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    operation = "policy_fragment_digest"
    for rule in value["rules"]:
        _reject_unknown_features(rule["required_features"], "rule required_features")
    fragment = _normalize_fragment(value, None, clock=clock, check_features=True)
    return _success(
        operation,
        fragment,
        digest=_digest(POLICY_FRAGMENT_DIGEST_DOMAIN, fragment),
    )


def _policy_bundle_self_validate(
    value: dict[str, Any],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    operation = "policy_bundle_self_validate"
    _reject_unknown_features(value["required_features"], "bundle required_features")
    for rule in value["rules"]:
        _reject_unknown_features(rule["required_features"], "rule required_features")
    bundle = _normalize_bundle(value, clock=clock)
    return _success(
        operation,
        bundle,
        digest=bundle["content_digest"],
        proof_kind="SELF_ONLY",
    )


def _normalized_triple(
    fragments: list[dict[str, Any]],
    dependencies: list[dict[str, Any]],
    inputs: list[dict[str, Any]],
    type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Position-check fragments, dependencies and RBAC inputs; normalize them."""

    if not len(fragments) == len(dependencies) == len(inputs):
        raise _invalid(
            "fragments, policy_dependencies and rbac_inputs must correspond one-to-one",
            "integrity_error",
        )
    normalized_fragments: list[dict[str, Any]] = []
    normalized_inputs: list[dict[str, Any]] = []
    for fragment, dependency, source in zip(fragments, dependencies, inputs, strict=True):
        normalized = _normalize_fragment(fragment, type_map, clock=clock, check_features=False)
        if not _scope_equal(normalized["scope"], dependency["scope"]) or (
            normalized["policy_revision"] != dependency["revision"]
        ):
            raise _invalid(
                "fragment scope or revision differs from its dependency",
                "integrity_error",
            )
        if _digest(POLICY_FRAGMENT_DIGEST_DOMAIN, normalized) != dependency["digest"]:
            raise _invalid(
                "fragment digest differs from its dependency",
                "integrity_error",
            )
        rbac = _normalize_rbac_input(source, type_map, clock=clock)
        if not _scope_equal(rbac["scope"], dependency["scope"]):
            raise _invalid(
                "rbac_input scope differs from its dependency",
                "integrity_error",
            )
        if _digest(
            RBAC_INPUT_DIGEST_DOMAIN,
            {
                "role_bindings": rbac["role_bindings"],
                "role_definitions": rbac["role_definitions"],
            },
        ) != dependency["rbac_input_digest"]:
            raise _invalid(
                "rbac_input_digest differs from its dependency",
                "integrity_error",
            )
        normalized_fragments.append(normalized)
        normalized_inputs.append(rbac)
    normalized_inputs.sort(
        key=lambda item: (SCOPE_RANK[item["scope"]["scope_type"]], item["scope"]["scope_key"])
    )
    return normalized_fragments, normalized_inputs


def _policy_bundle_compile(
    value: dict[str, Any],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    operation = "policy_bundle_compile"
    type_map = _normalize_type_map(value["resource_attribute_type_map"])
    for fragment in value["fragments"]:
        for rule in fragment["rules"]:
            _reject_unknown_features(rule["required_features"], "rule required_features")
    scope = _check_scope(copy.deepcopy(value["scope"]))
    dependencies = _normalize_dependencies(value["policy_dependencies"], scope)
    fragments, inputs = _normalized_triple(
        value["fragments"],
        dependencies,
        value["rbac_inputs"],
        type_map,
        clock=clock,
    )
    descriptors = _merge_descriptors(
        [descriptor for fragment in fragments for descriptor in fragment["effective_actions"]]
    )
    _check_type_maps(fragments, inputs, value["resource_attribute_types"], type_map)
    rules = _canonical_sorted(
        [rule for fragment in fragments for rule in fragment["rules"]]
    )
    _reject_identity_conflicts(rules, _rule_identity, "rules", integrity=True)
    dependency_keys = {item["scope"]["scope_key"] for item in dependencies}
    if any(rule["source_scope"]["scope_key"] not in dependency_keys for rule in rules):
        raise _invalid("rule source scope is not a bundle dependency", "integrity_error")
    for rule in rules:
        _check_rule_features(rule)
    required = _bundle_features(rules, descriptors)
    _reject_unknown_features(required, "bundle required_features")
    not_before, valid_until, max_stale_ms = _input_window(value["input_windows"])
    if (
        value["not_before"] != not_before
        or value["valid_until"] != valid_until
        or value["max_stale_ms"] > max_stale_ms
        or not_before >= valid_until
    ):
        raise _invalid("bundle window is not the input window intersection")
    bundle: dict[str, Any] = {
        "schema": "omni.foundation.policy-bundle.v1",
        "contract_version": "1.0",
        "bundle_id": value["bundle_id"],
        "scope": scope,
        "policy_revision": value["policy_revision"],
        "created_at": value["created_at"],
        "not_before": value["not_before"],
        "valid_until": value["valid_until"],
        "max_stale_ms": value["max_stale_ms"],
        "default_effect": "DENY",
        "rbac_compiler_owner": value["rbac_compiler_owner"],
        "rbac_compiler_version": value["rbac_compiler_version"],
        "rbac_compiler_revision": value["rbac_compiler_revision"],
        "rbac_input_digest": _digest(POLICY_RBAC_INPUTS_DIGEST_DOMAIN, inputs),
        "policy_dependencies": dependencies,
        "composition_digest": _composition_digest(dependencies, value, scope),
        "rules": rules,
        "effective_actions": descriptors,
        "required_features": required,
        "manifest_set_digest": _manifest_set_digest(
            rules,
            descriptors,
            value["manifest_actions"],
        ),
        "content_signatures": copy.deepcopy(value["content_signatures"]),
    }
    bundle["content_digest"] = _digest(
        POLICY_BUNDLE_DIGEST_DOMAIN,
        {key: item for key, item in bundle.items() if key != "content_signatures"},
    )
    # The compiled bundle must satisfy every self-validation relation before
    # the caller's effective_now is examined (integrity precedes staleness).
    bundle = _normalize_bundle(bundle, clock=clock)
    effective_now = value["effective_now"]
    if not bundle["not_before"] <= effective_now < bundle["valid_until"]:
        raise ContractError(
            "snapshot_stale",
            "effective_now is outside the bundle material window",
        )
    return _success(operation, bundle, digest=bundle["content_digest"])


def _policy_bundle_provenance_validate(
    value: dict[str, Any],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    operation = "policy_bundle_provenance_validate"
    type_map = _normalize_type_map(value["resource_attribute_type_map"])
    available = value["available_features"]
    _reject_unknown_features(available, "available_features")
    _reject_unknown_features(value["bundle"]["required_features"], "bundle required_features")
    for rule in value["bundle"]["rules"]:
        _reject_unknown_features(rule["required_features"], "rule required_features")
    for fragment in value["fragments"]:
        for rule in fragment["rules"]:
            _reject_unknown_features(rule["required_features"], "rule required_features")
    bundle = _normalize_bundle(value["bundle"], clock=clock)
    if not set(bundle["required_features"]) <= set(available):
        raise _invalid("available_features do not cover the bundle required features")
    dependencies = bundle["policy_dependencies"]
    fragments, inputs = _normalized_triple(
        value["fragments"],
        dependencies,
        value["rbac_inputs"],
        type_map,
        clock=clock,
    )
    fragment_rules = _canonical_sorted(
        [rule for fragment in fragments for rule in fragment["rules"]]
    )
    if canonicalize(fragment_rules) != canonicalize(bundle["rules"]):
        raise _invalid(
            "bundle rules differ from the fragment rule union",
            "integrity_error",
        )
    merged = _merge_descriptors(
        [descriptor for fragment in fragments for descriptor in fragment["effective_actions"]]
    )
    if canonicalize(merged) != canonicalize(bundle["effective_actions"]):
        raise _invalid(
            "bundle effective_actions differ from the merged fragment descriptors",
            "integrity_error",
        )
    _check_type_maps(fragments, inputs, value["resource_attribute_types"], type_map)
    _check_rule_sources(bundle["rules"], inputs, type_map, clock=clock)
    _manifest_set_digest(
        bundle["rules"],
        bundle["effective_actions"],
        value["manifest_actions"],
    )
    not_before, valid_until, max_stale_ms = _input_window(value["input_windows"])
    if (
        bundle["not_before"] != not_before
        or bundle["valid_until"] != valid_until
        or bundle["max_stale_ms"] > max_stale_ms
    ):
        raise _invalid(
            "bundle window is not the input window intersection",
            "integrity_error",
        )
    effective_now = value["effective_now"]
    if not bundle["not_before"] <= effective_now < bundle["valid_until"]:
        raise ContractError(
            "snapshot_stale",
            "effective_now is outside the bundle material window",
        )
    proof_body: dict[str, Any] = {
        "schema": POLICY_PROVENANCE_PROOF_SCHEMA,
        "contract_version": "1.0",
        "scope": copy.deepcopy(bundle["scope"]),
        "policy_revision": bundle["policy_revision"],
        "composition_digest": bundle["composition_digest"],
        "rbac_inputs_digest": bundle["rbac_input_digest"],
        "manifest_set_digest": bundle["manifest_set_digest"],
        # Dependency order (GLOBAL, TENANT, CALLER) with unique source digests.
        "source_digests": list(
            dict.fromkeys(item["digest"] for item in dependencies)
        ),
        "available_features": _canonical_sorted(available),
        "effective_now": effective_now,
    }
    # The canonical subject is the proof without its digest; the typed proof
    # returned alongside it carries the digest computed over that body.
    proof_digest = _digest(POLICY_PROVENANCE_PROOF_SCHEMA, proof_body)
    proof = {**proof_body, "proof_digest": proof_digest}
    return _success(
        operation,
        proof_body,
        digest=proof_digest,
        proof_kind="PROVENANCE",
        provenance_proof=proof,
    )


def _normalize_data_scope_structure(
    value: Any,
    type_map: Mapping[str, str] | None,
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    """Normalize one DataScope without evaluating cross-member relations."""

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
    expression = _normalize_expr(scope["expression"], type_map, data_scope=True)
    _walk_expr(expression, type_map, data_scope=True)
    scope["expression"] = expression
    scope["required_features"] = required
    _enforce_local_budget(
        "DataScope",
        _instruction_count(expression),
        _elapsed_ms(started, clock),
    )
    return scope


def _check_data_scope_relations(scope: Mapping[str, Any]) -> None:
    """Verify the feature closure and scope digest of a normalized DataScope."""

    if set(scope["required_features"]) != _source_features(scope["expression"]):
        raise _invalid(
            "DataScope required_features do not match expression semantics",
            "integrity_error",
        )
    body = {
        key: copy.deepcopy(item)
        for key, item in scope.items()
        if key != "scope_digest"
    }
    if scope["scope_digest"] != _digest("omni.foundation.data-scope.v1", body):
        raise _invalid(
            "DataScope scope_digest does not match its body",
            "integrity_error",
        )


def _normalize_authorization_scope_structure(
    value: Mapping[str, Any],
    type_map: Mapping[str, str] | None,
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    normalized = copy.deepcopy(value)
    normalized["data_scope"] = (
        None
        if value["data_scope"] is None
        else _normalize_data_scope_structure(value["data_scope"], type_map, clock=clock)
    )
    normalized["field_projection"] = _normalize_projection(value["field_projection"])
    return normalized


def _check_authorization_scope_relations(value: Mapping[str, Any]) -> None:
    data_scope = value["data_scope"]
    if (data_scope is None) != (value["data_scope_digest"] is None):
        raise _invalid(
            "data_scope and data_scope_digest must be paired",
            "integrity_error",
        )
    if data_scope is not None:
        _check_data_scope_relations(data_scope)
        if value["data_scope_digest"] != data_scope["scope_digest"]:
            raise _invalid(
                "data_scope_digest does not match data_scope.scope_digest",
                "integrity_error",
            )
    projection = value["field_projection"]
    if (projection is None) != (value["field_projection_digest"] is None):
        raise _invalid(
            "field_projection and field_projection_digest must be paired",
            "integrity_error",
        )
    if projection is not None and value["field_projection_digest"] != _digest(
        FIELD_PROJECTION_DIGEST_DOMAIN, projection
    ):
        raise _invalid(
            "field_projection_digest does not match the projection",
            "integrity_error",
        )


def _collect_identity_conflicts(
    items: list[dict[str, Any]],
    identity: Callable[[Mapping[str, Any]], Any],
    label: str,
) -> set[Any]:
    """Reject byte-identical duplicates now and defer conflicting identities."""

    bodies: dict[Any, bytes] = {}
    conflicts: set[Any] = set()
    for item in items:
        key = identity(item)
        body = canonicalize(item)
        if key in bodies:
            if bodies[key] == body:
                raise _invalid(f"{label} contains duplicate elements")
            conflicts.add(key)
            continue
        bodies[key] = body
    return conflicts


def _normalize_decision_rule(
    rule: Mapping[str, Any],
    type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    normalized = copy.deepcopy(rule)
    normalized["actions"] = _canonical_sorted(rule["actions"])
    normalized["resource_types"] = _canonical_sorted(rule["resource_types"])
    normalized["module_ids"] = _canonical_sorted(rule.get("module_ids", []))
    normalized["required_features"] = _canonical_sorted(rule["required_features"])
    normalized["conditions"] = (
        None
        if rule["conditions"] is None
        else _normalize_policy_expr(rule["conditions"], type_map, clock=clock)
    )
    normalized["data_scope"] = (
        None
        if rule["data_scope"] is None
        else _normalize_data_scope_structure(rule["data_scope"], type_map, clock=clock)
    )
    normalized["field_projection"] = _normalize_projection(rule["field_projection"])
    return normalized


def _require_decision_scope_key(scope: Mapping[str, Any]) -> None:
    """Decision rank 6 classifies a disagreeing PolicyScope as integrity."""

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
        raise _invalid(
            "PolicyScope fields and scope_key disagree",
            "integrity_error",
        )


def _normalize_decision_dependencies(
    dependencies: list[dict[str, Any]],
    scope: Mapping[str, Any],
) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for dependency in dependencies:
        item = copy.deepcopy(dependency)
        _require_decision_scope_key(item["scope"])
        normalized.append(item)
    expected = SCOPE_RANK[scope["scope_type"]] + 1
    if len(normalized) != expected:
        raise _invalid(
            "policy_dependencies must list the complete target scope layer",
            "integrity_error",
        )
    if [item["scope"]["scope_type"] for item in normalized] != [
        "GLOBAL",
        "TENANT",
        "CALLER",
    ][:expected]:
        raise _invalid(
            "policy_dependencies must follow GLOBAL, TENANT, CALLER order",
            "integrity_error",
        )
    for item in normalized:
        if not _scope_applies(item["scope"], scope):
            raise _invalid(
                "policy dependency scope does not apply to the target scope",
                "integrity_error",
            )
    return normalized


def _decision_derived_features(rule: Mapping[str, Any]) -> set[str]:
    """Features derived from one rule's conditions and DataScope expression."""

    features: set[str] = set()
    expressions: list[Any] = []
    if rule["data_scope"] is not None:
        features.update(rule["data_scope"]["required_features"])
        expressions.append(rule["data_scope"]["expression"])
    if rule["conditions"] is not None:
        expressions.append(rule["conditions"])
    for expression in expressions:
        features.update(_source_features(expression))
    return features


def _normalize_decision_bundle_structure(
    bundle: Mapping[str, Any],
    type_map: Mapping[str, str],
    *,
    clock: Callable[[], float],
) -> tuple[dict[str, Any], set[Any], set[Any]]:
    """Run every invalid_request-class normalization before relation ranks."""

    scope = copy.deepcopy(bundle["scope"])
    dependencies: list[dict[str, Any]] = []
    for dependency in bundle["policy_dependencies"]:
        dependencies.append(copy.deepcopy(dependency))
    rules = [
        _normalize_decision_rule(rule, type_map, clock=clock)
        for rule in bundle["rules"]
    ]
    rule_conflicts = _collect_identity_conflicts(rules, _rule_identity, "rules")
    descriptors: list[dict[str, Any]] = []
    for descriptor in bundle["effective_actions"]:
        item = copy.deepcopy(descriptor)
        item["approval_request_field_projection"] = _normalize_projection(
            descriptor["approval_request_field_projection"]
        )
        descriptors.append(item)
    action_conflicts = _collect_identity_conflicts(
        descriptors,
        lambda descriptor: descriptor["action"],
        "effective_actions",
    )
    normalized = copy.deepcopy(bundle)
    normalized.update(
        {
            "scope": scope,
            "policy_dependencies": dependencies,
            "rules": _canonical_sorted(rules),
            "effective_actions": _canonical_sorted(descriptors),
            "required_features": _canonical_sorted(bundle["required_features"]),
        }
    )
    return normalized, rule_conflicts, action_conflicts


def _validate_decision_bundle(
    bundle: Mapping[str, Any],
    type_map: Mapping[str, str],
    request_action: str,
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    normalized, rule_conflicts, action_conflicts = _normalize_decision_bundle_structure(
        bundle, type_map, clock=clock
    )
    scope = normalized["scope"]
    _require_decision_scope_key(scope)
    dependencies = _normalize_decision_dependencies(
        normalized["policy_dependencies"], scope
    )
    normalized["policy_dependencies"] = dependencies
    if any(
        not any(_scope_equal(rule["source_scope"], dependency["scope"]) for dependency in dependencies)
        for rule in normalized["rules"]
    ):
        raise _invalid("rule source scope is not a bundle dependency", "integrity_error")

    if normalized["composition_digest"] != _composition_digest(
        dependencies, normalized, scope
    ):
        raise _invalid(
            "composition_digest does not match its preimage",
            "integrity_error",
        )
    for rule in normalized["rules"]:
        if rule["data_scope"] is not None:
            _check_data_scope_relations(rule["data_scope"])
    descriptors = [
        _normalize_effective_action(descriptor)
        for descriptor in normalized["effective_actions"]
    ]
    normalized["effective_actions"] = descriptors
    if normalized["manifest_set_digest"] != _manifest_set_digest(
        normalized["rules"], descriptors, None
    ):
        raise _invalid(
            "manifest_set_digest does not match the referenced action set",
            "integrity_error",
        )
    required = _bundle_features(normalized["rules"], descriptors)
    if normalized["required_features"] != required:
        raise _invalid(
            "bundle required_features do not match rule and action semantics",
            "integrity_error",
        )
    normalized["required_features"] = required
    body = {
        key: item
        for key, item in normalized.items()
        if key not in {"content_digest", "content_signatures"}
    }
    if normalized["content_digest"] != _digest(POLICY_BUNDLE_DIGEST_DOMAIN, body):
        raise _invalid(
            "content_digest does not match the bundle body",
            "integrity_error",
        )

    if rule_conflicts:
        raise _invalid(
            "rules contain conflicting elements for one identity",
            "integrity_error",
        )
    if action_conflicts:
        raise _invalid(
            "effective_actions contain conflicting elements for one action",
            "integrity_error",
        )
    if not any(descriptor["action"] == request_action for descriptor in descriptors):
        raise _invalid(
            "request action has no EffectiveActionDescriptor",
            "integrity_error",
        )
    for rule in normalized["rules"]:
        declared = set(rule["required_features"])
        if not _decision_derived_features(rule) <= declared:
            raise _invalid(
                "rule required_features do not cover rule semantics",
                "integrity_error",
            )
    if not normalized["not_before"] < normalized["valid_until"]:
        raise _invalid("PolicyBundle time window is empty", "integrity_error")
    for rule in normalized["rules"]:
        if rule["not_before"] is not None and rule["not_before"] < normalized["not_before"]:
            raise _invalid("rule not_before precedes the bundle window", "integrity_error")
        if rule["expires_at"] is not None and rule["expires_at"] > normalized["valid_until"]:
            raise _invalid("rule expires_at exceeds the bundle window", "integrity_error")
    return normalized


def _decision_attribute_value(
    operand: Mapping[str, Any],
    environment: Mapping[str, Any],
    type_map: Mapping[str, str],
) -> Any:
    source = operand["source"]
    name = operand["name"]
    value: Any = None
    present = True
    if source == "ACTOR":
        actor = environment["actor"]
        if name in {"user_id", "org_unit_ids"}:
            present = name in actor
            value = actor.get(name)
        else:
            present = False
    elif source == "TENANT":
        tenant = environment["tenant"]
        present = tenant is not None and name in tenant
        value = None if tenant is None else tenant.get(name)
    elif source == "CALLER":
        caller = environment["caller"]
        if name == "caller_id":
            present = name in caller
            value = caller.get(name)
        else:
            present = False
    elif source == "REQUEST":
        request = environment["request"]
        if name in {"action", "resource_type"}:
            present = name in request
            value = request.get(name)
        else:
            present = False
    elif source == "RESOURCE_ATTRIBUTE":
        attributes = environment.get("resource_attribute")
        present = isinstance(attributes, Mapping) and name in attributes
        value = attributes.get(name) if isinstance(attributes, Mapping) else None
    else:
        present = False
    if not present:
        raise _DecisionEvaluationError(f"attribute value is missing: {source}.{name}")
    if value is None:
        return None
    expected = (
        type_map[name]
        if source == "RESOURCE_ATTRIBUTE"
        else POLICY_SOURCES[source][name]
    )
    valid = {
        "STRING": lambda item: isinstance(item, str),
        "NUMBER": _finite_number,
        "BOOLEAN": lambda item: isinstance(item, bool),
        "TIME": lambda item: isinstance(item, str) and TIME_VALUE.fullmatch(item) is not None,
        "STRING_SET": lambda item: isinstance(item, list)
        and bool(item)
        and all(isinstance(part, str) for part in item)
        and len(item) == len(set(item)),
    }[expected]
    if not valid(value):
        raise _DecisionEvaluationError(
            f"attribute value type mismatch: {source}.{name}"
        )
    return value


def _decision_operand_value(
    operand: Mapping[str, Any],
    environment: Mapping[str, Any],
    type_map: Mapping[str, str],
) -> Any:
    if operand.get("kind") == "LITERAL":
        return operand["value"]
    return _decision_attribute_value(operand, environment, type_map)


def _evaluate_decision_expression(
    expression: Mapping[str, Any],
    environment: Mapping[str, Any],
    type_map: Mapping[str, str],
) -> bool:
    op = expression["op"]
    args = expression["args"]
    if op in {"AND", "OR"}:
        # Every operand is evaluated: short circuit must not hide an error.
        values = [
            _evaluate_decision_expression(item, environment, type_map)
            for item in args
        ]
        return all(values) if op == "AND" else any(values)
    if op == "NOT":
        return not _evaluate_decision_expression(args[0], environment, type_map)
    if op == "EXISTS":
        return _decision_attribute_value(args[0], environment, type_map) is not None

    values = [
        _decision_operand_value(item, environment, type_map)
        for item in args
    ]
    for item, value in zip(args, values, strict=True):
        if value is None:
            raise _DecisionEvaluationError(
                f"null operand: {item['source']}.{item['name']}"
            )
    left, right = values
    if op in {"EQ", "NE"}:
        if isinstance(left, list) and isinstance(right, list):
            equal = set(left) == set(right)
        elif isinstance(left, bool) != isinstance(right, bool):
            equal = False
        else:
            equal = left == right
        return equal if op == "EQ" else not equal
    if op == "IN":
        return left in right
    if op == "NOT_IN":
        return left not in right
    if op == "LT":
        return left < right
    if op == "LE":
        return left <= right
    if op == "GT":
        return left > right
    if op == "GE":
        return left >= right
    if op == "STARTS_WITH":
        return left.startswith(right)
    if op == "ENDS_WITH":
        return left.endswith(right)
    if op == "CONTAINS":
        return right in left
    if op == "TIME_BEFORE":
        return left < right
    if op == "TIME_AFTER":
        return left > right
    raise _DecisionEvaluationError(f"unsupported policy operator: {op}")


def _principal_selector_matches(
    selector: Mapping[str, Any] | None,
    environment: Mapping[str, Any],
    effective_now: str,
) -> bool:
    if selector is None:
        return True
    kind = selector["kind"]
    value = selector["value"]
    actor = environment["actor"]
    if kind == "USER_ID":
        return actor["user_id"] == value
    if kind in {"MEMBERSHIP_ID", "PRINCIPAL_DIGEST"}:
        return False
    if not actor["membership_active"] or value not in actor.get("org_unit_ids", []):
        return False
    org_unit = environment.get("org_unit")
    tenant = environment["tenant"]
    if org_unit is None or tenant is None:
        return False
    return (
        org_unit["org_unit_id"] == value
        and org_unit["state"] == "ACTIVE"
        and org_unit["tenant_id"] == tenant["tenant_id"]
        and _time_valid(org_unit, effective_now)
    )


def _rule_is_applicable(
    rule: Mapping[str, Any],
    environment: Mapping[str, Any],
    effective_now: str,
) -> bool:
    request = environment["request"]
    return (
        request["action"] in rule["actions"]
        and request["resource_type"] in rule["resource_types"]
        and not rule["module_ids"]
        and _time_valid(rule, effective_now)
        and _principal_selector_matches(
            rule["principal_selector"], environment, effective_now
        )
    )


def _evaluate_decision_rules(
    rules: list[dict[str, Any]],
    environment: Mapping[str, Any],
    type_map: Mapping[str, str],
    effective_now: str,
    max_instructions: int,
    max_duration_ms: float,
    *,
    clock: Callable[[], float],
) -> tuple[list[dict[str, Any]], str | None]:
    applicable = [
        rule
        for rule in rules
        if _rule_is_applicable(rule, environment, effective_now)
    ]
    started = clock()
    matched: list[dict[str, Any]] = []
    first_error: str | None = None
    instructions = 0
    for rule in applicable:
        conditions = rule["conditions"]
        if conditions is None:
            matched.append(rule)
        else:
            instructions += _instruction_count(conditions)
            if instructions > max_instructions:
                return matched, "evaluation instruction budget exceeded"
            try:
                if _evaluate_decision_expression(conditions, environment, type_map):
                    matched.append(rule)
            except _DecisionEvaluationError as error:
                if first_error is None:
                    first_error = str(error)
        # Never truncate a rule expression. Once it completes, a duration
        # overrun stops before the next rule while rank 11 keeps this match.
        if _elapsed_ms(started, clock) > max_duration_ms:
            return matched, "evaluation duration budget exceeded"
    if _elapsed_ms(started, clock) > max_duration_ms:
        # The final rule may complete before the overrun becomes observable.
        first_error = "evaluation duration budget exceeded"
    return matched, first_error


def _expression_and_narrowing(
    parent: Mapping[str, Any],
    child: Mapping[str, Any],
) -> bool:
    """Section 5.1.2 AND-root narrowing of one expression against its parent."""

    if child["op"] != "AND":
        return False
    parent_bytes = canonicalize(parent)
    if sum(canonicalize(item) == parent_bytes for item in child["args"]) != 1:
        return False
    return not any(
        item.get("op") == "NOT"
        and canonicalize(item["args"][0]) == parent_bytes
        for item in child["args"]
    )


def _expression_attenuates(
    parent: Mapping[str, Any],
    child: Mapping[str, Any],
) -> bool:
    if canonicalize(child) == canonicalize(parent):
        return True
    return _expression_and_narrowing(parent, child)


def _data_scope_attenuates(
    parent: Mapping[str, Any] | None,
    child: Mapping[str, Any] | None,
) -> bool:
    if parent is None:
        return True
    if child is None:
        return False
    if canonicalize(parent) == canonicalize(child):
        return True
    # Only the AND-root narrowing branch may exempt scope_id and scope_digest;
    # an equal expression alone never widens the parent DataScope identity.
    if not _expression_and_narrowing(parent["expression"], child["expression"]):
        return False
    for field in (
        "resource_type",
        "required_features",
        "attribute_schema_digest",
        "policy_revision",
    ):
        if parent[field] != child[field]:
            return False
    return True


def _field_projection_attenuates(
    parent: Mapping[str, Any] | None,
    child: Mapping[str, Any] | None,
) -> bool:
    if parent is None:
        return True
    if child is None:
        return False
    return set(child["fields"]) <= set(parent["fields"])


def _effective_authorization_is_attenuated(
    baseline: Mapping[str, Any],
    rule: Mapping[str, Any],
    bundle: Mapping[str, Any],
    environment: Mapping[str, Any],
) -> bool:
    request = environment["request"]
    if baseline["action"] != request["action"]:
        return False
    if baseline["resource"]["resource_type"] != request["resource_type"]:
        return False
    if not _data_scope_attenuates(baseline["data_scope"], rule["data_scope"]):
        return False
    if not _field_projection_attenuates(
        baseline["field_projection"], rule["field_projection"]
    ):
        return False
    valid_until = bundle["valid_until"]
    if rule["expires_at"] is not None:
        valid_until = min(valid_until, rule["expires_at"])
    return valid_until <= baseline["not_after"]


def _decision_success(
    subject: dict[str, Any],
    decision: str,
    matched_rule_ids: list[str],
) -> dict[str, Any]:
    result = _success(
        "policy_decision",
        subject,
        digest=_digest(POLICY_DECISION_DIGEST_DOMAIN, subject),
    )
    result["value"] = decision
    result["decision"] = decision
    result["matched_rule_ids"] = matched_rule_ids
    return result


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
    operation = "policy_decision"
    bundle_value = request["value"]
    type_map = _normalize_type_map(request["resource_attribute_type_map"])
    _reject_unknown_features(bundle_value["required_features"], "bundle required_features")
    for rule in bundle_value["rules"]:
        _reject_unknown_features(rule["required_features"], "rule required_features")
        if rule["data_scope"] is not None:
            _reject_unknown_features(
                rule["data_scope"]["required_features"],
                "DataScope required_features",
            )
    baseline_value = request.get("authorization_baseline")
    if baseline_value is not None and baseline_value["data_scope"] is not None:
        _reject_unknown_features(
            baseline_value["data_scope"]["required_features"],
            "authorization baseline DataScope required_features",
        )

    environment = copy.deepcopy(request["environment"])
    effective_now = request["effective_now"]
    baseline = (
        None
        if baseline_value is None
        else _normalize_authorization_scope_structure(
            baseline_value, None, clock=clock
        )
    )
    bundle = _validate_decision_bundle(
        bundle_value,
        type_map,
        environment["request"]["action"],
        clock=clock,
    )
    if baseline is not None:
        _check_authorization_scope_relations(baseline)
    for rule in bundle["rules"]:
        if (
            rule["data_scope"] is not None
            and rule["data_scope"]["policy_revision"] != bundle["policy_revision"]
        ):
            raise _invalid(
                "rule DataScope policy_revision differs from the bundle revision",
                "revision_conflict",
            )
    if not bundle["not_before"] <= effective_now < bundle["valid_until"]:
        raise ContractError(
            "snapshot_stale",
            "effective_now is outside the bundle material window",
        )

    matched, evaluation_error = _evaluate_decision_rules(
        bundle["rules"],
        environment,
        type_map,
        effective_now,
        request["max_instructions"],
        request["max_duration_ms"],
        clock=clock,
    )
    if baseline is not None:
        for rule in matched:
            if rule["effect"] != "ALLOW":
                continue
            if not _effective_authorization_is_attenuated(
                baseline, rule, bundle, environment
            ):
                raise ContractError(
                    "forbidden",
                    "effective authorization widens the authorization baseline",
                )

    target = next(
        descriptor
        for descriptor in bundle["effective_actions"]
        if descriptor["action"] == environment["request"]["action"]
    )
    effective_category = target["effective_category"]
    approval_required = effective_category == "CRITICAL_APPROVAL"
    fault = _read_injected_fault(fault_reader)
    if fault:
        if isinstance(fault, Mapping) and fault.get("kind") == "authorization_widening":
            raise ContractError(
                "forbidden",
                "injected authorization widening",
            )
        evaluation_error = "injected runtime evaluation fault"

    if evaluation_error is not None:
        subject = {
            "approval_required": approval_required,
            "composition_digest": bundle["composition_digest"],
            "content_digest": bundle["content_digest"],
            "data_scopes": [],
            "decision": "DENY",
            "effective_category": effective_category,
            "error": evaluation_error,
            "field_projection": None,
            "matched_rule_ids": [],
            "policy_revision": bundle["policy_revision"],
        }
        return _decision_success(subject, "DENY", [])

    allow_rules = [rule for rule in matched if rule["effect"] == "ALLOW"]
    data_scopes: list[dict[str, Any]] = []
    seen_scopes: set[bytes] = set()
    for rule in allow_rules:
        scope = rule["data_scope"]
        if scope is None:
            continue
        key = canonicalize(scope)
        if key not in seen_scopes:
            seen_scopes.add(key)
            data_scopes.append(scope)
    data_scopes = _canonical_sorted(data_scopes)
    projections = [
        rule["field_projection"]
        for rule in allow_rules
        if rule["field_projection"] is not None
    ]
    if not projections:
        field_projection = None
    else:
        fields = set(projections[0]["fields"])
        for projection in projections[1:]:
            fields &= set(projection["fields"])
        field_projection = {"fields": _canonical_sorted(fields)}
    matched_rule_ids = sorted(
        {rule["rule_id"] for rule in matched},
        key=lambda item: item.encode("utf-8"),
    )
    effects = {rule["effect"] for rule in matched}
    if "DENY" in effects:
        decision = "DENY"
    elif "APPROVAL_REQUIRED" in effects:
        decision = "APPROVAL_REQUIRED"
    elif "ALLOW" in effects:
        decision = "APPROVAL_REQUIRED" if approval_required else "ALLOW"
    else:
        decision = "DENY"
    subject = {
        "approval_required": approval_required,
        "composition_digest": bundle["composition_digest"],
        "content_digest": bundle["content_digest"],
        "data_scopes": data_scopes,
        "decision": decision,
        "effective_category": effective_category,
        "error": None,
        "field_projection": field_projection,
        "matched_rule_ids": matched_rule_ids,
        "policy_revision": bundle["policy_revision"],
    }
    return _decision_success(subject, decision, matched_rule_ids)


def _delegation_constraints_validate(
    request: dict[str, Any],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    operation = "delegation_constraints_validate"
    type_map = _normalize_type_map(request["resource_attribute_type_map"])
    for label, value in (
        ("data_scope", request["data_scope"]),
        ("parent_data_scope", request.get("parent_data_scope")),
    ):
        if value is not None:
            _reject_unknown_features(value["required_features"], f"{label} required_features")
    data_scope = (
        None
        if request["data_scope"] is None
        else _normalize_data_scope_structure(request["data_scope"], type_map, clock=clock)
    )
    parent_data_scope = (
        None
        if request.get("parent_data_scope") is None
        else _normalize_data_scope_structure(
            request["parent_data_scope"], type_map, clock=clock
        )
    )
    resource_constraints = (
        None
        if request["resource_constraints"] is None
        else _normalize_policy_expr(
            request["resource_constraints"], type_map, clock=clock
        )
    )
    parent_resource_constraints = (
        None
        if request.get("parent_resource_constraints") is None
        else _normalize_policy_expr(
            request["parent_resource_constraints"], type_map, clock=clock
        )
    )
    referenced: set[str] = set()
    for scope in (data_scope, parent_data_scope):
        if scope is not None:
            referenced.update(_resource_attribute_names(scope["expression"]))
    for expression in (resource_constraints, parent_resource_constraints):
        if expression is not None:
            referenced.update(_resource_attribute_names(expression))
    if referenced - set(type_map):
        raise _invalid(
            "resource_attribute_type_map does not declare a referenced attribute"
        )
    if (data_scope is None) != (request["data_scope_digest"] is None):
        raise _invalid("data_scope and data_scope_digest must be paired")
    not_before = request.get("not_before")
    expires_at = request.get("expires_at")
    if not_before is not None and expires_at is not None and not_before > expires_at:
        raise _invalid("delegation time window is contradictory")
    if set(type_map) - referenced:
        raise _invalid(
            "resource_attribute_type_map declares an unreferenced attribute",
            "integrity_error",
        )
    if data_scope is not None:
        _check_data_scope_relations(data_scope)
        if request["data_scope_digest"] != data_scope["scope_digest"]:
            raise _invalid(
                "data_scope_digest does not match data_scope.scope_digest",
                "integrity_error",
            )
    if parent_data_scope is not None:
        _check_data_scope_relations(parent_data_scope)

    effective_now = request["effective_now"]
    if (not_before is not None and effective_now < not_before) or (
        expires_at is not None and effective_now >= expires_at
    ):
        raise ContractError(
            "snapshot_stale",
            "effective_now is outside the delegation material window",
        )
    if not _data_scope_attenuates(parent_data_scope, data_scope):
        raise ContractError("forbidden", "child DataScope widens its parent")
    if parent_resource_constraints is not None and (
        resource_constraints is None
        or not _expression_attenuates(
            parent_resource_constraints, resource_constraints
        )
    ):
        raise ContractError(
            "forbidden", "child resource constraints widen their parent"
        )
    return _success(
        operation,
        {
            "data_scope": data_scope,
            "resource_constraints": resource_constraints,
        },
    )


def _authorization_data_scope_validate(
    request: dict[str, Any],
    *,
    clock: Callable[[], float],
) -> dict[str, Any]:
    operation = "authorization_data_scope_validate"
    type_map = _normalize_type_map(request["resource_attribute_type_map"])
    value = request["value"]
    if value["data_scope"] is not None:
        _reject_unknown_features(
            value["data_scope"]["required_features"],
            "DataScope required_features",
        )
    normalized = _normalize_authorization_scope_structure(
        value, type_map, clock=clock
    )
    effective = _normalize_effective_action(request["effective_action"])
    descriptor = request["resource_descriptor"]

    if normalized["action"] != effective["action"]:
        raise _invalid(
            "AuthorizationScope action differs from effective action",
            "integrity_error",
        )
    resource = normalized["resource"]
    if resource["resource_type"] != effective["resource_type"] or (
        resource["resource_type"] != descriptor["resource_type"]
    ):
        raise _invalid(
            "AuthorizationScope resource_type differs from its bindings",
            "integrity_error",
        )
    selector = resource["selector"]
    expected_instance = request["expected_resource_instance_digest"]
    if selector["kind"] == "COLLECTION":
        if expected_instance is not None:
            raise _invalid(
                "COLLECTION scope cannot bind an instance digest",
                "integrity_error",
            )
    else:
        if expected_instance is None or selector["resource_instance_digest"] != expected_instance:
            raise _invalid(
                "INSTANCE scope does not match the expected instance digest",
                "integrity_error",
            )
        if "resource-instance-digest-v1" not in descriptor["data_scope_features"]:
            raise _invalid(
                "INSTANCE scope requires resource-instance-digest-v1",
                "integrity_error",
            )
    _check_authorization_scope_relations(normalized)
    data_scope = normalized["data_scope"]
    if data_scope is not None and set(type_map) != _resource_attribute_names(
        data_scope["expression"]
    ):
        raise _invalid(
            "resource_attribute_type_map keys must exactly equal RESOURCE_ATTRIBUTE names",
            "integrity_error",
        )
    if data_scope is not None and data_scope["resource_type"] != effective["resource_type"]:
        raise _invalid(
            "DataScope resource_type differs from effective action",
            "integrity_error",
        )
    projection = normalized["field_projection"]
    if projection is not None and not set(projection["fields"]) <= set(
        request["declared_fields"]
    ):
        raise _invalid(
            "AuthorizationScope projects an undeclared field",
            "integrity_error",
        )

    if request["effective_now"] >= normalized["not_after"]:
        raise ContractError(
            "snapshot_stale",
            "effective_now is outside the authorization material window",
        )
    if CATEGORY_RANK[normalized["effective_freshness_class"]] < CATEGORY_RANK[
        effective["effective_category"]
    ]:
        raise ContractError(
            "forbidden",
            "AuthorizationScope lowers the effective freshness class",
        )
    if effective["effective_category"] == "CRITICAL_APPROVAL" and not normalized[
        "approval_required"
    ]:
        raise ContractError(
            "forbidden",
            "CRITICAL_APPROVAL scope must require approval",
        )
    return _success(
        operation,
        normalized,
        digest=_digest(AUTHORIZATION_SCOPE_DIGEST_DOMAIN, normalized),
    )


def _policy_head_digest(head: Mapping[str, Any]) -> str:
    body = {
        key: copy.deepcopy(item)
        for key, item in head.items()
        if key not in {"head_digest", "head_signatures"}
    }
    return _digest(POLICY_HEAD_DIGEST_DOMAIN, body)


def _normalize_head_dependencies(
    dependencies: list[dict[str, Any]],
    scope: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Check head dependency layers without reclassifying their scope keys."""

    normalized = [copy.deepcopy(item) for item in dependencies]
    expected = SCOPE_RANK[scope["scope_type"]] + 1
    if len(normalized) != expected:
        raise _invalid(
            "policy_dependencies must list the complete target scope layer",
            "integrity_error",
        )
    keys = [
        (SCOPE_RANK[item["scope"]["scope_type"]], item["scope"]["scope_key"])
        for item in normalized
    ]
    if any(left >= right for left, right in zip(keys, keys[1:])):
        raise _invalid(
            "policy_dependencies must be strictly ordered by scope rank then scope_key",
            "integrity_error",
        )
    for item in normalized:
        if not _scope_applies(item["scope"], scope):
            raise _invalid(
                "policy dependency scope does not apply to the target scope",
                "integrity_error",
            )
    return normalized


def _check_policy_head_integrity(head: Mapping[str, Any]) -> None:
    scope = _check_scope(copy.deepcopy(head["scope"]))
    dependencies = _normalize_head_dependencies(head["policy_dependencies"], scope)
    if head["composition_digest"] != _composition_digest(
        dependencies, head, scope
    ):
        raise _invalid(
            "head composition_digest does not match its preimage",
            "integrity_error",
        )
    if head["head_digest"] != _policy_head_digest(head):
        raise _invalid("head_digest does not match its preimage", "integrity_error")
    if not head["revocation_cursor"].startswith(f"rev:{scope['scope_key']}:"):
        raise _invalid(
            "revocation_cursor scope differs from the head scope",
            "integrity_error",
        )


def _policy_head_validate(request: dict[str, Any]) -> dict[str, Any]:
    operation = "policy_head_validate"
    value = request["value"]
    previous = request.get("previous")
    bundle = request.get("bundle")
    checkpoint = request.get("checkpoint")

    _check_policy_head_integrity(value)
    if previous is not None:
        _check_policy_head_integrity(previous)
    if bundle is not None:
        _check_scope(copy.deepcopy(bundle["scope"]))
    if checkpoint is not None and checkpoint.get("scope") is not None:
        _check_scope(copy.deepcopy(checkpoint["scope"]))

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
            if canonicalize(bundle[field]) != canonicalize(value[field]):
                raise _invalid(
                    f"bundle {field} differs from the head",
                    "integrity_error",
                )
    if checkpoint is not None:
        for field, item in checkpoint.items():
            if canonicalize(item) != canonicalize(value[field]):
                raise _invalid(
                    f"checkpoint {field} differs from the head",
                    "integrity_error",
                )

    if previous is not None:
        current_revision = int(value["head_revision"])
        previous_revision = int(previous["head_revision"])
        if current_revision == previous_revision:
            if canonicalize(value) != canonicalize(previous):
                raise _invalid(
                    "same head_revision requires a complete canonical replay",
                    "revision_conflict",
                )
        elif current_revision != previous_revision + 1:
            raise _invalid(
                "head_revision must advance by exactly one",
                "revision_conflict",
            )
        else:
            if not _scope_equal(value["scope"], previous["scope"]):
                raise _invalid("head scope changes", "revision_conflict")
            current_policy_revision = int(value["policy_revision"])
            previous_policy_revision = int(previous["policy_revision"])
            if current_policy_revision < previous_policy_revision:
                raise _invalid("policy_revision regresses", "revision_conflict")
            if current_policy_revision == previous_policy_revision:
                if value["content_digest"] != previous["content_digest"]:
                    raise _invalid(
                        "one policy_revision binds two content digests",
                        "revision_conflict",
                    )
                for field in (
                    "composition_digest",
                    "rbac_compiler_owner",
                    "rbac_compiler_version",
                    "rbac_compiler_revision",
                    "policy_dependencies",
                ):
                    if canonicalize(value[field]) != canonicalize(previous[field]):
                        raise _invalid(
                            f"unchanged policy_revision changes {field}",
                            "revision_conflict",
                        )
            if int(value["rbac_compiler_revision"]) < int(
                previous["rbac_compiler_revision"]
            ):
                raise _invalid("compiler revision regresses", "revision_conflict")
            current_cursor = int(value["revocation_cursor"].rsplit(":", 1)[1])
            previous_cursor = int(previous["revocation_cursor"].rsplit(":", 1)[1])
            if current_cursor < previous_cursor:
                raise _invalid("revocation cursor regresses", "revision_conflict")
            if value["updated_at"] < previous["updated_at"]:
                raise _invalid("updated_at regresses", "revision_conflict")
    return _success(operation, copy.deepcopy(value), digest=value["head_digest"])


def _node_count(value: Any) -> int:
    if isinstance(value, dict):
        return 1 + sum(_node_count(item) for item in value.values())
    if isinstance(value, list):
        return 1 + sum(_node_count(item) for item in value)
    return 1


def _op_nodes(value: Any) -> int:
    """Count every object node carrying an "op" member anywhere in the request."""

    if isinstance(value, dict):
        return (1 if "op" in value else 0) + sum(_op_nodes(item) for item in value.values())
    if isinstance(value, list):
        return sum(_op_nodes(item) for item in value)
    return 0


def _work_units(request: dict[str, Any], json_nodes: int, op_nodes: int) -> int:
    """S05_OPERATION_BUDGET_V1 work units (catalog work_units_formula)."""

    operation = request["operation"]
    rule_count = 0
    effective_action_count = 0
    relation_edges = 0
    if operation == "policy_source_digest":
        rule_count = 1 if request["direct_rule"] is not None else 0
        relation_edges = sum(request[key] is not None for key in SOURCE_MEMBERS) + (
            1 if request["role_binding"] is not None else 0
        )
    elif operation == "policy_rbac_compile":
        roles = _role_index(request["role_definitions"])
        rule_count = sum(
            len(roles[binding["role_id"]]["permissions"])
            for binding in request["role_bindings"]
            if binding["role_id"] in roles
        )
        effective_action_count = len(request["effective_actions"])
        relation_edges = len(request["role_definitions"]) + 2 * len(request["role_bindings"])
    elif operation == "policy_rbac_inputs_digest":
        relation_edges = sum(
            len(item["role_definitions"]) + 2 * len(item["role_bindings"])
            for item in request["inputs"]
        )
    elif operation == "policy_composition_digest":
        relation_edges = len(request["policy_dependencies"])
    elif operation in FRAGMENT_BUNDLE_OPERATIONS:
        if operation == "policy_fragment_digest":
            subject = request["value"]
            rules = subject["rules"]
            effective_action_count = len(subject["effective_actions"])
            relation_edges = 0
        elif operation == "policy_bundle_self_validate":
            subject = request["value"]
            rules = subject["rules"]
            effective_action_count = len(subject["effective_actions"])
            relation_edges = len(subject["policy_dependencies"])
        else:
            subject = request["value"]
            fragments = subject["fragments"]
            rules = [rule for fragment in fragments for rule in fragment["rules"]]
            effective_action_count = sum(
                len(fragment["effective_actions"]) for fragment in fragments
            )
            origin = subject if operation == "policy_bundle_compile" else subject["bundle"]
            relation_edges = len(origin["policy_dependencies"])
            relation_edges += len(subject["manifest_actions"])
            permissions = sum(
                len(role["permissions"])
                for source in subject["rbac_inputs"]
                for role in source["role_definitions"]
            )
            bindings = sum(len(source["role_bindings"]) for source in subject["rbac_inputs"])
            relation_edges += permissions + bindings * permissions
        rule_count = len(rules)
        relation_edges += sum(len(rule["actions"]) for rule in rules)
        # Only rule conditions count as policy expression nodes for these
        # operations; DataScope expressions are budgeted by their own local
        # profile.
        op_nodes = sum(_op_nodes(rule["conditions"]) for rule in rules)
    elif operation == "policy_decision":
        bundle = request["value"]
        rules = bundle["rules"]
        rule_count = len(rules)
        effective_action_count = len(bundle["effective_actions"])
        relation_edges = len(bundle["policy_dependencies"]) + sum(
            len(rule["actions"]) for rule in rules
        )
        op_nodes = sum(_op_nodes(rule["conditions"]) for rule in rules)
    elif operation == "policy_head_validate":
        bundle = request.get("bundle")
        if bundle is not None:
            rule_count = len(bundle["rules"])
            effective_action_count = len(bundle["effective_actions"])
        # bundle.policy_dependencies must equal value.policy_dependencies and
        # is therefore never counted as a second set of relation edges.
        relation_edges = len(request["value"]["policy_dependencies"]) + sum(
            len(request[member]["policy_dependencies"])
            for member in ("previous", "checkpoint")
            if request.get(member) is not None
        )
    return json_nodes + op_nodes + 2 * rule_count + 2 * effective_action_count + relation_edges


def _enforce_budget(raw: bytes, request: dict[str, Any], elapsed_ms: float) -> None:
    limits = _catalog()["policy_budget_profiles"]["S05_OPERATION_BUDGET_V1"]["limits"]
    json_nodes = _node_count(request)
    if len(raw) > limits["request_bytes"]:
        raise _invalid("request exceeds request_bytes budget")
    if json_nodes > limits["json_nodes"]:
        raise _invalid("request exceeds json_nodes budget")
    if _work_units(request, json_nodes, _op_nodes(request)) > limits["work_units"]:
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
        _enforce_budget(raw, request, _elapsed_ms(started, clock))
        if operation != "policy_decision" and before_execution is not None:
            # Every predicate before RUNTIME_INTERNAL_FAILURE has passed, so a
            # callback exception maps to the rejected "internal" result.
            before_execution()
        if operation == "policy_source_digest":
            return finish(_policy_source_digest(request, clock=clock))
        if operation == "policy_composition_digest":
            return finish(_policy_composition_digest(request))
        if operation == "policy_rbac_inputs_digest":
            return finish(_policy_rbac_inputs_digest(request, clock=clock))
        if operation == "policy_rbac_compile":
            return finish(_policy_rbac_compile(request, clock=clock))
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
        if operation == "delegation_constraints_validate":
            return finish(_delegation_constraints_validate(request, clock=clock))
        if operation == "authorization_data_scope_validate":
            return finish(_authorization_data_scope_validate(request, clock=clock))
        if operation == "policy_head_validate":
            return finish(_policy_head_validate(request))
        value = request["value"]
        if operation == "policy_fragment_digest":
            return finish(_policy_fragment_digest(value, clock=clock))
        if operation == "policy_bundle_self_validate":
            return finish(_policy_bundle_self_validate(value, clock=clock))
        if operation == "policy_bundle_compile":
            return finish(_policy_bundle_compile(value, clock=clock))
        if operation == "policy_bundle_provenance_validate":
            return finish(_policy_bundle_provenance_validate(value, clock=clock))
        if operation == "policy_scope_validate":
            return finish(_success(operation, _check_scope(copy.deepcopy(value))))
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


_packaged_validator("PolicyOperationRequest")
_packaged_validator("PolicyOperationResult")
_known_operations()


__all__ = ["execute_policy_operation"]
