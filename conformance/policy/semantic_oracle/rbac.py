from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .canonical import canonical_bytes, domain_digest
from .errors import OracleError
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


@dataclass(frozen=True)
class RbacCompilation:
    projection: dict[str, Any]
    fragment: dict[str, Any]
    fragment_digest: str
    rbac_input_digest: str


def _fail(message: str, code: str = "invalid_request") -> OracleError:
    return OracleError(code, message)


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


def _validate_interval(not_before: Any, expires_at: Any, label: str) -> tuple[str | None, str | None]:
    start = _nullable_time(not_before, f"{label}.not_before")
    end = _nullable_time(expires_at, f"{label}.expires_at")
    if start is not None and end is not None and start >= end:
        raise _fail(f"{label} validity interval is empty")
    return not_before, expires_at


def _effective(evaluated_at: datetime, not_before: str | None, expires_at: str | None) -> bool:
    start = _nullable_time(not_before, "not_before")
    end = _nullable_time(expires_at, "expires_at")
    return (start is None or start <= evaluated_at) and (end is None or evaluated_at < end)


def _ordered_strings(value: Any, pattern: re.Pattern[str], label: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise _fail(f"{label} must be a non-empty unique array")
    normalized: list[str] = []
    for item in value:
        if (
            not isinstance(item, str)
            or len(item.encode("utf-8")) > 512
            or pattern.fullmatch(item) is None
        ):
            raise _fail(f"{label} contains an invalid value")
        normalized.append(item)
    if len(normalized) != len(set(normalized)):
        raise _fail(f"{label} must not contain duplicates")
    return sorted(normalized, key=canonical_bytes)


def _normalize_conditions(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    return validate_policy_expr(value)


def _normalize_projection(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    projection = _object(value, {"fields"}, "field_projection")
    fields = projection["fields"]
    if not isinstance(fields, list) or len(fields) > 256:
        raise _fail("field_projection.fields must be a bounded array")
    if any(not isinstance(item, str) or FIELD_NAME.fullmatch(item) is None for item in fields):
        raise _fail("field_projection.fields contains an invalid field")
    if len(fields) != len(set(fields)):
        raise _fail("field_projection.fields must not contain duplicates")
    return {"fields": sorted(fields, key=canonical_bytes)}


def _normalize_permission(
    value: Any,
    *,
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
    data_scope = permission["data_scope"]
    if data_scope is not None:
        data_scope = validate_data_scope(data_scope, feature_catalog=feature_catalog)
    required_features: set[str] = set()
    if data_scope is not None:
        required_features.update(data_scope["required_features"])
    conditions = permission["conditions"]
    if conditions is not None:
        conditions = _normalize_conditions(conditions)
        required_features.update(
            derive_policy_expr_feature_trace(conditions, feature_catalog).required
        )
    return {
        "permission_id": _id(permission["permission_id"], "permission_id"),
        "actions": _ordered_strings(permission["actions"], ACTION_URN, "actions"),
        "resource_types": _ordered_strings(
            permission["resource_types"], RESOURCE_TYPE, "resource_types"
        ),
        "conditions": conditions,
        "data_scope": data_scope,
        "field_projection": _normalize_projection(permission["field_projection"]),
    }


def _normalize_role(
    value: Any,
    *,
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
    permissions = role["permissions"]
    if (
        not isinstance(permissions, list)
        or not 1 <= len(permissions) <= RBAC_MAX_ROLE_PERMISSIONS
    ):
        raise _fail(
            f"RoleDefinition.permissions must contain 1..{RBAC_MAX_ROLE_PERMISSIONS} permissions"
        )
    normalized_permissions = [
        _normalize_permission(item, feature_catalog=feature_catalog) for item in permissions
    ]
    if len({item["permission_id"] for item in normalized_permissions}) != len(normalized_permissions):
        raise _fail("RoleDefinition contains a duplicate permission_id")
    normalized_permissions.sort(key=canonical_bytes)
    not_before, expires_at = _validate_interval(
        role["not_before"], role["expires_at"], "RoleDefinition"
    )
    return {
        "role_id": _id(role["role_id"], "role_id"),
        "role_revision": _revision(role["role_revision"]),
        "scope": role_scope,
        "state": _state(role["state"], "RoleDefinition.state"),
        "permissions": normalized_permissions,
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


def _normalize_binding(value: Any, *, scope: dict[str, Any]) -> dict[str, Any]:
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


def _rule_id(scope_key: str, binding: Mapping[str, Any], role: Mapping[str, Any], permission: Mapping[str, Any]) -> str:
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


def _rule(
    scope: dict[str, Any],
    role: Mapping[str, Any],
    binding: Mapping[str, Any],
    permission: Mapping[str, Any],
    feature_catalog: FeatureCatalog,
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
    return {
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


def compile_rbac(
    payload: Any,
    *,
    feature_catalog: FeatureCatalog | None = None,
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
    catalog = feature_catalog or load_feature_catalog()
    scope = validate_policy_scope(root["scope"])
    policy_revision = _revision(root["policy_revision"])
    evaluated_at = _time(root["evaluated_at"], "evaluated_at")
    raw_roles = root["role_definitions"]
    raw_bindings = root["role_bindings"]
    if not isinstance(raw_roles, list) or not isinstance(raw_bindings, list):
        raise _fail("role_definitions and role_bindings must be arrays")

    roles = [
        _normalize_role(item, scope=scope, feature_catalog=catalog) for item in raw_roles
    ]
    bindings = [_normalize_binding(item, scope=scope) for item in raw_bindings]
    if len({item["role_id"] for item in roles}) != len(roles):
        raise _fail("role_definitions contains a duplicate role_id")
    if len({item["role_binding_id"] for item in bindings}) != len(bindings):
        raise _fail("role_bindings contains a duplicate role_binding_id")
    roles.sort(key=canonical_bytes)
    bindings.sort(key=canonical_bytes)
    role_index = {item["role_id"]: item for item in roles}

    rules: list[dict[str, Any]] = []
    for binding in bindings:
        binding_effective = _effective(
            evaluated_at, binding["not_before"], binding["expires_at"]
        )
        if binding["state"] != "ACTIVE" or not binding_effective:
            continue
        role = role_index.get(binding["role_id"])
        if role is None:
            raise _fail("an enabled RoleBinding references a missing RoleDefinition")
        if (
            role["scope"] != binding["scope"]
            or role["role_revision"] != binding["role_definition_revision"]
        ):
            raise _fail("an enabled RoleBinding has a RoleDefinition revision mismatch")
        role_start = _nullable_time(role["not_before"], "RoleDefinition.not_before")
        role_end = _nullable_time(role["expires_at"], "RoleDefinition.expires_at")
        binding_start = _nullable_time(binding["not_before"], "RoleBinding.not_before")
        binding_end = _nullable_time(binding["expires_at"], "RoleBinding.expires_at")
        if role_start is not None and (binding_start is None or binding_start < role_start):
            raise _fail("an enabled RoleBinding starts before its RoleDefinition")
        if role_end is not None and (binding_end is None or binding_end > role_end):
            raise _fail("an enabled RoleBinding ends after its RoleDefinition")
        if (
            role["state"] != "ACTIVE"
            or not _effective(evaluated_at, role["not_before"], role["expires_at"])
        ):
            continue
        for permission in role["permissions"]:
            rules.append(_rule(scope, role, binding, permission, catalog))

    if len(rules) > RBAC_MAX_RULES:
        raise _fail(f"RBAC compilation exceeds the {RBAC_MAX_RULES}-rule budget")
    if len({item["rule_id"] for item in rules}) != len(rules):
        raise _fail("RBAC compilation produced duplicate rule_ids")
    rules.sort(key=canonical_bytes)
    fragment = {
        "scope": scope,
        "policy_revision": policy_revision,
        "rules": rules,
        "effective_actions": [],
    }
    fragment_digest = domain_digest(POLICY_FRAGMENT_DOMAIN, fragment)
    rbac_input_digest = domain_digest(
        RBAC_INPUT_DOMAIN,
        [{"scope": scope, "role_definitions": roles, "role_bindings": bindings}],
    )
    return RbacCompilation(
        projection={"fragment": fragment, "rbac_input_digest": rbac_input_digest},
        fragment=fragment,
        fragment_digest=fragment_digest,
        rbac_input_digest=rbac_input_digest,
    )
