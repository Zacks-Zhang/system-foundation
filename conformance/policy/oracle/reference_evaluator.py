from __future__ import annotations

import json
import math
from typing import Any

MAX_SAFE_INTEGER = (1 << 53) - 1


class EvaluationError(ValueError):
    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code


def _invalid(message: str) -> EvaluationError:
    return EvaluationError("invalid_request", message)


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _invalid(f"duplicate object key: {key}")
        result[key] = value
    return result


def _integer_token(value: str) -> int:
    parsed = int(value)
    if abs(parsed) > MAX_SAFE_INTEGER:
        raise _invalid("integer exceeds the RFC 8785 safe range")
    return parsed


def _reject_constant(value: str) -> None:
    raise _invalid(f"non-finite JSON number: {value}")


def _check_unicode(value: str) -> None:
    if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
        raise _invalid("lone UTF-16 surrogate is not a Unicode scalar sequence")


def _check_value(value: Any) -> int:
    nodes = 1
    if isinstance(value, str):
        _check_unicode(value)
    elif isinstance(value, float) and not math.isfinite(value):
        raise _invalid("non-finite number")
    elif isinstance(value, list):
        nodes += sum(_check_value(item) for item in value)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_unicode(key)
            nodes += _check_value(item)
    elif value is not None and not isinstance(value, (bool, int, float)):
        raise _invalid("value is outside the JSON data model")
    return nodes


def parse_raw_json(raw_bytes: bytes) -> tuple[Any, int]:
    if not isinstance(raw_bytes, bytes):
        raise TypeError("policy oracle accepts raw UTF-8 bytes only")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise _invalid("raw input is not valid UTF-8") from error
    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_int=_integer_token,
            parse_constant=_reject_constant,
        )
    except EvaluationError:
        raise
    except (json.JSONDecodeError, UnicodeError, ValueError) as error:
        raise _invalid("malformed JSON input") from error
    return value, _check_value(value)


def evaluate_raw_json(raw_bytes: bytes) -> dict[str, Any]:
    try:
        _, nodes = parse_raw_json(raw_bytes)
    except EvaluationError as error:
        return {"accepted": False, "error_code": error.error_code, "json_nodes": None}
    return {"accepted": True, "error_code": None, "json_nodes": nodes}


def evaluate_budget(
    measurement: dict[str, int], profile: dict[str, Any]
) -> dict[str, Any]:
    limits = profile["limits"]
    if set(measurement) != set(limits):
        raise _invalid("budget measurement dimensions differ from the registry profile")
    exceeded = [
        dimension
        for dimension in sorted(limits)
        if measurement[dimension] > limits[dimension]
    ]
    return {
        "accepted": not exceeded,
        "error_code": None if not exceeded else profile["exceed_error"],
        "exceeded": exceeded,
    }


def evaluate_priority(
    predicate_ids: list[str], registry: dict[str, Any]
) -> dict[str, Any]:
    predicates = {
        item["predicate_id"]: item for item in registry["policy_error_precedence"]
    }
    unknown = set(predicate_ids) - set(predicates)
    if unknown:
        raise _invalid(f"unknown policy predicates: {sorted(unknown)}")
    first = min(predicate_ids, key=lambda value: predicates[value]["rank"])
    item = predicates[first]
    accepted = item["outcome_kind"] == "accepted_decision"
    return {
        "accepted": accepted,
        "error_code": None if accepted else item["error_code"],
        "predicate_id": first,
    }


# ---------------------------------------------------------------------------
# S05-04 independent reference model (fragment / bundle / typed proof).
#
# This module is conformance-only. It re-derives the expected outcome of the
# four S05-04 operations from the raw request bytes and the generated catalog
# without importing Contract, Python SDK, or TypeScript code, so the runner can
# compare three dispatcher projections against an independent computation.
# ---------------------------------------------------------------------------

import copy
import hashlib

FRAGMENT_DOMAIN = "omni.foundation.policy-fragment.v1"
COMPOSITION_DOMAIN = "omni.foundation.policy-composition.v1"
RBAC_INPUTS_DOMAIN = "omni.foundation.policy-rbac-inputs.v1"
RBAC_INPUT_DOMAIN = "omni.foundation.rbac-input.v1"
SOURCE_DOMAIN = "omni.foundation.policy-source.v1"
DESCRIPTOR_DOMAIN = "omni.foundation.effective-action-descriptor.v1"
MANIFEST_SET_DOMAIN = "omni.foundation.manifest-set.v1"
BUNDLE_DOMAIN = "omni.foundation.policy-bundle.v1"
PROOF_DOMAIN = "omni.foundation.policy-provenance-proof.v1"
DATA_SCOPE_DOMAIN = "omni.foundation.data-scope.v1"
RULE_ID_DOMAIN = "omni.foundation.rbac-rule-id.v1"
CATEGORY_RANK = {
    "PUBLIC_NONSECURITY": 0,
    "LOCAL_READ": 1,
    "LOCAL_WRITE": 2,
    "FRESH_SENSITIVE": 3,
    "CRITICAL_APPROVAL": 4,
}
SCOPE_RANK = {"GLOBAL": 0, "TENANT": 1, "CALLER": 2}
SCOPE_FIELDS = ("scope_type", "tenant_id", "caller_id", "scope_key")
SOURCE_FEATURES = {"RESOURCE_ATTRIBUTE": "resource-attributes-v1", "RESOURCE_INSTANCE": "resource-instance-digest-v1"}
POLICY_ATTRIBUTE_FIELDS = {
    "ACTOR": {"actor_kind", "user_id", "membership_id", "org_unit_ids"},
    "DELEGATION": {"leaf_delegation_id", "root_delegation_id", "remaining_depth", "chain_digest"},
    "TENANT": {"tenant_id"},
    "CALLER": {"caller_id", "client_id"},
    "REQUEST": {"action", "resource_type", "operation_digest", "request_id"},
    "RESOURCE_INSTANCE": {"digest"},
}
DATA_SCOPE_SOURCES = {"TENANT", "CALLER", "RESOURCE_ATTRIBUTE", "RESOURCE_INSTANCE", "REQUEST"}
APPROVAL_FEATURE = "approval-grant-v1"


def jcs(value: Any) -> bytes:
    """RFC 8785 canonical JSON for the JSON data model used by Policy fixtures."""

    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise _invalid("integer exceeds the RFC 8785 safe range")
        return str(value).encode("ascii")
    if isinstance(value, float):
        raise _invalid("reference model only accepts integer JSON numbers")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False).encode("utf-8")
    if isinstance(value, list):
        return b"[" + b",".join(jcs(item) for item in value) + b"]"
    if isinstance(value, dict):
        return (
            b"{"
            + b",".join(jcs(key) + b":" + jcs(item) for key, item in sorted(value.items()))
            + b"}"
        )
    raise _invalid("value is outside the JSON data model")


def domain_digest(domain: str, value: Any) -> str:
    return "sha256:" + hashlib.sha256(domain.encode("ascii") + b"\x00" + jcs(value)).hexdigest()


def _integrity(message: str) -> EvaluationError:
    return EvaluationError("integrity_error", message)


def _stale(message: str) -> EvaluationError:
    return EvaluationError("snapshot_stale", message)


def _sorted(values: list[Any]) -> list[Any]:
    return sorted(values, key=jcs)


def _scope_key(scope: dict[str, Any]) -> str:
    if scope["scope_type"] == "GLOBAL":
        return "global"
    if scope["scope_type"] == "TENANT":
        return f"tenant:{scope['tenant_id']}"
    return f"caller:{scope['tenant_id']}:{scope['caller_id']}"


def _check_scope(scope: dict[str, Any]) -> None:
    tenant, caller = {"GLOBAL": (None, None), "TENANT": (scope["tenant_id"], None), "CALLER": (scope["tenant_id"], scope["caller_id"])}[scope["scope_type"]]
    if scope["tenant_id"] != tenant or scope["caller_id"] != caller or scope["scope_key"] != _scope_key(scope):
        raise _invalid("PolicyScope fields and scope_key disagree")


def _same_scope(left: dict[str, Any], right: dict[str, Any]) -> bool:
    return all(left[field] == right[field] for field in SCOPE_FIELDS)


def _applies(dependency: dict[str, Any], target: dict[str, Any]) -> bool:
    kind, target_kind = dependency["scope_type"], target["scope_type"]
    same_tenant = dependency["tenant_id"] == target["tenant_id"]
    if kind == "GLOBAL":
        return True
    if kind == "TENANT":
        return target_kind != "GLOBAL" and same_tenant
    return target_kind == "CALLER" and same_tenant and dependency["caller_id"] == target["caller_id"]


def _dependencies(bundle_or_request: dict[str, Any], scope: dict[str, Any]) -> list[dict[str, Any]]:
    dependencies = copy.deepcopy(bundle_or_request["policy_dependencies"])
    expected = SCOPE_RANK[scope["scope_type"]] + 1
    if len(dependencies) != expected:
        raise _integrity("policy_dependencies do not match the complete target scope layer")
    for dependency in dependencies:
        _check_scope(dependency["scope"])
        if not _applies(dependency["scope"], scope):
            raise _integrity("policy dependency scope is not applicable to the target scope")
    kinds = [dependency["scope"]["scope_type"] for dependency in dependencies]
    if kinds != ["GLOBAL", "TENANT", "CALLER"][:expected]:
        raise _integrity("policy_dependencies are not in GLOBAL/TENANT/CALLER order")
    if len({_scope_key(item["scope"]) for item in dependencies}) != len(dependencies):
        raise _integrity("policy_dependencies contain duplicate scopes")
    return dependencies


def _expr_nodes(expression: Any) -> list[dict[str, Any]]:
    if not isinstance(expression, dict):
        return []
    if expression.get("kind") == "ATTR":
        return [expression]
    nodes = [expression] if "op" in expression else []
    for operand in expression.get("args", []):
        nodes.extend(_expr_nodes(operand))
    return nodes


def _check_attribute_reference(
    operand: dict[str, Any],
    *,
    type_map: dict[str, str] | None,
    data_scope: bool,
) -> None:
    source = operand.get("source")
    name = operand.get("name")
    if data_scope and source not in DATA_SCOPE_SOURCES:
        raise _invalid(f"DataScope source is not whitelisted: {source}")
    if source == "RESOURCE_ATTRIBUTE":
        if type_map is not None and name not in type_map:
            raise _invalid("RESOURCE_ATTRIBUTE is not declared")
        return
    if data_scope and source == "REQUEST" and name != "operation_digest":
        raise _invalid("DataScope REQUEST references are restricted to operation_digest")
    if data_scope and source == "RESOURCE_INSTANCE" and name != "digest":
        raise _invalid("DataScope RESOURCE_INSTANCE references are restricted to digest")
    if source not in POLICY_ATTRIBUTE_FIELDS or name not in POLICY_ATTRIBUTE_FIELDS[source]:
        raise _invalid(f"attribute source/name is not whitelisted: {source}.{name}")


def _normalize_expression(
    expression: Any,
    *,
    type_map: dict[str, str] | None = None,
    data_scope: bool = False,
) -> Any:
    value = copy.deepcopy(expression)
    if not isinstance(value, dict):
        return value
    if value.get("type") == "STRING_SET":
        value["value"] = sorted(value["value"])
        return value
    if value.get("kind") == "ATTR":
        _check_attribute_reference(value, type_map=type_map, data_scope=data_scope)
        return value
    if "op" not in value:
        return value
    args = [
        _normalize_expression(item, type_map=type_map, data_scope=data_scope)
        for item in value.get("args", [])
    ]
    if value.get("op") in {"AND", "OR"}:
        keys = [jcs(item) for item in args]
        if keys != sorted(keys) or len(keys) != len(set(keys)):
            raise _invalid(f"{value['op']} arguments must be sorted and unique")
    return {"op": value["op"], "args": args}


def _attribute_names(expression: Any) -> set[str]:
    return {node["name"] for node in _expr_nodes(expression) if node.get("source") == "RESOURCE_ATTRIBUTE"}


def _source_features(expression: Any) -> set[str]:
    return {SOURCE_FEATURES[node["source"]] for node in _expr_nodes(expression) if node.get("source") in SOURCE_FEATURES}


def _rule_features(rule: dict[str, Any]) -> set[str]:
    features: set[str] = set()
    if rule["rule_origin"] == "ROLE_BINDING":
        features.add("policy-rbac-v1")
        if rule["conditions"] is not None or rule["data_scope"] is not None:
            features.add("policy-ast-v1")
    for expression in (rule["conditions"], rule["data_scope"]["expression"] if rule["data_scope"] is not None else None):
        features.update(_source_features(expression))
    if rule["data_scope"] is not None:
        features.update(rule["data_scope"]["required_features"])
    if rule["effect"] == "APPROVAL_REQUIRED":
        features.add(APPROVAL_FEATURE)
    return features


def _normalize_rule(rule: dict[str, Any], features: set[str], type_map: dict[str, str] | None) -> dict[str, Any]:
    normalized = copy.deepcopy(rule)
    normalized["actions"] = sorted(rule["actions"])
    normalized["resource_types"] = sorted(rule["resource_types"])
    normalized["required_features"] = sorted(rule["required_features"])
    normalized["module_ids"] = sorted(rule.get("module_ids", []))
    if normalized["conditions"] is not None:
        normalized["conditions"] = _normalize_expression(
            normalized["conditions"],
            type_map=type_map,
            data_scope=False,
        )
    scope = normalized["data_scope"]
    if scope is not None:
        scope["required_features"] = sorted(scope["required_features"])
        scope["expression"] = _normalize_expression(
            scope["expression"],
            type_map=type_map,
            data_scope=True,
        )
        unknown = [item for item in scope["required_features"] if item not in features]
        if unknown:
            raise _invalid("required_features contains an unsupported feature")
        if set(scope["required_features"]) != _source_features(scope["expression"]):
            raise _integrity("DataScope required_features do not match expression semantics")
        if type_map is not None:
            body = {key: item for key, item in scope.items() if key != "scope_digest"}
            if scope["scope_digest"] != domain_digest(DATA_SCOPE_DOMAIN, body):
                raise _integrity("DataScope scope_digest does not match its body")
    _check_scope(normalized["source_scope"])
    _check_rule_features(normalized, features)
    return normalized


def _normalize_permission(permission: dict[str, Any], type_map: dict[str, str]) -> dict[str, Any]:
    normalized = copy.deepcopy(permission)
    normalized["actions"] = sorted(permission["actions"])
    normalized["resource_types"] = sorted(permission["resource_types"])
    if normalized["conditions"] is not None:
        normalized["conditions"] = _normalize_expression(
            normalized["conditions"],
            type_map=type_map,
            data_scope=False,
        )
    scope = normalized["data_scope"]
    if scope is not None:
        scope["required_features"] = sorted(scope["required_features"])
        scope["expression"] = _normalize_expression(
            scope["expression"],
            type_map=type_map,
            data_scope=True,
        )
        body = {key: item for key, item in scope.items() if key != "scope_digest"}
        if scope["scope_digest"] != domain_digest(DATA_SCOPE_DOMAIN, body):
            raise _integrity("DataScope scope_digest does not match its body")
    return normalized


def _reject_rule_identity_conflicts(rules: list[dict[str, Any]]) -> None:
    """Byte-identical duplicates are invalid_request; same identity with another body is integrity_error."""

    bodies: dict[tuple[str, str], bytes] = {}
    for rule in rules:
        identity = (rule["source_scope"]["scope_key"], rule["rule_id"])
        body = jcs(rule)
        if identity in bodies:
            if bodies[identity] == body:
                raise _invalid(f"PolicyBundle rules contain duplicate elements: {rule['rule_id']}")
            raise _integrity(f"PolicyBundle rules contain conflicting elements for one identity: {rule['rule_id']}")
        bodies[identity] = body


def _check_feature_names(groups: list[Any], features: set[str]) -> None:
    """Unknown feature names are invalid_request before any scope or digest work."""

    for group in groups:
        for feature in group:
            if feature not in features:
                raise _invalid("feature name is not in the generated catalog")


def _check_rule_features(rule: dict[str, Any], features: set[str]) -> None:
    unknown = [item for item in rule["required_features"] if item not in features]
    if unknown:
        raise _invalid("rule required_features contains an unsupported feature")
    if set(rule["required_features"]) != _rule_features(rule):
        raise _integrity("rule required_features do not match rule semantics")


def _descriptor_with_sorted_projection(descriptor: dict[str, Any]) -> dict[str, Any]:
    action = copy.deepcopy(descriptor)
    projection = action["approval_request_field_projection"]
    if projection is not None:
        projection["fields"] = sorted(projection["fields"])
    return action


def _normalize_descriptor(descriptor: dict[str, Any]) -> dict[str, Any]:
    action = _descriptor_with_sorted_projection(descriptor)
    body = {key: item for key, item in action.items() if key != "action_descriptor_digest"}
    if action["action_descriptor_digest"] != domain_digest(DESCRIPTOR_DOMAIN, body):
        raise _integrity("EffectiveActionDescriptor action_descriptor_digest does not match its body")
    return action


def _normalize_fragment(fragment: dict[str, Any], features: set[str], type_map: dict[str, str] | None) -> dict[str, Any]:
    _check_scope(fragment["scope"])
    rules = [_normalize_rule(rule, features, type_map) for rule in fragment["rules"]]
    bodies: dict[tuple[str, str], bytes] = {}
    for rule in rules:
        identity = (rule["source_scope"]["scope_key"], rule["rule_id"])
        body = jcs(rule)
        if identity in bodies:
            if bodies[identity] == body:
                raise _invalid(f"PolicyFragment contains duplicate rules: {identity[1]}")
            raise _invalid(f"PolicyFragment contains conflicting rules for one identity: {identity[1]}")
        bodies[identity] = body
    actions: dict[str, bytes] = {}
    descriptors = []
    for descriptor in fragment["effective_actions"]:
        normalized = _normalize_descriptor(descriptor)
        body = jcs(normalized)
        if normalized["action"] in actions:
            if actions[normalized["action"]] == body:
                raise _invalid(f"PolicyFragment contains duplicate effective actions: {normalized['action']}")
            raise _invalid(f"PolicyFragment contains conflicting effective actions: {normalized['action']}")
        actions[normalized["action"]] = body
        descriptors.append(normalized)
    return {
        "scope": copy.deepcopy(fragment["scope"]),
        "policy_revision": fragment["policy_revision"],
        "rules": _sorted(rules),
        "effective_actions": _sorted(descriptors),
    }


def _merge_descriptors(descriptors: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for descriptor in descriptors:
        action = descriptor["action"]
        if action not in merged:
            merged[action] = copy.deepcopy(descriptor)
            continue
        existing = merged[action]
        binding = ("manifest_digest", "approval_template_id", "approval_template_revision")
        if any(descriptor[field] != existing[field] for field in binding):
            raise _integrity("one action maps to conflicting Manifest or approval bindings")
        base = descriptor if CATEGORY_RANK[descriptor["effective_category"]] > CATEGORY_RANK[existing["effective_category"]] else existing
        selected = copy.deepcopy(base)
        selected["effective_category"] = max((existing["effective_category"], descriptor["effective_category"]), key=CATEGORY_RANK.__getitem__)
        selected["effective_max_stale_ms"] = min(existing["effective_max_stale_ms"], descriptor["effective_max_stale_ms"])
        body = {key: item for key, item in selected.items() if key != "action_descriptor_digest"}
        selected["action_descriptor_digest"] = domain_digest(DESCRIPTOR_DOMAIN, body)
        merged[action] = selected
    result = [merged[action] for action in sorted(merged)]
    for descriptor in result:
        if descriptor["effective_category"] == "CRITICAL_APPROVAL":
            required = ("approval_template_id", "approval_template_revision", "oa_capability", "approval_request_action", "approval_request_field_projection")
            if any(descriptor[field] is None for field in required):
                raise _integrity("CRITICAL_APPROVAL promotion lacks an approval binding")
    return result


def _manifest_set(rules: list[dict[str, Any]], descriptors: list[dict[str, Any]], external: dict[str, Any] | None) -> str:
    mapped = {descriptor["action"]: descriptor["manifest_digest"] for descriptor in descriptors}
    referenced = {action for rule in rules for action in rule["actions"]}
    if not referenced <= set(mapped):
        raise _integrity("rule action has no EffectiveActionDescriptor")
    if external is not None and external != mapped:
        raise _integrity("external manifest_actions must exactly equal the bundle action mapping")
    entries = sorted({(mapped[action], action) for action in set(mapped) | referenced})
    return domain_digest(MANIFEST_SET_DOMAIN, [{"manifest_digest": digest, "action": action} for digest, action in entries])


def _bundle_features(rules: list[dict[str, Any]], descriptors: list[dict[str, Any]]) -> list[str]:
    features = {feature for rule in rules for feature in rule["required_features"]}
    if any(descriptor["effective_category"] == "CRITICAL_APPROVAL" for descriptor in descriptors):
        features.add(APPROVAL_FEATURE)
    return sorted(features)


def _reject_descriptor_identity_conflicts(descriptors: list[dict[str, Any]]) -> None:
    bodies: dict[str, bytes] = {}
    for descriptor in descriptors:
        action = _descriptor_with_sorted_projection(descriptor)
        identity = action["action"]
        body = jcs(action)
        if identity in bodies:
            if bodies[identity] == body:
                raise _invalid("PolicyBundle effective_actions contain duplicate elements")
            raise _integrity("PolicyBundle effective_actions contain conflicting elements for one identity")
        bodies[identity] = body


def _normalize_bundle(
    bundle: dict[str, Any],
    features: set[str],
    *,
    reject_byte_identical_descriptor_duplicates: bool,
) -> dict[str, Any]:
    """Shared self-validation: internal structure, canonical form and digests."""

    required_feature_bodies = [jcs(item) for item in bundle["required_features"]]
    if len(required_feature_bodies) != len(set(required_feature_bodies)):
        raise _invalid("bundle required_features contains duplicate values")
    unknown = [item for item in bundle["required_features"] if item not in features]
    if unknown:
        raise _invalid("bundle required_features contains an unsupported feature")
    scope = copy.deepcopy(bundle["scope"])
    _check_scope(scope)
    dependencies = _dependencies(bundle, scope)
    composition = {
        "policy_dependencies": dependencies,
        "rbac_compiler_owner": bundle["rbac_compiler_owner"],
        "rbac_compiler_revision": bundle["rbac_compiler_revision"],
        "rbac_compiler_version": bundle["rbac_compiler_version"],
        "scope": scope,
    }
    if bundle["composition_digest"] != domain_digest(COMPOSITION_DOMAIN, composition):
        raise _integrity("composition_digest does not match its preimage")
    rules = [_normalize_rule(rule, features, None) for rule in bundle["rules"]]
    _reject_rule_identity_conflicts(rules)
    dependency_scopes = {_scope_key(dependency["scope"]) for dependency in dependencies}
    if any(rule["source_scope"]["scope_key"] not in dependency_scopes for rule in rules):
        raise _integrity("rule source scope is not a bundle dependency")
    if bundle["not_before"] >= bundle["valid_until"]:
        raise _integrity("PolicyBundle time window is empty")
    for rule in rules:
        if rule["not_before"] is not None and rule["not_before"] < bundle["not_before"]:
            raise _integrity("rule not_before is earlier than the bundle window")
        if rule["expires_at"] is not None and rule["expires_at"] > bundle["valid_until"]:
            raise _integrity("rule expires_at is later than the bundle window")
    rules = _sorted(rules)
    if reject_byte_identical_descriptor_duplicates:
        _reject_descriptor_identity_conflicts(bundle["effective_actions"])
    descriptors = [_normalize_descriptor(descriptor) for descriptor in bundle["effective_actions"]]
    if len({descriptor["action"] for descriptor in descriptors}) != len(descriptors):
        raise _integrity("PolicyBundle effective_actions contain duplicate actions")
    descriptors = _sorted(descriptors)
    manifest_set = _manifest_set(rules, descriptors, None)
    if bundle["manifest_set_digest"] != manifest_set:
        raise _integrity("manifest_set_digest does not match the referenced action set")
    required = _bundle_features(rules, descriptors)
    if sorted(bundle["required_features"]) != required:
        raise _integrity("bundle required_features do not match rule and action semantics")
    normalized = copy.deepcopy(bundle)
    normalized.update({"scope": scope, "policy_dependencies": dependencies, "rules": rules, "effective_actions": descriptors, "required_features": required})
    body = {key: item for key, item in normalized.items() if key not in {"content_digest", "content_signatures"}}
    if bundle["content_digest"] != domain_digest(BUNDLE_DOMAIN, body):
        raise _integrity("content_digest does not match the bundle body")
    normalized["content_digest"] = bundle["content_digest"]
    return normalized


def _rbac_input(input_value: dict[str, Any], features: set[str], type_map: dict[str, str]) -> dict[str, Any]:
    scope = copy.deepcopy(input_value["scope"])
    _check_scope(scope)
    roles: dict[str, dict[str, Any]] = {}
    for role in input_value["role_definitions"]:
        _check_scope(role["scope"])
        if not _same_scope(role["scope"], scope):
            raise _integrity("RoleDefinition scope differs from the RBAC input scope")
        normalized_role = copy.deepcopy(role)
        normalized_role["permissions"] = [_normalize_permission(permission, type_map) for permission in role["permissions"]]
        if role["role_id"] in roles:
            raise _invalid("role_definitions contain duplicate role identities")
        roles[role["role_id"]] = normalized_role
    bindings = []
    seen: set[str] = set()
    for binding in input_value["role_bindings"]:
        _check_scope(binding["scope"])
        if not _same_scope(binding["scope"], scope):
            raise _integrity("RoleBinding scope differs from the RBAC input scope")
        if binding["role_binding_id"] in seen:
            raise _invalid("role_bindings contain duplicate binding identities")
        seen.add(binding["role_binding_id"])
        role = roles.get(binding["role_id"])
        if binding["state"] == "ACTIVE":
            if role is None:
                raise _integrity("ACTIVE RoleBinding references an unknown RoleDefinition")
            if binding["role_definition_revision"] != role["role_revision"]:
                raise _invalid("ACTIVE RoleBinding must reference the exact RoleDefinition revision")
        bindings.append(copy.deepcopy(binding))
    return {
        "role_bindings": _sorted(bindings),
        "role_definitions": _sorted(list(roles.values())),
        "scope": scope,
    }


def _triple(
    scope: dict[str, Any],
    dependencies: list[dict[str, Any]],
    fragments: list[dict[str, Any]],
    inputs: list[dict[str, Any]],
    features: set[str],
    type_map: dict[str, str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    if not (len(fragments) == len(dependencies) == len(inputs)):
        raise _integrity("fragments, policy_dependencies and rbac_inputs must correspond one-to-one")
    normalized_fragments = []
    normalized_inputs = []
    for fragment, dependency, input_value in zip(fragments, dependencies, inputs, strict=True):
        normalized = _normalize_fragment(fragment, features, type_map)
        if not _same_scope(normalized["scope"], dependency["scope"]) or normalized["policy_revision"] != dependency["revision"]:
            raise _integrity("fragment scope or revision differs from its dependency")
        if domain_digest(FRAGMENT_DOMAIN, normalized) != dependency["digest"]:
            raise _integrity("fragment digest differs from its dependency")
        rbac = _rbac_input(input_value, features, type_map)
        if not _same_scope(rbac["scope"], dependency["scope"]):
            raise _integrity("rbac_input scope differs from its dependency")
        body = {"role_bindings": rbac["role_bindings"], "role_definitions": rbac["role_definitions"]}
        if domain_digest(RBAC_INPUT_DOMAIN, body) != dependency["rbac_input_digest"]:
            raise _integrity("dependency rbac_input_digest does not match its source inputs")
        normalized_fragments.append(normalized)
        normalized_inputs.append(rbac)
    normalized_inputs.sort(key=lambda item: (SCOPE_RANK[item["scope"]["scope_type"]], item["scope"]["scope_key"]))
    inputs_digest = domain_digest(RBAC_INPUTS_DOMAIN, normalized_inputs)
    return normalized_fragments, normalized_inputs, inputs_digest


def _type_maps(
    fragments: list[dict[str, Any]],
    inputs: list[dict[str, Any]],
    resource_types: list[str],
    type_map: dict[str, str],
) -> None:
    actual_types = {rule["resource_types"][index] for fragment in fragments for rule in fragment["rules"] for index in range(len(rule["resource_types"]))}
    actual_types.update(descriptor["resource_type"] for fragment in fragments for descriptor in fragment["effective_actions"])
    actual_names = set()
    for fragment in fragments:
        for rule in fragment["rules"]:
            actual_names.update(_attribute_names(rule["conditions"]))
            if rule["data_scope"] is not None:
                actual_names.update(_attribute_names(rule["data_scope"]["expression"]))
    for input_value in inputs:
        for role in input_value["role_definitions"]:
            for permission in role["permissions"]:
                actual_names.update(_attribute_names(permission["conditions"]))
                if permission["data_scope"] is not None:
                    actual_names.update(_attribute_names(permission["data_scope"]["expression"]))
    if not actual_types <= set(resource_types) or not actual_names <= set(type_map):
        raise _invalid("resource types or attribute type map do not declare everything the fragments use")
    if set(resource_types) != actual_types or set(type_map) != actual_names:
        raise _integrity("resource types or attribute type map declare entries that are not used")


def _rule_sources(
    rules: list[dict[str, Any]],
    dependencies: list[dict[str, Any]],
    inputs: list[dict[str, Any]],
    type_map: dict[str, str],
    features: set[str],
) -> None:
    inputs_by_scope = {_scope_key(input_value["scope"]): input_value for input_value in inputs}
    for rule in rules:
        scope = rule["source_scope"]
        _check_scope(scope)
        if rule["rule_origin"] == "DIRECT":
            direct = {key: item for key, item in rule.items() if key != "source_digest"}
            direct["source_digest"] = None
            if (rule["source_role_binding_id"] is not None or rule["source_role_binding_revision"] is not None or rule["source_role_definition_revision"] is not None or rule["source_permission_id"] is not None or rule["source_revision"] != rule["rule_revision"]):
                raise _invalid("DIRECT rule source fields are not self-consistent")
            if rule["source_digest"] != domain_digest(SOURCE_DOMAIN, {"direct_rule": direct, "scope": scope}):
                raise _integrity("DIRECT rule source_digest does not match its preimage")
            continue
        input_value = inputs_by_scope.get(_scope_key(scope))
        binding = next((item for item in (input_value["role_bindings"] if input_value else []) if item["role_binding_id"] == rule["source_role_binding_id"]), None)
        role = next((item for item in (input_value["role_definitions"] if input_value else []) if item["role_id"] == (binding or {}).get("role_id") and item["role_revision"] == rule["source_role_definition_revision"]), None)
        permission = next((item for item in (role["permissions"] if role else []) if item["permission_id"] == rule["source_permission_id"]), None)
        if binding is None or role is None or permission is None:
            raise _integrity("ROLE_BINDING rule does not resolve to its source binding, role and permission")
        if binding["role_binding_revision"] != rule["rule_revision"] or rule["source_revision"] != rule["rule_revision"] or rule["source_role_binding_revision"] != rule["rule_revision"]:
            raise _integrity("ROLE_BINDING rule revision differs from its binding revision")
        identity = {"scope_key": scope["scope_key"], "role_binding_id": binding["role_binding_id"], "role_binding_revision": binding["role_binding_revision"], "role_id": binding["role_id"], "role_definition_revision": rule["source_role_definition_revision"], "permission_id": permission["permission_id"]}
        if rule["rule_id"] != "rb-" + domain_digest(RULE_ID_DOMAIN, identity)[len("sha256:"):]:
            raise _integrity("ROLE_BINDING rule_id does not match its identity preimage")
        preimage = {"permission": _normalize_permission(permission, type_map), "role_binding": copy.deepcopy(binding), "role_definition": role, "scope": scope}
        if rule["source_digest"] != domain_digest(SOURCE_DOMAIN, preimage):
            raise _integrity("ROLE_BINDING rule source_digest does not match its source preimage")


def _window(request: dict[str, Any], label: str) -> tuple[str, str, int]:
    windows = request["input_windows"]
    if not windows or any(window["not_before"] >= window["valid_until"] for window in windows):
        raise _invalid(f"{label} input_windows must be non-empty with non-empty windows")
    return max(window["not_before"] for window in windows), min(window["valid_until"] for window in windows), min(window["max_stale_ms"] for window in windows)


def evaluate_s05_04(raw_bytes: bytes, features: set[str]) -> dict[str, Any]:
    """Derive the exact S05-04 outcome from raw bytes; raises EvaluationError on reject."""

    request, _ = parse_raw_json(raw_bytes)
    if not isinstance(request, dict) or request.get("operation") not in {"policy_fragment_digest", "policy_bundle_compile", "policy_bundle_self_validate", "policy_bundle_provenance_validate"}:
        raise _invalid("reference model only evaluates the four S05-04 operations")
    value = request["value"]
    operation = request["operation"]
    if operation == "policy_fragment_digest":
        fragment = _normalize_fragment(value, features, None)
        return {"accepted": True, "error_code": None, "canonical_hex": jcs(fragment).hex(), "digest": domain_digest(FRAGMENT_DOMAIN, fragment), "proof_kind": None, "provenance_proof": None}
    if operation == "policy_bundle_self_validate":
        _check_feature_names([value["required_features"]] + [rule["required_features"] for rule in value["rules"]], features)
        bundle = _normalize_bundle(
            value,
            features,
            reject_byte_identical_descriptor_duplicates=True,
        )
        return {"accepted": True, "error_code": None, "canonical_hex": jcs(bundle).hex(), "digest": bundle["content_digest"], "proof_kind": "SELF_ONLY", "provenance_proof": None}
    if operation == "policy_bundle_compile":
        _check_feature_names([rule["required_features"] for fragment in value["fragments"] for rule in fragment["rules"]], features)
        scope = copy.deepcopy(value["scope"])
        _check_scope(scope)
        dependencies = _dependencies(value, scope)
        type_map = value["resource_attribute_type_map"]
        fragments, inputs, inputs_digest = _triple(scope, dependencies, value["fragments"], value["rbac_inputs"], features, type_map)
        descriptors = _merge_descriptors([descriptor for fragment in fragments for descriptor in fragment["effective_actions"]])
        rules = _sorted([rule for fragment in fragments for rule in fragment["rules"]])
        identities = [(rule["source_scope"]["scope_key"], rule["rule_id"]) for rule in rules]
        if len(identities) != len(set(identities)):
            raise _integrity("PolicyBundle rules contain duplicate source-scope identities")
        _type_maps(fragments, inputs, value["resource_attribute_types"], type_map)
        not_before, valid_until, max_stale = _window(value, "compile")
        if value["not_before"] != not_before or value["valid_until"] != valid_until or value["max_stale_ms"] > max_stale or not_before >= valid_until:
            raise _invalid("PolicyBundle time/staleness window is not the input intersection")
        required = _bundle_features(rules, descriptors)
        if any(feature not in features for feature in required):
            raise _invalid("bundle required_features contains an unsupported feature")
        bundle = {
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
            "rbac_input_digest": inputs_digest,
            "policy_dependencies": dependencies,
            "composition_digest": domain_digest(COMPOSITION_DOMAIN, {"policy_dependencies": dependencies, "rbac_compiler_owner": value["rbac_compiler_owner"], "rbac_compiler_revision": value["rbac_compiler_revision"], "rbac_compiler_version": value["rbac_compiler_version"], "scope": scope}),
            "rules": rules,
            "effective_actions": descriptors,
            "required_features": required,
            "manifest_set_digest": _manifest_set(rules, descriptors, value["manifest_actions"]),
            "content_signatures": copy.deepcopy(value["content_signatures"]),
        }
        bundle["content_digest"] = domain_digest(BUNDLE_DOMAIN, {key: item for key, item in bundle.items() if key != "content_signatures"})
        bundle = _normalize_bundle(
            bundle,
            features,
            reject_byte_identical_descriptor_duplicates=False,
        )
        effective_now = value["effective_now"]
        if not (bundle["not_before"] <= effective_now < bundle["valid_until"]):
            raise _stale("effective_now is outside the bundle material window")
        return {"accepted": True, "error_code": None, "canonical_hex": jcs(bundle).hex(), "digest": bundle["content_digest"], "proof_kind": None, "provenance_proof": None}
    # policy_bundle_provenance_validate
    available = value["available_features"]
    _check_feature_names([available, value["bundle"]["required_features"]] + [rule["required_features"] for rule in value["bundle"]["rules"]] + [rule["required_features"] for fragment in value["fragments"] for rule in fragment["rules"]], features)
    bundle = _normalize_bundle(
        value["bundle"],
        features,
        reject_byte_identical_descriptor_duplicates=False,
    )
    if not set(bundle["required_features"]) <= set(available):
        raise _invalid("available_features do not cover the bundle required features")
    type_map = value["resource_attribute_type_map"]
    fragments, inputs, inputs_digest = _triple(bundle["scope"], bundle["policy_dependencies"], value["fragments"], value["rbac_inputs"], features, type_map)
    if bundle["rbac_input_digest"] != inputs_digest:
        raise _integrity("bundle rbac_input_digest does not match the supplied RBAC inputs")
    fragment_rules = _sorted([rule for fragment in fragments for rule in fragment["rules"]])
    if jcs(fragment_rules) != jcs(bundle["rules"]):
        raise _integrity("bundle rules differ from the fragment rule union")
    merged = _merge_descriptors([descriptor for fragment in fragments for descriptor in fragment["effective_actions"]])
    if jcs(merged) != jcs(bundle["effective_actions"]):
        raise _integrity("bundle effective_actions differ from the merged fragment descriptors")
    _type_maps(fragments, inputs, value["resource_attribute_types"], type_map)
    _rule_sources(bundle["rules"], bundle["policy_dependencies"], inputs, type_map, features)
    _manifest_set(bundle["rules"], bundle["effective_actions"], value["manifest_actions"])
    not_before, valid_until, max_stale = _window(value, "provenance")
    if bundle["not_before"] != not_before or bundle["valid_until"] != valid_until or bundle["max_stale_ms"] > max_stale:
        raise _integrity("bundle window is not the input window intersection")
    effective_now = value["effective_now"]
    if not (bundle["not_before"] <= effective_now < bundle["valid_until"]):
        raise _stale("effective_now is outside the bundle material window")
    proof = {
        "schema": PROOF_DOMAIN,
        "contract_version": "1.0",
        "scope": copy.deepcopy(bundle["scope"]),
        "policy_revision": bundle["policy_revision"],
        "composition_digest": bundle["composition_digest"],
        "rbac_inputs_digest": bundle["rbac_input_digest"],
        "manifest_set_digest": bundle["manifest_set_digest"],
        "source_digests": list(dict.fromkeys(dependency["digest"] for dependency in bundle["policy_dependencies"])),
        "available_features": sorted(available),
        "effective_now": effective_now,
    }
    proof["proof_digest"] = domain_digest(PROOF_DOMAIN, proof)
    return {"accepted": True, "error_code": None, "canonical_hex": jcs({key: item for key, item in proof.items() if key != "proof_digest"}).hex(), "digest": proof["proof_digest"], "proof_kind": "PROVENANCE", "provenance_proof": proof}


def evaluate_s05_04_outcome(
    raw_bytes: bytes,
    features: set[str],
    request_validator: Any = None,
) -> dict[str, Any]:
    """Rejected outcomes carry the exact error code; accepted outcomes carry the full projection.

    REQUEST_SCHEMA is settled first when a Draft 2020-12 validator for the
    generated PolicyOperationRequest is supplied; raw JSON problems are
    invalid_request as well. Unexpected key or type failures inside the model
    are model defects and propagate instead of being reported as rejections.
    """

    try:
        parsed, _ = parse_raw_json(raw_bytes)
    except EvaluationError:
        parsed = None
    if parsed is None or (
        request_validator is not None and not request_validator.is_valid(parsed)
    ):
        return {"accepted": False, "error_code": "invalid_request", "canonical_hex": None, "digest": None, "proof_kind": None, "provenance_proof": None}
    try:
        return evaluate_s05_04(raw_bytes, features)
    except EvaluationError as error:
        return {"accepted": False, "error_code": error.error_code, "canonical_hex": None, "digest": None, "proof_kind": None, "provenance_proof": None}


# ---------------------------------------------------------------------------
# S05-05 independent reference model (decision / head / delegation /
# authorization). It re-derives the outcome from the raw request bytes and the
# generated catalog feature namespace without importing Contract, Python SDK or
# TypeScript code.
# ---------------------------------------------------------------------------

POLICY_DECISION_DOMAIN = "omni.foundation.policy-decision.v1"
POLICY_HEAD_DOMAIN = "omni.foundation.policy-head.v1"
AUTHORIZATION_SCOPE_DOMAIN = "omni.foundation.authorization-scope.v1"
FIELD_PROJECTION_DOMAIN = "omni.foundation.field-projection.v1"
S05_05_OPERATIONS = {
    "authorization_data_scope_validate",
    "delegation_constraints_validate",
    "policy_decision",
    "policy_head_validate",
}


def _revision(message: str) -> EvaluationError:
    return EvaluationError("revision_conflict", message)


def _forbidden(message: str) -> EvaluationError:
    return EvaluationError("forbidden", message)


class _RuntimeEvaluationError(Exception):
    """A rank 12 evaluation failure: accepted DENY with a fixed error string."""


def _s05_05_projection(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    return {"fields": _sorted(value["fields"])}


def _s05_05_expression(expression: Any, type_map: dict[str, str] | None, *, data_scope: bool = False) -> Any:
    value = copy.deepcopy(expression)
    if not isinstance(value, dict) or "op" not in value:
        return value
    args: list[Any] = []
    for operand in value.get("args", []):
        if "op" in operand:
            args.append(_s05_05_expression(operand, type_map, data_scope=data_scope))
        elif operand.get("kind") == "ATTR":
            _check_attribute_reference(operand, type_map=type_map, data_scope=data_scope)
            args.append(copy.deepcopy(operand))
        elif operand.get("kind") == "LITERAL":
            normalized = copy.deepcopy(operand)
            if normalized.get("type") == "STRING_SET":
                normalized["value"] = _sorted(normalized["value"])
            args.append(normalized)
        else:
            raise _invalid("operand is not one of the closed forms")
    if value["op"] in {"AND", "OR"}:
        keys = [jcs(item) for item in args]
        if keys != sorted(keys) or len(keys) != len(set(keys)):
            raise _invalid(f"{value['op']} arguments must be sorted and unique")
    return {"op": value["op"], "args": args}


def _s05_05_instruction_count(value: Any) -> int:
    """Mirror the dispatcher instruction accounting for one normalized expression."""

    if not isinstance(value, dict):
        return 1
    if "op" in value:
        return 2 + len(value.get("args", [])) + sum(
            _s05_05_instruction_count(item) for item in value.get("args", [])
        )
    if value.get("kind") == "LITERAL" and value.get("type") == "STRING_SET":
        return 1 + len(value.get("value", []))
    return 1


def _s05_05_attribute_sources(expression: Any) -> set[str]:
    if not isinstance(expression, dict):
        return set()
    if expression.get("kind") == "ATTR":
        return {expression["source"]}
    sources: set[str] = set()
    for operand in expression.get("args", []):
        sources.update(_s05_05_attribute_sources(operand))
    return sources


def _s05_05_scope(value: Any, type_map: dict[str, str] | None, features: set[str]) -> dict[str, Any]:
    scope = copy.deepcopy(value)
    required = _sorted(scope["required_features"])
    if len(required) != len(set(required)):
        raise _invalid("required_features must be unique")
    if any(item not in features for item in required):
        raise _invalid("required_features contains an unsupported feature")
    scope["expression"] = _s05_05_expression(scope["expression"], type_map, data_scope=True)
    scope["required_features"] = required
    return scope


def _s05_05_scope_relations(scope: dict[str, Any]) -> None:
    if set(scope["required_features"]) != _source_features(scope["expression"]):
        raise _integrity("DataScope required_features do not match expression semantics")
    body = {key: item for key, item in scope.items() if key != "scope_digest"}
    if scope["scope_digest"] != domain_digest(DATA_SCOPE_DOMAIN, body):
        raise _integrity("DataScope scope_digest does not match its body")


def _s05_05_reject_identical(items: list[dict[str, Any]], label: str) -> None:
    bodies: set[bytes] = set()
    for item in items:
        body = jcs(item)
        if body in bodies:
            raise _invalid(f"{label} contains duplicate elements")
        bodies.add(body)


def _s05_05_identity(items: list[dict[str, Any]], identity: Any, label: str) -> None:
    bodies: dict[Any, bytes] = {}
    for item in items:
        key = identity(item)
        body = jcs(item)
        if key in bodies:
            if bodies[key] == body:
                raise _invalid(f"{label} contains duplicate elements")
            raise _integrity(f"{label} contains conflicting elements for one identity")
        bodies[key] = body


def _s05_05_descriptors(actions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    bodies = []
    for action in actions:
        body = copy.deepcopy(action)
        body["approval_request_field_projection"] = _s05_05_projection(action["approval_request_field_projection"])
        bodies.append(body)
    _s05_05_reject_identical(bodies, "effective_actions")
    _s05_05_identity(bodies, lambda item: item["action"], "effective_actions")
    normalized = []
    for body in bodies:
        preimage = {key: item for key, item in body.items() if key != "action_descriptor_digest"}
        if body["action_descriptor_digest"] != domain_digest(DESCRIPTOR_DOMAIN, preimage):
            raise _integrity("EffectiveActionDescriptor action_descriptor_digest does not match its body")
        normalized.append(body)
    return _sorted(normalized)


def _s05_05_derived_features(rule: dict[str, Any]) -> set[str]:
    features: set[str] = set()
    expressions: list[Any] = []
    if rule["data_scope"] is not None:
        features.update(rule["data_scope"]["required_features"])
        expressions.append(rule["data_scope"]["expression"])
    if rule["conditions"] is not None:
        expressions.append(rule["conditions"])
    sources: set[str] = set()
    for expression in expressions:
        sources.update(_s05_05_attribute_sources(expression))
    if "RESOURCE_ATTRIBUTE" in sources:
        features.add(SOURCE_FEATURES["RESOURCE_ATTRIBUTE"])
    if "RESOURCE_INSTANCE" in sources:
        features.add(SOURCE_FEATURES["RESOURCE_INSTANCE"])
    return features


def _s05_05_time_valid(not_before: Any, expires_at: Any, effective_now: str) -> bool:
    if not_before is not None and not_before > effective_now:
        return False
    return expires_at is None or effective_now < expires_at


def _s05_05_scope_key_check(scope: dict[str, Any], *, integrity: bool) -> None:
    try:
        _check_scope(scope)
    except EvaluationError as error:
        raise _integrity(str(error)) if integrity else error


def _s05_05_layers(scope: dict[str, Any], dependencies: list[dict[str, Any]], *, integrity: bool) -> None:
    expected = SCOPE_RANK[scope["scope_type"]] + 1
    if len(dependencies) != expected:
        raise _integrity("policy_dependencies must list exactly the applicable scope layers")
    keys = [(SCOPE_RANK[item["scope"]["scope_type"]], item["scope"]["scope_key"]) for item in dependencies]
    if any(left >= right for left, right in zip(keys, keys[1:])):
        raise _integrity("policy_dependencies must be strictly ordered by scope rank and scope_key")
    for dependency in dependencies:
        _s05_05_scope_key_check(dependency["scope"], integrity=integrity)
        if not _applies(dependency["scope"], scope):
            raise _integrity("policy dependency scope is not applicable to the target scope")


def _s05_05_decision_bundle(bundle: dict[str, Any], features: set[str], type_map: dict[str, str], environment: dict[str, Any]):
    _check_feature_names(
        [bundle["required_features"]] + [rule["required_features"] for rule in bundle["rules"]],
        features,
    )
    rules = []
    for rule in bundle["rules"]:
        normalized = copy.deepcopy(rule)
        normalized["actions"] = _sorted(rule["actions"])
        normalized["resource_types"] = _sorted(rule["resource_types"])
        normalized["conditions"] = (
            _s05_05_expression(rule["conditions"], type_map) if rule["conditions"] is not None else None
        )
        normalized["data_scope"] = (
            _s05_05_scope(rule["data_scope"], type_map, features) if rule["data_scope"] is not None else None
        )
        normalized["field_projection"] = _s05_05_projection(rule["field_projection"])
        normalized["module_ids"] = _sorted(rule.get("module_ids", []))
        normalized["required_features"] = _sorted(rule["required_features"])
        rules.append(normalized)
    _s05_05_reject_identical(rules, "rules")

    # rank 6 CROSS_SCOPE_SOURCE
    scope = bundle["scope"]
    _s05_05_scope_key_check(scope, integrity=True)
    dependencies = bundle["policy_dependencies"]
    _s05_05_layers(scope, dependencies, integrity=True)
    dependency_scopes = [dependency["scope"] for dependency in dependencies]
    for rule in rules:
        if not any(_same_scope(rule["source_scope"], seen) for seen in dependency_scopes):
            raise _integrity("rule source_scope is not a policy dependency of the bundle")

    # rank 7 DIGEST_PREIMAGE
    composition = {
        "policy_dependencies": dependencies,
        "rbac_compiler_owner": bundle["rbac_compiler_owner"],
        "rbac_compiler_revision": bundle["rbac_compiler_revision"],
        "rbac_compiler_version": bundle["rbac_compiler_version"],
        "scope": scope,
    }
    if bundle["composition_digest"] != domain_digest(COMPOSITION_DOMAIN, composition):
        raise _integrity("composition_digest does not match its preimage")
    for rule in rules:
        if rule["data_scope"] is not None:
            _s05_05_scope_relations(rule["data_scope"])
    descriptors = _s05_05_descriptors(bundle["effective_actions"])
    if bundle["manifest_set_digest"] != _manifest_set(rules, descriptors, None):
        raise _integrity("manifest_set_digest does not match its preimage")
    normalized_bundle = copy.deepcopy(bundle)
    normalized_bundle["rules"] = _sorted(rules)
    normalized_bundle["effective_actions"] = descriptors
    normalized_bundle["required_features"] = _sorted(bundle["required_features"])
    preimage = {
        key: item
        for key, item in normalized_bundle.items()
        if key not in {"content_digest", "content_signatures"}
    }
    if bundle["content_digest"] != domain_digest(BUNDLE_DOMAIN, preimage):
        raise _integrity("content_digest does not match its preimage")

    # rank 8 OBJECT_RELATION
    _s05_05_identity(rules, lambda item: (item["source_scope"]["scope_key"], item["rule_id"]), "rules")
    for rule in rules:
        if not _s05_05_derived_features(rule) <= set(rule["required_features"]):
            raise _integrity("rule required_features do not cover the derived features")
    if _sorted(bundle["required_features"]) != _bundle_features(rules, descriptors):
        raise _integrity("bundle required_features do not match the rule semantics")
    if not bundle["not_before"] < bundle["valid_until"]:
        raise _integrity("bundle validity window is empty")
    for rule in rules:
        if rule["not_before"] is not None and rule["not_before"] < bundle["not_before"]:
            raise _integrity("rule not_before precedes the bundle window")
        if rule["expires_at"] is not None and rule["expires_at"] > bundle["valid_until"]:
            raise _integrity("rule expires_at exceeds the bundle window")
    descriptor = next(
        (action for action in descriptors if action["action"] == environment["request"]["action"]),
        None,
    )
    if descriptor is None:
        raise _integrity("request action has no effective action descriptor")

    # rank 9 REVISION_MONOTONICITY: DataScope provenance of every rule.
    for rule in rules:
        data_scope = rule["data_scope"]
        if data_scope is not None and data_scope["policy_revision"] != bundle["policy_revision"]:
            raise _revision("rule DataScope policy_revision differs from the bundle policy_revision")

    return normalized_bundle["rules"], descriptor


def _s05_05_attribute_value(operand: dict[str, Any], environment: dict[str, Any], type_map: dict[str, str]) -> Any:
    source = operand["source"]
    name = operand["name"]
    label = f"{source}.{name}"
    if source == "RESOURCE_ATTRIBUTE":
        attributes = environment.get("resource_attribute") or {}
        if name not in attributes:
            raise _RuntimeEvaluationError(f"attribute value is missing: {label}")
        return attributes[name]
    holders = {
        "ACTOR": environment["actor"],
        "CALLER": environment["caller"],
        "REQUEST": environment["request"],
    }
    if source == "TENANT":
        tenant = environment.get("tenant")
        if tenant is None:
            raise _RuntimeEvaluationError(f"attribute value is missing: {label}")
        holder = tenant
    elif source in holders:
        holder = holders[source]
    else:
        raise _RuntimeEvaluationError(f"attribute value is missing: {label}")
    if name not in holder:
        raise _RuntimeEvaluationError(f"attribute value is missing: {label}")
    return holder[name]


def _s05_05_operand(operand: dict[str, Any], environment: dict[str, Any], type_map: dict[str, str]) -> tuple[Any, str | None]:
    if operand.get("kind") == "ATTR":
        return _s05_05_attribute_value(operand, environment, type_map), f"{operand['source']}.{operand['name']}"
    return operand["value"], None


def _s05_05_evaluate(expression: dict[str, Any], environment: dict[str, Any], type_map: dict[str, str]) -> bool:
    op = expression["op"]
    args = expression["args"]
    if op in {"AND", "OR"}:
        results = [_s05_05_evaluate(arg, environment, type_map) for arg in args]
        return all(results) if op == "AND" else any(results)
    if op == "NOT":
        return not _s05_05_evaluate(args[0], environment, type_map)
    if op == "EXISTS":
        try:
            value, _ = _s05_05_operand(args[0], environment, type_map)
        except _RuntimeEvaluationError:
            return False
        return value is not None
    values = [_s05_05_operand(arg, environment, type_map) for arg in args]
    for value, label in values:
        if value is None:
            raise _RuntimeEvaluationError(f"null operand: {label}")
    left = values[0][0]
    right = values[1][0]
    if op in {"EQ", "NE"}:
        equal = set(left) == set(right) if isinstance(left, list) and isinstance(right, list) else left == right
        return equal if op == "EQ" else not equal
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


def _s05_05_selector_matches(selector: Any, environment: dict[str, Any], effective_now: str) -> bool:
    if selector is None:
        return True
    kind = selector["kind"]
    value = selector["value"]
    actor = environment["actor"]
    if kind == "USER_ID":
        return actor["user_id"] == value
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
    return _s05_05_time_valid(record["not_before"], record["expires_at"], effective_now)


def _s05_05_rule_applies(rule: dict[str, Any], environment: dict[str, Any], effective_now: str) -> bool:
    request = environment["request"]
    if request["action"] not in rule["actions"]:
        return False
    if request["resource_type"] not in rule["resource_types"]:
        return False
    if rule.get("module_ids"):
        return False
    if not _s05_05_time_valid(rule["not_before"], rule["expires_at"], effective_now):
        return False
    return _s05_05_selector_matches(rule["principal_selector"], environment, effective_now)


def _s05_05_is_and_narrowing(child: dict[str, Any], parent: dict[str, Any]) -> bool:
    if child["op"] != "AND":
        return False
    parent_bytes = jcs(parent)
    members = child["args"]
    if sum(1 for member in members if jcs(member) == parent_bytes) != 1:
        return False
    return not any(
        member.get("op") == "NOT" and jcs(member["args"][0]) == parent_bytes for member in members
    )


def _s05_05_scope_narrowing(child: dict[str, Any], parent: dict[str, Any]) -> bool:
    if not _s05_05_is_and_narrowing(child["expression"], parent["expression"]):
        return False
    return all(
        child[field] == parent[field]
        for field in ("resource_type", "required_features", "attribute_schema_digest", "policy_revision")
    )


def _s05_05_baseline_widened(rule, bundle, environment, baseline, baseline_scope, baseline_projection) -> bool:
    if environment["request"]["action"] != baseline["action"]:
        return True
    if environment["request"]["resource_type"] != baseline["resource"]["resource_type"]:
        return True
    if baseline_scope is not None:
        child_scope = rule["data_scope"]
        if child_scope is None:
            return True
        if jcs(child_scope) != jcs(baseline_scope) and not _s05_05_scope_narrowing(child_scope, baseline_scope):
            return True
    if baseline_projection is not None:
        child_projection = rule["field_projection"]
        if child_projection is None or not set(child_projection["fields"]) <= set(baseline_projection["fields"]):
            return True
    expires_at = rule["expires_at"]
    not_after = bundle["valid_until"] if expires_at is None else min(bundle["valid_until"], expires_at)
    return not_after > baseline["not_after"]


def _s05_05_decision(request: dict[str, Any], features: set[str]) -> dict[str, Any]:
    bundle = request["value"]
    environment = request["environment"]
    effective_now = request["effective_now"]
    type_map = request["resource_attribute_type_map"]
    baseline = request.get("authorization_baseline")
    baseline_scope = None
    baseline_projection = None
    if baseline is not None:
        if baseline["data_scope"] is not None:
            baseline_scope = _s05_05_scope(baseline["data_scope"], None, features)
            _s05_05_scope_relations(baseline_scope)
            if baseline["data_scope_digest"] != baseline_scope["scope_digest"]:
                raise _integrity("baseline data_scope_digest does not match its DataScope")
        baseline_projection = _s05_05_projection(baseline["field_projection"])
        if baseline_projection is not None and baseline["field_projection_digest"] != domain_digest(
            FIELD_PROJECTION_DOMAIN, baseline_projection
        ):
            raise _integrity("baseline field_projection_digest does not match its projection")
        if (baseline["data_scope"] is None) != (baseline["data_scope_digest"] is None):
            raise _integrity("baseline data_scope and data_scope_digest must be paired")
        if (baseline["field_projection"] is None) != (baseline["field_projection_digest"] is None):
            raise _integrity("baseline field_projection and field_projection_digest must be paired")

    rules, descriptor = _s05_05_decision_bundle(bundle, features, type_map, environment)

    # rank 10 MATERIAL_TIME_WINDOW
    if not _s05_05_time_valid(bundle["not_before"], bundle["valid_until"], effective_now):
        raise _stale("effective_now is outside the bundle validity window")

    applicable = [rule for rule in rules if _s05_05_rule_applies(rule, environment, effective_now)]
    error: str | None = None
    matched: list[dict[str, Any]] = []
    instructions = 0
    for rule in applicable:
        if rule["conditions"] is None:
            matched.append(rule)
            continue
        instructions += _s05_05_instruction_count(rule["conditions"])
        if instructions > request["max_instructions"]:
            # D3-B: stop evaluating further rules, keep the matches collected
            # so far for rank 11 and return the rank 12 decision below.
            error = "evaluation instruction budget exceeded"
            break
        try:
            outcome = _s05_05_evaluate(rule["conditions"], environment, type_map)
        except _RuntimeEvaluationError as failure:
            if error is None:
                error = str(failure)
            continue
        if outcome:
            matched.append(rule)

    # rank 11 AUTHORIZATION_WIDENING
    if baseline is not None:
        for rule in matched:
            if rule["effect"] != "ALLOW":
                continue
            if _s05_05_baseline_widened(
                rule, bundle, environment, baseline, baseline_scope, baseline_projection
            ):
                raise _forbidden("effective authorization widens the authorization baseline")

    approval_required = descriptor["effective_category"] == "CRITICAL_APPROVAL"
    if error is not None:
        subject = {
            "approval_required": approval_required,
            "composition_digest": bundle["composition_digest"],
            "content_digest": bundle["content_digest"],
            "data_scopes": [],
            "decision": "DENY",
            "effective_category": descriptor["effective_category"],
            "error": error,
            "field_projection": None,
            "matched_rule_ids": [],
            "policy_revision": bundle["policy_revision"],
        }
        return {
            "accepted": True,
            "error_code": None,
            "canonical_hex": jcs(subject).hex(),
            "digest": domain_digest(POLICY_DECISION_DOMAIN, subject),
            "proof_kind": None,
            "provenance_proof": None,
            "decision": "DENY",
            "matched_rule_ids": [],
        }

    matched_rule_ids = sorted({rule["rule_id"] for rule in matched}, key=lambda value: value.encode("utf-8"))
    allow_rules = [rule for rule in matched if rule["effect"] == "ALLOW"]
    unique_scopes: dict[bytes, dict[str, Any]] = {}
    for rule in allow_rules:
        if rule["data_scope"] is not None:
            unique_scopes[jcs(rule["data_scope"])] = rule["data_scope"]
    data_scopes = [unique_scopes[key] for key in sorted(unique_scopes)]
    projections = [rule["field_projection"] for rule in allow_rules if rule["field_projection"] is not None]
    if not projections:
        field_projection = None
    else:
        fields = set(projections[0]["fields"])
        for projection in projections[1:]:
            fields &= set(projection["fields"])
        field_projection = {"fields": _sorted(list(fields))}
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
        "effective_category": descriptor["effective_category"],
        "error": None,
        "field_projection": field_projection,
        "matched_rule_ids": matched_rule_ids,
        "policy_revision": bundle["policy_revision"],
    }
    return {
        "accepted": True,
        "error_code": None,
        "canonical_hex": jcs(subject).hex(),
        "digest": domain_digest(POLICY_DECISION_DOMAIN, subject),
        "proof_kind": None,
        "provenance_proof": None,
        "decision": decision,
        "matched_rule_ids": matched_rule_ids,
    }


def _s05_05_head(request: dict[str, Any]) -> dict[str, Any]:
    value = request["value"]
    bundle = request.get("bundle")
    checkpoint = request.get("checkpoint")
    previous = request.get("previous")

    _check_scope(value["scope"])
    if previous is not None:
        _check_scope(previous["scope"])
    if bundle is not None:
        _check_scope(bundle["scope"])
    if checkpoint is not None and checkpoint.get("scope") is not None:
        _check_scope(checkpoint["scope"])

    def require_digests(head: dict[str, Any]) -> None:
        body = {key: item for key, item in head.items() if key not in {"head_digest", "head_signatures"}}
        if head["head_digest"] != domain_digest(POLICY_HEAD_DOMAIN, body):
            raise _integrity("head_digest does not match its preimage")
        composition = {
            "policy_dependencies": head["policy_dependencies"],
            "rbac_compiler_owner": head["rbac_compiler_owner"],
            "rbac_compiler_revision": head["rbac_compiler_revision"],
            "rbac_compiler_version": head["rbac_compiler_version"],
            "scope": head["scope"],
        }
        if head["composition_digest"] != domain_digest(COMPOSITION_DOMAIN, composition):
            raise _integrity("composition_digest does not match its preimage")

    def cursor(head: dict[str, Any]) -> int:
        prefix = f"rev:{head['scope']['scope_key']}:"
        value_cursor = head["revocation_cursor"]
        if not value_cursor.startswith(prefix):
            raise _integrity("revocation_cursor scope does not match the head scope")
        sequence = value_cursor[len(prefix) :]
        if not sequence.isdigit() or (len(sequence) > 1 and sequence.startswith("0")):
            raise _integrity("revocation_cursor sequence is not canonical")
        return int(sequence)

    require_digests(value)
    _s05_05_layers(value["scope"], value["policy_dependencies"], integrity=True)
    cursor(value)
    if previous is not None:
        require_digests(previous)
        _s05_05_layers(previous["scope"], previous["policy_dependencies"], integrity=True)
        cursor(previous)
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
                raise _integrity(f"head {field} differs from the bundle")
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
                raise _integrity(f"checkpoint {field} differs from the head")

    if previous is not None:
        if not _same_scope(value["scope"], previous["scope"]):
            raise _revision("head scope changed")
        current = int(value["head_revision"])
        prior = int(previous["head_revision"])
        if current == prior:
            if jcs(value) != jcs(previous):
                raise _revision("head differs from the previous head at the same revision")
        elif current != prior + 1:
            raise _revision("head_revision must strictly follow the previous head_revision")
        if int(value["policy_revision"]) < int(previous["policy_revision"]):
            raise _revision("policy_revision regressed")
        if value["policy_revision"] == previous["policy_revision"]:
            if value["content_digest"] != previous["content_digest"]:
                raise _revision("content_digest changed at the same policy_revision")
            for field in (
                "composition_digest",
                "rbac_compiler_owner",
                "rbac_compiler_version",
                "rbac_compiler_revision",
                "policy_dependencies",
            ):
                if value[field] != previous[field]:
                    raise _revision(f"tombstone head changes {field}")
        if int(value["rbac_compiler_revision"]) < int(previous["rbac_compiler_revision"]):
            raise _revision("rbac_compiler_revision regressed")
        if cursor(value) < cursor(previous):
            raise _revision("revocation_cursor regressed")
        if value["updated_at"] < previous["updated_at"]:
            raise _revision("updated_at regressed")

    return {
        "accepted": True,
        "error_code": None,
        "canonical_hex": jcs(value).hex(),
        "digest": value["head_digest"],
        "proof_kind": None,
        "provenance_proof": None,
        "decision": None,
        "matched_rule_ids": [],
    }


def _s05_05_delegation(request: dict[str, Any], features: set[str]) -> dict[str, Any]:
    effective_now = request["effective_now"]
    type_map = request["resource_attribute_type_map"]
    child_value = request["data_scope"]
    parent_value = request.get("parent_data_scope")
    child_constraints_value = request["resource_constraints"]
    parent_constraints_value = request.get("parent_resource_constraints")

    child_scope = _s05_05_scope(child_value, type_map, features) if child_value is not None else None
    parent_scope = _s05_05_scope(parent_value, type_map, features) if parent_value is not None else None
    child_constraints = (
        _s05_05_expression(child_constraints_value, type_map) if child_constraints_value is not None else None
    )
    parent_constraints = (
        _s05_05_expression(parent_constraints_value, type_map) if parent_constraints_value is not None else None
    )
    if (child_value is None) != (request["data_scope_digest"] is None):
        raise _invalid("data_scope and data_scope_digest must be paired")
    not_before = request.get("not_before")
    expires_at = request.get("expires_at")
    if not_before is not None and expires_at is not None and not_before > expires_at:
        raise _invalid("delegation window is contradictory")

    # D1-A: the declared attribute names must equal the union of the four
    # participating expressions; an unreferenced declaration is rank 6 and
    # precedes every DataScope relation check.
    referenced: set[str] = set()
    for scope in (child_scope, parent_scope):
        if scope is not None:
            referenced.update(_attribute_names(scope["expression"]))
    for expression in (child_constraints, parent_constraints):
        if expression is not None:
            referenced.update(_attribute_names(expression))
    if set(type_map) - referenced:
        raise _integrity("resource_attribute_type_map declares an unreferenced attribute")

    if child_scope is not None:
        _s05_05_scope_relations(child_scope)
        if request["data_scope_digest"] != child_scope["scope_digest"]:
            raise _integrity("data_scope_digest does not match the DataScope scope_digest")
    if parent_scope is not None:
        _s05_05_scope_relations(parent_scope)

    if not _s05_05_time_valid(not_before, expires_at, effective_now):
        raise _stale("effective_now is outside the delegation window")

    if parent_scope is not None:
        if child_scope is None:
            raise _forbidden("child DataScope drops the parent DataScope")
        if jcs(child_scope) != jcs(parent_scope) and not _s05_05_scope_narrowing(child_scope, parent_scope):
            raise _forbidden("child DataScope widens the parent DataScope")
    if parent_constraints is not None:
        if child_constraints is None:
            raise _forbidden("child resource_constraints drop the parent resource_constraints")
        if jcs(child_constraints) != jcs(parent_constraints) and not _s05_05_is_and_narrowing(
            child_constraints, parent_constraints
        ):
            raise _forbidden("child resource_constraints widen the parent resource_constraints")

    subject = {"data_scope": child_scope, "resource_constraints": child_constraints}
    return {
        "accepted": True,
        "error_code": None,
        "canonical_hex": jcs(subject).hex(),
        "digest": None,
        "proof_kind": None,
        "provenance_proof": None,
        "decision": None,
        "matched_rule_ids": [],
    }


def _s05_05_authorization(request: dict[str, Any], features: set[str]) -> dict[str, Any]:
    value = request["value"]
    effective_action = request["effective_action"]
    descriptor = request["resource_descriptor"]
    declared_fields = request["declared_fields"]
    expected_instance = request["expected_resource_instance_digest"]
    type_map = request["resource_attribute_type_map"]
    effective_now = request["effective_now"]

    data_scope = _s05_05_scope(value["data_scope"], type_map, features) if value["data_scope"] is not None else None
    projection = _s05_05_projection(value["field_projection"])

    action = copy.deepcopy(effective_action)
    action["approval_request_field_projection"] = _s05_05_projection(
        effective_action["approval_request_field_projection"]
    )
    preimage = {key: item for key, item in action.items() if key != "action_descriptor_digest"}
    if action["action_descriptor_digest"] != domain_digest(DESCRIPTOR_DOMAIN, preimage):
        raise _integrity("EffectiveActionDescriptor action_descriptor_digest does not match its body")
    if value["action"] != action["action"]:
        raise _integrity("AuthorizationScope action differs from the effective action")
    resource = value["resource"]
    if resource["resource_type"] != action["resource_type"] or resource["resource_type"] != descriptor["resource_type"]:
        raise _integrity("resource_type differs across the scope, the effective action and the descriptor")
    selector = resource["selector"]
    if selector["kind"] == "COLLECTION":
        if selector["resource_instance_digest"] is not None or expected_instance is not None:
            raise _integrity("COLLECTION selector cannot bind a resource instance")
    else:
        if selector["resource_instance_digest"] is None or expected_instance is None:
            raise _integrity("INSTANCE selector requires a resource instance digest")
        if selector["resource_instance_digest"] != expected_instance:
            raise _integrity("resource instance digest does not match the expected instance")
        if "resource-instance-digest-v1" not in descriptor["data_scope_features"]:
            raise _integrity("INSTANCE selector requires resource-instance-digest-v1")
    if (value["data_scope"] is None) != (value["data_scope_digest"] is None):
        raise _integrity("data_scope and data_scope_digest must be paired")
    if (value["field_projection"] is None) != (value["field_projection_digest"] is None):
        raise _integrity("field_projection and field_projection_digest must be paired")
    if data_scope is not None:
        if set(type_map) != _attribute_names(data_scope["expression"]):
            raise _integrity("resource_attribute_type_map keys must exactly equal RESOURCE_ATTRIBUTE names")
        _s05_05_scope_relations(data_scope)
        if value["data_scope_digest"] != data_scope["scope_digest"]:
            raise _integrity("data_scope_digest does not match the DataScope scope_digest")
        if data_scope["resource_type"] != action["resource_type"]:
            raise _integrity("DataScope resource_type differs from the effective action")
    if projection is not None:
        if value["field_projection_digest"] != domain_digest(FIELD_PROJECTION_DOMAIN, projection):
            raise _integrity("field_projection_digest does not match the projection")
        if not set(projection["fields"]) <= set(declared_fields):
            raise _integrity("AuthorizationScope projects an undeclared field")

    if not _s05_05_time_valid(None, value["not_after"], effective_now):
        raise _stale("effective_now is outside the authorization window")

    if CATEGORY_RANK[value["effective_freshness_class"]] < CATEGORY_RANK[action["effective_category"]]:
        raise _forbidden("AuthorizationScope lowers the effective freshness class")
    if action["effective_category"] == "CRITICAL_APPROVAL" and not value["approval_required"]:
        raise _forbidden("CRITICAL_APPROVAL scope must require approval")

    subject = copy.deepcopy(value)
    subject["data_scope"] = data_scope
    subject["field_projection"] = projection
    return {
        "accepted": True,
        "error_code": None,
        "canonical_hex": jcs(subject).hex(),
        "digest": domain_digest(AUTHORIZATION_SCOPE_DOMAIN, subject),
        "proof_kind": None,
        "provenance_proof": None,
        "decision": None,
        "matched_rule_ids": [],
    }


def evaluate_s05_05(raw_bytes: bytes, features: set[str]) -> dict[str, Any]:
    """Derive the exact S05-05 outcome from raw bytes; raises EvaluationError on reject."""

    request, _ = parse_raw_json(raw_bytes)
    if not isinstance(request, dict) or request.get("operation") not in S05_05_OPERATIONS:
        raise _invalid("reference model only evaluates the four S05-05 operations")
    operation = request["operation"]
    if operation == "policy_decision":
        return _s05_05_decision(request, features)
    if operation == "policy_head_validate":
        return _s05_05_head(request)
    if operation == "delegation_constraints_validate":
        return _s05_05_delegation(request, features)
    return _s05_05_authorization(request, features)


def evaluate_s05_05_outcome(
    raw_bytes: bytes,
    features: set[str],
    request_validator: Any = None,
) -> dict[str, Any]:
    """Rejected outcomes carry the exact error code; accepted outcomes carry the projection."""

    try:
        parsed, _ = parse_raw_json(raw_bytes)
    except EvaluationError:
        parsed = None
    if parsed is None or (
        request_validator is not None and not request_validator.is_valid(parsed)
    ):
        return {"accepted": False, "error_code": "invalid_request", "canonical_hex": None, "digest": None, "proof_kind": None, "provenance_proof": None}
    try:
        return evaluate_s05_05(raw_bytes, features)
    except EvaluationError as error:
        return {"accepted": False, "error_code": error.error_code, "canonical_hex": None, "digest": None, "proof_kind": None, "provenance_proof": None}
