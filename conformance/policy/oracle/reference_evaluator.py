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


def _normalize_expression(expression: Any) -> Any:
    value = copy.deepcopy(expression)
    if not isinstance(value, dict):
        return value
    if value.get("type") == "STRING_SET":
        value["value"] = sorted(value["value"])
        return value
    if "op" not in value:
        return value
    args = [_normalize_expression(item) for item in value.get("args", [])]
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
        normalized["conditions"] = _normalize_expression(normalized["conditions"])
        if type_map is not None and not _attribute_names(normalized["conditions"]) <= set(type_map):
            raise _invalid("RESOURCE_ATTRIBUTE is not declared")
    scope = normalized["data_scope"]
    if scope is not None:
        scope["required_features"] = sorted(scope["required_features"])
        scope["expression"] = _normalize_expression(scope["expression"])
        unknown = [item for item in scope["required_features"] if item not in features]
        if unknown:
            raise _invalid("required_features contains an unsupported feature")
        if set(scope["required_features"]) != _source_features(scope["expression"]):
            raise _integrity("DataScope required_features do not match expression semantics")
        if type_map is not None:
            names = _attribute_names(scope["expression"])
            if not names <= set(type_map):
                raise _invalid("RESOURCE_ATTRIBUTE is not declared")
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
        normalized["conditions"] = _normalize_expression(normalized["conditions"])
        if not _attribute_names(normalized["conditions"]) <= set(type_map):
            raise _invalid("RESOURCE_ATTRIBUTE is not declared")
    scope = normalized["data_scope"]
    if scope is not None:
        scope["required_features"] = sorted(scope["required_features"])
        scope["expression"] = _normalize_expression(scope["expression"])
        names = _attribute_names(scope["expression"])
        if not names <= set(type_map):
            raise _invalid("RESOURCE_ATTRIBUTE is not declared")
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


def _normalize_descriptor(descriptor: dict[str, Any]) -> dict[str, Any]:
    action = copy.deepcopy(descriptor)
    projection = action["approval_request_field_projection"]
    if projection is not None:
        projection["fields"] = sorted(projection["fields"])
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


def _normalize_bundle(bundle: dict[str, Any], features: set[str]) -> dict[str, Any]:
    """Shared self-validation: internal structure, canonical form and digests."""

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
        bundle = _normalize_bundle(value, features)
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
        bundle = _normalize_bundle(bundle, features)
        effective_now = value["effective_now"]
        if not (bundle["not_before"] <= effective_now < bundle["valid_until"]):
            raise _stale("effective_now is outside the bundle material window")
        return {"accepted": True, "error_code": None, "canonical_hex": jcs(bundle).hex(), "digest": bundle["content_digest"], "proof_kind": None, "provenance_proof": None}
    # policy_bundle_provenance_validate
    available = value["available_features"]
    _check_feature_names([available, value["bundle"]["required_features"]] + [rule["required_features"] for rule in value["bundle"]["rules"]] + [rule["required_features"] for fragment in value["fragments"] for rule in fragment["rules"]], features)
    bundle = _normalize_bundle(value["bundle"], features)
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
