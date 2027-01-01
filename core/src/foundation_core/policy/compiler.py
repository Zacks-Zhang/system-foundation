from __future__ import annotations

import copy
import re
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Mapping, Sequence

from foundation_contract import execute_policy_operation
from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize, parse_json
from foundation_contract.manifest import (
    effective_action_digest,
    validate_effective_action,
    validate_manifest,
)
from foundation_contract.resources import generated_file
from foundation_contract.semantics import domain_separated_digest
from foundation_contract.snapshot import parse_snapshot_time

from foundation_core.policy.config import PolicyLimits
from foundation_core.policy.errors import POLICY_ERROR_CODES, PolicyError, mapped_contract_error
from foundation_core.policy.models import (
    CHECKPOINT_DOMAIN,
    CHECKPOINT_SCHEMA,
    COMPILER_VERSION,
    POLICY_FRAGMENT_DOMAIN,
    POLICY_HEAD_DOMAIN,
    POLICY_HEAD_SCHEMA,
    RBAC_INPUT_DOMAIN,
    CompiledBundle,
    CompiledFragment,
    CompilerIdentity,
    NormalizedRbacInput,
    applicable_scopes,
    bundle_body_bytes,
    canonical_without,
    format_revision,
    parse_revision,
    provenance_proof_digest,
    require_id,
    require_time,
    same_scope,
    without,
)
from foundation_core.policy.signing import (
    AttestationSigner,
    ContentSigner,
    sign_checkpoint_body,
    sign_policy_bundle_body,
    sign_policy_head_body,
    verify_policy_bundle_signatures,
    verify_policy_head_signatures,
)


_UNSIGNED_PLACEHOLDER_JWS = "AA.AA.AA"
_ZERO_DIGEST = "sha256:" + "0" * 64
_POLICY_VALUE_TYPES = frozenset({"STRING", "NUMBER", "BOOLEAN", "TIME", "STRING_SET"})
_ATTRIBUTE_NAME = re.compile(r"^[a-z][a-z0-9_.-]{0,127}$", re.ASCII)
_COMPILE_SPEC_KEYS = frozenset(
    {
        "target_scope",
        "bundle",
        "inputs",
        "manifests",
        "resource_attribute_types",
        "resource_attribute_type_map",
        "effective_now",
        "compiler",
        "not_before",
        "valid_until",
    }
)
_BUNDLE_SPEC_KEYS = frozenset({"bundle_id", "policy_revision", "created_at", "max_stale_ms"})
_INPUT_SPEC_KEYS = frozenset(
    {
        "scope",
        "policy_revision",
        "rbac_input",
        "rbac_input_revision",
        "input_window",
        "effective_actions",
        "direct_rules",
    }
)
_INPUT_WINDOW_KEYS = frozenset({"not_before", "valid_until", "max_stale_ms"})
_RBAC_INPUT_KEYS = frozenset({"scope", "role_definitions", "role_bindings"})
_DIRECT_RULE_KEYS = frozenset(
    {
        "rule_id",
        "rule_revision",
        "effect",
        "principal_selector",
        "module_ids",
        "actions",
        "resource_types",
        "conditions",
        "data_scope",
        "field_projection",
        "approval_template_id",
        "approval_template_revision",
        "not_before",
        "expires_at",
        "required_features",
    }
)
_DIRECT_RULE_REQUIRED = frozenset({"rule_id", "rule_revision", "effect", "actions", "resource_types", "required_features"})
_CHECKPOINT_PROJECTION_FIELDS = (
    "scope",
    "policy_revision",
    "content_digest",
    "rbac_compiler_owner",
    "rbac_compiler_version",
    "rbac_compiler_revision",
    "composition_digest",
    "policy_dependencies",
)


def _invalid(message: str) -> PolicyError:
    return PolicyError("invalid_request", message)


def _integrity(message: str) -> PolicyError:
    return PolicyError("integrity_error", message)


_EXECUTION_ATTEMPTS = 3
_DEADLINE_RETRY_THRESHOLD_MS = 45.0


def _execute(request: Mapping[str, Any]) -> dict[str, Any]:
    try:
        raw = canonicalize(dict(request))
    except ContractError as error:
        raise mapped_contract_error(error, "policy request") from None
    result: Any = None
    for _ in range(_EXECUTION_ATTEMPTS):
        started = time.monotonic()
        result = execute_policy_operation(raw)
        elapsed_ms = (time.monotonic() - started) * 1000.0
        if not isinstance(result, dict):
            raise _integrity("frozen policy operation returned a malformed result")
        if result.get("accepted") is True:
            return result
        # The frozen dispatcher enforces a 50ms wall-clock deadline that includes
        # its own per-call JSON Schema validation. Retry only when an observed
        # near-deadline elapsed time produced "invalid_request"; deterministic
        # invalid inputs return quickly and are surfaced unchanged.
        if (
            result.get("error_code") != "invalid_request"
            or elapsed_ms < _DEADLINE_RETRY_THRESHOLD_MS
        ):
            return result
    return result


def _require_accepted(result: Mapping[str, Any], operation: str) -> dict[str, Any]:
    if result.get("accepted") is True:
        return dict(result)
    code = result.get("error_code")
    mapped = code if code in POLICY_ERROR_CODES else "integrity_error"
    raise PolicyError(
        mapped,
        f"{operation} rejected by the frozen Foundation contract ({code})",
    )


def _canonical_result_document(result: Mapping[str, Any], operation: str) -> Any:
    canonical_hex = result.get("canonical_hex")
    if not isinstance(canonical_hex, str):
        raise _integrity(f"{operation} returned no canonical result subject")
    try:
        return parse_json(bytes.fromhex(canonical_hex))
    except (ValueError, ContractError):
        raise _integrity(f"{operation} returned a malformed canonical result subject") from None


@lru_cache(maxsize=1)
def catalog_features() -> tuple[str, ...]:
    try:
        catalog = parse_json(generated_file("catalog.json").read_bytes())
    except Exception:
        raise _integrity("generated Foundation contract catalog is unavailable") from None
    features = catalog.get("features") if isinstance(catalog, dict) else None
    if (
        not isinstance(features, list)
        or not features
        or not all(isinstance(item, str) for item in features)
        or len(set(features)) != len(features)
    ):
        raise _integrity("generated Foundation contract catalog has no valid feature inventory")
    return tuple(sorted(features))


def _require_mapping(
    value: Any,
    label: str,
    *,
    allowed: frozenset[str],
    required: frozenset[str],
) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise _invalid(f"{label} must be an object")
    keys = set(value)
    unknown = keys - allowed
    if unknown:
        raise _invalid(f"{label} contains unsupported fields: {', '.join(sorted(unknown))}")
    missing = required - keys
    if missing:
        raise _invalid(f"{label} is missing required fields: {', '.join(sorted(missing))}")
    return dict(value)


def validate_scope(value: Any) -> dict[str, Any]:
    result = _require_accepted(
        _execute({"operation": "policy_scope_validate", "value": value}),
        "policy_scope_validate",
    )
    document = _canonical_result_document(result, "policy_scope_validate")
    if not isinstance(document, dict):
        raise _integrity("policy_scope_validate returned a non-object scope")
    return document


def normalize_rbac_input(
    *,
    scope: Mapping[str, Any],
    role_definitions: Any,
    role_bindings: Any,
    resource_attribute_type_map: Mapping[str, str],
) -> NormalizedRbacInput:
    valid_scope = validate_scope(scope)
    result = _require_accepted(
        _execute(
            {
                "operation": "policy_rbac_inputs_digest",
                "inputs": [
                    {
                        "scope": valid_scope,
                        "role_definitions": role_definitions,
                        "role_bindings": role_bindings,
                    }
                ],
                "resource_attribute_type_map": dict(resource_attribute_type_map),
            }
        ),
        "policy_rbac_inputs_digest",
    )
    normalized_list = _canonical_result_document(result, "policy_rbac_inputs_digest")
    if not isinstance(normalized_list, list) or len(normalized_list) != 1:
        raise _integrity("policy_rbac_inputs_digest returned an unexpected input list")
    normalized = normalized_list[0]
    if not isinstance(normalized, dict) or not same_scope(normalized["scope"], valid_scope):
        raise _integrity("normalized RBAC input scope differs from its request scope")
    digest = domain_separated_digest(
        RBAC_INPUT_DOMAIN,
        {
            "role_bindings": normalized["role_bindings"],
            "role_definitions": normalized["role_definitions"],
        },
    )
    document = {
        "scope": normalized["scope"],
        "role_definitions": normalized["role_definitions"],
        "role_bindings": normalized["role_bindings"],
    }
    return NormalizedRbacInput(
        scope=valid_scope,
        document=document,
        digest=digest,
        canonical_bytes=canonicalize(document),
    )


def _compile_rbac_fragment(
    *,
    scope: Mapping[str, Any],
    policy_revision: int,
    rbac_input: NormalizedRbacInput,
    effective_actions: list[Any],
    resource_attribute_type_map: Mapping[str, str],
    effective_now: str,
) -> tuple[dict[str, Any], str]:
    result = _require_accepted(
        _execute(
            {
                "operation": "policy_rbac_compile",
                "scope": dict(scope),
                "policy_revision": format_revision(policy_revision, "policy_revision"),
                "effective_now": effective_now,
                "role_definitions": rbac_input.document["role_definitions"],
                "role_bindings": rbac_input.document["role_bindings"],
                "effective_actions": effective_actions,
                "resource_attribute_type_map": dict(resource_attribute_type_map),
            }
        ),
        "policy_rbac_compile",
    )
    document = _canonical_result_document(result, "policy_rbac_compile")
    if not isinstance(document, dict):
        raise _integrity("policy_rbac_compile returned a non-object fragment")
    digest = result.get("digest")
    if not isinstance(digest, str):
        raise _integrity("policy_rbac_compile returned no fragment digest")
    return document, digest


def _fragment_digest(
    *,
    scope: Mapping[str, Any],
    policy_revision: int,
    rules: list[Any],
    effective_actions: list[Any],
) -> tuple[dict[str, Any], str]:
    result = _require_accepted(
        _execute(
            {
                "operation": "policy_fragment_digest",
                "value": {
                    "scope": dict(scope),
                    "policy_revision": format_revision(policy_revision, "policy_revision"),
                    "rules": rules,
                    "effective_actions": effective_actions,
                },
            }
        ),
        "policy_fragment_digest",
    )
    document = _canonical_result_document(result, "policy_fragment_digest")
    if not isinstance(document, dict):
        raise _integrity("policy_fragment_digest returned a non-object fragment")
    digest = result.get("digest")
    if not isinstance(digest, str):
        raise _integrity("policy_fragment_digest returned no fragment digest")
    return document, digest


def _digest_direct_rule(
    *,
    scope: Mapping[str, Any],
    direct_rule: Mapping[str, Any],
    resource_attribute_type_map: Mapping[str, str],
) -> tuple[dict[str, Any], str]:
    result = _require_accepted(
        _execute(
            {
                "operation": "policy_source_digest",
                "source_kind": "DIRECT",
                "scope": dict(scope),
                "role_definition": None,
                "role_binding": None,
                "permission": None,
                "direct_rule": dict(direct_rule),
                "resource_attribute_type_map": dict(resource_attribute_type_map),
            }
        ),
        "policy_source_digest",
    )
    preimage = _canonical_result_document(result, "policy_source_digest")
    if not isinstance(preimage, dict) or not isinstance(preimage.get("direct_rule"), dict):
        raise _integrity("policy_source_digest returned a malformed DIRECT preimage")
    digest = result.get("digest")
    if not isinstance(digest, str):
        raise _integrity("policy_source_digest returned no source digest")
    return preimage["direct_rule"], digest


def _role_binding_source_digest(
    *,
    scope: Mapping[str, Any],
    role_definition: Mapping[str, Any],
    role_binding: Mapping[str, Any],
    permission: Mapping[str, Any],
    resource_attribute_type_map: Mapping[str, str],
) -> str:
    result = _require_accepted(
        _execute(
            {
                "operation": "policy_source_digest",
                "source_kind": "ROLE_BINDING",
                "scope": dict(scope),
                "role_definition": dict(role_definition),
                "role_binding": dict(role_binding),
                "permission": dict(permission),
                "direct_rule": None,
                "resource_attribute_type_map": dict(resource_attribute_type_map),
            }
        ),
        "policy_source_digest",
    )
    digest = result.get("digest")
    if not isinstance(digest, str):
        raise _integrity("policy_source_digest returned no source digest")
    return digest


def _build_direct_rule(
    *,
    scope: Mapping[str, Any],
    spec_rule: Any,
    resource_attribute_type_map: Mapping[str, str],
) -> dict[str, Any]:
    rule_spec = _require_mapping(
        spec_rule,
        "direct rule",
        allowed=_DIRECT_RULE_KEYS,
        required=_DIRECT_RULE_REQUIRED,
    )
    rule_revision = format_revision(
        parse_revision(rule_spec["rule_revision"], "direct rule rule_revision"),
        "rule_revision",
    )
    candidate = {
        "rule_id": rule_spec["rule_id"],
        "rule_revision": rule_revision,
        "rule_origin": "DIRECT",
        "effect": rule_spec["effect"],
        "principal_selector": rule_spec.get("principal_selector"),
        "module_ids": copy.deepcopy(rule_spec.get("module_ids", [])),
        "actions": copy.deepcopy(rule_spec["actions"]),
        "resource_types": copy.deepcopy(rule_spec["resource_types"]),
        "conditions": copy.deepcopy(rule_spec.get("conditions")),
        "data_scope": copy.deepcopy(rule_spec.get("data_scope")),
        "field_projection": copy.deepcopy(rule_spec.get("field_projection")),
        "approval_template_id": rule_spec.get("approval_template_id"),
        "approval_template_revision": rule_spec.get("approval_template_revision"),
        "source_role_binding_id": None,
        "source_role_binding_revision": None,
        "source_role_definition_revision": None,
        "source_permission_id": None,
        "source_scope": copy.deepcopy(dict(scope)),
        "source_revision": rule_revision,
        "source_digest": _ZERO_DIGEST,
        "not_before": rule_spec.get("not_before"),
        "expires_at": rule_spec.get("expires_at"),
        "required_features": copy.deepcopy(rule_spec["required_features"]),
    }
    normalized, digest = _digest_direct_rule(
        scope=scope,
        direct_rule=candidate,
        resource_attribute_type_map=resource_attribute_type_map,
    )
    return {**normalized, "source_digest": digest}


def _verify_rule_sources(
    *,
    rules: Sequence[Mapping[str, Any]],
    rbac_input: NormalizedRbacInput,
    scope: Mapping[str, Any],
    resource_attribute_type_map: Mapping[str, str],
) -> None:
    role_bindings = {item["role_binding_id"]: item for item in rbac_input.document["role_bindings"]}
    roles = {
        (item["role_id"], item["role_revision"]): item
        for item in rbac_input.document["role_definitions"]
    }
    for rule in rules:
        if rule["rule_origin"] == "DIRECT":
            if not same_scope(rule["source_scope"], scope):
                raise _integrity("DIRECT rule source_scope differs from its compile input scope")
            normalized, digest = _digest_direct_rule(
                scope=scope,
                direct_rule=rule,
                resource_attribute_type_map=resource_attribute_type_map,
            )
            if digest != rule["source_digest"]:
                raise _integrity("DIRECT rule source_digest does not match policy_source_digest")
            if canonicalize({**normalized, "source_digest": digest}) != canonicalize(dict(rule)):
                raise _integrity("DIRECT rule differs from its normalized source digest preimage")
            continue
        if rule["rule_origin"] != "ROLE_BINDING":
            raise _invalid("unsupported PolicyRule rule_origin")
        if not same_scope(rule["source_scope"], scope):
            raise _integrity("ROLE_BINDING rule source_scope differs from its compile input scope")
        binding = role_bindings.get(rule["source_role_binding_id"])
        if binding is None:
            raise _integrity("ROLE_BINDING rule references an unknown RoleBinding")
        role = roles.get((binding["role_id"], rule["source_role_definition_revision"]))
        if role is None:
            raise _integrity("ROLE_BINDING rule references an unknown RoleDefinition revision")
        permission = next(
            (
                item
                for item in role["permissions"]
                if item["permission_id"] == rule["source_permission_id"]
            ),
            None,
        )
        if permission is None:
            raise _integrity("ROLE_BINDING rule references a permission outside its RoleDefinition")
        digest = _role_binding_source_digest(
            scope=scope,
            role_definition=role,
            role_binding=binding,
            permission=permission,
            resource_attribute_type_map=resource_attribute_type_map,
        )
        if digest != rule["source_digest"]:
            raise _integrity("ROLE_BINDING rule source_digest does not match policy_source_digest")


def build_effective_action(
    manifest: Mapping[str, Any],
    action_urn: str,
    *,
    effective_now: str,
    effective_max_stale_ms: int | None = None,
    effective_revision: str | int | None = None,
    policy_approval_required: bool = False,
) -> dict[str, Any]:
    """Derive one canonical EffectiveActionDescriptor from a validated Manifest."""

    try:
        manifest_validation = validate_manifest(copy.deepcopy(dict(manifest)))
    except ContractError as error:
        raise mapped_contract_error(error, "Manifest validation") from None
    declared_actions = {item["action"]: item for item in manifest_validation.value["actions"]}
    action = declared_actions.get(action_urn)
    if action is None:
        raise _invalid("EffectiveActionDescriptor references an action absent from Manifest")
    approval_hooks = [
        hook
        for hook in manifest_validation.value["hooks"]
        if hook["point"] == "REQUIRE_APPROVAL" and action_urn in hook["actions"]
    ]
    if (
        policy_approval_required
        or bool(approval_hooks)
        or action["declared_category"] == "CRITICAL_APPROVAL"
    ):
        raise PolicyError(
            "forbidden",
            "approval promotion and CRITICAL_APPROVAL activation are rejected: Core 1.0 has no OA runtime",
        )
    revision = (
        str(manifest_validation.value["manifest_revision"])
        if effective_revision is None
        else format_revision(parse_revision(effective_revision, "effective_revision"), "effective_revision")
    )
    stale = action["max_stale_ms"] if effective_max_stale_ms is None else effective_max_stale_ms
    descriptor = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": action_urn,
        "resource_type": action["resource_type"],
        "declared_category": action["declared_category"],
        "effective_category": action["declared_category"],
        "effective_max_stale_ms": stale,
        "effective_revision": revision,
        "approval_template_id": None,
        "approval_template_revision": None,
        "oa_capability": None,
        "approval_request_action": None,
        "approval_request_field_projection": None,
        "manifest_digest": manifest_validation.digest,
        "action_descriptor_digest": _ZERO_DIGEST,
    }
    try:
        descriptor["action_descriptor_digest"] = effective_action_digest(descriptor)
        validate_effective_action(
            copy.deepcopy(descriptor),
            manifest=manifest_validation.value,
            effective_now=effective_now,
        )
    except ContractError as error:
        raise mapped_contract_error(error, "EffectiveActionDescriptor validation") from None
    return descriptor


@dataclass(frozen=True)
class InputSpec:
    scope: dict[str, Any]
    policy_revision: int
    rbac_input_inline: dict[str, Any] | None
    rbac_input_revision: int | None
    input_window: dict[str, Any]
    effective_actions: list[Any]
    direct_rules: list[Any]


@dataclass(frozen=True)
class ParsedCompileSpec:
    target_scope: dict[str, Any]
    bundle_id: str
    policy_revision: int
    created_at: str
    effective_now: str
    not_before: str
    valid_until: str
    max_stale_ms: int
    compiler: CompilerIdentity
    manifests: dict[str, dict[str, Any]]
    resource_attribute_types: list[str]
    resource_attribute_type_map: dict[str, str]
    inputs: tuple[InputSpec, ...]
    limits: PolicyLimits


@dataclass(frozen=True)
class ResolvedInput:
    scope: dict[str, Any]
    policy_revision: int
    rbac_input: NormalizedRbacInput
    rbac_input_revision: int | None
    input_window: dict[str, Any]
    effective_actions: list[dict[str, Any]]
    direct_rules: list[dict[str, Any]]


def _time_milliseconds(value: str, label: str) -> int:
    try:
        parsed = parse_snapshot_time(value, label)
    except ContractError as error:
        raise mapped_contract_error(error, label) from None
    return int(parsed.timestamp() * 1000)


def _validate_window(value: Any, label: str) -> dict[str, Any]:
    window = _require_mapping(
        value,
        label,
        allowed=_INPUT_WINDOW_KEYS,
        required=_INPUT_WINDOW_KEYS,
    )
    not_before = require_time(window["not_before"], f"{label}.not_before")
    valid_until = require_time(window["valid_until"], f"{label}.valid_until")
    max_stale = window["max_stale_ms"]
    if isinstance(max_stale, bool) or not isinstance(max_stale, int) or not 0 <= max_stale <= 300_000:
        raise _invalid(f"{label}.max_stale_ms must be an integer between 0 and 300000")
    return {"not_before": not_before, "valid_until": valid_until, "max_stale_ms": max_stale}


def validate_type_map(map_value: Any) -> dict[str, str]:
    if not isinstance(map_value, Mapping):
        raise _invalid("resource_attribute_type_map must be an object")
    type_map: dict[str, str] = {}
    for name, value in map_value.items():
        if not isinstance(name, str) or not _ATTRIBUTE_NAME.fullmatch(name):
            raise _invalid("resource_attribute_type_map contains an invalid attribute name")
        if value not in _POLICY_VALUE_TYPES:
            raise _invalid("resource_attribute_type_map contains an unsupported policy value type")
        type_map[name] = value
    return type_map


def _validate_type_inventory(
    types_value: Any, map_value: Any
) -> tuple[list[str], dict[str, str]]:
    if not isinstance(types_value, list) or not all(isinstance(item, str) for item in types_value):
        raise _invalid("resource_attribute_types must be an array of resource type URN strings")
    return list(types_value), validate_type_map(map_value)


def parse_compile_spec(
    spec: Any,
    *,
    compiler: CompilerIdentity,
    limits: PolicyLimits,
) -> ParsedCompileSpec:
    document = _require_mapping(
        spec,
        "compile request",
        allowed=_COMPILE_SPEC_KEYS,
        required=frozenset(
            {
                "target_scope",
                "bundle",
                "inputs",
                "manifests",
                "resource_attribute_types",
                "resource_attribute_type_map",
                "effective_now",
            }
        ),
    )
    target_scope = validate_scope(document["target_scope"])
    requested_compiler = document.get("compiler")
    if requested_compiler is not None:
        identity = _require_mapping(
            requested_compiler,
            "compile request compiler",
            allowed=frozenset({"owner", "version", "revision"}),
            required=frozenset({"owner", "version", "revision"}),
        )
        try:
            candidate = CompilerIdentity(
                owner=identity["owner"],
                version=identity["version"],
                revision=parse_revision(identity["revision"], "compiler revision", minimum=1),
            )
        except PolicyError as error:
            raise _invalid(str(error)) from None
        if candidate != compiler:
            raise _invalid("compile request compiler identity differs from the configured compiler")
    else:
        candidate = compiler
    effective_now = require_time(document["effective_now"], "effective_now")
    resource_attribute_types, type_map = _validate_type_inventory(
        document["resource_attribute_types"], document["resource_attribute_type_map"]
    )
    manifests_value = document["manifests"]
    if not isinstance(manifests_value, list):
        raise _invalid("manifests must be an array of Manifest documents")
    manifests: dict[str, dict[str, Any]] = {}
    for manifest_value in manifests_value:
        try:
            validation = validate_manifest(copy.deepcopy(manifest_value))
        except ContractError as error:
            raise mapped_contract_error(error, "Manifest validation") from None
        manifests[validation.digest] = validation.value

    bundle = _require_mapping(
        document["bundle"],
        "compile request bundle",
        allowed=_BUNDLE_SPEC_KEYS,
        required=frozenset({"bundle_id", "policy_revision", "created_at"}),
    )
    bundle_id = require_id(bundle["bundle_id"], "bundle_id")
    bundle_revision = parse_revision(bundle["policy_revision"], "bundle policy_revision")
    created_at = require_time(bundle["created_at"], "bundle created_at")
    requested_max_stale = bundle.get("max_stale_ms")

    inputs_value = document["inputs"]
    expected_scopes = applicable_scopes(target_scope)
    if not isinstance(inputs_value, list):
        raise _invalid("inputs must be an array")
    if len(inputs_value) != len(expected_scopes):
        raise _integrity(
            "compile inputs must cover exactly the applicable GLOBAL/TENANT/CALLER dependency layers"
        )
    inputs: list[InputSpec] = []
    for position, (input_value, expected_scope) in enumerate(zip(inputs_value, expected_scopes)):
        item = _require_mapping(
            input_value,
            f"inputs[{position}]",
            allowed=_INPUT_SPEC_KEYS,
            required=frozenset({"scope", "policy_revision", "input_window"}),
        )
        input_scope = validate_scope(item["scope"])
        if not same_scope(input_scope, expected_scope):
            raise _integrity(
                "compile input scope is outside the applicable GLOBAL/TENANT/CALLER dependency layers"
            )
        has_inline = "rbac_input" in item
        has_revision = "rbac_input_revision" in item
        if has_inline == has_revision:
            raise _invalid("each compile input requires exactly one of rbac_input or rbac_input_revision")
        inline: dict[str, Any] | None = None
        revision: int | None = None
        if has_inline:
            inline_doc = _require_mapping(
                item["rbac_input"],
                f"inputs[{position}].rbac_input",
                allowed=_RBAC_INPUT_KEYS,
                required=_RBAC_INPUT_KEYS,
            )
            inline_scope = validate_scope(inline_doc["scope"])
            if not same_scope(inline_scope, input_scope):
                raise _integrity("rbac_input scope differs from its compile input scope")
            inline = inline_doc
        else:
            revision = parse_revision(
                item["rbac_input_revision"],
                f"inputs[{position}].rbac_input_revision",
                minimum=1,
            )
        policy_revision = parse_revision(
            item["policy_revision"],
            f"inputs[{position}].policy_revision",
        )
        if same_scope(input_scope, target_scope) and policy_revision != bundle_revision:
            raise _integrity("target compile input policy_revision differs from the bundle policy_revision")
        window = _validate_window(item["input_window"], f"inputs[{position}].input_window")
        effective_actions_value = item.get("effective_actions", [])
        if not isinstance(effective_actions_value, list):
            raise _invalid(f"inputs[{position}].effective_actions must be an array")
        direct_rules_value = item.get("direct_rules", [])
        if not isinstance(direct_rules_value, list):
            raise _invalid(f"inputs[{position}].direct_rules must be an array")
        inputs.append(
            InputSpec(
                scope=input_scope,
                policy_revision=policy_revision,
                rbac_input_inline=inline,
                rbac_input_revision=revision,
                input_window=window,
                effective_actions=list(effective_actions_value),
                direct_rules=list(direct_rules_value),
            )
        )

    not_before_intersection = max(item.input_window["not_before"] for item in inputs)
    valid_until_intersection = min(item.input_window["valid_until"] for item in inputs)
    max_stale_intersection = min(item.input_window["max_stale_ms"] for item in inputs)
    not_before = require_time(document.get("not_before", not_before_intersection), "not_before")
    valid_until = require_time(document.get("valid_until", valid_until_intersection), "valid_until")
    if not_before >= valid_until:
        raise _invalid("compile input windows do not intersect into a non-empty bundle validity window")
    if _time_milliseconds(valid_until, "valid_until") - _time_milliseconds(not_before, "not_before") > limits.max_window_ms:
        raise _invalid("bundle validity window exceeds the configured maximum")
    if requested_max_stale is None:
        max_stale_ms = min(limits.max_stale_ms, max_stale_intersection)
    else:
        if isinstance(requested_max_stale, bool) or not isinstance(requested_max_stale, int):
            raise _invalid("bundle max_stale_ms must be an integer")
        if requested_max_stale < 0 or requested_max_stale > limits.max_stale_ms:
            raise _invalid("bundle max_stale_ms exceeds the configured maximum")
        if requested_max_stale > max_stale_intersection:
            raise _invalid("bundle max_stale_ms exceeds the intersection of input windows")
        max_stale_ms = requested_max_stale
    return ParsedCompileSpec(
        target_scope=target_scope,
        bundle_id=bundle_id,
        policy_revision=bundle_revision,
        created_at=created_at,
        effective_now=effective_now,
        not_before=not_before,
        valid_until=valid_until,
        max_stale_ms=max_stale_ms,
        compiler=candidate,
        manifests=manifests,
        resource_attribute_types=resource_attribute_types,
        resource_attribute_type_map=type_map,
        inputs=tuple(inputs),
        limits=limits,
    )


def _validate_effective_actions(
    *,
    effective_actions: Sequence[Any],
    manifests: Mapping[str, Mapping[str, Any]],
    effective_now: str,
) -> list[dict[str, Any]]:
    validated: list[dict[str, Any]] = []
    for position, descriptor in enumerate(effective_actions):
        if not isinstance(descriptor, Mapping):
            raise _invalid(f"effective_actions[{position}] must be an object")
        action = descriptor.get("action")
        manifest_digest = descriptor.get("manifest_digest")
        manifest = manifests.get(manifest_digest) if isinstance(manifest_digest, str) else None
        if manifest is None:
            raise _integrity("EffectiveActionDescriptor references an unknown Manifest digest")
        declared_actions = {item["action"]: item for item in manifest["actions"]}
        declared = declared_actions.get(action)
        if declared is None:
            raise _invalid("EffectiveActionDescriptor references an action absent from Manifest")
        approval_hooks = [
            hook
            for hook in manifest["hooks"]
            if hook["point"] == "REQUIRE_APPROVAL" and action in hook["actions"]
        ]
        if (
            declared["declared_category"] == "CRITICAL_APPROVAL"
            or descriptor.get("effective_category") == "CRITICAL_APPROVAL"
            or descriptor.get("declared_category") == "CRITICAL_APPROVAL"
            or approval_hooks
        ):
            raise PolicyError(
                "forbidden",
                "approval promotion and CRITICAL_APPROVAL activation are rejected: Core 1.0 has no OA runtime",
            )
        try:
            validation = validate_effective_action(
                copy.deepcopy(dict(descriptor)),
                manifest=copy.deepcopy(dict(manifest)),
                effective_now=effective_now,
            )
        except ContractError as error:
            raise mapped_contract_error(error, "EffectiveActionDescriptor validation") from None
        parsed = validation.value
        expected_revision = str(manifest["manifest_revision"])
        if parsed["effective_revision"] != expected_revision:
            raise _integrity("EffectiveActionDescriptor effective_revision must equal its Manifest revision")
        validated.append(parsed)
    return validated


def _reject_approval_escalation(
    *,
    rules: Sequence[Mapping[str, Any]],
    effective_actions: Sequence[Mapping[str, Any]],
    manifests: Mapping[str, Mapping[str, Any]],
) -> None:
    referenced_actions: set[str] = {str(action["action"]) for action in effective_actions}
    for rule in rules:
        if rule["effect"] == "APPROVAL_REQUIRED":
            raise PolicyError(
                "forbidden",
                "APPROVAL_REQUIRED PolicyRules are rejected: Core 1.0 has no OA runtime",
            )
        referenced_actions.update(str(item) for item in rule["actions"])
    for action in effective_actions:
        if (
            action["declared_category"] == "CRITICAL_APPROVAL"
            or action["effective_category"] == "CRITICAL_APPROVAL"
        ):
            raise PolicyError(
                "forbidden",
                "CRITICAL_APPROVAL effective actions are rejected: Core 1.0 has no OA runtime",
            )
    for manifest in manifests.values():
        for hook in manifest["hooks"]:
            if hook["point"] != "REQUIRE_APPROVAL":
                continue
            if set(hook["actions"]) & referenced_actions:
                raise PolicyError(
                    "forbidden",
                    "REQUIRE_APPROVAL Hooks are rejected: Core 1.0 has no OA runtime",
                )
        for action in manifest["actions"]:
            if action["action"] in referenced_actions and action["declared_category"] == "CRITICAL_APPROVAL":
                raise PolicyError(
                    "forbidden",
                    "CRITICAL_APPROVAL Manifest actions are rejected: Core 1.0 has no OA runtime",
                )


def compile_bundle(
    parsed: ParsedCompileSpec,
    resolved_inputs: Sequence[ResolvedInput],
    *,
    trust_bundle: Mapping[str, Any],
    content_signers: Sequence[ContentSigner],
) -> CompiledBundle:
    if len(resolved_inputs) != len(parsed.inputs):
        raise _integrity("resolved compile inputs do not align with the parsed compile request")
    fragments: list[CompiledFragment] = []
    all_rules: list[dict[str, Any]] = []
    all_effective_actions: list[dict[str, Any]] = []
    manifest_actions: dict[str, str] = {}
    for spec_input, resolved in zip(parsed.inputs, resolved_inputs):
        if not same_scope(spec_input.scope, resolved.scope):
            raise _integrity("resolved compile input scope differs from the parsed compile request")
        validated_actions = _validate_effective_actions(
            effective_actions=resolved.effective_actions,
            manifests=parsed.manifests,
            effective_now=parsed.effective_now,
        )
        for descriptor in validated_actions:
            existing = manifest_actions.get(descriptor["action"])
            if existing is None:
                manifest_actions[descriptor["action"]] = descriptor["manifest_digest"]
            elif existing != descriptor["manifest_digest"]:
                raise _integrity("effective actions disagree on one action's Manifest digest")
        fragment_document, fragment_digest = _compile_rbac_fragment(
            scope=resolved.scope,
            policy_revision=resolved.policy_revision,
            rbac_input=resolved.rbac_input,
            effective_actions=list(resolved.effective_actions),
            resource_attribute_type_map=parsed.resource_attribute_type_map,
            effective_now=parsed.effective_now,
        )
        if resolved.direct_rules:
            direct_rules = [
                _build_direct_rule(
                    scope=resolved.scope,
                    spec_rule=rule_spec,
                    resource_attribute_type_map=parsed.resource_attribute_type_map,
                )
                for rule_spec in resolved.direct_rules
            ]
            fragment_document, fragment_digest = _fragment_digest(
                scope=resolved.scope,
                policy_revision=resolved.policy_revision,
                rules=[*fragment_document["rules"], *direct_rules],
                effective_actions=fragment_document["effective_actions"],
            )
        _verify_rule_sources(
            rules=fragment_document["rules"],
            rbac_input=resolved.rbac_input,
            scope=resolved.scope,
            resource_attribute_type_map=parsed.resource_attribute_type_map,
        )
        fragment = CompiledFragment(
            scope=resolved.scope,
            policy_revision=resolved.policy_revision,
            fragment_digest=fragment_digest,
            rbac_input_digest=resolved.rbac_input.digest,
            rbac_input_revision=resolved.rbac_input_revision,
            document=fragment_document,
            canonical_bytes=canonicalize(fragment_document),
        )
        fragments.append(fragment)
        all_rules.extend(fragment_document["rules"])
        all_effective_actions.extend(validated_actions)
    _reject_approval_escalation(
        rules=all_rules,
        effective_actions=all_effective_actions,
        manifests=parsed.manifests,
    )
    dependencies = [
        {
            "scope": copy.deepcopy(fragment.scope),
            "revision": str(fragment.policy_revision),
            "digest": fragment.fragment_digest,
            "rbac_input_digest": fragment.rbac_input_digest,
        }
        for fragment in fragments
    ]
    input_windows = [copy.deepcopy(item.input_window) for item in parsed.inputs]
    rbac_inputs = [
        {
            "scope": copy.deepcopy(item.rbac_input.scope),
            "role_definitions": copy.deepcopy(item.rbac_input.document["role_definitions"]),
            "role_bindings": copy.deepcopy(item.rbac_input.document["role_bindings"]),
        }
        for item in resolved_inputs
    ]
    compile_input = {
        "schema": "omni.foundation.policy-compile-input.v1",
        "contract_version": "1.0",
        "bundle_id": parsed.bundle_id,
        "scope": copy.deepcopy(parsed.target_scope),
        "policy_revision": str(parsed.policy_revision),
        "created_at": parsed.created_at,
        "not_before": parsed.not_before,
        "valid_until": parsed.valid_until,
        "max_stale_ms": parsed.max_stale_ms,
        "rbac_compiler_owner": parsed.compiler.owner,
        "rbac_compiler_version": parsed.compiler.version,
        "rbac_compiler_revision": str(parsed.compiler.revision),
        "fragments": [copy.deepcopy(fragment.document) for fragment in fragments],
        "policy_dependencies": dependencies,
        "rbac_inputs": rbac_inputs,
        "input_windows": input_windows,
        "manifest_actions": make_manifest_actions(all_effective_actions),
        "resource_attribute_types": copy.deepcopy(parsed.resource_attribute_types),
        "resource_attribute_type_map": copy.deepcopy(parsed.resource_attribute_type_map),
        "content_signatures": [_UNSIGNED_PLACEHOLDER_JWS],
        "effective_now": parsed.effective_now,
    }
    first = _require_accepted(
        _execute({"operation": "policy_bundle_compile", "value": compile_input}),
        "policy_bundle_compile",
    )
    first_bundle = _canonical_result_document(first, "policy_bundle_compile")
    if not isinstance(first_bundle, dict):
        raise _integrity("policy_bundle_compile returned a non-object bundle")
    content_digest = first.get("digest")
    if not isinstance(content_digest, str) or content_digest != first_bundle.get("content_digest"):
        raise _integrity("policy_bundle_compile returned an inconsistent content digest")
    body_bytes = bundle_body_bytes(first_bundle)
    try:
        effective_now_dt = parse_snapshot_time(parsed.effective_now, "effective_now")
    except ContractError as error:
        raise mapped_contract_error(error, "effective_now") from None
    signatures = sign_policy_bundle_body(
        body_bytes,
        signers=content_signers,
        trust_bundle=trust_bundle,
        effective_now=effective_now_dt,
    )
    signed_input = {**compile_input, "content_signatures": signatures}
    second = _require_accepted(
        _execute({"operation": "policy_bundle_compile", "value": signed_input}),
        "policy_bundle_compile",
    )
    bundle = _canonical_result_document(second, "policy_bundle_compile")
    if not isinstance(bundle, dict):
        raise _integrity("policy_bundle_compile returned a non-object signed bundle")
    if (
        second.get("digest") != content_digest
        or bundle.get("content_digest") != content_digest
        or bundle.get("content_signatures") != signatures
        or bundle_body_bytes(bundle) != body_bytes
    ):
        raise _integrity("signed PolicyBundle differs from its compiled body")
    self_validation = _require_accepted(
        _execute({"operation": "policy_bundle_self_validate", "value": bundle}),
        "policy_bundle_self_validate",
    )
    if self_validation.get("digest") != content_digest or self_validation.get("proof_kind") != "SELF_ONLY":
        raise _integrity("policy_bundle_self_validate disagrees with the compiled bundle")
    normalized_self = _canonical_result_document(self_validation, "policy_bundle_self_validate")
    if not isinstance(normalized_self, dict) or canonicalize(normalized_self) != canonicalize(bundle):
        raise _integrity("policy_bundle_self_validate normalized a different bundle")
    available_features = list(catalog_features())
    provenance_context = {
        "schema": "omni.foundation.policy-bundle-validation-context.v1",
        "contract_version": "1.0",
        "bundle": copy.deepcopy(bundle),
        "fragments": [copy.deepcopy(fragment.document) for fragment in fragments],
        "rbac_inputs": copy.deepcopy(rbac_inputs),
        "input_windows": copy.deepcopy(input_windows),
        "manifest_actions": copy.deepcopy(compile_input["manifest_actions"]),
        "resource_attribute_types": copy.deepcopy(parsed.resource_attribute_types),
        "resource_attribute_type_map": copy.deepcopy(parsed.resource_attribute_type_map),
        "available_features": available_features,
        "effective_now": parsed.effective_now,
    }
    provenance = _require_accepted(
        _execute({"operation": "policy_bundle_provenance_validate", "value": provenance_context}),
        "policy_bundle_provenance_validate",
    )
    if provenance.get("proof_kind") != "PROVENANCE":
        raise _integrity("policy_bundle_provenance_validate did not return a provenance proof")
    proof = provenance.get("provenance_proof")
    proof_digest = provenance.get("digest")
    if not isinstance(proof, dict) or not isinstance(proof_digest, str):
        raise _integrity("policy_bundle_provenance_validate returned no provenance proof")
    if provenance_proof_digest(proof) != proof_digest or proof.get("proof_digest") != proof_digest:
        raise _integrity("policy provenance proof digest does not match its preimage")
    for field in ("scope", "policy_revision", "composition_digest"):
        if canonicalize(proof[field]) != canonicalize(bundle[field]):
            raise _integrity(f"policy provenance proof {field} differs from the bundle")
    if (
        proof.get("rbac_inputs_digest") != bundle["rbac_input_digest"]
        or proof.get("manifest_set_digest") != bundle["manifest_set_digest"]
    ):
        raise _integrity("policy provenance proof digests differ from the bundle")
    verified_kid = verify_policy_bundle_signatures(
        bundle,
        trust_bundle=trust_bundle,
        effective_now=effective_now_dt,
    )
    if len(bundle["rules"]) > parsed.limits.max_rules:
        raise _invalid("PolicyBundle rule count exceeds the configured maximum")
    if len(bundle["effective_actions"]) > parsed.limits.max_effective_actions:
        raise _invalid("PolicyBundle effective action count exceeds the configured maximum")
    canonical_bytes = canonicalize(bundle)
    if len(canonical_bytes) > parsed.limits.max_bundle_bytes:
        raise _invalid("PolicyBundle exceeds the configured size limit")
    return CompiledBundle(
        scope=copy.deepcopy(parsed.target_scope),
        bundle=bundle,
        canonical_bytes=canonical_bytes,
        content_digest=content_digest,
        composition_digest=str(bundle["composition_digest"]),
        rbac_input_digest=str(bundle["rbac_input_digest"]),
        manifest_set_digest=str(bundle["manifest_set_digest"]),
        compiler=parsed.compiler,
        dependencies=dependencies,
        fragments=tuple(fragments),
        rbac_inputs=tuple(item.rbac_input for item in resolved_inputs),
        input_windows=input_windows,
        manifest_actions=compile_input["manifest_actions"],
        resource_attribute_types=list(parsed.resource_attribute_types),
        resource_attribute_type_map=dict(parsed.resource_attribute_type_map),
        available_features=available_features,
        provenance_proof=proof,
        provenance_proof_digest=proof_digest,
        verified_kid=verified_kid,
    )


def make_manifest_actions(effective_actions: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for descriptor in effective_actions:
        action = str(descriptor["action"])
        manifest_digest = str(descriptor["manifest_digest"])
        existing = mapping.get(action)
        if existing is not None and existing != manifest_digest:
            raise _integrity("effective actions disagree on one action's Manifest digest")
        mapping[action] = manifest_digest
    return mapping


def validate_bundle_document(bundle: Any) -> tuple[dict[str, Any], str]:
    result = _require_accepted(
        _execute({"operation": "policy_bundle_self_validate", "value": bundle}),
        "policy_bundle_self_validate",
    )
    normalized = _canonical_result_document(result, "policy_bundle_self_validate")
    digest = result.get("digest")
    if not isinstance(normalized, dict) or not isinstance(digest, str):
        raise _integrity("policy_bundle_self_validate returned a malformed result")
    return normalized, digest


def validate_fragment_document(fragment: Any) -> tuple[dict[str, Any], str]:
    if not isinstance(fragment, Mapping):
        raise _integrity("PolicyFragment must be an object")
    normalized, digest = _fragment_digest(
        scope=fragment["scope"],
        policy_revision=parse_revision(fragment["policy_revision"], "policy_revision"),
        rules=list(fragment["rules"]),
        effective_actions=list(fragment["effective_actions"]),
    )
    return normalized, digest


def rebuild_and_validate_provenance(
    *,
    bundle: Mapping[str, Any],
    fragments: Sequence[Mapping[str, Any]],
    rbac_inputs: Sequence[Mapping[str, Any]],
    input_windows: Sequence[Mapping[str, Any]],
    manifest_actions: Mapping[str, str],
    resource_attribute_types: Sequence[str],
    resource_attribute_type_map: Mapping[str, str],
    available_features: Sequence[str],
    effective_now: str,
) -> dict[str, Any]:
    compile_input = {
        "schema": "omni.foundation.policy-compile-input.v1",
        "contract_version": "1.0",
        "bundle_id": bundle["bundle_id"],
        "scope": copy.deepcopy(bundle["scope"]),
        "policy_revision": bundle["policy_revision"],
        "created_at": bundle["created_at"],
        "not_before": bundle["not_before"],
        "valid_until": bundle["valid_until"],
        "max_stale_ms": bundle["max_stale_ms"],
        "rbac_compiler_owner": bundle["rbac_compiler_owner"],
        "rbac_compiler_version": bundle["rbac_compiler_version"],
        "rbac_compiler_revision": bundle["rbac_compiler_revision"],
        "fragments": copy.deepcopy(list(fragments)),
        "policy_dependencies": copy.deepcopy(list(bundle["policy_dependencies"])),
        "rbac_inputs": copy.deepcopy(list(rbac_inputs)),
        "input_windows": copy.deepcopy(list(input_windows)),
        "manifest_actions": copy.deepcopy(dict(manifest_actions)),
        "resource_attribute_types": copy.deepcopy(list(resource_attribute_types)),
        "resource_attribute_type_map": copy.deepcopy(dict(resource_attribute_type_map)),
        "content_signatures": [_UNSIGNED_PLACEHOLDER_JWS],
        "effective_now": effective_now,
    }
    rebuilt = _require_accepted(
        _execute({"operation": "policy_bundle_compile", "value": compile_input}),
        "policy_bundle_compile",
    )
    rebuilt_bundle = _canonical_result_document(rebuilt, "policy_bundle_compile")
    if not isinstance(rebuilt_bundle, dict):
        raise _integrity("rebuilt policy_bundle_compile returned a non-object bundle")
    if (
        rebuilt.get("digest") != bundle.get("content_digest")
        or rebuilt_bundle.get("content_digest") != bundle.get("content_digest")
    ):
        raise _integrity("rebuilt PolicyBundle content_digest differs from the persisted revision")
    if bundle_body_bytes(rebuilt_bundle) != bundle_body_bytes(bundle):
        raise _integrity("rebuilt PolicyBundle body differs from the persisted canonical bytes")
    context = {
        "schema": "omni.foundation.policy-bundle-validation-context.v1",
        "contract_version": "1.0",
        "bundle": copy.deepcopy(dict(bundle)),
        "fragments": copy.deepcopy(list(fragments)),
        "rbac_inputs": copy.deepcopy(list(rbac_inputs)),
        "input_windows": copy.deepcopy(list(input_windows)),
        "manifest_actions": copy.deepcopy(dict(manifest_actions)),
        "resource_attribute_types": copy.deepcopy(list(resource_attribute_types)),
        "resource_attribute_type_map": copy.deepcopy(dict(resource_attribute_type_map)),
        "available_features": copy.deepcopy(list(available_features)),
        "effective_now": effective_now,
    }
    provenance = _require_accepted(
        _execute({"operation": "policy_bundle_provenance_validate", "value": context}),
        "policy_bundle_provenance_validate",
    )
    if provenance.get("proof_kind") != "PROVENANCE":
        raise _integrity("policy_bundle_provenance_validate did not return a provenance proof")
    proof = provenance.get("provenance_proof")
    digest = provenance.get("digest")
    if not isinstance(proof, dict) or not isinstance(digest, str):
        raise _integrity("policy_bundle_provenance_validate returned no provenance proof")
    if provenance_proof_digest(proof) != digest or proof.get("proof_digest") != digest:
        raise _integrity("policy provenance proof digest does not match its preimage")
    return {"provenance_proof": proof, "provenance_proof_digest": digest}


def validate_provenance_context(context: Any) -> dict[str, Any]:
    result = _require_accepted(
        _execute({"operation": "policy_bundle_provenance_validate", "value": context}),
        "policy_bundle_provenance_validate",
    )
    if result.get("proof_kind") != "PROVENANCE":
        raise _integrity("policy_bundle_provenance_validate did not return a provenance proof")
    proof = result.get("provenance_proof")
    digest = result.get("digest")
    if not isinstance(proof, dict) or not isinstance(digest, str):
        raise _integrity("policy_bundle_provenance_validate returned no provenance proof")
    if provenance_proof_digest(proof) != digest or proof.get("proof_digest") != digest:
        raise _integrity("policy provenance proof digest does not match its preimage")
    return {"provenance_proof": proof, "provenance_proof_digest": digest}


def policy_head_digest(head: Mapping[str, Any]) -> str:
    return domain_separated_digest(
        POLICY_HEAD_DOMAIN,
        without(head, "head_digest", "head_signatures"),
    )


def build_policy_head(
    *,
    scope: Mapping[str, Any],
    head_revision: int,
    policy_revision: int,
    content_digest: str,
    compiler: CompilerIdentity,
    composition_digest: str,
    policy_dependencies: Sequence[Mapping[str, Any]],
    revocation_cursor: str,
    updated_at: str,
    trust_bundle: Mapping[str, Any],
    signers: Sequence[AttestationSigner],
    effective_now_dt: Any,
) -> dict[str, Any]:
    body = {
        "schema": POLICY_HEAD_SCHEMA,
        "contract_version": "1.0",
        "scope": copy.deepcopy(dict(scope)),
        "head_revision": format_revision(head_revision, "head_revision"),
        "policy_revision": format_revision(policy_revision, "policy_revision"),
        "content_digest": content_digest,
        **compiler.as_mapping(),
        "composition_digest": composition_digest,
        "policy_dependencies": copy.deepcopy(list(policy_dependencies)),
        "revocation_cursor": revocation_cursor,
        "updated_at": updated_at,
    }
    digest = domain_separated_digest(POLICY_HEAD_DOMAIN, body)
    signatures = sign_policy_head_body(
        canonicalize(body),
        signers=signers,
        trust_bundle=trust_bundle,
        effective_now=effective_now_dt,
    )
    return {**body, "head_digest": digest, "head_signatures": signatures}


def checkpoint_projection(document: Mapping[str, Any]) -> dict[str, Any]:
    try:
        return {
            field: copy.deepcopy(document[field])
            for field in _CHECKPOINT_PROJECTION_FIELDS
        }
    except KeyError as error:
        raise _integrity(f"recovery checkpoint lacks {error.args[0]}") from None


def checkpoint_digest(document: Mapping[str, Any]) -> str:
    return domain_separated_digest(CHECKPOINT_DOMAIN, without(document, "digest", "signatures"))


def build_recovery_checkpoint(
    *,
    scope: Mapping[str, Any],
    checkpoint_revision: int,
    head: Mapping[str, Any],
    trust_bundle: Mapping[str, Any],
    signers: Sequence[ContentSigner],
    effective_now_dt: Any,
) -> dict[str, Any]:
    body = {
        "schema": CHECKPOINT_SCHEMA,
        "contract_version": "1.0",
        "scope": copy.deepcopy(dict(scope)),
        "checkpoint_revision": format_revision(checkpoint_revision, "checkpoint_revision"),
        "policy_head_revision": head["head_revision"],
        "policy_revision": head["policy_revision"],
        "content_digest": head["content_digest"],
        "rbac_compiler_owner": head["rbac_compiler_owner"],
        "rbac_compiler_version": head["rbac_compiler_version"],
        "rbac_compiler_revision": head["rbac_compiler_revision"],
        "composition_digest": head["composition_digest"],
        "policy_dependencies": copy.deepcopy(head["policy_dependencies"]),
        "revocation_cursor": head["revocation_cursor"],
        "created_at": head["updated_at"],
    }
    digest = domain_separated_digest(CHECKPOINT_DOMAIN, body)
    signatures = sign_checkpoint_body(
        canonicalize(body),
        signers=signers,
        trust_bundle=trust_bundle,
        effective_now=effective_now_dt,
    )
    return {**body, "digest": digest, "signatures": signatures}


def validate_head_transition(
    *,
    head: Mapping[str, Any],
    bundle: Mapping[str, Any] | None = None,
    previous: Mapping[str, Any] | None = None,
    checkpoint: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    request: dict[str, Any] = {"operation": "policy_head_validate", "value": dict(head)}
    if bundle is not None:
        request["bundle"] = dict(bundle)
    if previous is not None:
        request["previous"] = dict(previous)
    if checkpoint is not None:
        request["checkpoint"] = checkpoint_projection(checkpoint)
    result = _require_accepted(_execute(request), "policy_head_validate")
    if result.get("digest") != head.get("head_digest"):
        raise _integrity("policy_head_validate returned an inconsistent head digest")
    return dict(head)


def verify_head_document(
    head: Mapping[str, Any],
    *,
    trust_bundle: Mapping[str, Any],
    effective_now_dt: Any,
) -> str:
    if not isinstance(head, Mapping):
        raise _integrity("PolicyHead must be an object")
    validate_head_transition(head=head)
    return verify_policy_head_signatures(
        head,
        trust_bundle=trust_bundle,
        effective_now=effective_now_dt,
    )
