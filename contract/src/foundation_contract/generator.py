from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator, SchemaError
from openapi_spec_validator import validate as validate_openapi

from .errors import ContractError
from .jsonio import canonicalize, parse_json

GENERATOR_VERSION = "0.7.0"
CONTRACT_VERSION = "1.0"
BEGIN_MARKER = "<!-- BEGIN GENERATED: foundation-contract -->"
END_MARKER = "<!-- END GENERATED: foundation-contract -->"
FORBIDDEN_SIDE_EFFECTS = [
    "business_write",
    "grant_consumption",
    "permit_issuance",
    "success_audit",
    "external_send",
]
UNKNOWN_OPERATION = "unknown"
UNKNOWN_RESULT_DEF = "UnknownResult"
PROBLEM_STATUSES = {
    "invalid_request": 400,
    "invalid_urn": 400,
    "invalid_cursor": 400,
    "cursor_binding_mismatch": 400,
    "context_mismatch": 400,
    "unauthenticated": 401,
    "forbidden": 403,
    "approval_required": 403,
    "grant_invalid": 403,
    "not_found": 404,
    "cursor_stale": 410,
    "revision_conflict": 409,
    "idempotency_conflict": 409,
    "idempotency_in_progress": 409,
    "snapshot_stale": 409,
    "revocation_gap": 409,
    "integrity_error": 409,
    "rate_limited": 429,
    "fence_unavailable": 503,
    "unavailable": 503,
    "outcome_unknown": 503,
    "internal": 500,
}
MAX_REVISION = "18446744073709551615"
POLICY_WORK_UNITS_FORMULA = (
    "json_nodes + policy_expr_nodes + 2*rule_count + "
    "2*effective_action_count + relation_edge_count"
)
IDENTITY_DIGEST_DOMAINS = {
    "principal_context_digest_domain",
    "execution_context_digest_domain",
    "actor_context_digest_domain",
    "actor_assertion_digest_domain",
    "external_subject_digest_domain",
    "field_projection_digest_domain",
    "delegation_grant_digest_domain",
    "delegation_chain_digest_domain",
}
CONTEXT_DIGEST_DOMAINS = {
    "authorization_scope_digest_domain",
    "resource_facts_digest_domain",
    "request_binding_digest_domain",
    "semantic_headers_digest_domain",
    "http_body_digest_domain",
    "async_context_record_digest_domain",
    "context_envelope_digest_domain",
}
GENERATED_DIGEST_DOMAINS = IDENTITY_DIGEST_DOMAINS | CONTEXT_DIGEST_DOMAINS
IDENTITY_DIGEST_OPERATIONS = {
    "principal_context_digest",
    "execution_context_digest",
    "external_subject_digest",
    "field_projection_digest",
    "actor_assertion_digest",
}

# S06 Trust / Identity / Registration / Snapshot vector operations (Wire 6.2-6.6).
# Each operation declares its accepted output keys, its binding inputs and the
# stable error codes a rejected vector may carry; the generator fails closed on
# anything else so three language implementations share one vector contract.
SNAPSHOT_OUTPUT_KEYS = {"canonical_hex", "digest", "verified_kid", "next_cursor"}
SNAPSHOT_OUTPUTS = {
    "trust_root_digest": {"canonical_hex", "digest"},
    "trust_bundle_validate": {"canonical_hex", "digest", "verified_kid"},
    "bootstrap_pin_validate": {"canonical_hex", "digest", "verified_kid"},
    "bootstrap_request_digest": {"canonical_hex", "digest"},
    "attestation_request_digest": {"canonical_hex", "digest"},
    "root_rotation_verify": {"canonical_hex", "digest", "verified_kid"},
    "identity_org_unit_match": {"canonical_hex", "digest"},
    "identity_snapshot_validate": {"canonical_hex", "digest", "verified_kid"},
    "revocation_validate": {"canonical_hex", "digest", "verified_kid"},
    "revocation_page_apply": {"next_cursor"},
    "registration_coverage_digest": {"canonical_hex", "digest"},
    "registration_snapshot_validate": {"canonical_hex", "digest", "verified_kid"},
    "snapshot_content_digest": {"canonical_hex", "digest"},
    "snapshot_head_validate": {"canonical_hex", "digest", "verified_kid"},
    "policy_attestation_validate": {"canonical_hex", "digest", "verified_kid"},
    "snapshot_load": {"canonical_hex", "digest"},
}
SNAPSHOT_OPERATIONS = set(SNAPSHOT_OUTPUTS)
S07_VECTOR_OPERATIONS = {
    "approval_operation_digest",
    "approval_request_scope_derive",
    "approval_case_create",
    "approval_case_decide",
    "approval_callback_apply",
    "approval_grant_revoke",
    "execution_permit_logical_digest",
    "execution_permit_digest",
    "execution_permit_issue_or_recover",
    "execution_permit_discover",
    "permit_consumption_register",
    "permit_send_start",
    "permit_send_outcome",
    "fence_state_digest",
}
S08_VECTOR_OPERATIONS = {
    "http_request_digest",
    "idempotency_key_validate",
    "idempotency_record_validate",
    "idempotency_replay",
    "cursor_issue",
    "cursor_verify",
    "cloud_event_validate",
    "cloud_event_inbox_apply",
    "audit_record_validate",
    "usage_record_validate",
    "usage_ledger_apply",
    "compatibility_check",
    "rolling_upgrade_check",
}
SNAPSHOT_BINDINGS = {
    "trust_root_digest": (set(), set()),
    "trust_bundle_validate": ({"effective_now"}, set()),
    "bootstrap_pin_validate": ({"trust_bundle", "effective_now"}, set()),  # the pin is the main value
    "bootstrap_request_digest": (set(), set()),
    "attestation_request_digest": (set(), set()),
    "root_rotation_verify": ({"old_root_public_jwk", "new_root_public_jwk", "effective_now"}, set()),
    "identity_org_unit_match": ({"membership_id", "org_unit_ids", "tenant_id", "effective_now"}, set()),
    "identity_snapshot_validate": ({"trust_bundle", "effective_now"}, set()),
    "revocation_validate": ({"expected_scope", "trust_bundle", "effective_now"}, set()),
    "revocation_page_apply": ({"highest_cursor", "highest_digest", "trust_bundle", "effective_now"}, set()),
    "registration_coverage_digest": (set(), set()),
    "registration_snapshot_validate": (
        {"requesting_workload_id", "manifest_digests", "view_artifact_digests", "trust_bundle", "effective_now"},
        {"revocation_page"},
    ),
    "snapshot_content_digest": (set(), set()),
    "snapshot_head_validate": ({"snapshot_content", "trust_bundle", "effective_now"}, {"persisted_head"}),
    "policy_attestation_validate": (
        {"attestation_request", "snapshot_content", "trust_bundle", "effective_now"},
        {"previous_attestation", "persisted_head"},
    ),
    "snapshot_load": (
        {"snapshot_head", "snapshot_content", "policy_attestation", "attestation_request", "persisted_state",
         "trust_bundle", "effective_now", "process"},
        set(),
    ),
}
SNAPSHOT_ERROR_CODES = {
    "trust_root_digest": {"invalid_request"},
    "trust_bundle_validate": {"invalid_request", "unauthenticated", "integrity_error", "snapshot_stale"},
    "bootstrap_pin_validate": {"invalid_request", "unauthenticated", "revision_conflict", "integrity_error", "snapshot_stale"},
    "bootstrap_request_digest": {"invalid_request"},
    "attestation_request_digest": {"invalid_request"},
    "root_rotation_verify": {"invalid_request", "unauthenticated", "integrity_error"},
    "identity_org_unit_match": {"invalid_request", "forbidden"},
    "identity_snapshot_validate": {"invalid_request", "unauthenticated", "integrity_error", "snapshot_stale"},
    "revocation_validate": {"invalid_request", "unauthenticated", "integrity_error"},
    "revocation_page_apply": {"invalid_request", "unauthenticated", "integrity_error", "revocation_gap", "cursor_stale"},
    "registration_coverage_digest": {"invalid_request"},
    "registration_snapshot_validate": {"invalid_request", "unauthenticated", "integrity_error"},
    "snapshot_content_digest": {"invalid_request"},
    "snapshot_head_validate": {"invalid_request", "unauthenticated", "integrity_error", "snapshot_stale"},
    "policy_attestation_validate": {"invalid_request", "unauthenticated", "context_mismatch", "integrity_error", "snapshot_stale"},
    "snapshot_load": {"invalid_request", "unauthenticated", "context_mismatch", "integrity_error", "snapshot_stale", "revocation_gap", "cursor_stale"},
}


def _fail(message: str) -> None:
    raise ContractError("invalid_request", message)


def _require_keys(value: dict[str, Any], required: set[str], optional: set[str] | None = None) -> None:
    optional = optional or set()
    missing = required - value.keys()
    unknown = value.keys() - required - optional
    if missing:
        _fail(f"missing machine keys: {sorted(missing)}")
    if unknown:
        _fail(f"unknown machine keys: {sorted(unknown)}")


@dataclass(frozen=True)
class SchemaBlock:
    source_id: str
    name: str
    artifact: str
    schema: dict[str, Any]


@dataclass(frozen=True)
class VectorBlock:
    source_id: str
    artifact: str
    vectors: list[dict[str, Any]]
    test_only: bool = False
    inventory_only: bool = False
    values: dict[str, Any] | None = None


@dataclass(frozen=True)
class PolicyOperationRegistry:
    source_id: str
    current_stage: str
    public_router_allowlist: tuple[str, ...]
    stage_allowlists: dict[str, tuple[str, ...]]
    operations: tuple[dict[str, Any], ...]
    error_precedence: tuple[dict[str, Any], ...]
    budget_profiles: dict[str, dict[str, Any]]
    removed_operations: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class Specification:
    catalog_id: str
    catalog: dict[str, Any]
    schemas: tuple[SchemaBlock, ...]
    problem_errors: tuple[dict[str, Any], ...]
    vector_blocks: tuple[VectorBlock, ...]
    policy_registry: PolicyOperationRegistry


def _blocks(source: str) -> list[tuple[int, dict[str, Any]]]:
    lines = source.splitlines()
    result: list[tuple[int, dict[str, Any]]] = []
    index = 0
    while index < len(lines):
        if lines[index] != "```foundation-contract":
            index += 1
            continue
        start = index + 1
        index = start
        while index < len(lines) and lines[index] != "```":
            index += 1
        if index == len(lines):
            _fail(f"unclosed foundation-contract fence at line {start}")
        raw = "\n".join(lines[start:index]).encode("utf-8")
        value = parse_json(raw)
        if not isinstance(value, dict):
            _fail(f"machine block at line {start} is not an object")
        result.append((start, value))
        index += 1
    return result


def _check_closed_objects(value: Any, *, conditional_fragment: bool = False) -> None:
    if value is False:
        return
    if value is True or not isinstance(value, dict) or not value:
        _fail("schema positions must be non-empty objects or false; unrestricted schemas are forbidden")
    if value.get("type") == "object" and value.get("additionalProperties") is not False and not conditional_fragment:
        bounded_map = (
            value.get("x-bounded-map") is True
            and "propertyNames" in value
            and isinstance(value.get("additionalProperties"), dict)
        )
        if not bounded_map:
            _fail("every schema object must be closed or declare a bounded map")
    for keyword in ("additionalProperties", "unevaluatedProperties", "propertyNames", "items", "unevaluatedItems", "contains", "not", "if", "then", "else", "contentSchema"):
        if keyword in value:
            if keyword == "additionalProperties" and value[keyword] is False:
                continue
            _check_closed_objects(
                value[keyword],
                conditional_fragment=keyword in {"if", "then", "else"},
            )
    for keyword in ("$defs", "properties", "patternProperties", "dependentSchemas"):
        if keyword in value:
            children = value[keyword]
            if not isinstance(children, dict):
                _fail(f"{keyword} must be an object of schemas")
            for child in children.values():
                _check_closed_objects(child)
    for keyword in ("prefixItems", "allOf", "anyOf", "oneOf"):
        if keyword in value:
            children = value[keyword]
            if not isinstance(children, list):
                _fail(f"{keyword} must be an array of schemas")
            for child in children:
                _check_closed_objects(child, conditional_fragment=conditional_fragment)


def decimal_lexical_pattern(maximum: str = MAX_REVISION) -> str:
    """Mechanically express 0..maximum for a canonical, unsigned decimal string."""

    if not maximum.isdigit() or (len(maximum) > 1 and maximum.startswith("0")):
        _fail("decimal maximum must be a canonical unsigned integer")
    width = len(maximum)
    alternatives = ["0", f"[1-9][0-9]{{0,{width - 2}}}"] if width > 1 else ["0"]
    for index, character in enumerate(maximum):
        upper = int(character)
        lower = 1 if index == 0 else 0
        if upper <= lower:
            continue
        digit = str(lower) if upper == lower + 1 else f"[{lower}-{upper - 1}]"
        remaining = width - index - 1
        suffix = f"[0-9]{{{remaining}}}" if remaining else ""
        alternatives.append(maximum[:index] + digit + suffix)
    alternatives.append(maximum)
    return r"^(?!.*[\r\n])(?:" + "|".join(alternatives) + ")$"


def _materialize_revision_patterns(value: Any) -> Any:
    if isinstance(value, dict):
        if "x-revision-max" in value:
            if value.get("type") != "string" or "pattern" in value or value["x-revision-max"] != MAX_REVISION:
                _fail("x-revision-max requires a string schema without a handwritten pattern")
            value["pattern"] = decimal_lexical_pattern(value["x-revision-max"])
        for item in value.values():
            _materialize_revision_patterns(item)
    elif isinstance(value, list):
        for item in value:
            _materialize_revision_patterns(item)
    return value


def _count_revision_markers(value: Any) -> int:
    if isinstance(value, dict):
        return int("x-revision-max" in value) + sum(_count_revision_markers(item) for item in value.values())
    if isinstance(value, list):
        return sum(_count_revision_markers(item) for item in value)
    return 0


def _resolve_pointer(value: Any, fragment: str) -> Any:
    if fragment in {"", "#"}:
        return value
    if not fragment.startswith("#/"):
        _fail(f"unsupported schema reference fragment: {fragment}")
    current = value
    for encoded in fragment[2:].split("/"):
        part = encoded.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or part not in current:
            _fail(f"unresolved schema reference fragment: {fragment}")
        current = current[part]
    return current


def _strip_generated_metadata(schema: dict[str, Any]) -> dict[str, Any]:
    return {
        key: copy.deepcopy(value)
        for key, value in schema.items()
        if key not in {"$schema", "$id", "title", "x-source-id", "x-contract-version", "x-catalog-digest"}
    }


def _merge_root_definitions(root: dict[str, Any], definitions: Any) -> None:
    if not isinstance(definitions, dict) or not definitions:
        return
    target = root.setdefault("$defs", {})
    if not isinstance(target, dict):
        _fail("schema root $defs must be an object")
    for name, definition in definitions.items():
        existing = target.get(name)
        if existing is not None and canonicalize(existing) != canonicalize(definition):
            _fail(f"conflicting recursive schema definition: {name}")
        target[name] = copy.deepcopy(definition)


def _inline_schema_references(
    value: Any,
    schemas_by_name: dict[str, dict[str, Any]],
    *,
    root: Any | None = None,
) -> Any:
    """Resolve Wire-only `schema://Name#/fragment` references mechanically.

    Every custom reference is inlined. Generated artifacts therefore remain
    self-contained JSON Schema documents without a custom runtime resolver or
    a document-root-relative `$defs` pointer.
    """

    if isinstance(value, list):
        return [_inline_schema_references(item, schemas_by_name, root=root) for item in value]
    if not isinstance(value, dict):
        return copy.deepcopy(value)
    reference = value.get("$ref")
    if isinstance(reference, str) and reference.startswith("schema://"):
        target, separator, fragment = reference[len("schema://") :].partition("#")
        if target not in schemas_by_name:
            _fail(f"unknown schema reference: {reference}")
        referenced = schemas_by_name[target]
        resolved = copy.deepcopy(_resolve_pointer(referenced, "#" + fragment if separator else "#"))
        if fragment:
            if root is None:
                _fail("fragment schema references require a containing schema")
            _merge_root_definitions(root, referenced.get("$defs"))
            return {"$ref": "#/" + fragment.lstrip("#/")}
        inlined = _strip_generated_metadata(resolved)
        nested_definitions = inlined.get("$defs")
        if isinstance(nested_definitions, dict) and nested_definitions and root is not None:
            # A whole-schema reference must not leave its definitions nested:
            # nested "#/$defs/..." pointers would dangle inside the containing
            # root (and inside the OpenAPI component rewrite). Hoist them.
            _merge_root_definitions(root, nested_definitions)
            inlined = {key: value for key, value in inlined.items() if key != "$defs"}
        return _inline_schema_references(inlined, schemas_by_name, root=root)
    # Common references can add `$defs` to the root while this object is being
    # traversed. Snapshot items so insertion cannot invalidate the iteration.
    result = {
        key: _inline_schema_references(item, schemas_by_name, root=root)
        for key, item in list(value.items())
    }
    if "$defs" in result and isinstance(result["$defs"], dict):
        result["$defs"] = {
            name: _inline_schema_references(definition, schemas_by_name, root=result)
            for name, definition in result["$defs"].items()
        }
    return result


def _openapi_component_schema(schema: dict[str, Any], component_name: str) -> dict[str, Any]:
    """Make component-local `$defs` resolvable to openapi-spec-validator."""

    value = copy.deepcopy(schema)
    value.pop("$id", None)
    if "$defs" not in value:
        return value
    prefix = f"#/components/schemas/{component_name}"

    def rewrite(item: Any) -> Any:
        if isinstance(item, list):
            return [rewrite(child) for child in item]
        if not isinstance(item, dict):
            return copy.deepcopy(item)
        result = {key: rewrite(child) for key, child in item.items()}
        reference = result.get("$ref")
        if isinstance(reference, str) and reference.startswith("#/$defs/"):
            result["$ref"] = prefix + reference[1:]
        return result

    return rewrite(value)


def validate_openapi_components(openapi: dict[str, Any]) -> None:
    """Validate component schemas and forbid non-empty component $id fragments."""

    components = openapi.get("components", {}).get("schemas", {})
    if not isinstance(components, dict):
        _fail("OpenAPI component schemas must be an object")
    for name, schema in components.items():
        if not isinstance(schema, dict):
            _fail(f"OpenAPI component schema is not an object: {name}")
        identifier = schema.get("$id")
        if isinstance(identifier, str) and urlsplit(identifier).fragment:
            _fail(f"OpenAPI component $id must not contain a non-empty fragment: {name}")
        try:
            Draft202012Validator.check_schema(schema)
        except SchemaError as error:
            raise ContractError("invalid_request", f"invalid OpenAPI component schema: {name}") from error
    validate_openapi(openapi)


def _artifact_path(value: Any, prefix: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        _fail("artifact path must be a non-empty POSIX relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        _fail(f"unsafe artifact path: {value}")
    if len(path.parts) != 2 or path.parts[0] != prefix or path.suffix != ".json" or path.as_posix() != value:
        _fail(f"artifact path must be {prefix}/<name>.json: {value}")
    return value


def _apply_mutation(value: Any, mutation: dict[str, Any]) -> None:
    _require_keys(mutation, {"op", "path"}, {"value", "segments"})
    path = mutation["path"]
    if not isinstance(path, list) or not path or not all(isinstance(part, (str, int)) for part in path):
        _fail("mutation path must be a non-empty array")
    parent = value
    for part in path[:-1]:
        try:
            parent = parent[part]
        except (KeyError, IndexError, TypeError) as error:
            raise ContractError("invalid_request", "mutation path does not exist") from error
    final = path[-1]
    operation = mutation["op"]
    if operation == "set":
        if "value" not in mutation:
            _fail("set mutation requires value")
        parent[final] = copy.deepcopy(mutation["value"])
    elif operation == "delete":
        if not isinstance(parent, dict) or not isinstance(final, str):
            _fail("delete mutation must target an object field")
        parent.pop(final, None)
    elif operation == "compact_signature":
        segments = mutation.get("segments")
        if not isinstance(segments, list) or len(segments) != 3 or not all(
            isinstance(length, int) and length > 0 for length in segments
        ):
            _fail("compact_signature requires three positive segment lengths")
        parent[final] = ".".join("A" * length for length in segments)
    else:
        _fail(f"unknown vector mutation: {operation}")


def _vector_object(
    source_input: dict[str, Any],
    values: dict[str, Any],
    *,
    name: str = "value",
    required: bool = True,
) -> Any | None:
    reference_key = f"{name}_ref"
    mutation_key = "mutations" if name == "value" else f"{name}_mutations"
    choices = [key for key in (name, reference_key) if key in source_input]
    if len(choices) > 1 or (required and not choices):
        _fail(f"vector {name} requires exactly one inline value or reference")
    if not choices:
        return None
    if choices[0] == name:
        value = copy.deepcopy(source_input[name])
        if mutation_key in source_input and name != "value":
            _fail(f"{mutation_key} is only valid with {reference_key}")
    else:
        reference = source_input[reference_key]
        if reference not in values:
            _fail(f"unknown vector reference {reference_key}: {reference}")
        value = copy.deepcopy(values[reference])
    for mutation in source_input.get(mutation_key, []):
        _apply_mutation(value, mutation)
    return value


def _snapshot_binding(
    source_input: dict[str, Any],
    values: dict[str, Any],
    name: str,
    *,
    required: bool,
) -> tuple[Any, bool]:
    """Resolve one S06 binding: inline, or a named reference plus optional named mutations."""

    reference_key, mutation_key = name + "_ref", name + "_mutations"
    choices = [key for key in (name, reference_key) if key in source_input]
    if len(choices) > 1 or (required and not choices):
        _fail(f"vector binding {name} requires exactly one inline value or reference")
    if not choices:
        if mutation_key in source_input:
            _fail(f"{mutation_key} is only valid with {reference_key}")
        return None, False
    if choices[0] == reference_key:
        reference = source_input[reference_key]
        if reference not in values:
            _fail(f"unknown vector reference {reference_key}: {reference}")
        value = copy.deepcopy(values[reference])
        for mutation in source_input.get(mutation_key, []):
            _apply_mutation(value, mutation)
    else:
        if mutation_key in source_input:
            _fail(f"{mutation_key} is only valid with {reference_key}")
        value = copy.deepcopy(source_input[name])
    return value, True


def _resolve_snapshot_vector(operation: str, source_input: dict[str, Any], values: dict[str, Any]) -> dict[str, Any]:
    required, optional = SNAPSHOT_BINDINGS[operation]
    names = required | optional
    takes_value = operation != "snapshot_load"
    allowed = {"value", "value_ref", "mutations"}
    allowed |= names
    allowed |= {name + "_ref" for name in names}
    allowed |= {name + "_mutations" for name in names}
    _require_keys(source_input, set(), allowed)
    resolved: dict[str, Any] = {}
    if takes_value:
        resolved["value"] = _vector_object(source_input, values, required=True)
    for name in sorted(names):
        bound, present = _snapshot_binding(source_input, values, name, required=name in required)
        if present:
            resolved[name] = bound
    return resolved


def _resolve_vector(vector: dict[str, Any], values: dict[str, Any], side_effects: list[str]) -> dict[str, Any]:
    _require_keys(
        vector,
        {"vector_id", "operation", "input", "expected", "provenance"},
        {"form", "domain", "signature_semantics"},
    )
    if not all(isinstance(vector[key], str) and vector[key] for key in ("vector_id", "operation", "provenance")):
        _fail("vector ID, operation and provenance must be non-empty strings")
    expected = vector["expected"]
    if not isinstance(expected, dict):
        _fail("vector expected must be an object")
    _require_keys(
        expected,
        {"accepted", "error_code"},
        {
            "canonical_hex",
            "canonical_raw_text",
            "digest",
            "digest_not_equal",
            "jws",
            "operation_digest",
            "payload_digest",
            "verified_kids",
            "reason",
            "status",
            "equivalent_to",
            "actor_assertion_reference",
            "actor_context_digest",
            "chain_digest",
            "chain_refs",
            "execution_digest",
            "remaining_depth",
            "verified_kid",
            "scope_digest",
            "request_binding_digest",
            "jti",
            "raw_envelope_digest",
            "record_digest",
            "next_cursor",
        },
    )
    if not isinstance(expected["accepted"], bool):
        _fail("vector accepted must be boolean")
    if expected["accepted"] and expected["error_code"] is not None:
        _fail("accepted vector cannot have an error_code")
    if not expected["accepted"] and not isinstance(expected["error_code"], str):
        _fail("rejected vector requires a stable error_code")
    if "jws" in expected and (
        not isinstance(expected["jws"], list)
        or not expected["jws"]
        or not all(isinstance(item, str) and item for item in expected["jws"])
    ):
        _fail("expected jws must be a non-empty string array")
    if "verified_kids" in expected and (
        not isinstance(expected["verified_kids"], list)
        or not all(isinstance(item, str) and item for item in expected["verified_kids"])
    ):
        _fail("expected verified_kids must be a string array")
    source_input = vector["input"]
    if not isinstance(source_input, dict):
        _fail("vector input must be an object")
    resolved = copy.deepcopy(vector)
    resolved_expected = resolved["expected"]
    if "canonical_raw_text" in resolved_expected:
        if "canonical_hex" in resolved_expected or not isinstance(resolved_expected["canonical_raw_text"], str):
            _fail("canonical_raw_text must be the only canonical byte representation")
        resolved_expected["canonical_hex"] = resolved_expected.pop("canonical_raw_text").encode("utf-8").hex()
    operation = vector["operation"]
    if expected["accepted"] and operation in {"workload_jws_sign", "workload_jws_verify"}:
        required_answers = {"canonical_hex", "digest", "jws"}
        if operation == "workload_jws_verify":
            required_answers.add("verified_kids")
        if required_answers - expected.keys():
            _fail(f"{operation} accepted vector requires independent payload/digest/JWS answers")
    if operation in {"registration_facts_read", "registration_facts_execute"}:
        answers = {"canonical_hex", "digest"}
        if expected["accepted"] and (
            answers - expected.keys()
            or not all(isinstance(expected[key], str) and expected[key] for key in answers)
        ):
            _fail(f"{operation} accepted vector requires independent canonical bytes and digest answers")
        if not expected["accepted"] and answers & expected.keys():
            _fail(f"{operation} rejected vector must not provide canonical bytes or digest answers")
    CONTEXT_OBJECT_OPERATIONS = {
        "authorization_scope_validate",
        "resource_facts_validate",
        "action_invocation_validate",
        "request_binding_digest",
        "context_envelope_validate",
        "scope_attenuate",
        "async_context_validate",
        "async_context_restore",
    }
    canonical_context_operations = CONTEXT_OBJECT_OPERATIONS - {"context_envelope_validate"}
    if operation in {"manifest_validate", "manifest_set_validate", "effective_action_validate", "approval_request_derive"} | canonical_context_operations:
        answers = {"canonical_hex", "digest"}
        if expected["accepted"] and (
            not answers.issubset(expected)
            or not all(isinstance(expected[key], str) and expected[key] for key in answers)
        ):
            _fail(f"{operation} accepted vector requires independent canonical bytes and digest answers")
    if operation == "context_envelope_validate" and expected["accepted"]:
        if not all(
            isinstance(expected.get(key), str) and expected[key]
            for key in ("scope_digest", "request_binding_digest", "jti", "verified_kid", "raw_envelope_digest")
        ):
            _fail("context_envelope_validate accepted vector requires independent scope/request/jti/key/raw-JWS answers")
    if operation in {"semantic_headers_digest", "request_binding_build", "request_binding_validate"} and expected["accepted"]:
        answers = {"canonical_hex", "digest"}
        if not answers.issubset(expected) or not all(isinstance(expected[key], str) and expected[key] for key in answers):
            _fail(f"{operation} accepted vector requires independent canonical bytes and digest answers")
    if operation in {"http_body_digest", "raw_envelope_digest"} and expected["accepted"]:
        if not isinstance(expected.get("digest"), str) or not expected["digest"]:
            _fail(f"{operation} accepted vector requires an independent digest answer")
    if operation == "async_context_validate" and expected["accepted"]:
        if not all(
            isinstance(expected.get(key), str) and expected[key]
            for key in ("canonical_hex", "digest", "record_digest", "verified_kid")
        ):
            _fail("async_context_validate accepted vector requires canonical body, record digest and verified kid")
    if operation == "async_context_restore" and expected["accepted"]:
        if not all(
            isinstance(expected.get(key), str) and expected[key]
            for key in ("canonical_hex", "digest", "record_digest", "verified_kid")
        ):
            _fail("async_context_restore accepted vector requires canonical body, record digest and verified kid")
    if operation in IDENTITY_DIGEST_OPERATIONS and expected["accepted"]:
        answers = {"canonical_hex", "digest"}
        if answers - expected.keys() or not all(isinstance(expected[key], str) and expected[key] for key in answers):
            _fail(f"{operation} accepted vector requires independent canonical bytes and digest answers")
    if operation in SNAPSHOT_OPERATIONS:
        outputs = SNAPSHOT_OUTPUTS[operation]
        if expected["accepted"]:
            if outputs - expected.keys() or not all(
                isinstance(expected[key], str) and expected[key] for key in outputs
            ):
                _fail(f"{operation} accepted vector requires independent outputs: " + str(sorted(outputs)))
            unrelated = (SNAPSHOT_OUTPUT_KEYS - outputs) & expected.keys()
            if unrelated:
                _fail(f"{operation} accepted vector must not provide unrelated outputs: " + str(sorted(unrelated)))
        else:
            if SNAPSHOT_OUTPUT_KEYS & expected.keys():
                _fail(f"{operation} rejected vector must not provide derived outputs: " + str(sorted(SNAPSHOT_OUTPUT_KEYS & expected.keys())))
            if expected["error_code"] not in SNAPSHOT_ERROR_CODES[operation]:
                _fail(f"{operation} rejected vector carries an error code outside its contract")
    if operation == "approval_request_derive" and expected["accepted"]:
        for key in ("operation_digest", "payload_digest"):
            if not isinstance(expected.get(key), str) or not expected[key]:
                _fail("approval_request_derive accepted vector requires both derived digests")
    if operation == "manifest_submission" and expected["accepted"]:
        if expected.get("status") not in {"ACCEPTED", "IDEMPOTENT"}:
            _fail("accepted manifest_submission vector requires status ACCEPTED or IDEMPOTENT")
    if operation in {"jcs", "descriptor", "digest", "digest_without_separator"} | IDENTITY_DIGEST_OPERATIONS:
        _require_keys(source_input, set(), {"value", "value_ref", "raw_text", "raw_base64", "mutations"})
        choices = [key for key in ("value", "value_ref", "raw_text", "raw_base64") if key in source_input]
        if len(choices) != 1:
            _fail(f"{operation} vector requires exactly one input representation")
        choice = choices[0]
        if choice == "value_ref":
            reference = source_input[choice]
            if reference not in values:
                _fail(f"unknown vector value reference: {reference}")
            value = copy.deepcopy(values[reference])
            for mutation in source_input.get("mutations", []):
                _apply_mutation(value, mutation)
            resolved["input"] = {"value": value}
        elif choice == "raw_text":
            if not isinstance(source_input[choice], str):
                _fail("raw_text must be a string")
            resolved["input"] = {"raw_base64": base64.b64encode(source_input[choice].encode("utf-8")).decode("ascii")}
        else:
            if "mutations" in source_input and operation not in IDENTITY_DIGEST_OPERATIONS:
                _fail("mutations are only valid with value_ref")
            if operation in IDENTITY_DIGEST_OPERATIONS:
                if not isinstance(source_input[choice], dict):
                    _fail(f"{operation} inline value must be an object")
                value = copy.deepcopy(source_input[choice])
                for mutation in source_input.get("mutations", []):
                    _apply_mutation(value, mutation)
                resolved["input"] = {"value": value}
            elif choice == "raw_base64":
                try:
                    base64.b64decode(source_input[choice], validate=True)
                except (ValueError, TypeError) as error:
                    raise ContractError("invalid_request", "vector raw_base64 is invalid") from error
                resolved["input"] = {"raw_base64": copy.deepcopy(source_input[choice])}
            elif operation not in IDENTITY_DIGEST_OPERATIONS:
                resolved["input"] = {"value": copy.deepcopy(source_input[choice])}
    elif operation in {"registration_facts_read", "registration_facts_execute"}:
        common = {"value", "value_ref", "mutations"}
        bindings = {"expected_manifest_digest", "expected_workload_id", "registration_facts_digest"}
        _require_keys(source_input, bindings, common)
        choices = [key for key in ("value", "value_ref") if key in source_input]
        if len(choices) != 1:
            _fail(f"{operation} requires exactly one RegistrationFacts input representation")
        if choices[0] == "value":
            if "mutations" in source_input or not isinstance(source_input["value"], dict):
                _fail(f"{operation} inline value must be an object without mutations")
            resolved_value = copy.deepcopy(source_input["value"])
        else:
            reference = source_input["value_ref"]
            if reference not in values or not isinstance(values[reference], dict):
                _fail(f"unknown RegistrationFacts value reference: {reference}")
            resolved_value = copy.deepcopy(values[reference])
            for mutation in source_input.get("mutations", []):
                _apply_mutation(resolved_value, mutation)
        resolved["input"] = {
            "value": resolved_value,
            **{key: copy.deepcopy(source_input[key]) for key in sorted(bindings)},
        }
    elif operation in {"workload_jws_sign", "workload_jws_verify"}:
        common = {"value", "value_ref", "mutations"}
        choices = [key for key in ("value", "value_ref") if key in source_input]
        if len(choices) != 1:
            _fail(f"{operation} requires exactly one Descriptor input representation")
        if choices[0] == "value":
            if "mutations" in source_input or not isinstance(source_input["value"], dict):
                _fail(f"{operation} inline value must be an object without mutations")
            resolved_value = copy.deepcopy(source_input["value"])
        else:
            reference = source_input["value_ref"]
            if reference not in values or not isinstance(values[reference], dict):
                _fail(f"unknown Descriptor value reference: {reference}")
            resolved_value = copy.deepcopy(values[reference])
            for mutation in source_input.get("mutations", []):
                _apply_mutation(resolved_value, mutation)
        if operation == "workload_jws_sign":
            _require_keys(source_input, {"kid", "typ", "test_only_private_jwk"}, common)
            resolved["input"] = {
                "value": resolved_value,
                "test_only_private_jwk": copy.deepcopy(source_input["test_only_private_jwk"]),
                "kid": source_input["kid"],
                "typ": source_input["typ"],
            }
        else:
            _require_keys(
                source_input,
                {"issuer", "effective_now"},
                common | {"test_only_trust", "test_only_trust_ref", "trust_mutations"},
            )
            trust_choices = [key for key in ("test_only_trust", "test_only_trust_ref") if key in source_input]
            if len(trust_choices) != 1:
                _fail("workload_jws_verify requires exactly one test-only trust view")
            if trust_choices[0] == "test_only_trust":
                if "trust_mutations" in source_input or not isinstance(source_input["test_only_trust"], dict):
                    _fail("inline test-only trust must be an object without mutations")
                trust = copy.deepcopy(source_input["test_only_trust"])
            else:
                reference = source_input["test_only_trust_ref"]
                if reference not in values or not isinstance(values[reference], dict):
                    _fail(f"unknown test-only trust reference: {reference}")
                trust = copy.deepcopy(values[reference])
                for mutation in source_input.get("trust_mutations", []):
                    _apply_mutation(trust, mutation)
            resolved["input"] = {
                "value": resolved_value,
                "test_only_trust": trust,
                "issuer": source_input["issuer"],
                "effective_now": source_input["effective_now"],
            }
    elif operation in {"manifest_validate", "manifest_set_validate"}:
        common = {"value", "value_ref", "mutations"}
        extras = {"effective_now", "registered_extension_namespaces", "namespace_ownerships"}
        _require_keys(source_input, set(), common | extras)
        choices = [key for key in ("value", "value_ref") if key in source_input]
        if len(choices) != 1:
            _fail(f"{operation} requires exactly one Manifest input representation")
        if choices[0] == "value":
            if "mutations" in source_input or not isinstance(source_input["value"], dict):
                _fail(f"{operation} inline value must be an object without mutations")
            resolved_value = copy.deepcopy(source_input["value"])
        else:
            reference = source_input["value_ref"]
            if reference not in values or not isinstance(values[reference], dict):
                _fail(f"unknown {operation} value reference: {reference}")
            resolved_value = copy.deepcopy(values[reference])
            for mutation in source_input.get("mutations", []):
                _apply_mutation(resolved_value, mutation)
        resolved["input"] = {
            "value": resolved_value,
            **{key: copy.deepcopy(source_input[key]) for key in sorted(extras) if key in source_input},
        }
    elif operation == "manifest_submission":
        common = {"value", "value_ref", "mutations"}
        _require_keys(source_input, {"existing"}, common)
        choices = [key for key in ("value", "value_ref") if key in source_input]
        if len(choices) != 1:
            _fail("manifest_submission requires exactly one Manifest input representation")
        if choices[0] == "value":
            if "mutations" in source_input or not isinstance(source_input["value"], dict):
                _fail("manifest_submission inline value must be an object without mutations")
            resolved_value = copy.deepcopy(source_input["value"])
        else:
            reference = source_input["value_ref"]
            if reference not in values or not isinstance(values[reference], dict):
                _fail(f"unknown manifest_submission value reference: {reference}")
            resolved_value = copy.deepcopy(values[reference])
            for mutation in source_input.get("mutations", []):
                _apply_mutation(resolved_value, mutation)
        resolved["input"] = {"value": resolved_value, "existing": copy.deepcopy(source_input["existing"])}
    elif operation == "effective_action_validate":
        common = {
            "value",
            "value_ref",
            "mutations",
            "manifest",
            "manifest_ref",
            "policy_approval_required",
            "hook_approval_required",
            "approval_request_effective",
            "approval_request_effective_ref",
        }
        _require_keys(source_input, set(), common)
        manifest_choices = [key for key in ("manifest", "manifest_ref") if key in source_input]
        if len(manifest_choices) != 1:
            _fail("effective_action_validate requires exactly one Manifest input")
        if manifest_choices[0] == "manifest_ref":
            reference = source_input["manifest_ref"]
            if reference not in values or not isinstance(values[reference], dict):
                _fail(f"unknown effective_action_validate manifest_ref: {reference}")
            resolved_manifest = copy.deepcopy(values[reference])
        else:
            resolved_manifest = copy.deepcopy(source_input["manifest"])
        choices = [key for key in ("value", "value_ref") if key in source_input]
        if len(choices) != 1:
            _fail("effective_action_validate requires exactly one descriptor representation")
        if choices[0] == "value":
            if "mutations" in source_input or not isinstance(source_input["value"], dict):
                _fail("effective_action_validate inline value must be an object without mutations")
            resolved_value = copy.deepcopy(source_input["value"])
        else:
            reference = source_input["value_ref"]
            if reference not in values or not isinstance(values[reference], dict):
                _fail(f"unknown effective_action_validate value reference: {reference}")
            resolved_value = copy.deepcopy(values[reference])
            for mutation in source_input.get("mutations", []):
                _apply_mutation(resolved_value, mutation)
        request_choices = [
            key for key in ("approval_request_effective", "approval_request_effective_ref")
            if key in source_input
        ]
        if len(request_choices) > 1:
            _fail("effective_action_validate accepts only one approval request descriptor input")
        resolved_request = None
        if request_choices:
            if request_choices[0] == "approval_request_effective_ref":
                reference = source_input["approval_request_effective_ref"]
                if reference not in values or not isinstance(values[reference], dict):
                    _fail(f"unknown approval_request_effective_ref: {reference}")
                resolved_request = copy.deepcopy(values[reference])
            else:
                resolved_request = copy.deepcopy(source_input["approval_request_effective"])
        resolved["input"] = {
            "value": resolved_value,
            "manifest": resolved_manifest,
            "policy_approval_required": source_input.get("policy_approval_required", False),
            "hook_approval_required": source_input.get("hook_approval_required", False),
            **(
                {"approval_request_effective": resolved_request}
                if resolved_request is not None
                else {}
            ),
        }
    elif operation == "approval_request_derive":
        _require_keys(
            source_input,
            {
                "target_scope_digest",
                "approval_request_action",
                "approval_operation",
                "target_field_projection",
                "approval_request_field_projection",
            },
        )
        if not isinstance(source_input["approval_operation"], dict):
            _fail("approval_operation must be an object")
    elif operation == "urn_validate":
        _require_keys(source_input, {"kind", "value"})
    elif operation == "namespace_validate":
        _require_keys(source_input, {"ownership", "kind", "value", "effective_now"})
    elif operation == "compatibility":
        _require_keys(source_input, {"contract_version", "reader_major", "reader_minor", "min_reader_minor", "required_features", "reader_features"})
    elif operation == "problem":
        _require_keys(source_input, {"cause", "request_id", "instance", "object_level", "idempotent"})
    elif operation == "actor_context_validate":
        common = {"value", "value_ref", "mutations"}
        _require_keys(source_input, set(), common)
        choices = [key for key in ("value", "value_ref") if key in source_input]
        if len(choices) != 1:
            _fail("actor_context_validate requires exactly one ActorContext representation")
        if choices[0] == "value":
            if not isinstance(source_input["value"], dict):
                _fail("actor_context_validate inline value must be an object")
            actor_context = copy.deepcopy(source_input["value"])
        else:
            reference = source_input["value_ref"]
            if reference not in values or not isinstance(values[reference], dict):
                _fail(f"unknown ActorContext reference: {reference}")
            actor_context = copy.deepcopy(values[reference])
        for mutation_item in source_input.get("mutations", []):
            _apply_mutation(actor_context, mutation_item)
        resolved["input"] = {"value": actor_context}
    elif operation == "actor_assertion_verify":
        common = {"value", "value_ref", "mutations"}
        _require_keys(
            source_input,
            {"expected_issuer", "expected_audiences", "effective_now", "test_only_trust"},
            common,
        )
        choices = [key for key in ("value", "value_ref") if key in source_input]
        if len(choices) != 1:
            _fail("actor_assertion_verify requires exactly one assertion representation")
        if choices[0] == "value":
            if not isinstance(source_input["value"], dict):
                _fail("actor_assertion_verify inline value must be an object")
            assertion = copy.deepcopy(source_input["value"])
            for mutation in source_input.get("mutations", []):
                _apply_mutation(assertion, mutation)
        else:
            reference = source_input["value_ref"]
            if reference not in values or not isinstance(values[reference], dict):
                _fail(f"unknown ActorAssertion reference: {reference}")
            assertion = copy.deepcopy(values[reference])
            for mutation in source_input.get("mutations", []):
                _apply_mutation(assertion, mutation)
        resolved["input"] = {
            "value": assertion,
            **{
                key: copy.deepcopy(source_input[key])
                for key in ("expected_issuer", "expected_audiences", "effective_now", "test_only_trust")
            },
        }
    elif operation == "delegation_validate":
        common = {"grants", "grants_ref", "mutations"}
        _require_keys(
            source_input,
            {
                "expected_audiences",
                "current_states",
                "principal_bindings",
                "effective_now",
                "test_only_proof_trust",
            },
            common | {"revoked_delegation_ids"},
        )
        choices = [key for key in ("grants", "grants_ref") if key in source_input]
        if len(choices) != 1:
            _fail("delegation_validate requires exactly one grants representation")
        if choices[0] == "grants":
            if "mutations" in source_input or not isinstance(source_input["grants"], list):
                _fail("delegation_validate inline grants must be an array without mutations")
            grants = copy.deepcopy(source_input["grants"])
        else:
            reference = source_input["grants_ref"]
            if reference not in values or not isinstance(values[reference], list):
                _fail(f"unknown DelegationChain reference: {reference}")
            grants = copy.deepcopy(values[reference])
            for mutation in source_input.get("mutations", []):
                _apply_mutation(grants, mutation)
        resolved["input"] = {
            "grants": grants,
            **{
                key: copy.deepcopy(source_input[key])
                for key in (
                    "expected_audiences",
                    "current_states",
                    "principal_bindings",
                    "effective_now",
                    "test_only_proof_trust",
                    "revoked_delegation_ids",
                )
                if key in source_input
            },
        }
    elif operation == "semantic_headers_digest":
        headers = _vector_object(source_input, values, name="headers")
        resolved["input"] = {"headers": headers}
    elif operation == "raw_envelope_digest":
        _require_keys(source_input, {"jws"})
        resolved["input"] = {"jws": source_input["jws"]}
    elif operation == "http_body_digest":
        _require_keys(source_input, {"raw_base64"}, {"content_type"})
        try:
            base64.b64decode(source_input["raw_base64"], validate=True)
        except (ValueError, TypeError) as error:
            raise ContractError("invalid_request", "vector raw_base64 is invalid") from error
        resolved["input"] = {
            "raw_base64": source_input["raw_base64"],
            **({"content_type": source_input["content_type"]} if "content_type" in source_input else {}),
        }
    elif operation == "request_binding_build":
        headers = _vector_object(source_input, values, name="semantic_headers")
        _require_keys(
            source_input,
            {"method", "uri", "raw_base64", "operation_digest"},
            {"content_type", "semantic_headers", "semantic_headers_ref"},
        )
        resolved["input"] = {
            "method": source_input["method"],
            "uri": source_input["uri"],
            "raw_base64": source_input["raw_base64"],
            "semantic_headers": headers,
            "operation_digest": source_input["operation_digest"],
            **({"content_type": source_input["content_type"]} if "content_type" in source_input else {}),
        }
    elif operation == "request_binding_validate":
        binding = _vector_object(source_input, values)
        headers = _vector_object(source_input, values, name="semantic_headers")
        _require_keys(source_input, {"method", "uri", "raw_base64", "operation_digest"}, {"content_type", "value", "value_ref", "mutations", "semantic_headers", "semantic_headers_ref"})
        resolved["input"] = {
            "value": binding,
            "method": source_input["method"],
            "uri": source_input["uri"],
            "raw_base64": source_input["raw_base64"],
            "semantic_headers": headers,
            "operation_digest": source_input["operation_digest"],
            **({"content_type": source_input["content_type"]} if "content_type" in source_input else {}),
        }
    elif operation == "resource_facts_validate":
        facts = _vector_object(source_input, values)
        descriptor = _vector_object(source_input, values, name="resource_descriptor")
        resolved["input"] = {"value": facts, "resource_descriptor": descriptor}
    elif operation == "authorization_scope_validate":
        scope = _vector_object(source_input, values)
        effective = _vector_object(source_input, values, name="effective_action")
        descriptor = _vector_object(source_input, values, name="resource_descriptor")
        _require_keys(source_input, {"declared_fields"}, {
            "value", "value_ref", "mutations", "effective_action", "effective_action_ref",
            "resource_descriptor", "resource_descriptor_ref", "expected_resource_instance_digest",
        })
        resolved["input"] = {
            "value": scope,
            "effective_action": effective,
            "resource_descriptor": descriptor,
            "declared_fields": copy.deepcopy(source_input["declared_fields"]),
            **({"expected_resource_instance_digest": source_input["expected_resource_instance_digest"]} if "expected_resource_instance_digest" in source_input else {}),
        }
    elif operation == "action_invocation_validate":
        invocation = _vector_object(source_input, values)
        effective = _vector_object(source_input, values, name="effective_action")
        descriptor = _vector_object(source_input, values, name="resource_descriptor")
        _require_keys(
            source_input,
            {
                "declared_fields",
                "test_only_trust",
                "expected_issuer",
                "expected_workload_id",
                "expected_audience",
                "effective_now",
            },
            {
                "value", "value_ref", "mutations", "jws", "jws_ref",
                "effective_action", "effective_action_ref", "resource_descriptor", "resource_descriptor_ref",
                "expected_resource_instance_digest",
            },
        )
        jws_choices = [key for key in ("jws", "jws_ref") if key in source_input]
        if len(jws_choices) != 1:
            _fail("action_invocation_validate requires exactly one verified Envelope input")
        if jws_choices[0] == "jws":
            jws = source_input["jws"]
            if not isinstance(jws, str):
                _fail("action_invocation_validate jws must be a string")
        else:
            reference = source_input["jws_ref"]
            if reference not in values or not isinstance(values[reference], str):
                _fail(f"unknown signed ContextEnvelope reference: {reference}")
            jws = values[reference]
        if not isinstance(source_input["test_only_trust"], dict):
            _fail("action_invocation_validate requires a test-only trust fixture")
        resolved["input"] = {
            "value": invocation,
            "jws": jws,
            "test_only_trust": copy.deepcopy(source_input["test_only_trust"]),
            "effective_action": effective,
            "resource_descriptor": descriptor,
            "declared_fields": copy.deepcopy(source_input["declared_fields"]),
            "expected_issuer": source_input["expected_issuer"],
            "expected_workload_id": source_input["expected_workload_id"],
            "expected_audience": source_input["expected_audience"],
            "effective_now": source_input["effective_now"],
            **({"expected_resource_instance_digest": source_input["expected_resource_instance_digest"]} if "expected_resource_instance_digest" in source_input else {}),
        }
    elif operation == "context_envelope_validate":
        effective = _vector_object(source_input, values, name="effective_action")
        descriptor = _vector_object(source_input, values, name="resource_descriptor")
        _require_keys(source_input, {
            "jws", "test_only_trust", "declared_fields", "expected_issuer",
            "expected_workload_id", "expected_audience", "effective_now"
        }, {
            "effective_action", "effective_action_ref", "resource_descriptor", "resource_descriptor_ref",
            "expected_resource_instance_digest", "enforce_time",
        })
        if not isinstance(source_input["test_only_trust"], dict):
            _fail("context_envelope_validate requires a test-only trust fixture")
        resolved["input"] = {
            "jws": source_input["jws"],
            "test_only_trust": copy.deepcopy(source_input["test_only_trust"]),
            "effective_action": effective,
            "resource_descriptor": descriptor,
            "declared_fields": copy.deepcopy(source_input["declared_fields"]),
            "expected_issuer": source_input["expected_issuer"],
            "expected_workload_id": source_input["expected_workload_id"],
            "expected_audience": source_input["expected_audience"],
            "effective_now": source_input["effective_now"],
            **{key: copy.deepcopy(source_input[key]) for key in ("expected_resource_instance_digest", "enforce_time") if key in source_input},
        }
    elif operation == "scope_attenuate":
        parent = _vector_object(source_input, values, name="parent")
        child = _vector_object(source_input, values, name="child")
        effective = _vector_object(source_input, values, name="effective_action")
        descriptor = _vector_object(source_input, values, name="resource_descriptor")
        _require_keys(source_input, {"declared_fields"}, {
            "parent", "parent_ref", "parent_mutations", "child", "child_ref", "child_mutations",
            "effective_action", "effective_action_ref", "resource_descriptor", "resource_descriptor_ref",
            "expected_resource_instance_digest",
        })
        resolved["input"] = {
            "parent": parent,
            "child": child,
            "effective_action": effective,
            "resource_descriptor": descriptor,
            "declared_fields": copy.deepcopy(source_input["declared_fields"]),
            **({"expected_resource_instance_digest": source_input["expected_resource_instance_digest"]} if "expected_resource_instance_digest" in source_input else {}),
        }
    elif operation == "replay_consume":
        effective = _vector_object(source_input, values, name="effective_action")
        descriptor = _vector_object(source_input, values, name="resource_descriptor")
        _require_keys(source_input, {
            "jws", "test_only_trust", "declared_fields", "expected_issuer", "expected_workload_id",
            "expected_audience", "effective_now", "records"
        }, {
            "effective_action", "effective_action_ref", "resource_descriptor", "resource_descriptor_ref",
            "expected_resource_instance_digest", "store_unavailable",
        })
        if not isinstance(source_input["test_only_trust"], dict):
            _fail("replay_consume requires a test-only trust fixture")
        resolved["input"] = {
            "jws": source_input["jws"],
            "test_only_trust": copy.deepcopy(source_input["test_only_trust"]),
            "effective_action": effective,
            "resource_descriptor": descriptor,
            "declared_fields": copy.deepcopy(source_input["declared_fields"]),
            "expected_issuer": source_input["expected_issuer"],
            "expected_workload_id": source_input["expected_workload_id"],
            "expected_audience": source_input["expected_audience"],
            "effective_now": source_input["effective_now"],
            "records": copy.deepcopy(source_input["records"]),
            **{key: copy.deepcopy(source_input[key]) for key in ("expected_resource_instance_digest", "store_unavailable") if key in source_input},
        }
    elif operation == "nonce_consume":
        _require_keys(source_input, {"purpose", "nonce", "valid_until", "effective_now"}, {"records", "store_unavailable"})
        resolved["input"] = {
            **copy.deepcopy(source_input),
            "records": copy.deepcopy(source_input.get("records", [])),
        }
    elif operation in {"async_context_validate", "async_context_restore"}:
        record = _vector_object(source_input, values)
        effective = _vector_object(source_input, values, name="effective_action")
        descriptor = _vector_object(source_input, values, name="resource_descriptor")
        current_actor = _vector_object(source_input, values, name="current_actor", required=False)
        _require_keys(source_input, {
            "declared_fields", "test_only_trust", "expected_original_workload_id", "effective_now"
        }, {
            "value", "value_ref", "mutations", "effective_action", "effective_action_ref",
            "resource_descriptor", "resource_descriptor_ref", "current_actor", "current_actor_ref",
            "current_actor_mutations", "expected_resource_instance_digest",
        })
        if not isinstance(source_input["test_only_trust"], dict):
            _fail(f"{operation} requires a test-only trust fixture")
        if operation == "async_context_restore" and current_actor is None:
            _fail("async_context_restore requires a current actor")
        if operation == "async_context_validate" and "current_actor" in source_input:
            _fail("async_context_validate is pure verification and cannot accept a current actor")
        resolved["input"] = {
            "value": record,
            "test_only_trust": copy.deepcopy(source_input["test_only_trust"]),
            "effective_action": effective,
            "resource_descriptor": descriptor,
            "declared_fields": copy.deepcopy(source_input["declared_fields"]),
            "expected_original_workload_id": source_input["expected_original_workload_id"],
            "effective_now": source_input["effective_now"],
            **({"current_actor": current_actor} if operation == "async_context_restore" else {}),
            **({"expected_resource_instance_digest": source_input["expected_resource_instance_digest"]} if "expected_resource_instance_digest" in source_input else {}),
        }
    elif operation in SNAPSHOT_OPERATIONS:
        resolved["input"] = _resolve_snapshot_vector(operation, source_input, values)
    elif operation in S07_VECTOR_OPERATIONS:
        if not isinstance(values, dict):
            _fail("S07 vector values must be an object")
        resolved["input"] = copy.deepcopy(source_input)
    elif operation in S08_VECTOR_OPERATIONS:
        if not isinstance(values, dict):
            _fail("S08 vector values must be an object")
        resolved["input"] = copy.deepcopy(source_input)
    else:
        _fail(f"unknown vector operation: {operation}")
    resolved["forbidden_side_effects"] = list(side_effects)
    if operation in {
        "manifest_validate",
        "manifest_submission",
        "manifest_set_validate",
        "effective_action_validate",
        "approval_request_derive",
        "urn_validate",
        "namespace_validate",
        *IDENTITY_DIGEST_OPERATIONS,
        "actor_context_validate",
        "actor_assertion_verify",
        "delegation_validate",
        *CONTEXT_OBJECT_OPERATIONS,
        "semantic_headers_digest",
        "http_body_digest",
        "raw_envelope_digest",
        "request_binding_build",
        "request_binding_validate",
        "replay_consume",
        "nonce_consume",
        "async_context_restore",
        *SNAPSHOT_OPERATIONS,
        *S07_VECTOR_OPERATIONS,
    } and not expected["accepted"]:
        forbidden = {
            "canonical_hex",
            "canonical_raw_text",
            "digest",
            "operation_digest",
            "payload_digest",
            "status",
            "actor_assertion_reference",
            "actor_context_digest",
            "chain_digest",
            "chain_refs",
            "execution_digest",
            "remaining_depth",
            "verified_kid",
            "scope_digest",
            "request_binding_digest",
            "jti",
            "raw_envelope_digest",
            "record_digest",
            "next_cursor",
        } & expected.keys()
        if forbidden:
            _fail(f"{operation} rejected vector must not provide derived outputs: {sorted(forbidden)}")
    return resolved


def _policy_pointer_name(value: Any, root: str) -> str:
    if not isinstance(value, str) or not value.startswith(f"{root}#/$defs/"):
        _fail(f"policy operation schema reference must target {root}#/$defs/<Name>: {value!r}")
    name = value.rsplit("/", 1)[-1]
    if not name or "/" in name or "~" in name:
        _fail(f"invalid policy operation schema definition name: {value!r}")
    return name


def _parse_policy_registry(source_id: str, payload: dict[str, Any]) -> PolicyOperationRegistry:
    _require_keys(
        payload,
        {
            "registry_symbol",
            "input",
            "current_stage",
            "public_router_allowlist",
            "stage_allowlists",
            "removed_operations",
            "budget_profiles",
            "error_precedence",
            "operations",
        },
    )
    if payload["registry_symbol"] != "executePolicyOperation":
        _fail("policy registry symbol must be executePolicyOperation")
    if payload["input"] != "raw UTF-8 JSON bytes only":
        _fail("policy registry input boundary must be raw UTF-8 JSON bytes only")
    current_stage = payload["current_stage"]
    stages = payload["stage_allowlists"]
    if current_stage != "S05-01" or not isinstance(stages, dict):
        _fail("S05-01 policy registry must declare the six stage allowlists")
    expected_stages = [f"S05-0{number}" for number in range(1, 7)]
    if sorted(stages) != expected_stages:
        _fail("policy registry must declare exactly S05-01 through S05-06")
    operations = payload["operations"]
    if not isinstance(operations, list) or len(operations) != 18:
        _fail("policy registry must declare exactly 18 operations")
    operation_ids: list[str] = []
    request_names: set[str] = set()
    result_names: set[str] = set()
    stage_sets: dict[str, list[str]] = {}
    for stage, values in stages.items():
        if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
            _fail(f"stage allowlist must be a string array: {stage}")
        if len(values) != len(set(values)):
            _fail(f"stage allowlist contains duplicates: {stage}")
        stage_sets[stage] = values
    for index, operation in enumerate(operations):
        if not isinstance(operation, dict):
            _fail("policy operation registry records must be objects")
        _require_keys(
            operation,
            {
                "operation",
                "request_schema",
                "result_schema",
                "implemented_in_stage",
                "effective_now_required",
                "proof_kind",
                "budget_profile",
                "predicate_ids",
                "allowed_error_codes",
                "required_case_ids",
                "effects",
                "surface",
                "uncovered",
                "request",
                "accepted_value_schema",
            },
        )
        operation_id = operation["operation"]
        if not isinstance(operation_id, str) or not operation_id or operation_id in operation_ids:
            _fail("policy operation IDs must be unique non-empty strings")
        operation_ids.append(operation_id)
        request_name = _policy_pointer_name(operation["request_schema"], "PolicyOperationRequest")
        result_name = _policy_pointer_name(operation["result_schema"], "PolicyOperationResult")
        if request_name in request_names or result_name in result_names:
            _fail(f"duplicate policy operation schema branch: {operation_id}")
        request_names.add(request_name)
        result_names.add(result_name)
        if operation["implemented_in_stage"] not in expected_stages[1:5]:
            _fail(f"operation {operation_id} has an invalid implementation stage")
        if not isinstance(operation["effective_now_required"], bool):
            _fail(f"operation {operation_id} effective_now_required must be boolean")
        if operation["proof_kind"] not in {None, "SELF_ONLY", "PROVENANCE"}:
            _fail(f"operation {operation_id} has an unsupported proof_kind")
        budget_profiles = payload["budget_profiles"]
        if not isinstance(budget_profiles, dict) or operation["budget_profile"] not in budget_profiles:
            _fail(f"operation {operation_id} references an unknown budget profile")
        predicates = operation["predicate_ids"]
        if (
            not isinstance(predicates, list)
            or not predicates
            or not all(isinstance(value, str) and value for value in predicates)
            or len(predicates) != len(set(predicates))
        ):
            _fail(f"operation {operation_id} predicate_ids must be unique non-empty strings")
        errors = operation["allowed_error_codes"]
        if not isinstance(errors, list) or not errors or not all(isinstance(value, str) and value for value in errors):
            _fail(f"operation {operation_id} allowed_error_codes must be non-empty strings")
        case_ids = operation["required_case_ids"]
        if not isinstance(case_ids, list) or not case_ids or not all(isinstance(value, str) and value for value in case_ids):
            _fail(f"operation {operation_id} required_case_ids must be non-empty strings")
        for field in ("effects", "surface", "uncovered"):
            values = operation[field]
            if not isinstance(values, list) or not all(isinstance(value, str) and value for value in values):
                _fail(f"operation {operation_id} {field} must be a non-empty string array")
        request = operation["request"]
        accepted_value = operation["accepted_value_schema"]
        for label, schema in (("request", request), ("accepted_value_schema", accepted_value)):
            if not isinstance(schema, dict) or not schema:
                _fail(f"operation {operation_id} {label} must be a non-empty schema")
            _check_closed_objects(schema)
            try:
                Draft202012Validator.check_schema(schema)
            except SchemaError as error:
                raise ContractError("invalid_request", f"invalid {label} schema for {operation_id}") from error
        if request.get("type") != "object" or request.get("additionalProperties") is not False:
            _fail(f"operation {operation_id} request schema must be a closed object")
        if "operation" in request.get("properties", {}):
            _fail(f"operation {operation_id} request must not redeclare the discriminator")
        if operation["implemented_in_stage"] not in stage_sets:
            _fail(f"operation {operation_id} is absent from its implementation stage allowlist")
        if operation_id not in stage_sets[operation["implemented_in_stage"]]:
            _fail(f"operation {operation_id} is absent from {operation['implemented_in_stage']} allowlist")
        if index and operation_ids[index - 1] > operation_id:
            _fail("policy operation registry records must be sorted by operation ID")
    for stage in expected_stages:
        unknown = set(stage_sets[stage]) - set(operation_ids)
        if unknown:
            _fail(f"stage allowlist contains unknown operations: {stage}: {sorted(unknown)}")
        if stage_sets[stage] != sorted(stage_sets[stage]):
            _fail(f"stage allowlist must be sorted: {stage}")
    for operation in operations:
        stage = operation["implemented_in_stage"]
        if not set(stage_sets[stage]).issubset(stage_sets["S05-05"]):
            _fail(f"operation {operation['operation']} is not in the final cumulative allowlist")
    if stage_sets["S05-05"] != sorted(operation_ids):
        _fail("S05-05 cumulative allowlist must equal the 18-operation union")
    if stage_sets["S05-01"] or payload["public_router_allowlist"] != []:
        _fail("S05-01 public router allowlist must be empty")

    error_precedence = payload["error_precedence"]
    if not isinstance(error_precedence, list) or len(error_precedence) != 13:
        _fail("policy error precedence must contain exactly 13 predicates")
    predicate_errors: dict[str, str] = {}
    global_predicate_order: list[str] = []
    for rank, item in enumerate(error_precedence, start=1):
        if not isinstance(item, dict):
            _fail("policy error precedence entries must be objects")
        _require_keys(item, {"rank", "predicate_id", "error_code", "outcome_kind", "applicability"})
        if item["rank"] != rank or item["predicate_id"] in predicate_errors:
            _fail("policy error precedence ranks must be contiguous and predicate IDs unique")
        predicate_errors[item["predicate_id"]] = item["error_code"]
        global_predicate_order.append(item["predicate_id"])
    for operation in operations:
        operation_predicates = operation["predicate_ids"]
        unknown = set(operation_predicates) - set(predicate_errors)
        if unknown:
            _fail(f"operation {operation['operation']} references unknown predicates: {sorted(unknown)}")
        expected_order = [
            predicate for predicate in global_predicate_order if predicate in set(operation_predicates)
        ]
        if operation_predicates != expected_order:
            _fail(
                f"operation {operation['operation']} predicate_ids must be a strictly ordered "
                "subsequence of global error_precedence"
            )
        mapped_errors = {
            predicate_errors[predicate]
            for predicate in operation_predicates
            if predicate_errors[predicate] != "DENY"
        }
        accepted_errors = set(operation["allowed_error_codes"])
        if not mapped_errors.issubset(accepted_errors):
            _fail(f"operation {operation['operation']} has predicate errors outside its allowlist")

    budget_profiles = payload["budget_profiles"]
    if not isinstance(budget_profiles, dict) or "S05_OPERATION_BUDGET_V1" not in budget_profiles:
        _fail("policy registry is missing S05_OPERATION_BUDGET_V1")
    for profile_id, profile in budget_profiles.items():
        _require_keys(profile, {"limits", "exceed_error", "predicate_id", "work_units_formula"})
        _require_keys(profile["limits"], {"request_bytes", "json_nodes", "work_units", "deadline_ms"})
        if profile["exceed_error"] != "invalid_request" or profile["predicate_id"] != "AGGREGATE_BUDGET":
            _fail(f"budget profile has an invalid error mapping: {profile_id}")
        if profile["work_units_formula"] != POLICY_WORK_UNITS_FORMULA:
            _fail(f"budget profile has a non-canonical work formula: {profile_id}")
        if not all(isinstance(value, int) and not isinstance(value, bool) and value > 0 for value in profile["limits"].values()):
            _fail(f"budget profile limits must be positive integers: {profile_id}")

    removed = payload["removed_operations"]
    if not isinstance(removed, list) or len(removed) != 1:
        _fail("policy registry must declare exactly one removed operation")
    _require_keys(removed[0], {"operation", "disposition", "replacement_operations"})
    if removed[0] != {
        "operation": "policy_bundle_validate",
        "disposition": "removed-without-alias",
        "replacement_operations": ["policy_bundle_self_validate", "policy_bundle_provenance_validate"],
    }:
        _fail("policy_bundle_validate must be removed without alias and replaced by the two split operations")
    if "policy_bundle_validate" in operation_ids:
        _fail("removed policy_bundle_validate cannot remain in the target registry")
    return PolicyOperationRegistry(
        source_id=source_id,
        current_stage=current_stage,
        public_router_allowlist=tuple(payload["public_router_allowlist"]),
        stage_allowlists={stage: tuple(values) for stage, values in stages.items()},
        operations=tuple(copy.deepcopy(operations)),
        error_precedence=tuple(copy.deepcopy(error_precedence)),
        budget_profiles=copy.deepcopy(budget_profiles),
        removed_operations=tuple(copy.deepcopy(removed)),
    )


def parse_specification(source: str) -> Specification:
    catalogs: list[tuple[str, dict[str, Any]]] = []
    schemas: list[SchemaBlock] = []
    vector_blocks: list[VectorBlock] = []
    problem_errors: list[dict[str, Any]] = []
    policy_registry: PolicyOperationRegistry | None = None
    seen_ids: set[str] = set()
    seen_vectors: set[str] = set()
    for line, block in _blocks(source):
        _require_keys(block, {"source_id", "contract_version", "kind", "payload"})
        source_id = block["source_id"]
        if not isinstance(source_id, str) or not source_id:
            _fail(f"invalid source_id at line {line}")
        if source_id in seen_ids:
            _fail(f"duplicate source_id: {source_id}")
        seen_ids.add(source_id)
        if block["contract_version"] != CONTRACT_VERSION:
            _fail(f"missing or unsupported version reference at {source_id}")
        kind = block["kind"]
        payload = block["payload"]
        if not isinstance(payload, dict):
            _fail(f"payload is not an object: {source_id}")
        if kind == "catalog":
            _require_keys(
                payload,
                {
                    "source_path",
                    "catalog_version",
                    "schema_version",
                    "vector_version",
                    "reader_minor",
                    "features",
                    "workload_digest_domain",
                    "registration_facts_digest_domain",
                    "manifest_digest_domain",
                    "manifest_set_digest_domain",
                    "effective_action_digest_domain",
                    "approval_operation_digest_domain",
                    "approval_request_operation_digest_domain",
                    "approval_request_payload_digest_domain",
                    "event_schema_digest_domain",
                    "uncovered",
                } | GENERATED_DIGEST_DOMAINS,
            )
            catalogs.append((source_id, payload))
        elif kind == "json-schema":
            _require_keys(payload, {"name", "artifact", "schema"})
            _artifact_path(payload["artifact"], "json-schema")
            schema = payload["schema"]
            if not isinstance(schema, dict):
                _fail(f"schema is not an object: {source_id}")
            _check_closed_objects(schema)
            try:
                Draft202012Validator.check_schema(schema)
            except SchemaError as error:
                raise ContractError("invalid_request", f"invalid JSON Schema in {source_id}") from error
            if schema.get("title") != payload["name"]:
                _fail(f"schema title must equal payload name: {source_id}")
            schemas.append(SchemaBlock(source_id, payload["name"], payload["artifact"], schema))
        elif kind == "problem-mapping":
            _require_keys(payload, {"errors"})
            if not isinstance(payload["errors"], list) or not payload["errors"]:
                _fail("problem error mapping cannot be empty")
            for error in payload["errors"]:
                _require_keys(error, {"error_code", "status", "retryable"})
            problem_errors.extend(payload["errors"])
        elif kind == "vectors":
            _require_keys(payload, {"artifact", "values", "forbidden_side_effects", "vectors"}, {"test_only"})
            _artifact_path(payload["artifact"], "vectors")
            if payload["forbidden_side_effects"] != FORBIDDEN_SIDE_EFFECTS:
                _fail("vector side-effect assertion list is incomplete")
            if not isinstance(payload["values"], dict) or not isinstance(payload["vectors"], list):
                _fail("invalid vector values or vector list")
            if not isinstance(payload.get("test_only", False), bool):
                _fail("vector test_only marker must be boolean")
            resolved = [_resolve_vector(vector, payload["values"], payload["forbidden_side_effects"]) for vector in payload["vectors"]]
            if any(
                vector["operation"].startswith("workload_jws_")
                or vector["operation"] in {
                    "actor_assertion_verify", "delegation_validate",
                    "context_envelope_validate", "replay_consume",
                    "async_context_validate", "async_context_restore",
                }
                for vector in resolved
            ) and payload.get("test_only") is not True:
                _fail("JWS key, trust and golden vectors must be explicitly test_only")
            for vector in resolved:
                if vector["vector_id"] in seen_vectors:
                    _fail(f"duplicate vector ID: {vector['vector_id']}")
                seen_vectors.add(vector["vector_id"])
            vector_blocks.append(VectorBlock(source_id, payload["artifact"], resolved, payload.get("test_only", False)))
        elif kind == "inventory-vectors":
            _require_keys(
                payload,
                {"artifact", "values", "forbidden_side_effects", "vectors", "inventory_only"},
                {"test_only"},
            )
            _artifact_path(payload["artifact"], "vectors")
            if payload["inventory_only"] is not True:
                _fail("inventory vector blocks must be explicitly inventory_only")
            if payload["forbidden_side_effects"] != FORBIDDEN_SIDE_EFFECTS:
                _fail("inventory vector side-effect list is incomplete")
            if not isinstance(payload["values"], dict) or not isinstance(payload["vectors"], list) or not payload["vectors"]:
                _fail("inventory vector values or vectors are invalid")
            for vector in payload["vectors"]:
                if not isinstance(vector, dict):
                    _fail("inventory vectors must be objects")
                _require_keys(vector, {"vector_id", "operation", "input", "expected", "provenance"}, {"form", "domain", "signature_semantics"})
                if vector["vector_id"] in seen_vectors:
                    _fail(f"duplicate vector ID: {vector['vector_id']}")
                seen_vectors.add(vector["vector_id"])
            vector_blocks.append(
                VectorBlock(
                    source_id,
                    payload["artifact"],
                    copy.deepcopy(payload["vectors"]),
                    inventory_only=True,
                    values=copy.deepcopy(payload["values"]),
                )
            )
        elif kind == "policy-operation-registry":
            if policy_registry is not None:
                _fail("exactly one PolicyOperationRegistry machine block is allowed")
            policy_registry = _parse_policy_registry(source_id, payload)
        else:
            _fail(f"unknown machine block kind: {kind}")
    if len(catalogs) != 1:
        _fail("exactly one catalog machine block is required")
    schema_names = [schema.name for schema in schemas]
    if len(schema_names) != len(set(schema_names)):
        _fail("duplicate generated schema names")
    if len(schemas) < 5:
        _fail("the machine schema collection is incomplete")
    if sum(_count_revision_markers(schema.schema) for schema in schemas) < 5:
        _fail("revision fields must use the mechanical uint64 range")
    artifact_paths = [schema.artifact for schema in schemas]
    artifact_paths.extend(block.artifact for block in vector_blocks)
    artifact_paths.append("openapi/foundation.json")
    if len(set(artifact_paths)) != len(artifact_paths):
        _fail("duplicate artifact path across generated kinds")
    problem_codes = [error["error_code"] for error in problem_errors]
    problem_schema = next(schema.schema for schema in schemas if schema.name == "Problem")
    declared_codes = problem_schema["properties"]["error_code"]["enum"]
    if len(problem_codes) != len(set(problem_codes)) or set(problem_codes) != set(declared_codes) or set(problem_codes) != set(PROBLEM_STATUSES):
        _fail("Problem mappings must contain each of the 22 declared error codes exactly once")
    for error in problem_errors:
        status = error["status"]
        if isinstance(status, bool) or not isinstance(status, int) or status != PROBLEM_STATUSES[error["error_code"]]:
            _fail(f"invalid Problem status for {error['error_code']}")
        if not isinstance(error["retryable"], (bool, str)) or error["retryable"] not in {True, False, "idempotent"}:
            _fail(f"invalid Problem retryable rule for {error['error_code']}")
    if not problem_errors or not vector_blocks:
        _fail("Problem mappings and vectors are required")
    if policy_registry is None:
        _fail("exactly one PolicyOperationRegistry machine block is required")
    schema_titles = {schema.name for schema in schemas}
    required_policy_schemas = {
        "PolicyOperationRequest",
        "PolicyOperationResult",
        "PolicyBundleValidationContext",
        "PolicyProvenanceProof",
    }
    if not required_policy_schemas.issubset(schema_titles):
        _fail(f"policy operation schemas are missing: {sorted(required_policy_schemas - schema_titles)}")
    if len(schemas) != 109:
        _fail(f"S08 requires exactly 109 JSON schemas, got {len(schemas)}")
    target_operations = {operation["operation"] for operation in policy_registry.operations}
    for block in vector_blocks:
        if block.inventory_only:
            historical_operations = {vector["operation"] for vector in block.vectors}
            unknown = historical_operations - target_operations - {"policy_bundle_validate"}
            if unknown:
                _fail(f"Policy inventory vectors contain unknown operations: {sorted(unknown)}")
            if any(not isinstance(value["expected"].get("accepted"), bool) for value in block.vectors):
                _fail("Policy inventory vectors require boolean expected.accepted")
    if len(policy_registry.operations) != 18:
        _fail("target Policy operation count must be 18")
    request_root = next(schema.schema for schema in schemas if schema.name == "PolicyOperationRequest")
    result_root = next(schema.schema for schema in schemas if schema.name == "PolicyOperationResult")
    if request_root.get("properties") != {} or result_root.get("properties") != {}:
        _fail("policy operation request/result source schemas must be registry-generated placeholders")
    return Specification(
        catalogs[0][0],
        catalogs[0][1],
        tuple(schemas),
        tuple(problem_errors),
        tuple(vector_blocks),
        policy_registry,
    )


def _render_fragment(spec: Specification) -> str:
    rows = [(schema.artifact, schema.source_id) for schema in spec.schemas]
    rows.extend((block.artifact, block.source_id) for block in spec.vector_blocks)
    rows.append(("openapi/foundation.json", spec.catalog_id))
    lines = [
        BEGIN_MARKER,
        "",
        "| 下游产物 | 版本化机器源 |",
        "| --- | --- |",
        *(f"| `{path}` | `{source_id}` / Contract `{CONTRACT_VERSION}` |" for path, source_id in sorted(rows)),
        "",
        f"catalog/schema/vector/generator SemVer：`{spec.catalog['catalog_version']}` / `{spec.catalog['schema_version']}` / `{spec.catalog['vector_version']}` / `{GENERATOR_VERSION}`。OpenAPI 覆盖第 10 章完整路径、header、状态码和 Problem components；S04 Context/Scope/RequestBinding 与 S08 HTTP/event 仍只提供语言中立语义和 test_only 向量，不声明生产 HTTP/collector 服务。",
        "",
        "本纵切不覆盖：" + "；".join(spec.catalog["uncovered"]) + "。",
        "",
        END_MARKER,
    ]
    return "\n".join(lines)


def _replace_fragment(source: str, spec: Specification) -> str:
    if source.count(BEGIN_MARKER) != 1 or source.count(END_MARKER) != 1:
        _fail("exactly one generated-fragment marker pair is required")
    before, remainder = source.split(BEGIN_MARKER, 1)
    _, after = remainder.split(END_MARKER, 1)
    return before + _render_fragment(spec) + after


def _json_bytes(value: Any) -> bytes:
    # Pretty JSON is artifact persistence only; digest/canonical bytes use RFC 8785.
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _materialize_policy_operation_schemas(
    schemas: dict[str, dict[str, Any]], registry: PolicyOperationRegistry
) -> None:
    request_root = schemas["PolicyOperationRequest"]
    result_root = schemas["PolicyOperationResult"]
    request_defs: dict[str, Any] = {}
    result_defs: dict[str, Any] = {}
    request_branches: list[dict[str, str]] = []
    result_branches: list[dict[str, str]] = []
    side_effects = {
        "type": "array",
        "items": {"type": "string", "enum": FORBIDDEN_SIDE_EFFECTS},
        "maxItems": len(FORBIDDEN_SIDE_EFFECTS),
        "uniqueItems": True,
        "x-unordered": True,
    }
    for operation in registry.operations:
        operation_id = operation["operation"]
        request_name = _policy_pointer_name(operation["request_schema"], "PolicyOperationRequest")
        result_name = _policy_pointer_name(operation["result_schema"], "PolicyOperationResult")
        request = copy.deepcopy(operation["request"])
        request["properties"] = {"operation": {"type": "string", "const": operation_id}, **request["properties"]}
        request["required"] = sorted([*request["required"], "operation"])
        request_defs[request_name] = request
        request_branches.append({"$ref": f"#/$defs/{request_name}"})

        common_properties = {
            "operation": {"type": "string", "const": operation_id},
            "accepted": {},
            "error_code": {},
            "canonical_hex": {"anyOf": [{"type": "string", "pattern": "^(?!.*[\\r\\n])(?:[0-9a-f]{2})+$"}, {"type": "null"}]},
            "digest": {"anyOf": [{"$ref": "schema://CommonTypes#/$defs/digest"}, {"type": "null"}]},
            "value": operation["accepted_value_schema"],
            "proof_kind": {"anyOf": [{"type": "string", "enum": ["SELF_ONLY", "PROVENANCE"]}, {"type": "null"}]},
            "provenance_proof": {"anyOf": [{"$ref": "schema://PolicyProvenanceProof"}, {"type": "null"}]},
            "decision": {"anyOf": [{"type": "string", "enum": ["ALLOW", "DENY", "APPROVAL_REQUIRED"]}, {"type": "null"}]},
            "matched_rule_ids": {"type": "array", "items": {"type": "string", "maxLength": 16384}, "uniqueItems": True, "x-unordered": True},
            "suppressed_effects": side_effects,
        }
        accepted = copy.deepcopy(common_properties)
        accepted["accepted"] = {"type": "boolean", "const": True}
        accepted["error_code"] = {"type": "null"}
        if operation["proof_kind"] is None:
            accepted["proof_kind"] = {"type": "null"}
            accepted["provenance_proof"] = {"type": "null"}
        else:
            accepted["proof_kind"] = {"type": "string", "const": operation["proof_kind"]}
            if operation["proof_kind"] == "SELF_ONLY":
                accepted["provenance_proof"] = {"type": "null"}
            else:
                accepted["provenance_proof"] = {"$ref": "schema://PolicyProvenanceProof"}
        if operation_id != "policy_decision":
            accepted["decision"] = {"type": "null"}
        rejected = copy.deepcopy(common_properties)
        rejected.update(
            {
                "accepted": {"type": "boolean", "const": False},
                "error_code": {"type": "string", "enum": operation["allowed_error_codes"]},
                "canonical_hex": {"type": "null"},
                "digest": {"type": "null"},
                "value": {"type": "null"},
                "proof_kind": {"type": "null"},
                "provenance_proof": {"type": "null"},
                "decision": {"type": "null"},
                "matched_rule_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 0},
                "suppressed_effects": {"type": "array", "items": {"type": "string", "enum": FORBIDDEN_SIDE_EFFECTS}, "minItems": len(FORBIDDEN_SIDE_EFFECTS), "maxItems": len(FORBIDDEN_SIDE_EFFECTS), "uniqueItems": True, "x-unordered": True},
            }
        )
        accepted_schema = {"type": "object", "additionalProperties": False, "required": sorted(accepted), "properties": accepted}
        rejected_schema = {"type": "object", "additionalProperties": False, "required": sorted(rejected), "properties": rejected}
        if operation_id == UNKNOWN_OPERATION:
            _fail(f"policy operation must not use the result sentinel name: {UNKNOWN_OPERATION}")
        result_defs[result_name] = {"oneOf": [accepted_schema, rejected_schema]}
        result_branches.append({"$ref": f"#/$defs/{result_name}"})
    unknown_properties = {
        "operation": {"type": "string", "const": UNKNOWN_OPERATION},
        "accepted": {"type": "boolean", "const": False},
        "error_code": {"type": "string", "const": "invalid_request"},
        "canonical_hex": {"type": "null"},
        "digest": {"type": "null"},
        "value": {"type": "null"},
        "proof_kind": {"type": "null"},
        "provenance_proof": {"type": "null"},
        "decision": {"type": "null"},
        "matched_rule_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 0},
        "suppressed_effects": {**side_effects, "minItems": len(FORBIDDEN_SIDE_EFFECTS)},
    }
    result_defs[UNKNOWN_RESULT_DEF] = {
        "type": "object",
        "additionalProperties": False,
        "required": sorted(unknown_properties),
        "properties": unknown_properties,
    }
    result_branches.append({"$ref": f"#/$defs/{UNKNOWN_RESULT_DEF}"})
    request_root.clear()
    request_root.update(
        {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://omni.foundation/schemas/policy-operation-request-v1.json",
            "title": "PolicyOperationRequest",
            "oneOf": request_branches,
            "$defs": request_defs,
        }
    )
    result_root.clear()
    result_root.update(
        {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://omni.foundation/schemas/policy-operation-result-v1.json",
            "title": "PolicyOperationResult",
            "oneOf": result_branches,
            "$defs": result_defs,
        }
    )
    for schema in (request_root, result_root):
        try:
            Draft202012Validator.check_schema(schema)
        except SchemaError as error:
            raise ContractError("invalid_request", f"generated policy operation schema is invalid: {error.message}") from error


def _s08_openapi_paths() -> dict[str, Any]:
    response_headers = {
        "X-Request-Id": {"schema": {"type": "string"}},
        "X-Contract-Version": {"schema": {"type": "string", "const": CONTRACT_VERSION}},
    }
    problem = {
        "description": "RFC 9457 Foundation Problem",
        "headers": response_headers,
        "content": {"application/problem+json": {"schema": {"$ref": "#/components/schemas/Problem"}}},
    }
    result = {
        "type": "object", "additionalProperties": False, "required": ["status"],
        "properties": {"status": {"type": "string", "minLength": 1}},
    }
    command = {
        "type": "object", "additionalProperties": False, "required": ["request"],
        "properties": {"request": {"type": "object", "additionalProperties": False}},
    }
    operations: list[tuple[str, str, str, list[int], bool, bool]] = [
        ("/v1/foundation/capabilities", "get", "getCapabilities", [200], False, False),
        ("/v1/foundation/bootstrap", "post", "bootstrapFoundation", [200], True, True),
        ("/v1/foundation/manifests", "post", "submitManifest", [201], False, True),
        ("/v1/foundation/manifests/{publisher_id}/{module_id}/head", "get", "getManifestHead", [200], False, False),
        ("/v1/foundation/manifests/{publisher_id}/{module_id}/revisions/{revision}", "get", "getManifestRevisionV1", [200, 304], False, False),
        ("/v1/foundation/manifests/{publisher_id}/{module_id}:activate", "post", "activateManifest", [200], False, True),
        ("/v1/foundation/manifests/{publisher_id}/{module_id}:revoke", "post", "revokeManifest", [200], False, True),
        ("/v1/foundation/workload-registrations", "post", "createWorkloadRegistration", [201], False, True),
        ("/v1/foundation/workload-registrations/{workload_id}", "get", "getWorkloadRegistration", [200], False, False),
        ("/v1/foundation/sync/head", "get", "getSnapshotHead", [200], True, False),
        ("/v1/foundation/sync/snapshots/{snapshot_id}", "get", "getSnapshotContent", [200, 304], True, False),
        ("/v1/foundation/sync/attestations", "post", "issueSnapshotAttestation", [200], True, False),
        ("/v1/foundation/sync/revocations", "get", "listRevocations", [200], False, False),
        ("/v1/foundation/fence:get-current", "post", "getAuthorizationFence", [200], True, False),
        ("/v1/foundation/approval-cases", "post", "createApprovalCase", [201], True, True),
        ("/v1/foundation/approval-cases/{case_id}", "get", "getApprovalCase", [200], True, False),
        ("/v1/foundation/approval-grants/{grant_id}", "get", "getApprovalGrant", [200], True, False),
        ("/v1/foundation/approval-grants/{grant_id}:revoke", "post", "revokeApprovalGrant", [200], True, True),
        ("/v1/foundation/execution-permits", "post", "issueOrRecoverExecutionPermit", [201], True, True),
        ("/v1/foundation/execution-permits:discover", "post", "discoverExecutionPermit", [200], True, False),
        ("/v1/foundation/execution-permits/{permit_id}", "get", "getExecutionPermit", [200], True, False),
        ("/v1/foundation/approval-callbacks", "post", "applyApprovalCallback", [200], False, True),
        ("/v1/foundation/audit/events", "post", "appendAuditEvent", [201, 202], False, True),
        ("/v1/foundation/audit/events", "get", "listAuditEvents", [200], False, False),
        ("/v1/foundation/usage/records", "post", "appendUsageRecord", [201, 202], False, True),
        ("/v1/foundation/usage/records", "get", "listUsageRecords", [200], False, False),
        ("/v1/foundation/audit/replay-requests", "post", "requestAuditReplay", [202], False, True),
        ("/v1/foundation/sessions/{session_id}:revoke", "post", "revokeSession", [200], True, True),
        ("/v1/foundation/delegations", "post", "createDelegation", [201], False, True),
        ("/v1/foundation/delegations/{delegation_id}:revoke", "post", "revokeDelegation", [200], False, True),
    ]
    paths: dict[str, Any] = {}
    for path, method, operation_id, statuses, no_store, idempotent in operations:
        parameters: list[dict[str, Any]] = [
            {"name": name, "in": "path", "required": True, "schema": {"type": "string", "minLength": 1}}
            for name in re.findall(r"\{([A-Za-z0-9_]+)\}", path)
        ]
        parameters.append({"name": "X-Request-Id", "in": "header", "required": False, "schema": {"type": "string"}})
        if idempotent and method == "post":
            parameters.append({"name": "Idempotency-Key", "in": "header", "required": True, "schema": {"type": "string", "minLength": 16, "maxLength": 128, "pattern": "^[A-Za-z0-9._~-]+$"}})
        if method == "get" and path not in {"/v1/foundation/capabilities", "/v1/foundation/sync/head", "/v1/foundation/sync/revocations", "/v1/foundation/audit/events", "/v1/foundation/usage/records"}:
            parameters.append({"name": "If-None-Match", "in": "header", "required": False, "schema": {"type": "string"}})
        responses: dict[str, Any] = {}
        for status in statuses:
            headers = copy.deepcopy(response_headers)
            headers["X-Revision"] = {"schema": {"type": "string"}}
            if no_store:
                headers["Cache-Control"] = {"schema": {"type": "string", "const": "no-store"}}
            if idempotent:
                headers["Idempotency-Replayed"] = {"schema": {"type": "string", "enum": ["true"]}}
            responses[str(status)] = {"description": "Successful Foundation response", "headers": headers, **({} if status == 304 else {"content": {"application/json": {"schema": copy.deepcopy(result)}}})}
        for status in (400, 401, 403, 404, 409, 410, 429, 500, 503):
            responses[str(status)] = copy.deepcopy(problem)
        operation: dict[str, Any] = {"operationId": operation_id, "summary": operation_id, "parameters": parameters, "responses": responses, "x-contract-version": CONTRACT_VERSION}
        if method == "post":
            operation["requestBody"] = {"required": True, "content": {"application/json": {"schema": copy.deepcopy(command)}}}
        paths.setdefault(path, {})[method] = operation
    return paths


def _build(spec: Specification, source_sha256: str) -> dict[str, bytes]:
    catalog = spec.catalog
    artifact_identities = [
        *({"path": schema.artifact, "kind": "json-schema", "source_id": schema.source_id, "contract_version": CONTRACT_VERSION} for schema in spec.schemas),
        *({"path": block.artifact, "kind": "vectors", "source_id": block.source_id, "contract_version": CONTRACT_VERSION} for block in spec.vector_blocks),
        {"path": "openapi/foundation.json", "kind": "openapi", "source_id": spec.catalog_id, "contract_version": CONTRACT_VERSION},
    ]
    artifact_identities.sort(key=lambda item: item["path"])
    identity = {
        "contract_version": CONTRACT_VERSION,
        "generator_version": GENERATOR_VERSION,
        "catalog_version": catalog["catalog_version"],
        "schema_version": catalog["schema_version"],
        "vector_version": catalog["vector_version"],
        "reader_minor": catalog["reader_minor"],
        "features": catalog["features"],
        "source": {"path": catalog["source_path"], "sha256": source_sha256},
        "artifact_identities": artifact_identities,
        "digest_scope": "catalog identity only; artifact content hashes are excluded to avoid a hash cycle",
    }
    catalog_digest = "sha256:" + hashlib.sha256(canonicalize(identity)).hexdigest()
    schemas: dict[str, dict[str, Any]] = {}
    openapi_schemas: dict[str, dict[str, Any]] = {}
    contents: dict[str, bytes] = {}
    source_schemas = {block.name: block.schema for block in spec.schemas}
    _materialize_policy_operation_schemas(source_schemas, spec.policy_registry)
    for block in spec.schemas:
        materialized = copy.deepcopy(block.schema)
        value = _inline_schema_references(materialized, source_schemas, root=materialized)
        if "$defs" in materialized:
            value["$defs"] = _inline_schema_references(
                materialized["$defs"],
                source_schemas,
                root=materialized,
            )
        value = _materialize_revision_patterns(value)
        value["$schema"] = block.schema["$schema"]
        value["$id"] = block.schema["$id"]
        value["title"] = block.name
        value["x-source-id"] = block.source_id
        value["x-contract-version"] = CONTRACT_VERSION
        value["x-catalog-digest"] = catalog_digest
        schemas[block.name] = value
        openapi_schemas[block.name] = _openapi_component_schema(value, block.name)
        contents[block.artifact] = _json_bytes(value)
    for block in spec.vector_blocks:
        vector_artifact = {
            "artifact_type": "foundation-contract-vectors",
            "source_id": block.source_id,
            "contract_version": CONTRACT_VERSION,
            "vector_version": catalog["vector_version"],
            "catalog_digest": catalog_digest,
            "vectors": block.vectors,
        }
        if block.inventory_only:
            vector_artifact["inventory_only"] = True
            vector_artifact["values"] = block.values
            vector_artifact["runnable_operations"] = []
            vector_artifact["vectors"] = [
                {**vector, "forbidden_side_effects": list(FORBIDDEN_SIDE_EFFECTS)}
                for vector in block.vectors
            ]
        if block.test_only:
            vector_artifact["test_only"] = True
            vector_artifact["production_trust_bundle"] = "UNCOVERED"
            vector_artifact["production_trust_status"] = "UNVERIFIED/UNCOVERED"
        contents[block.artifact] = _json_bytes(vector_artifact)
    openapi = {
        "openapi": "3.1.0",
        "info": {
            "title": "Foundation Contract 1.0 contextual request binding slice",
            "version": catalog["catalog_version"],
            "x-source-id": spec.catalog_id,
            "x-contract-version": CONTRACT_VERSION,
            "x-catalog-digest": catalog_digest,
        },
        "components": {"schemas": openapi_schemas},
        "paths": {
            "/v1/foundation/manifests": {
                "post": {
                    "operationId": "acceptManifest",
                    "summary": "Accept one immutable Manifest revision or replay the same digest",
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Manifest"}}},
                    },
                    "responses": {
                        "200": {
                            "description": "Accepted or idempotent replay",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "additionalProperties": False,
                                        "required": ["status", "manifest_digest"],
                                        "properties": {
                                            "status": {"type": "string", "enum": ["ACCEPTED", "IDEMPOTENT"]},
                                            "manifest_digest": {"type": "string", "pattern": "^(?!.*[\\r\\n])sha256:[0-9a-f]{64}$"},
                                        },
                                    }
                                }
                            },
                        },
                        "409": {
                            "description": "Same revision with a different digest, or an integrity failure",
                            "content": {"application/problem+json": {"schema": {"$ref": "#/components/schemas/Problem"}}},
                        },
                    },
                }
            },
            "/v1/foundation/manifests/{publisher_id}/{module_id}/revisions/{revision}": {
                "get": {
                    "operationId": "getManifestRevision",
                    "summary": "Read one immutable Manifest revision",
                    "parameters": [
                        {
                            "name": "publisher_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string", "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$"},
                        },
                        {
                            "name": "module_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string", "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$"},
                        },
                        {
                            "name": "revision",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string", "pattern": decimal_lexical_pattern()},
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "The immutable Manifest",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Manifest"}}},
                        },
                        "404": {
                            "description": "Manifest revision not found",
                            "content": {"application/problem+json": {"schema": {"$ref": "#/components/schemas/Problem"}}},
                        },
                    },
                }
            },
            "/v1/foundation/workload-registrations": {
                "post": {
                    "operationId": "registerWorkload",
                    "summary": "Accept one immutable Workload registration descriptor",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/WorkloadRegistrationDescriptor"}
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "The accepted or idempotent registration descriptor",
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/WorkloadRegistrationDescriptor"}
                                }
                            },
                        },
                        "409": {
                            "description": "Registration revision or descriptor integrity conflict",
                            "content": {"application/problem+json": {"schema": {"$ref": "#/components/schemas/Problem"}}},
                        },
                    },
                }
            },
            "/v1/foundation/workload-registrations/{workload_id}": {
                "get": {
                    "operationId": "getWorkloadRegistrationFacts",
                    "summary": "Read the current workload registration state facts",
                    "parameters": [
                        {
                            "name": "workload_id",
                            "in": "path",
                            "required": True,
                            "schema": {"type": "string", "pattern": "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$"},
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "Current RegistrationFacts",
                            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/RegistrationFacts"}}},
                        },
                        "404": {
                            "description": "Workload registration not found",
                            "content": {"application/problem+json": {"schema": {"$ref": "#/components/schemas/Problem"}}},
                        },
                    },
                }
            },
        },
    }
    for path, path_item in _s08_openapi_paths().items():
        existing_path = openapi["paths"].setdefault(path, {})
        for method, s08_operation in path_item.items():
            existing = existing_path.get(method)
            if existing is None:
                existing_path[method] = s08_operation
                continue
            existing_parameters = existing.setdefault("parameters", [])
            names = {(item["name"], item["in"]) for item in existing_parameters}
            for parameter in s08_operation["parameters"]:
                key = (parameter["name"], parameter["in"])
                if key not in names:
                    existing_parameters.append(parameter)
                    names.add(key)
            for response in existing["responses"].values():
                response.setdefault("headers", {}).update(
                    {
                        "X-Request-Id": {"schema": {"type": "string"}},
                        "X-Contract-Version": {"schema": {"type": "string", "const": CONTRACT_VERSION}},
                    }
                )
            for status, response in s08_operation["responses"].items():
                if status not in existing["responses"]:
                    existing["responses"][status] = response
                elif "headers" in response:
                    existing["responses"][status].setdefault("headers", {}).update(response["headers"])
            existing.setdefault("x-contract-version", CONTRACT_VERSION)
    validate_openapi_components(openapi)
    contents["openapi/foundation.json"] = _json_bytes(openapi)
    artifacts = [
        {**item, "sha256": "sha256:" + hashlib.sha256(contents[item["path"]]).hexdigest()}
        for item in artifact_identities
    ]
    catalog_value = {
        **identity,
        "catalog_digest": catalog_digest,
        "workload_digest_domain": catalog["workload_digest_domain"],
        "registration_facts_digest_domain": catalog["registration_facts_digest_domain"],
        "manifest_digest_domain": catalog["manifest_digest_domain"],
        "manifest_set_digest_domain": catalog["manifest_set_digest_domain"],
        "effective_action_digest_domain": catalog["effective_action_digest_domain"],
        "approval_operation_digest_domain": catalog["approval_operation_digest_domain"],
        "approval_request_operation_digest_domain": catalog["approval_request_operation_digest_domain"],
        "approval_request_payload_digest_domain": catalog["approval_request_payload_digest_domain"],
        "event_schema_digest_domain": catalog["event_schema_digest_domain"],
        **{field: catalog[field] for field in sorted(GENERATED_DIGEST_DOMAINS)},
        "uncovered": catalog["uncovered"],
        "problem_errors": spec.problem_errors,
        "artifacts": artifacts,
        "policy_operation_registry": {
            "source_id": spec.policy_registry.source_id,
            "registry_symbol": "executePolicyOperation",
            "input": "raw UTF-8 JSON bytes only",
            "current_stage": spec.policy_registry.current_stage,
            "public_router_allowlist": list(spec.policy_registry.public_router_allowlist),
            "stage_allowlists": {
                stage: list(spec.policy_registry.stage_allowlists[stage])
                for stage in sorted(spec.policy_registry.stage_allowlists)
            },
            "removed_operations": list(spec.policy_registry.removed_operations),
        },
        "policy_operation_inventory": [
            {
                key: copy.deepcopy(operation[key])
                for key in (
                    "operation",
                    "request_schema",
                    "result_schema",
                    "implemented_in_stage",
                    "effective_now_required",
                    "proof_kind",
                    "budget_profile",
                    "predicate_ids",
                    "allowed_error_codes",
                    "required_case_ids",
                    "effects",
                    "surface",
                    "uncovered",
                )
            }
            for operation in spec.policy_registry.operations
        ],
        "policy_operation_stage_allowlist": list(
            spec.policy_registry.stage_allowlists[spec.policy_registry.current_stage]
        ),
        "policy_error_precedence": list(spec.policy_registry.error_precedence),
        "policy_budget_profiles": copy.deepcopy(spec.policy_registry.budget_profiles),
    }
    contents["catalog.json"] = _json_bytes(catalog_value)
    return contents


def _expected(source_path: Path) -> tuple[str, dict[str, bytes]]:
    source = source_path.read_bytes().decode("utf-8")
    spec = parse_specification(source)
    normalized = _replace_fragment(source, spec)
    source_sha256 = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return normalized, _build(spec, source_sha256)


def _atomic_write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _reject_output_symlinks(output: Path) -> None:
    if output.is_symlink():
        raise ContractError("invalid_request", f"output root must not be a symlink: {output}")
    if not output.exists():
        return
    if not output.is_dir():
        raise ContractError("invalid_request", f"output root must be a directory: {output}")
    for root, directories, files in os.walk(output, followlinks=False):
        for name in [*directories, *files]:
            path = Path(root) / name
            if path.is_symlink():
                raise ContractError("invalid_request", f"generated output must not contain symlinks: {path}")


def generate(source_path: Path, output: Path, check: bool = False) -> dict[str, bytes]:
    _reject_output_symlinks(output)
    normalized, expected = _expected(source_path)
    normalized_bytes = normalized.encode("utf-8")
    current_source = source_path.read_bytes()
    differences: list[str] = []
    if current_source != normalized_bytes:
        differences.append(f"source generated fragment drift: {source_path}")
    actual_paths = {str(path.relative_to(output)) for path in output.rglob("*") if path.is_file()} if output.exists() else set()
    expected_paths = set(expected)
    differences.extend(f"missing generated artifact: {path}" for path in sorted(expected_paths - actual_paths))
    differences.extend(f"unexpected generated artifact: {path}" for path in sorted(actual_paths - expected_paths))
    for relative in sorted(expected_paths & actual_paths):
        if (output / relative).read_bytes() != expected[relative]:
            differences.append(f"generated artifact drift: {relative}")
    if check:
        if differences:
            raise ContractError("invalid_request", "; ".join(differences))
        return expected
    unexpected = actual_paths - expected_paths
    if unexpected:
        raise ContractError("invalid_request", f"refusing to delete unexpected output files: {sorted(unexpected)}")
    _atomic_write(source_path, normalized_bytes)
    for relative, content in expected.items():
        target = output / relative
        if not target.exists() or target.read_bytes() != content:
            _atomic_write(target, content)
    return expected


def validate_catalog(catalog_path: Path) -> None:
    _reject_output_symlinks(catalog_path.parent)
    catalog = parse_json(catalog_path.read_bytes())
    if not isinstance(catalog, dict) or not isinstance(catalog.get("source"), dict):
        _fail("invalid catalog source metadata")
    source_path = Path(catalog["source"]["path"])
    expected = generate(source_path, catalog_path.parent, check=True)
    for entry in catalog["artifacts"]:
        path = catalog_path.parent / entry["path"]
        digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != entry["sha256"]:
            _fail(f"artifact digest mismatch: {entry['path']}")
    for relative, content in expected.items():
        if relative.startswith("json-schema/"):
            Draft202012Validator.check_schema(json.loads(content))
    validate_openapi_components(json.loads(expected["openapi/foundation.json"]))
