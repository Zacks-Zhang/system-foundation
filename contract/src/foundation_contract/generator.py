from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator, SchemaError
from openapi_spec_validator import validate as validate_openapi

from .errors import ContractError
from .jsonio import canonicalize, parse_json

GENERATOR_VERSION = "0.5.0"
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
POLICY_DIGEST_DOMAINS = {
    "data_scope_digest_domain",
    "data_scope_plan_digest_domain",
    "policy_bundle_digest_domain",
    "policy_composition_digest_domain",
    "policy_decision_digest_domain",
    "policy_expr_digest_domain",
    "policy_fragment_digest_domain",
    "policy_head_digest_domain",
    "policy_rbac_inputs_digest_domain",
    "policy_source_digest_domain",
    "rbac_input_digest_domain",
}
GENERATED_DIGEST_DOMAINS = IDENTITY_DIGEST_DOMAINS | CONTEXT_DIGEST_DOMAINS | POLICY_DIGEST_DOMAINS
IDENTITY_DIGEST_OPERATIONS = {
    "principal_context_digest",
    "execution_context_digest",
    "external_subject_digest",
    "field_projection_digest",
    "actor_assertion_digest",
}
POLICY_CANONICAL_ONLY_OPERATIONS = {
    "delegation_constraints_validate",
    "hook_expression_validate",
    "policy_expr_validate",
    "policy_scope_validate",
}
POLICY_OPERATIONS = {
    "authorization_data_scope_validate",
    "data_scope_compile",
    "data_scope_digest",
    "delegation_constraints_validate",
    "hook_expression_validate",
    "policy_bundle_compile",
    "policy_bundle_validate",
    "policy_composition_digest",
    "policy_decision",
    "policy_expr_validate",
    "policy_fragment_digest",
    "policy_head_validate",
    "policy_rbac_compile",
    "policy_rbac_inputs_digest",
    "policy_scope_validate",
    "policy_source_digest",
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


@dataclass(frozen=True)
class Specification:
    catalog_id: str
    catalog: dict[str, Any]
    schemas: tuple[SchemaBlock, ...]
    problem_errors: tuple[dict[str, Any], ...]
    vector_blocks: tuple[VectorBlock, ...]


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


def _check_closed_objects(value: Any) -> None:
    if value is False:
        return
    if value is True or not isinstance(value, dict) or not value:
        _fail("schema positions must be non-empty objects or false; unrestricted schemas are forbidden")
    if value.get("type") == "object" and value.get("additionalProperties") is not False:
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
            _check_closed_objects(value[keyword])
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
                _check_closed_objects(child)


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
        if (
            isinstance(resolved, dict)
            and isinstance(resolved.get("$ref"), str)
            and isinstance(resolved.get("$defs"), dict)
            and set(resolved) <= {"$schema", "$id", "title", "$ref", "$defs", "description"}
        ):
            if root is None:
                _fail("recursive root schema references require a containing schema")
            _merge_root_definitions(root, resolved["$defs"])
            return {"$ref": resolved["$ref"]}
        return _inline_schema_references(_strip_generated_metadata(resolved), schemas_by_name, root=root)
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
    if operation in POLICY_OPERATIONS and expected["accepted"]:
        answers = {"canonical_hex"}
        if operation not in POLICY_CANONICAL_ONLY_OPERATIONS:
            answers.add("digest")
        if answers - expected.keys() or not all(isinstance(expected[key], str) and expected[key] for key in answers):
            _fail(f"{operation} accepted vector requires independent canonical/digest answers")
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
    elif operation in POLICY_OPERATIONS:
        _require_keys(source_input, set(), {"value", "value_ref", "mutations"})
        choices = [key for key in ("value", "value_ref") if key in source_input]
        if len(choices) != 1:
            _fail(f"{operation} requires exactly one inline value or reference")
        if choices[0] == "value_ref":
            reference = source_input["value_ref"]
            if reference not in values or not isinstance(values[reference], dict):
                _fail(f"unknown {operation} value reference: {reference}")
            value = copy.deepcopy(values[reference])
            for mutation in source_input.get("mutations", []):
                _apply_mutation(value, mutation)
        else:
            if "mutations" in source_input:
                _fail(f"{operation} mutations require value_ref")
            value = copy.deepcopy(source_input["value"])
        if not isinstance(value, dict):
            _fail(f"{operation} value must be an object")
        resolved["input"] = {"value": value}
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
        *POLICY_OPERATIONS,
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
        } & expected.keys()
        if forbidden:
            _fail(f"{operation} rejected vector must not provide derived outputs: {sorted(forbidden)}")
    return resolved


def parse_specification(source: str) -> Specification:
    catalogs: list[tuple[str, dict[str, Any]]] = []
    schemas: list[SchemaBlock] = []
    vector_blocks: list[VectorBlock] = []
    problem_errors: list[dict[str, Any]] = []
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
    return Specification(catalogs[0][0], catalogs[0][1], tuple(schemas), tuple(problem_errors), tuple(vector_blocks))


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
        f"catalog/schema/vector/generator SemVer：`{spec.catalog['catalog_version']}` / `{spec.catalog['schema_version']}` / `{spec.catalog['vector_version']}` / `{GENERATOR_VERSION}`。OpenAPI 覆盖本片 Manifest 提交/读取、revision 与 Workload registration 路径及共享 components；S05 Policy/RBAC/AST/DataScope 只生成语言中立对象与纯语义实现，不声明生产 Policy 服务。第 10 章其余路径仍为 UNCOVERED。",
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
        if block.test_only:
            vector_artifact["test_only"] = True
            vector_artifact["production_trust_bundle"] = "UNCOVERED"
            vector_artifact["production_trust_status"] = "UNVERIFIED/UNCOVERED"
        contents[block.artifact] = _json_bytes(vector_artifact)
    openapi = {
        "openapi": "3.1.0",
        "info": {
            "title": "Foundation Contract 1.0 policy, RBAC, AST and DataScope slice",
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
