from __future__ import annotations

import base64
import copy
import hashlib
import json
import re

import pytest
from jsonschema import Draft202012Validator, ValidationError

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize
from foundation_contract.manifest import (
    check_manifest_submission,
    derive_approval_request,
    effective_action_digest,
    event_schema_digest,
    manifest_digest,
    validate_effective_action,
    validate_event_type,
    validate_manifest,
    validate_manifest_set,
    validate_namespace_ownership,
    validate_urn,
)

from conftest import CATALOG, GENERATED


def _manifest(vectors):
    return vectors["manifest.accept.base"]["input"]["value"]


def _error(code: str, function) -> None:
    with pytest.raises(ContractError) as caught:
        function()
    assert caught.value.error_code == code


def _walk_objects(value):
    if isinstance(value, dict):
        if value.get("type") == "object":
            yield value
        for item in value.values():
            yield from _walk_objects(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_objects(item)


def _normalize_test_manifest(value, field=None, under_extensions=False):
    unordered = {
        "actions",
        "apis",
        "attributes",
        "data_scope_features",
        "default_audiences",
        "events",
        "key_thumbprints",
        "microfrontends",
        "operations",
        "required_actions",
        "required_capabilities",
        "required_features",
        "resources",
        "sdk_requirements",
        "usage_meters",
    }
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            result[key] = _normalize_test_manifest(item, key, under_extensions or field == "extensions")
        return result
    if isinstance(value, list):
        items = [_normalize_test_manifest(item, field, under_extensions) for item in value]
        if under_extensions or field not in unordered:
            return items
        unique = {canonicalize(item): item for item in items}
        return [unique[key] for key in sorted(unique)]
    return copy.deepcopy(value)


def test_schema_artifacts_are_complete_closed_and_self_contained() -> None:
    expected = {
        "manifest.json",
        "workload-descriptor.json",
        "environment-binding.json",
        "reconciliation-descriptor.json",
        "resource-descriptor.json",
        "resource-attribute.json",
        "action-descriptor.json",
        "effective-action-descriptor.json",
        "api-descriptor.json",
        "api-operation.json",
        "sdk-requirement.json",
        "hook-descriptor.json",
        "microfrontend-descriptor.json",
        "microfrontend-csp.json",
        "event-descriptor.json",
        "event-schema.json",
        "data-schema.json",
        "usage-meter-descriptor.json",
        "namespace-ownership.json",
        "manifest-set.json",
        "approval-request-operation.json",
    }
    paths = {path.name: path for path in (GENERATED / "json-schema").glob("*.json")}
    assert expected <= paths.keys()
    for name in expected:
        schema = json.loads(paths[name].read_bytes())
        for object_schema in _walk_objects(schema):
            assert object_schema.get("additionalProperties") is False or object_schema.get("x-bounded-map") is True
        encoded = json.dumps(schema)
        assert "schema://" not in encoded
        def local_refs(value):
            if isinstance(value, dict):
                reference = value.get("$ref")
                if isinstance(reference, str) and reference.startswith("#/$defs/"):
                    yield reference
                for item in value.values():
                    yield from local_refs(item)
            elif isinstance(value, list):
                for item in value:
                    yield from local_refs(item)
        for reference in local_refs(schema):
            definition = reference[len("#/$defs/"):].split("/", 1)[0]
            assert definition in schema.get("$defs", {})


def test_every_s02_named_object_has_a_non_empty_concrete_instance(vectors: dict) -> None:
    manifest = _manifest(vectors)
    effective = vectors["effective-action.accept.critical"]["input"]["value"]
    ownership = vectors["namespace.accept.global"]["input"]["ownership"]
    manifest_set = vectors["manifest-set.accept"]["input"]["value"]
    approval = derive_approval_request(**vectors["approval-request.accept.derived"]["input"])
    hook = {
        "hook_id": "safe-hook",
        "point": "PRE_DECISION",
        "actions": ["urn:omni:action:acme.docs:read"],
        "approval_template_id": None,
        "approval_template_revision": None,
        "expression": {"operator": "TRUE"},
        "output_schema": {"fields": []},
    }
    instances = {
        "Manifest": manifest,
        "WorkloadDescriptor": manifest["workload"],
        "EnvironmentBinding": manifest["environment_bindings"][0],
        "ReconciliationDescriptor": manifest["reconciliation"],
        "ResourceDescriptor": manifest["resources"][0],
        "ResourceAttribute": manifest["resources"][0]["attributes"][0],
        "ActionDescriptor": manifest["actions"][0],
        "EffectiveActionDescriptor": effective,
        "ApiDescriptor": manifest["apis"][0],
        "ApiOperation": manifest["apis"][0]["operations"][0],
        "SdkRequirement": manifest["sdk_requirements"][0],
        "HookDescriptor": hook,
        "MicrofrontendDescriptor": manifest["microfrontends"][0],
        "MicrofrontendCSP": manifest["microfrontends"][0]["csp"],
        "EventDescriptor": manifest["events"][0],
        "DataSchema": manifest["events"][0]["data_schema"],
        "EventSchema": manifest["events"][0]["data_schema"]["schema"],
        "UsageMeterDescriptor": manifest["usage_meters"][0],
        "NamespaceOwnership": ownership,
        "ManifestSet": manifest_set,
        "ApprovalRequestOperation": approval.operation,
    }
    for name, instance in instances.items():
        schema = json.loads((GENERATED / "json-schema" / f"{_artifact_name(name)}.json").read_bytes())
        Draft202012Validator(schema).validate(instance)


def _artifact_name(schema_name: str) -> str:
    return {
        "WorkloadDescriptor": "workload-descriptor",
        "EnvironmentBinding": "environment-binding",
        "ReconciliationDescriptor": "reconciliation-descriptor",
        "ResourceDescriptor": "resource-descriptor",
        "ResourceAttribute": "resource-attribute",
        "ActionDescriptor": "action-descriptor",
        "EffectiveActionDescriptor": "effective-action-descriptor",
        "ApiDescriptor": "api-descriptor",
        "ApiOperation": "api-operation",
        "SdkRequirement": "sdk-requirement",
        "HookDescriptor": "hook-descriptor",
        "MicrofrontendDescriptor": "microfrontend-descriptor",
        "MicrofrontendCSP": "microfrontend-csp",
        "EventDescriptor": "event-descriptor",
        "DataSchema": "data-schema",
        "EventSchema": "event-schema",
        "UsageMeterDescriptor": "usage-meter-descriptor",
        "NamespaceOwnership": "namespace-ownership",
        "ManifestSet": "manifest-set",
        "ApprovalRequestOperation": "approval-request-operation",
        "Manifest": "manifest",
    }[schema_name]


def test_manifest_digest_uses_fixed_domain_and_excludes_signatures(vectors: dict) -> None:
    manifest = _manifest(vectors)
    body = {key: value for key, value in manifest.items() if key not in {"manifest_digest", "signatures"}}
    expected = "sha256:" + hashlib.sha256(
        b"omni.foundation.manifest.v1\x00" + canonicalize(_normalize_test_manifest(body))
    ).hexdigest()
    assert manifest_digest(manifest) == expected
    changed = copy.deepcopy(manifest)
    changed["signatures"] = ["AA.AA.AB"]
    assert manifest_digest(changed) == expected
    _error("invalid_request", lambda: validate_manifest(changed))


def test_manifest_bytes_reject_duplicate_keys_before_digest(vectors: dict) -> None:
    manifest = _manifest(vectors)
    raw = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    needle = b'"manifest_digest":"' + manifest["manifest_digest"].encode("ascii") + b'"'
    duplicated = raw.replace(needle, needle + b",\"manifest_digest\":\"" + manifest["manifest_digest"].encode("ascii") + b"\"", 1)
    _error("invalid_request", lambda: validate_manifest(duplicated))


def test_unordered_manifest_fields_do_not_change_digest(vectors: dict) -> None:
    base = _manifest(vectors)
    reordered = vectors["manifest.accept.unordered-input"]["input"]["value"]
    assert reordered["actions"] != base["actions"]
    assert manifest_digest(base) == manifest_digest(reordered)
    assert validate_manifest(reordered).digest == validate_manifest(base).digest


def test_manifest_revision_submission_is_idempotent_or_conflicts(vectors: dict) -> None:
    base = _manifest(vectors)
    assert check_manifest_submission(base, []).status == "ACCEPTED"
    assert check_manifest_submission(base, [base]).status == "IDEMPOTENT"
    changed = copy.deepcopy(base)
    changed["module_version"] = "1.0.1"
    changed["manifest_digest"] = manifest_digest(changed)
    _error("revision_conflict", lambda: check_manifest_submission(base, [changed]))
    _error("revision_conflict", lambda: check_manifest_submission(base, [base, changed]))
    lower = copy.deepcopy(base)
    lower["manifest_revision"] = "6"
    lower["manifest_digest"] = manifest_digest(lower)
    _error("revision_conflict", lambda: check_manifest_submission(lower, [base]))


def test_manifest_compatibility_failures_cannot_be_accepted(vectors: dict) -> None:
    for vector_id in (
        "manifest.submission.min-reader-too-high",
        "manifest.submission.unknown-feature",
    ):
        vector = vectors[vector_id]
        _error(
            "invalid_request",
            lambda vector=vector: check_manifest_submission(
                vector["input"]["value"],
                vector["input"]["existing"],
            ),
        )


def test_manifest_set_is_order_independent_deduplicated_and_content_bound(vectors: dict) -> None:
    value = vectors["manifest-set.accept"]["input"]["value"]
    baseline = validate_manifest_set(value)
    reordered = copy.deepcopy(value)
    reordered["entries"].reverse()
    duplicate = copy.deepcopy(value)
    duplicate["entries"].append(copy.deepcopy(duplicate["entries"][0]))
    assert validate_manifest_set(reordered).digest == baseline.digest
    assert validate_manifest_set(duplicate).digest == baseline.digest
    expected = "sha256:" + hashlib.sha256(
        b"omni.foundation.manifest-set.v1\x00" + baseline.canonical
    ).hexdigest()
    assert baseline.digest == expected
    changed = copy.deepcopy(value)
    changed["entries"].append(
        {
            "publisher_id": "pub_acme",
            "module_id": "docs",
            "manifest_revision": "7",
            "manifest_digest": _manifest(vectors)["manifest_digest"],
            "action": "urn:omni:action:acme.docs:delete",
        }
    )
    assert validate_manifest_set(changed).digest != baseline.digest
    conflict = copy.deepcopy(value)
    conflict["entries"][1]["manifest_digest"] = "sha256:" + "0" * 64
    _error("revision_conflict", lambda: validate_manifest_set(conflict))


def test_effective_action_digest_is_not_the_declared_action_digest(vectors: dict) -> None:
    vector = vectors["effective-action.accept.critical"]["input"]
    value = vector["value"]
    body = {key: item for key, item in value.items() if key != "action_descriptor_digest"}
    expected = "sha256:" + hashlib.sha256(b"omni.foundation.effective-action-descriptor.v1\x00" + canonicalize(body)).hexdigest()
    assert effective_action_digest(value) == expected
    manifest_action_digest = "sha256:" + hashlib.sha256(
        b"omni.foundation.action-descriptor.v1\x00" + canonicalize(vector["manifest"]["actions"][2])
    ).hexdigest()
    assert value["action_descriptor_digest"] != manifest_action_digest


@pytest.mark.parametrize(
    ("declared", "effective", "declared_stale", "effective_stale", "side_effect", "idempotent"),
    [
        ("LOCAL_WRITE", "LOCAL_WRITE", 60000, 60001, True, True),
        ("FRESH_SENSITIVE", "FRESH_SENSITIVE", 0, 1, False, False),
    ],
)
def test_effective_category_staleness_bounds(
    vectors: dict,
    declared: str,
    effective: str,
    declared_stale: int,
    effective_stale: int,
    side_effect: bool,
    idempotent: bool,
) -> None:
    manifest = copy.deepcopy(_manifest(vectors))
    manifest["actions"][0].update(
        {
            "declared_category": declared,
            "side_effect": side_effect,
            "max_stale_ms": declared_stale,
            "idempotency_required": idempotent,
        }
    )
    manifest["manifest_digest"] = manifest_digest(manifest)
    value = copy.deepcopy(vectors["effective-action.accept.local-read"]["input"]["value"])
    value["declared_category"] = declared
    value["effective_category"] = effective
    value["effective_max_stale_ms"] = effective_stale
    value["manifest_digest"] = manifest["manifest_digest"]
    value["action_descriptor_digest"] = effective_action_digest(value)
    with pytest.raises(ContractError, match="max_stale") as caught:
        validate_effective_action(value, manifest=manifest)
    assert caught.value.error_code == "invalid_request"


def test_forced_approval_cannot_be_downgraded_or_reused_as_request_action(vectors: dict) -> None:
    critical = vectors["effective-action.accept.critical"]["input"]
    _error(
        "invalid_request",
        lambda: validate_effective_action(
            vectors["effective-action.accept.local-read"]["input"]["value"],
            manifest=_manifest(vectors),
            policy_approval_required=True,
        ),
    )
    recursive = copy.deepcopy(critical["value"])
    recursive["approval_request_action"] = recursive["action"]
    recursive["action_descriptor_digest"] = effective_action_digest(recursive)
    _error(
        "invalid_request",
        lambda: validate_effective_action(
            recursive,
            manifest=critical["manifest"],
            hook_approval_required=True,
            approval_request_effective=critical["approval_request_effective"],
        ),
    )
    hooked_manifest = copy.deepcopy(_manifest(vectors))
    hooked_manifest["hooks"] = [
        {
            "hook_id": "read-approval",
            "point": "REQUIRE_APPROVAL",
            "actions": ["urn:omni:action:acme.docs:read"],
            "approval_template_id": "read-template",
            "approval_template_revision": "1",
            "expression": {"operator": "TRUE"},
            "output_schema": {"fields": []},
        }
    ]
    hooked_manifest["manifest_digest"] = manifest_digest(hooked_manifest)
    hooked_read = copy.deepcopy(vectors["effective-action.accept.local-read"]["input"]["value"])
    hooked_read["manifest_digest"] = hooked_manifest["manifest_digest"]
    hooked_read["action_descriptor_digest"] = effective_action_digest(hooked_read)
    _error("invalid_request", lambda: validate_effective_action(hooked_read, manifest=hooked_manifest))


def test_declared_critical_manifest_action_requires_template_and_revision(vectors: dict) -> None:
    manifest = copy.deepcopy(_manifest(vectors))
    manifest["actions"][0]["declared_category"] = "CRITICAL_APPROVAL"
    manifest["actions"][0]["max_stale_ms"] = 0
    manifest["actions"][0]["approval_template_id"] = None
    manifest["actions"][0]["approval_template_revision"] = None
    manifest["manifest_digest"] = manifest_digest(manifest)
    _error("invalid_request", lambda: validate_manifest(manifest))


def test_approval_request_operation_and_payload_use_the_exact_domain_formula(vectors: dict) -> None:
    inputs = vectors["approval-request.accept.derived"]["input"]
    operation_digest = "sha256:" + hashlib.sha256(
        b"omni.foundation.approval-operation.v1\x00" + canonicalize(inputs["approval_operation"])
    ).hexdigest()
    operation = {
        "target_scope_digest": inputs["target_scope_digest"],
        "approval_request_action": inputs["approval_request_action"],
        "approval_operation_digest": operation_digest,
    }
    expected_operation = "sha256:" + hashlib.sha256(
        b"omni.foundation.approval-request-operation.v1\x00" + canonicalize(operation)
    ).hexdigest()
    expected_payload = "sha256:" + hashlib.sha256(
        b"omni.foundation.approval-request-payload.v1\x00" + canonicalize(inputs["approval_operation"])
    ).hexdigest()
    result = derive_approval_request(**inputs)
    assert result.operation_digest == expected_operation
    assert result.payload_digest == expected_payload
    unrestricted = derive_approval_request(
        **{**inputs, "target_field_projection": None, "approval_request_field_projection": ["document_id"]}
    )
    assert unrestricted.field_projection == ("document_id",)
    _error(
        "forbidden",
        lambda: derive_approval_request(
            **{**inputs, "target_field_projection": [], "approval_request_field_projection": ["document_id"]}
        ),
    )
    _error(
        "forbidden",
        lambda: derive_approval_request(
            **{**inputs, "target_field_projection": ["document_id"], "approval_request_field_projection": ["owner_id"]}
        ),
    )


def test_urn_uses_exact_ascii_bytes_and_segment_boundaries() -> None:
    at_limit = "urn:omni:resource:acme.docs:" + "/".join(["a" * 50] * 8)
    assert len(at_limit.encode("ascii")) <= 512
    assert validate_urn("resource", at_limit) == at_limit
    tenant = "urn:omni:resource:tenant-acme:docs.region:document"
    assert validate_urn("resource", tenant) == tenant
    tenant_prefix = "tenant-" + "a" * 56
    assert validate_urn("resource", f"urn:omni:resource:{tenant_prefix}:docs:document")
    for kind in ("resource", "action", "capability", "meter"):
        schema = json.loads((GENERATED / "json-schema/common-types.json").read_bytes())["$defs"][f"{kind}_urn" if kind != "capability" else "capability_urn"]
        Draft202012Validator(schema).validate(f"urn:omni:{kind}:{tenant_prefix}:docs:item")
        with pytest.raises(ValidationError):
            Draft202012Validator(schema).validate(f"urn:omni:{kind}:{tenant_prefix}a:docs:item")
    for kind, value, code in (
        ("resource", "urn:omni:resource:acme.docs:" + "/".join(["a"] * 9), "invalid_urn"),
        ("action", "urn:omni:action:acme.docs:" + "a" * 64, "invalid_urn"),
        ("resource", "urn:omni:resource:acme.docs:döcument", "invalid_urn"),
        ("action", "urn:omni:action:Acme.docs:read", "invalid_urn"),
        ("resource", "urn:omni:resource:xn--acme.docs:document", "invalid_urn"),
        ("resource", "urn:omni:resource:acme.docs:" + "/".join(["a" * 63] * 8), "invalid_urn"),
        ("resource", "urn:omni:resource:tenant-" + "a" * 57 + ":docs:document", "invalid_urn"),
        ("resource", "urn:omni:resource:tenant-acme:docs_bad:document", "invalid_urn"),
    ):
        _error(code, lambda kind=kind, value=value: validate_urn(kind, value))


def test_namespace_ownership_is_segment_exact_scoped_and_expiring(vectors: dict) -> None:
    ownership = vectors["namespace.accept.global"]["input"]["ownership"]
    assert validate_namespace_ownership(
        ownership,
        kind="action",
        value="urn:omni:action:acme.docs:read",
        effective_now="2026-11-23T10:00:00.000Z",
    )
    _error(
        "forbidden",
        lambda: validate_namespace_ownership(
            ownership,
            kind="resource",
            value="urn:omni:resource:acme.docsx:document",
            effective_now="2026-11-23T10:00:00.000Z",
        ),
    )
    expired = {**ownership, "valid_until": "2026-11-22T00:00:00.000Z"}
    _error(
        "forbidden",
        lambda: validate_namespace_ownership(
            expired,
            kind="action",
            value="urn:omni:action:acme.docs:read",
            effective_now="2026-11-23T10:00:00.000Z",
        ),
    )
    equal_deadline = {**ownership, "valid_until": "2026-11-23T10:00:00.000Z"}
    _error(
        "forbidden",
        lambda: validate_namespace_ownership(
            equal_deadline,
            kind="action",
            value="urn:omni:action:acme.docs:read",
            effective_now="2026-11-23T10:00:00.000Z",
        ),
    )
    malformed = {**ownership, "delegation_revision": "01"}
    _error(
        "invalid_request",
        lambda: validate_namespace_ownership(
            malformed,
            kind="action",
            value="urn:omni:action:acme.docs:read",
            effective_now="2026-11-23T10:00:00.000Z",
        ),
    )
    wrong_owner = {**ownership, "owner_publisher_id": "pub_other"}
    manifest = _manifest(vectors)
    _error(
        "forbidden",
        lambda: validate_manifest(
            manifest,
            namespace_ownerships=[wrong_owner],
            effective_now="2026-11-23T10:00:00.000Z",
        ),
    )
    owned = vectors["manifest.accept.owned-namespaces"]["input"]
    assert validate_manifest(
        owned["value"],
        namespace_ownerships=owned["namespace_ownerships"],
        effective_now=owned["effective_now"],
    )
    delegated = vectors["namespace.accept.delegated-module-namespace"]
    assert validate_namespace_ownership(
        delegated["input"]["ownership"],
        kind="namespace",
        value=delegated["input"]["value"],
        effective_now=delegated["input"]["effective_now"],
    )
    _error(
        "forbidden",
        lambda: validate_manifest(
            manifest,
            namespace_ownerships=[ownership],
            effective_now="2026-11-23T10:00:00.000Z",
        ),
    )
    _error(
        "forbidden",
        lambda: validate_manifest(
            manifest,
            namespace_ownerships=vectors["manifest.reject.module-namespace-not-owned"]["input"]["namespace_ownerships"],
            effective_now="2026-11-23T10:00:00.000Z",
        ),
    )


def test_event_schema_and_registered_extensions_fail_closed(vectors: dict) -> None:
    schema = {"type": "object", "additionalProperties": False, "properties": {"value": {"type": "string"}}}
    digest = event_schema_digest(schema)
    assert digest == "sha256:" + hashlib.sha256(
        b"omni.foundation.event-schema.v1\x00" + canonicalize(schema)
    ).hexdigest()
    manifest = _manifest(vectors)
    assert event_schema_digest(schema) == digest
    _error("invalid_request", lambda: event_schema_digest({"$ref": "https://example.test/schema.json"}))
    unknown = copy.deepcopy(manifest)
    unknown["extensions"] = {"acme.internal": {"critical": True}}
    unknown["manifest_digest"] = manifest_digest(unknown)
    _error("invalid_request", lambda: validate_manifest(unknown))
    registered = validate_manifest(unknown, registered_extension_namespaces=["acme.internal"])
    assert registered.digest == unknown["manifest_digest"]
    wildcard = copy.deepcopy(manifest)
    wildcard["microfrontends"][0]["csp"]["connect_src"] = ["https://*.example.com"]
    wildcard["manifest_digest"] = manifest_digest(wildcard)
    _error("invalid_request", lambda: validate_manifest(wildcard))


def test_event_schema_requires_type_at_every_supported_schema_node(vectors: dict) -> None:
    event_schema = json.loads((GENERATED / "json-schema/event-schema.json").read_bytes())
    node_branches = event_schema["$defs"]["SchemaNode"]["anyOf"]
    object_branch = next(branch for branch in node_branches if branch.get("properties", {}).get("type") == {"const": "object"})
    assert "additionalProperties" in object_branch["required"]
    validator = Draft202012Validator(event_schema)
    validator.validate({"type": "string"})
    validator.validate({"type": "array", "items": {"type": "string"}})
    validator.validate(
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {"document_id": {"type": "string"}},
        }
    )
    recursive_schema = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "child": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "values": {
                        "type": "array",
                        "items": {"type": "object", "additionalProperties": False, "properties": {"id": {"type": "string"}}},
                    }
                },
            }
        },
    }
    validator.validate(recursive_schema)
    event_schema_digest(recursive_schema)
    for empty_node in (
        {},
        {
            "type": "object",
            "properties": {"document_id": {"type": "string"}},
        },
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {"document_id": {}},
        },
    ):
        with pytest.raises(ValidationError):
            validator.validate(empty_node)
    with pytest.raises(ContractError) as caught:
        event_schema_digest(
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {"document_id": {"type": "string"}},
                "required": ["missing_field"],
            }
        )
    assert caught.value.error_code == "invalid_request"
    for raw_value in ("raw", 1, [], True, None):
        with pytest.raises(ValidationError):
            validator.validate(
                {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"document_id": raw_value},
                }
            )
        _error(
            "invalid_request",
            lambda raw_value=raw_value: event_schema_digest(
                {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"document_id": raw_value},
                }
            ),
        )

    manifest = copy.deepcopy(_manifest(vectors))
    manifest["events"][0]["data_schema"]["schema"] = {}
    _error("invalid_request", lambda: validate_manifest(manifest))
    vector = vectors["manifest.reject.event-schema-empty-node"]
    assert vector["operation"] == "manifest_validate"
    assert vector["expected"] == {"accepted": False, "error_code": "invalid_request"}
    for vector_id in (
        "manifest.reject.event-property-string",
        "manifest.reject.event-property-number",
        "manifest.reject.event-property-array",
        "manifest.reject.event-property-boolean",
        "manifest.reject.event-property-null",
    ):
        vector = vectors[vector_id]
        assert vector["expected"] == {"accepted": False, "error_code": "invalid_request"}
        value = vector["input"]["value"]
        event_schema_value = value["events"][0]["data_schema"]["schema"]
        expected_event_digest = "sha256:" + hashlib.sha256(
            b"omni.foundation.event-schema.v1\x00" + canonicalize(event_schema_value)
        ).hexdigest()
        assert value["events"][0]["data_schema"]["schema_digest"] == expected_event_digest
        assert value["manifest_digest"] == manifest_digest(value)


def test_event_type_is_a_strict_63_byte_segment_suffix(vectors: dict) -> None:
    accepted = "com.acme.docs." + "a" * 63
    assert validate_event_type("com.acme.docs", accepted) == accepted
    mval = vectors["manifest.accept.event-type-63-byte-suffix"]
    validate_manifest(mval["input"]["value"])
    for vector_id in (
        "manifest.reject.event-type-numeric-middle-segment",
        "manifest.reject.event-type-numeric-final-segment",
        "manifest.reject.event-type-64-byte-segment",
        "manifest.reject.event-type-empty-segment",
        "manifest.reject.event-type-trailing-dot",
    ):
        value = vectors[vector_id]["input"]["value"]
        with pytest.raises(ContractError) as caught:
            validate_event_type(value["module_namespace"], value["events"][0]["event_type"])
        assert caught.value.error_code == "invalid_request"


def test_hook_expression_accepts_legacy_true_and_full_policy_expr() -> None:
    hook_schema = json.loads((GENERATED / "json-schema/hook-descriptor.json").read_bytes())
    validator = Draft202012Validator(hook_schema)
    base = {
        "hook_id": "hook-read",
        "point": "PRE_DECISION",
        "actions": ["urn:omni:action:acme.docs:read"],
        "approval_template_id": None,
        "approval_template_revision": None,
        "output_schema": {"fields": []},
    }
    validator.validate({**base, "expression": {"operator": "TRUE"}})
    validator.validate({
        **base,
        "expression": {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
                {"kind": "LITERAL", "type": "STRING", "value": "acme"},
            ],
        },
    })
    for unsupported in (
        {"operator": "EQ"},
        {"operator": "TRUE", "op": "EQ", "args": []},
        {"op": "ALL", "args": []},
    ):
        with pytest.raises(ValidationError):
            validator.validate({**base, "expression": unsupported})


def test_approval_requirements_are_declared_in_manifest_features_and_capabilities(vectors: dict) -> None:
    manifest = copy.deepcopy(_manifest(vectors))
    manifest["hooks"] = [
        {
            "hook_id": "read-approval",
            "point": "REQUIRE_APPROVAL",
            "actions": ["urn:omni:action:acme.docs:read"],
            "approval_template_id": "read-template",
            "approval_template_revision": "1",
            "expression": {"operator": "TRUE"},
            "output_schema": {"fields": []},
        }
    ]
    manifest["required_features"].remove("approval-grant-v1")
    manifest["manifest_digest"] = manifest_digest(manifest)
    _error("invalid_request", lambda: validate_manifest(manifest))


def test_optional_workload_key_thumbprints_and_namespace_ownership_fields(vectors: dict) -> None:
    without_thumbprints = vectors["manifest.accept.optional-key-thumbprints"]["input"]["value"]
    assert "key_thumbprints" not in without_thumbprints["workload"]
    validate_manifest(without_thumbprints)
    assert vectors["manifest.reject.duplicate-key-thumbprints"]["expected"] == {
        "accepted": False,
        "error_code": "invalid_request",
    }

    global_ownership = vectors["namespace.accept.global"]["input"]["ownership"]
    assert "tenant_id" not in global_ownership
    assert "delegation_id" not in global_ownership
    schema = json.loads((GENERATED / "json-schema/namespace-ownership.json").read_bytes())
    validator = Draft202012Validator(schema)
    validator.validate(global_ownership)
    tenant_without_delegation = copy.deepcopy(vectors["namespace.accept.delegated-tenant"]["input"]["ownership"])
    tenant_without_delegation.pop("delegation_id")
    validator.validate(tenant_without_delegation)
    with pytest.raises(ValidationError):
        validator.validate({**global_ownership, "tenant_id": "tenant_acme"})
    tenant_missing = dict(tenant_without_delegation)
    tenant_missing.pop("tenant_id")
    with pytest.raises(ValidationError):
        validator.validate(tenant_missing)
    boundary_id = "a" * 56
    boundary = {
        **tenant_without_delegation,
        "namespace": f"tenant-{boundary_id}:docs",
        "tenant_id": boundary_id,
    }
    validator.validate(boundary)
    with pytest.raises(ValidationError):
        validator.validate({**boundary, "tenant_id": boundary_id + "a"})


def test_s02_time_is_utc_only_and_never_leaks_type_error(vectors: dict) -> None:
    for vector_id in (
        "manifest.accept.created-at-milliseconds",
        "namespace.accept.effective-now-milliseconds",
    ):
        expected = vectors[vector_id]["expected"]
        assert expected["accepted"] is True
        assert expected["error_code"] is None
    for vector_id in (
        "manifest.reject.created-at-non-utc",
        "manifest.reject.created-at-no-milliseconds",
        "manifest.reject.created-at-four-milliseconds",
        "manifest.reject.created-at-year-zero",
        "namespace.reject.valid-until-non-utc",
        "namespace.reject.effective-now-naive",
        "namespace.reject.effective-now-no-milliseconds",
    ):
        vector = vectors[vector_id]
        if vector["operation"] == "manifest_validate":
            run = lambda value=vector["input"]["value"]: validate_manifest(value)
        else:
            inputs = vector["input"]
            run = lambda inputs=inputs: validate_namespace_ownership(
                inputs["ownership"],
                kind=inputs["kind"],
                value=inputs["value"],
                effective_now=inputs["effective_now"],
            )
        _error("invalid_request", run)
    common = json.loads((GENERATED / "json-schema/common-types.json").read_bytes())
    time_schema = common["$defs"]["time"]
    time_validator = Draft202012Validator(time_schema)
    time_validator.validate("2026-11-23T10:00:00.000Z")
    for invalid in (
        "0000-01-01T00:00:00.000Z",
        "2026-11-23T10:00:00Z",
        "2026-11-23T10:00:00.0000Z",
        "2026-11-23T18:00:00.000+08:00",
    ):
        with pytest.raises(ValidationError):
            time_validator.validate(invalid)
    assert re.fullmatch(time_schema["pattern"], "2026-11-23T10:00:00.000Z")
    assert re.fullmatch(time_schema["pattern"], "0000-01-01T00:00:00.000Z") is None
    manifest_schema = json.loads((GENERATED / "json-schema/manifest.json").read_bytes())
    ownership_schema = json.loads((GENERATED / "json-schema/namespace-ownership.json").read_bytes())
    for pattern in (
        manifest_schema["$defs"]["time"]["pattern"],
        ownership_schema["$defs"]["time"]["pattern"],
    ):
        assert pattern == time_schema["pattern"]


def test_builtin_action_minimum_risk_and_side_effect_rules(vectors: dict) -> None:
    for vector_id in (
        "manifest.reject.foundation-delete-risk",
        "manifest.reject.foundation-manage-risk",
        "manifest.reject.foundation-execute-risk",
    ):
        _error("invalid_request", lambda value=vectors[vector_id]["input"]["value"]: validate_manifest(value))
    for action_name, side_effect, idempotent in (("create", False, True), ("update", True, False)):
        manifest = copy.deepcopy(_manifest(vectors))
        manifest["actions"][3].update(
            {
                "action": f"urn:omni:action:foundation:{action_name}",
                "declared_category": "LOCAL_WRITE",
                "side_effect": side_effect,
                "max_stale_ms": 60000,
                "idempotency_required": idempotent,
            }
        )
        manifest["manifest_digest"] = manifest_digest(manifest)
        _error("invalid_request", lambda manifest=manifest: validate_manifest(manifest))


def test_event_namespace_open_object_required_fields_and_signatures_fail_closed(vectors: dict) -> None:
    for vector_id in (
        "manifest.reject.foreign-event-namespace",
        "manifest.reject.event-schema-open-object",
        "manifest.reject.event-schema-required-missing",
        "manifest.reject.duplicate-signature-kid",
        "manifest.reject.microfrontend-duplicate-signature-kid",
    ):
        _error("invalid_request", lambda value=vectors[vector_id]["input"]["value"]: validate_manifest(value))
    manifest = _manifest(vectors)
    assert manifest["events"][0]["event_type"].startswith(manifest["module_namespace"] + ".")
    signature = manifest["signatures"][0]
    duplicate = signature.rsplit(".", 1)[0] + ".AQ"
    _error(
        "invalid_request",
        lambda: validate_manifest({**manifest, "signatures": [signature, duplicate]}),
    )
    for vector_id in (
        "manifest.accept.registered-crit-b64",
        "microfrontend.accept.registered-crit-b64",
    ):
        validate_manifest(vectors[vector_id]["input"]["value"])
    for vector_id in (
        "manifest.reject.b64-false",
        "manifest.reject.unknown-crit",
        "microfrontend.reject.b64-false",
        "microfrontend.reject.unknown-crit",
    ):
        _error("invalid_request", lambda value=vectors[vector_id]["input"]["value"]: validate_manifest(value))
    registered_value = vectors["manifest.accept.registered-crit-b64"]["input"]["value"]
    protected = registered_value["signatures"][0].split(".")[0]
    header = json.loads(base64.urlsafe_b64decode(protected + "=" * (-len(protected) % 4)))
    assert header["crit"] == ["b64"]
    assert header["b64"] is True


def test_conflicting_approval_hooks_and_unknown_data_scope_features(vectors: dict) -> None:
    for vector_id in (
        "manifest.reject.conflicting-approval-hooks",
        "manifest.reject.data-scope-unknown-feature",
    ):
        _error("invalid_request", lambda value=vectors[vector_id]["input"]["value"]: validate_manifest(value))


def test_catalog_names_all_fixed_digest_domains() -> None:
    catalog = json.loads(CATALOG.read_bytes())
    assert catalog["manifest_digest_domain"] == "omni.foundation.manifest.v1"
    assert catalog["manifest_set_digest_domain"] == "omni.foundation.manifest-set.v1"
    assert catalog["effective_action_digest_domain"] == "omni.foundation.effective-action-descriptor.v1"
    assert catalog["approval_operation_digest_domain"] == "omni.foundation.approval-operation.v1"
    assert catalog["approval_request_operation_digest_domain"] == "omni.foundation.approval-request-operation.v1"
    assert catalog["approval_request_payload_digest_domain"] == "omni.foundation.approval-request-payload.v1"
    assert catalog["reader_minor"] == 0
    assert catalog["features"] == [
        "approval-grant-v1",
        "policy-ast-v1",
        "policy-rbac-v1",
        "resource-attributes-v1",
        "resource-instance-digest-v1",
    ]
