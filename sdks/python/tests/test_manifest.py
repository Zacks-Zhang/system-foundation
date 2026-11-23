from __future__ import annotations

import base64
import copy
import json

import pytest

from foundation_sdk import (
    ContractError,
    canonicalize,
    check_manifest_submission,
    derive_approval_request,
    effective_action_digest,
    event_schema_digest,
    manifest_digest,
    required_effective_category,
    validate_effective_action,
    validate_manifest,
    validate_manifest_set,
    validate_namespace_ownership,
    validate_urn,
)
from foundation_sdk.manifest import manifest_preimage, validate_event_type


def _base(vectors: dict[str, dict]) -> dict:
    return copy.deepcopy(vectors["manifest.accept.base"]["input"]["value"])


def _error(code: str, function) -> None:
    with pytest.raises(ContractError) as caught:
        function()
    assert caught.value.error_code == code


def test_unknown_root_and_nested_fields_fail_closed(vectors):
    value = _base(vectors)
    root_extra = copy.deepcopy(value)
    root_extra["unknown"] = True
    _error("invalid_request", lambda: validate_manifest(root_extra))
    nested_extra = copy.deepcopy(value)
    nested_extra["actions"][0]["unknown"] = True
    _error("invalid_request", lambda: validate_manifest(nested_extra))
    missing_namespace = copy.deepcopy(value)
    del missing_namespace["module_namespace"]
    _error("invalid_request", lambda: validate_manifest(missing_namespace))


def test_manifest_digest_binding_and_input_immutability(vectors):
    value = _base(vectors)
    before = canonicalize(value)
    assert validate_manifest(value).digest == value["manifest_digest"]
    preimage = manifest_preimage(value)
    assert "manifest_digest" not in preimage
    assert "signatures" not in preimage
    assert canonicalize(value) == before
    changed = copy.deepcopy(value)
    changed["module_version"] = "1.0.1"
    before_changed = canonicalize(changed)
    _error("integrity_error", lambda: validate_manifest(changed))
    assert canonicalize(changed) == before_changed


def test_same_revision_is_idempotent_or_revision_conflict(vectors):
    value = _base(vectors)
    before = canonicalize(value)
    assert check_manifest_submission(value, []).status == "ACCEPTED"
    assert check_manifest_submission(value, [copy.deepcopy(value)]).status == "IDEMPOTENT"
    changed = copy.deepcopy(value)
    changed["module_version"] = "1.0.1"
    changed["manifest_digest"] = manifest_digest(changed)
    _error("revision_conflict", lambda: check_manifest_submission(changed, [value]))
    assert canonicalize(value) == before


def test_manifest_set_reorders_deduplicates_and_content_binds(vectors):
    value = copy.deepcopy(vectors["manifest-set.accept"]["input"]["value"])
    before = canonicalize(value)
    baseline = validate_manifest_set(value)
    reordered = copy.deepcopy(value)
    reordered["entries"].reverse()
    duplicate = copy.deepcopy(value)
    duplicate["entries"].append(copy.deepcopy(duplicate["entries"][0]))
    assert validate_manifest_set(reordered).canonical == baseline.canonical
    assert validate_manifest_set(duplicate).canonical == baseline.canonical
    changed = copy.deepcopy(value)
    changed["entries"][0]["action"] = "urn:omni:action:acme.docs:delete"
    assert validate_manifest_set(changed).digest != baseline.digest
    conflicting = copy.deepcopy(value)
    conflicting["entries"][1]["manifest_digest"] = "sha256:" + "2" * 64
    _error("revision_conflict", lambda: validate_manifest_set(conflicting))
    assert canonicalize(value) == before


def test_effective_category_cannot_downgrade_or_skip_promotion(vectors):
    inputs = vectors["effective-action.accept.critical"]["input"]
    value = copy.deepcopy(inputs["value"])
    assert required_effective_category(
        next(item for item in inputs["manifest"]["actions"] if item["action"] == value["action"]),
        policy_approval_required=True,
    ) == "CRITICAL_APPROVAL"
    asserted = canonicalize(value)
    assert validate_effective_action(
        value,
        manifest=inputs["manifest"],
        policy_approval_required=inputs["policy_approval_required"],
        hook_approval_required=inputs["hook_approval_required"],
        approval_request_effective=inputs["approval_request_effective"],
    ).digest == value["action_descriptor_digest"]
    assert canonicalize(value) == asserted

    downgraded = copy.deepcopy(value)
    downgraded["effective_category"] = "LOCAL_WRITE"
    downgraded["effective_max_stale_ms"] = 60000
    downgraded["action_descriptor_digest"] = effective_action_digest(downgraded)
    _error("invalid_request", lambda: validate_effective_action(
        downgraded,
        manifest=inputs["manifest"],
        policy_approval_required=True,
        approval_request_effective=inputs["approval_request_effective"],
    ))

    missing_path = copy.deepcopy(value)
    missing_path["approval_template_id"] = None
    missing_path["action_descriptor_digest"] = effective_action_digest(missing_path)
    _error("invalid_request", lambda: validate_effective_action(
        missing_path,
        manifest=inputs["manifest"],
        policy_approval_required=True,
        approval_request_effective=inputs["approval_request_effective"],
    ))


def test_effective_digest_cannot_be_reused_for_declared_action(vectors):
    inputs = vectors["effective-action.accept.local-read"]["input"]
    value = copy.deepcopy(inputs["value"])
    declared = next(
        item for item in inputs["manifest"]["actions"]
        if item["action"] == value["action"]
    )
    assert value["action_descriptor_digest"] != manifest_digest(declared)
    wrong = copy.deepcopy(value)
    wrong["action_descriptor_digest"] = manifest_digest(declared)
    _error("integrity_error", lambda: validate_effective_action(
        wrong,
        manifest=inputs["manifest"],
    ))


@pytest.mark.parametrize(
    "value,error_code",
    [
        ("urn:omni:resource:acme.docs:Document", "invalid_urn"),
        ("urn:omni:resource:acme.docs:docuмеnt", "invalid_urn"),
        ("urn:omni:resource:acme..docs:document", "invalid_urn"),
        ("urn:omni:resource:acme.docs:" + "/".join(["document"] * 9), "invalid_urn"),
        ("urn:omni:resource:acme.docs:" + "a" * 64, "invalid_urn"),
    ],
)
def test_urn_rejects_case_unicode_and_segment_boundaries(value: str, error_code: str):
    _error(error_code, lambda: validate_urn("resource", value))


def test_urn_accepts_maximum_segment_without_normalizing():
    value = "urn:omni:resource:acme.docs:" + "a" + "b" * 62
    assert validate_urn("resource", value) == value


def test_namespace_cross_tenant_and_prefix_escape_are_forbidden(vectors):
    cross_tenant = vectors["namespace.reject.cross-tenant"]["input"]
    before = canonicalize(cross_tenant)
    _error("forbidden", lambda: validate_namespace_ownership(
        cross_tenant["ownership"],
        kind=cross_tenant["kind"],
        value=cross_tenant["value"],
        effective_now=cross_tenant["effective_now"],
    ))
    assert canonicalize(cross_tenant) == before

    outside = vectors["namespace.reject.prefix-outside"]["input"]
    _error("forbidden", lambda: validate_namespace_ownership(
        outside["ownership"],
        kind=outside["kind"],
        value=outside["value"],
        effective_now=outside["effective_now"],
    ))


def test_event_schema_digest_rejects_remote_or_executable_keywords(vectors):
    manifest = _base(vectors)
    schema = manifest["events"][0]["data_schema"]["schema"]
    assert event_schema_digest(schema) == manifest["events"][0]["data_schema"]["schema_digest"]
    remote = copy.deepcopy(schema)
    remote["properties"]["document_id"]["$ref"] = "https://example.com/schema.json"
    _error("invalid_request", lambda: event_schema_digest(remote))
    _error("invalid_request", lambda: event_schema_digest({}))


@pytest.mark.parametrize(
    "vector_id",
    [
        "manifest.reject.created-at-non-utc",
        "manifest.reject.created-at-no-milliseconds",
        "manifest.reject.created-at-four-milliseconds",
        "manifest.reject.created-at-year-zero",
        "manifest.reject.b64-false",
        "manifest.reject.unknown-crit",
        "microfrontend.reject.b64-false",
        "microfrontend.reject.unknown-crit",
        "manifest.reject.foreign-event-namespace",
        "manifest.reject.event-schema-open-object",
        "manifest.reject.event-schema-required-missing",
        "manifest.reject.data-scope-unknown-feature",
        "manifest.reject.conflicting-approval-hooks",
        "manifest.reject.foundation-delete-risk",
        "manifest.reject.foundation-manage-risk",
        "manifest.reject.foundation-execute-risk",
        "manifest.reject.duplicate-signature-kid",
        "manifest.reject.microfrontend-duplicate-signature-kid",
    ],
)
def test_new_manifest_semantics_fail_directly(vectors, vector_id):
    inputs = vectors[vector_id]["input"]
    expected = vectors[vector_id]["expected"]
    before = canonicalize(inputs)
    _error(expected["error_code"], lambda: validate_manifest(
        inputs["value"],
        registered_extension_namespaces=inputs.get("registered_extension_namespaces", ()),
        namespace_ownerships=inputs.get("namespace_ownerships", ()),
        effective_now=inputs.get("effective_now"),
    ))
    assert canonicalize(inputs) == before


def test_optional_absence_and_namespace_absence_are_valid(vectors):
    optional = vectors["manifest.accept.optional-key-thumbprints"]["input"]["value"]
    assert "key_thumbprints" not in optional["workload"]
    assert validate_manifest(optional).digest == optional["manifest_digest"]
    namespace = vectors["namespace.accept.global"]["input"]
    assert "tenant_id" not in namespace["ownership"]
    assert "delegation_id" not in namespace["ownership"]
    validate_namespace_ownership(
        namespace["ownership"],
        kind=namespace["kind"],
        value=namespace["value"],
        effective_now=namespace["effective_now"],
    )


@pytest.mark.parametrize(
    "vector_id",
    [
        "manifest.submission.revision-conflict-after-idempotent",
        "manifest.submission.lower-revision",
        "manifest.submission.min-reader-too-high",
        "manifest.submission.unknown-feature",
    ],
)
def test_submission_scans_all_existing_and_checks_reader_compatibility(vectors, vector_id):
    inputs = vectors[vector_id]["input"]
    expected = vectors[vector_id]["expected"]
    _error(expected["error_code"], lambda: check_manifest_submission(
        inputs["value"], inputs["existing"]
    ))


def test_empty_target_projection_denies_fields_while_null_is_unlimited(vectors):
    denied = vectors["approval-request.reject.empty-target-projection"]["input"]
    _error("forbidden", lambda: derive_approval_request(**denied))
    unrestricted = vectors["approval-request.accept.unrestricted-target"]["input"]
    assert unrestricted["target_field_projection"] is None
    assert derive_approval_request(**unrestricted).field_projection == ("document_id",)


@pytest.mark.parametrize(
    "vector_id",
    [
        "namespace.reject.valid-until-non-utc",
        "namespace.reject.effective-now-naive",
        "namespace.reject.effective-now-no-milliseconds",
        "urn.reject.tenant-prefix-overlong",
        "urn.reject.tenant-namespace-tail",
    ],
)
def test_namespace_time_and_tenant_urn_boundaries_fail_directly(vectors, vector_id):
    inputs = vectors[vector_id]["input"]
    expected = vectors[vector_id]["expected"]
    if vectors[vector_id]["operation"] == "urn_validate":
        call = lambda: validate_urn(inputs["kind"], inputs["value"])
    else:
        call = lambda: validate_namespace_ownership(
            inputs["ownership"],
            kind=inputs["kind"],
            value=inputs["value"],
            effective_now=inputs["effective_now"],
        )
    _error(expected["error_code"], call)


def _jws_header(value: str) -> dict:
    segment = value.split(".")[0]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def test_exact_millisecond_time_and_registered_crit_b64_are_accepted(vectors):
    manifest_inputs = vectors["manifest.accept.created-at-milliseconds"]["input"]
    assert manifest_inputs["value"]["created_at"].endswith(".000Z")
    validate_manifest(manifest_inputs["value"])

    manifest_crit = vectors["manifest.accept.registered-crit-b64"]["input"]["value"]
    assert validate_manifest(manifest_crit).digest == manifest_crit["manifest_digest"]
    assert _jws_header(manifest_crit["signatures"][0])["crit"] == ["b64"]
    assert _jws_header(manifest_crit["signatures"][0])["b64"] is True

    microfrontend_crit = vectors["microfrontend.accept.registered-crit-b64"]["input"]["value"]
    validate_manifest(microfrontend_crit)
    signature = microfrontend_crit["microfrontends"][0]["artifact_signatures"][0]
    assert _jws_header(signature)["crit"] == ["b64"]
    assert _jws_header(signature)["b64"] is True

    namespace = vectors["namespace.accept.effective-now-milliseconds"]["input"]
    assert namespace["effective_now"].endswith(".000Z")
    validate_namespace_ownership(
        namespace["ownership"],
        kind=namespace["kind"],
        value=namespace["value"],
        effective_now=namespace["effective_now"],
    )


def test_namespace_kind_and_module_namespace_ownership(vectors):
    accepted = vectors["manifest.accept.owned-namespaces"]["input"]
    validate_manifest(
        accepted["value"],
        namespace_ownerships=accepted["namespace_ownerships"],
        effective_now=accepted["effective_now"],
    )
    rejected = vectors["manifest.reject.module-namespace-not-owned"]["input"]
    _error("forbidden", lambda: validate_manifest(
        rejected["value"],
        namespace_ownerships=rejected["namespace_ownerships"],
        effective_now=rejected["effective_now"],
    ))
    namespace = vectors["namespace.accept.delegated-module-namespace"]["input"]
    result = validate_namespace_ownership(
        namespace["ownership"],
        kind="namespace",
        value=namespace["value"],
        effective_now=namespace["effective_now"],
    )
    assert result.namespace == "com.acme.docs"


@pytest.mark.parametrize(
    "vector_id",
    [
        "manifest.reject.event-property-string",
        "manifest.reject.event-property-number",
        "manifest.reject.event-property-array",
        "manifest.reject.event-property-boolean",
        "manifest.reject.event-property-null",
        "manifest.reject.event-schema-open-object",
        "manifest.reject.event-schema-required-missing",
    ],
)
def test_event_schema_nodes_reject_non_objects_missing_type_and_open_objects(vectors, vector_id):
    inputs = vectors[vector_id]["input"]
    _error("invalid_request", lambda: validate_manifest(
        inputs["value"],
        registered_extension_namespaces=inputs.get("registered_extension_namespaces", ()),
        namespace_ownerships=inputs.get("namespace_ownerships", ()),
        effective_now=inputs.get("effective_now"),
    ))


@pytest.mark.parametrize(
    "vector_id",
    [
        "manifest.reject.event-type-numeric-middle-segment",
        "manifest.reject.event-type-numeric-final-segment",
        "manifest.reject.event-type-64-byte-segment",
        "manifest.reject.event-type-empty-segment",
        "manifest.reject.event-type-trailing-dot",
    ],
)
def test_event_type_grammar_rejects_invalid_segments(vectors, vector_id):
    inputs = vectors[vector_id]["input"]
    _error("invalid_request", lambda: validate_manifest(
        inputs["value"],
        registered_extension_namespaces=inputs.get("registered_extension_namespaces", ()),
        namespace_ownerships=inputs.get("namespace_ownerships", ()),
        effective_now=inputs.get("effective_now"),
    ))


def test_event_type_accepts_63_byte_strict_suffix(vectors):
    inputs = vectors["manifest.accept.event-type-63-byte-suffix"]["input"]
    value = inputs["value"]
    suffix = value["events"][0]["event_type"].split(value["module_namespace"] + ".", 1)[1]
    assert len(suffix.encode("ascii")) == 63
    assert validate_event_type(value["module_namespace"], value["events"][0]["event_type"]) == value["events"][0]["event_type"]
    validate_manifest(
        value,
        registered_extension_namespaces=inputs.get("registered_extension_namespaces", ()),
        namespace_ownerships=inputs.get("namespace_ownerships", ()),
        effective_now=inputs.get("effective_now"),
    )
