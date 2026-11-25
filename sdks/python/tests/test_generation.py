from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Literal, get_type_hints

import pytest

from foundation_sdk._generated import (
    CATALOG_DIGEST,
    CATALOG_FILE_SHA256,
    CONTEXT_ENVELOPE_DIGEST_DOMAIN,
)
from foundation_sdk_generator import GenerationError, generate
from foundation_sdk_generator.cli import main


HISTORICAL = {
    "Problem",
    "RegistrationFacts",
    "WorkloadRegistrationDescriptor",
    "WorkloadRegistrationDescriptorPreimage",
}


def _snapshot(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _copy_generated(source: Path, destination: Path) -> Path:
    for path in source.rglob("*.json"):
        target = destination / path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
    return destination / "catalog.json"


def _sync_artifact(catalog_path: Path, relative: str) -> None:
    catalog = json.loads(catalog_path.read_bytes())
    path = catalog_path.parent / relative
    artifact = next(item for item in catalog["artifacts"] if item["path"] == relative)
    artifact["sha256"] = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    catalog_path.write_text(json.dumps(catalog), encoding="utf-8")


def test_checked_in_generated_files_cover_complete_catalog(repository_root: Path) -> None:
    catalog_path = repository_root / "contract/generated/catalog.json"
    catalog = json.loads(catalog_path.read_bytes())
    output = repository_root / "sdks/python/src/foundation_sdk/_generated"
    assert main(["--catalog", str(catalog_path), "--output", str(output), "--check"]) == 0
    assert CATALOG_DIGEST == catalog["catalog_digest"]
    assert CATALOG_FILE_SHA256 == "sha256:" + hashlib.sha256(catalog_path.read_bytes()).hexdigest()
    generated = json.loads((output / "manifest.json").read_bytes())
    generated_titles = {value["title"] for value in generated["schemas"].values()}
    catalog_titles = {
        artifact["path"].removeprefix("json-schema/").removesuffix(".json")
        for artifact in catalog["artifacts"]
        if artifact["kind"] == "json-schema"
    }
    assert HISTORICAL <= generated_titles
    assert len(generated["schemas"]) == 63
    assert len(catalog_titles) == 63
    schema_titles = {
        json.loads((catalog_path.parent / artifact["path"]).read_bytes())["title"]
        for artifact in catalog["artifacts"]
        if artifact["kind"] == "json-schema"
    }
    assert generated_titles == schema_titles
    generated_types = (output / "types.py").read_text(encoding="utf-8")
    assert all(f"class {title}(TypedDict):" in generated_types or f"{title} = " in generated_types for title in generated_titles)


def test_generation_is_reproducible_and_detects_drift(repository_root: Path, tmp_path: Path) -> None:
    catalog = repository_root / "contract/generated/catalog.json"
    first = tmp_path / "first"
    second = tmp_path / "second"
    generate(catalog, first)
    generate(catalog, first)
    generate(catalog, second)
    assert _snapshot(first) == _snapshot(second)
    generate(catalog, first, check=True)

    types = first.joinpath("types.py").read_text(encoding="utf-8")
    assert "from typing import Literal, NotRequired, Required, TypedDict" in types
    assert "Any" not in types
    namespace: dict[str, object] = {}
    exec(compile(types, "generated-types.py", "exec"), namespace)
    facts = namespace["RegistrationFacts"]
    manifest_facts = namespace["RegistrationFactsManifest"]
    workload_facts = namespace["RegistrationFactsWorkload"]
    assert get_type_hints(manifest_facts, globalns=namespace, localns=namespace)["state"] == Literal["ACCEPTED", "ACTIVE", "DISABLED", "REVOKED"]
    assert get_type_hints(workload_facts, globalns=namespace, localns=namespace)["state"] == Literal["ACTIVE", "DISABLED", "REVOKED"]
    assert facts.__required_keys__ == frozenset({"manifest", "workload"})
    assert namespace["Manifest"].__required_keys__ == frozenset({
        "schema", "contract_version", "required_features", "min_reader_minor",
        "publisher_id", "module_id", "module_namespace", "module_version", "manifest_revision",
        "created_at", "workload", "apis", "sdk_requirements",
        "required_capabilities", "resources", "actions", "hooks", "environment_bindings",
        "microfrontends", "events", "usage_meters", "reconciliation",
        "extensions", "manifest_digest", "signatures",
    })
    assert namespace["Manifest"].__optional_keys__ == frozenset()
    assert namespace["PrincipalContext"].__required_keys__ == frozenset({
        "schema", "contract_version", "tenant_id", "caller_id", "actor_kind", "client", "end_user", "extensions",
    })
    assert namespace["ExecutionContext"].__required_keys__ == frozenset({
        "schema", "contract_version", "principal_digest", "session", "delegation", "assertion_reference",
        "identity_revision", "identity_epoch", "extensions",
    })
    assert namespace["ActorContext"].__required_keys__ == frozenset({
        "schema", "contract_version", "principal", "execution", "principal_digest", "execution_context_digest",
    })
    assert namespace["ActorAssertion"].__required_keys__ == frozenset({
        "schema", "contract_version", "assertion_id", "issuer", "audience", "actor", "issued_at",
        "not_before", "expires_at", "verification_evidence", "signatures",
    })
    assert namespace["DelegationGrant"].__required_keys__ == frozenset({
        "schema", "contract_version", "tenant_id", "caller_id", "delegation_id", "parent_delegation_id",
        "issuer", "grantor_principal_digest", "delegate_workload_id", "delegate_principal_digest", "audience",
        "allowed_actions", "allowed_resource_types", "resource_constraints", "data_scope", "data_scope_digest",
        "field_projection", "field_projection_digest", "not_before", "expires_at", "max_remaining_depth",
        "identity_revision", "policy_revision", "grant_digest", "proofs",
    })
    assert namespace["ContextEnvelope"].__required_keys__ == frozenset({
        "schema", "iss", "sub", "aud", "iat", "nbf", "exp", "not_after", "jti",
        "actor", "assertion_digest", "authorization_scope", "request_binding",
        "policy_revision", "trust_revision", "identity_revision", "fence_epoch", "hop",
        "parent_envelope_digest", "traceparent", "extensions",
    })
    assert namespace["AuthorizationScope"].__required_keys__ == frozenset({
        "schema", "contract_version", "action", "resource", "data_scope", "data_scope_digest",
        "field_projection", "field_projection_digest", "effective_freshness_class",
        "approval_required", "not_after", "operation_digest", "request_payload_digest",
        "resource_attribute_digest", "parent_scope_digest",
    })
    assert namespace["ActionInvocation"].__required_keys__ == frozenset({
        "action", "resource", "resource_facts", "operation_digest", "request_payload_digest",
        "field_projection",
    })
    assert namespace["RequestBinding"].__required_keys__ == frozenset({
        "method", "uri", "body_digest", "semantic_headers_digest", "operation_digest",
    })
    assert namespace["ResourceFacts"].__required_keys__ == frozenset({
        "resource_id", "version", "attributes",
    })
    assert namespace["AsyncContextRecord"].__required_keys__ == frozenset({
        "schema", "contract_version", "record_id", "record_issued_at", "actor",
        "authorization_scope", "assertion_digest", "request_binding_digest",
        "original_workload_id", "original_not_after", "approval_ref", "permit_ref",
        "policy_revision", "trust_revision", "extensions", "record_digest",
        "record_signatures",
    })
    assert namespace["PolicyScope"].__required_keys__ == frozenset({
        "scope_type", "tenant_id", "caller_id", "scope_key",
    })
    assert namespace["PolicyBundle"].__required_keys__ == frozenset({
        "schema", "contract_version", "bundle_id", "scope", "policy_revision", "created_at",
        "not_before", "valid_until", "max_stale_ms", "default_effect",
        "rbac_compiler_owner", "rbac_compiler_version", "rbac_compiler_revision",
        "rbac_input_digest", "policy_dependencies", "composition_digest", "rules",
        "effective_actions", "required_features", "manifest_set_digest", "content_digest",
        "content_signatures",
    })
    assert namespace["PolicyHead"].__required_keys__ == frozenset({
        "schema", "contract_version", "scope", "head_revision", "policy_revision",
        "content_digest", "rbac_compiler_owner", "rbac_compiler_version",
        "rbac_compiler_revision", "composition_digest", "policy_dependencies",
        "revocation_cursor", "updated_at", "head_digest", "head_signatures",
    })
    assert namespace["DataScope"].__required_keys__ == frozenset({
        "scope_id", "resource_type", "expression", "required_features",
        "attribute_schema_digest", "policy_revision", "scope_digest",
    })
    assert CONTEXT_ENVELOPE_DIGEST_DOMAIN == "omni.foundation.context-envelope.v1"
    event_node = namespace["EventSchemaSchemaNode"]
    assert namespace["EventSchema"] is event_node
    assert get_type_hints(namespace["EventSchemaSchemaNodeVariant1"], globalns=namespace, localns=namespace)["items"] == event_node

    changed = first / "types.py"
    changed.write_bytes(changed.read_bytes() + b"# hand edit\n")
    with pytest.raises(GenerationError, match="changed=.*types.py"):
        generate(catalog, first, check=True)
    changed.unlink()
    with pytest.raises(GenerationError, match="missing=.*types.py"):
        generate(catalog, first, check=True)


def test_refs_unions_allof_maps_and_literals_generate_real_types(repository_root: Path, tmp_path: Path) -> None:
    source = repository_root / "contract/generated"
    copied = tmp_path / "generated"
    catalog_path = _copy_generated(source, copied)
    schema_path = copied / "json-schema/workload-descriptor.json"
    schema = json.loads(schema_path.read_bytes())
    schema.setdefault("$defs", {})["Name"] = {"type": "string"}
    schema["properties"]["names"] = {"type": "array", "items": {"$ref": "#/$defs/Name"}}
    schema["properties"]["choice"] = {"oneOf": [{"const": 1}, {"type": "null"}]}
    schema["properties"]["merged"] = {
        "allOf": [{
            "type": "object",
            "additionalProperties": False,
            "properties": {"identifier": {"type": "string"}},
            "required": ["identifier"],
        }]
    }
    schema["properties"]["labels"] = {
        "type": "object",
        "x-bounded-map": True,
        "propertyNames": {"type": "string"},
        "additionalProperties": {"type": ["string", "null"]},
    }
    schema_path.write_text(json.dumps(schema, sort_keys=True), encoding="utf-8")
    _sync_artifact(catalog_path, "json-schema/workload-descriptor.json")

    output = tmp_path / "output"
    generate(catalog_path, output)
    text = (output / "types.py").read_text(encoding="utf-8")
    namespace: dict[str, object] = {}
    exec(compile(text, "generated-types.py", "exec"), namespace)
    hints = get_type_hints(namespace["WorkloadDescriptor"], globalns=namespace, localns=namespace)
    assert hints["names"] == list[str]
    assert hints["choice"] == Literal[1] | None
    assert hints["labels"] == dict[str, str | None]
    assert get_type_hints(namespace["WorkloadDescriptorMerged"], globalns=namespace, localns=namespace)["identifier"] is str


def test_schema_source_drift_fails_before_generation(repository_root: Path, tmp_path: Path) -> None:
    source = repository_root / "contract/generated"
    copied = tmp_path / "generated"
    catalog_path = _copy_generated(source, copied)
    schema = copied / "json-schema/problem.json"
    schema.write_bytes(schema.read_bytes() + b"\n")
    with pytest.raises(GenerationError, match="schema digest mismatch"):
        generate(catalog_path, tmp_path / "output")


@pytest.mark.parametrize("mutation", ["external-ref", "unknown-shape", "mixed-object"])
def test_unsupported_or_ambiguous_schema_shapes_fail_closed(
    repository_root: Path, tmp_path: Path, mutation: str
) -> None:
    source = repository_root / "contract/generated"
    copied = tmp_path / "generated"
    catalog_path = _copy_generated(source, copied)
    schema_path = copied / "json-schema/workload-descriptor.json"
    schema = json.loads(schema_path.read_bytes())
    if mutation == "external-ref":
        schema["properties"]["bad"] = {"$ref": "https://example.com/schema.json"}
    elif mutation == "unknown-shape":
        schema["properties"]["bad"] = {"not": {"type": "string"}}
    else:
        schema["properties"]["bad"] = {
            "type": "object",
            "additionalProperties": {"type": "string"},
            "properties": {"fixed": {"type": "string"}},
        }
    schema_path.write_text(json.dumps(schema, sort_keys=True), encoding="utf-8")
    _sync_artifact(catalog_path, "json-schema/workload-descriptor.json")
    with pytest.raises(GenerationError, match="unsupported|unrestricted|fixed fields|local JSON Pointer"):
        generate(catalog_path, tmp_path / "output")
