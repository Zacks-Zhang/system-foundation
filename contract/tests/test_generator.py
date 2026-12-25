from __future__ import annotations

import copy
import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from jsonschema import Draft202012Validator, ValidationError
from openapi_spec_validator import validate as validate_openapi
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from foundation_contract.errors import ContractError
from foundation_contract.generator import (
    FORBIDDEN_SIDE_EFFECTS,
    GENERATOR_VERSION,
    SNAPSHOT_ERROR_CODES,
    _check_closed_objects,
    decimal_lexical_pattern,
    generate,
    parse_specification,
    validate_catalog,
    validate_openapi_components,
)

from conftest import CATALOG, GENERATED, REPO_ROOT, SOURCE

PROVENANCE = REPO_ROOT / "contract/provenance/wire-source.json"
MACHINE_IDENTITY_DIGEST = "sha256:a36bd137eac6e9ec0f1c249a6e38bc86030c9099acacd730666c8dfd34fbc9e3"
GENERATION_PROFILE_DIGEST = "sha256:eae6266e15837ab6234aaa6108087a73657cd670247e2174907f9f6ea98ae45d"


def _snapshot(source: Path, output: Path, provenance: Path) -> dict[str, bytes]:
    result = {"source": source.read_bytes(), "provenance": provenance.read_bytes()}
    result.update({str(path.relative_to(output)): path.read_bytes() for path in output.rglob("*") if path.is_file()})
    return result


def test_generate_is_deterministic_and_check_is_clean(tmp_path: Path) -> None:
    source = tmp_path / "wire-contract.md"
    source.write_bytes(SOURCE.read_bytes())
    output = tmp_path / "generated"
    provenance = tmp_path / "wire-source.json"
    generate(source, output, provenance)
    first = _snapshot(source, output, provenance)
    generate(source, output, provenance)
    assert _snapshot(source, output, provenance) == first
    generate(source, output, provenance, check=True)
    assert _snapshot(source, output, provenance) == first
    openapi = json.loads((output / "openapi/foundation.json").read_bytes())
    assert set(openapi) == {"openapi", "info", "components", "paths"}
    assert openapi["openapi"] == "3.1.0"
    assert {
        "/v1/foundation/manifests",
        "/v1/foundation/manifests/{publisher_id}/{module_id}/revisions/{revision}",
        "/v1/foundation/workload-registrations",
        "/v1/foundation/workload-registrations/{workload_id}",
    } <= set(openapi["paths"])
    assert "Manifest" in openapi["components"]["schemas"]
    assert "EffectiveActionDescriptor" in openapi["components"]["schemas"]
    parameters = {
        parameter["name"]: parameter
        for parameter in openapi["paths"][
            "/v1/foundation/manifests/{publisher_id}/{module_id}/revisions/{revision}"
        ]["get"]["parameters"]
    }
    assert parameters["publisher_id"]["schema"]["pattern"] == "^(?!.*[\\r\\n])[a-z][a-z0-9_-]{0,127}$"
    assert parameters["module_id"]["schema"]["pattern"] == parameters["publisher_id"]["schema"]["pattern"]
    assert parameters["revision"]["schema"]["pattern"] == decimal_lexical_pattern()
    validate_openapi(openapi)


@pytest.mark.parametrize("drift", ["modified", "missing", "extra"])
def test_check_detects_artifact_drift_without_writing(tmp_path: Path, drift: str) -> None:
    source = tmp_path / "wire-contract.md"
    source.write_bytes(SOURCE.read_bytes())
    output = tmp_path / "generated"
    provenance = tmp_path / "wire-source.json"
    generate(source, output, provenance)
    if drift == "modified":
        (output / "catalog.json").write_bytes(b"{}\n")
    elif drift == "missing":
        (output / "openapi/foundation.json").unlink()
    else:
        (output / "stale.json").write_bytes(b"{}\n")
    before = _snapshot(source, output, provenance)
    with pytest.raises(ContractError):
        generate(source, output, provenance, check=True)
    assert _snapshot(source, output, provenance) == before


def test_pure_prose_change_reports_only_provenance_drift(tmp_path: Path) -> None:
    source = tmp_path / "wire-contract.md"
    source.write_bytes(SOURCE.read_bytes())
    output = tmp_path / "generated"
    provenance = tmp_path / "wire-source.json"
    generate(source, output, provenance)
    source.write_text(source.read_text(encoding="utf-8") + "prose only\n", encoding="utf-8")
    before = _snapshot(source, output, provenance)
    with pytest.raises(ContractError, match="^provenance drift:") as error:
        generate(source, output, provenance, check=True)
    assert "semantic artifact drift" not in str(error.value)
    assert _snapshot(source, output, provenance) == before


def test_crlf_is_accepted_but_changes_only_raw_hash_and_provenance(tmp_path: Path) -> None:
    source = tmp_path / "wire-contract.md"
    source.write_bytes(SOURCE.read_bytes())
    output = tmp_path / "generated"
    provenance = tmp_path / "wire-source.json"
    generate(source, output, provenance)
    source.write_bytes(source.read_bytes().replace(b"\n", b"\r\n"))
    before = _snapshot(source, output, provenance)
    with pytest.raises(ContractError, match="^provenance drift:") as error:
        generate(source, output, provenance, check=True)
    assert "semantic artifact drift" not in str(error.value)
    assert _snapshot(source, output, provenance) == before


def test_isolated_cr_is_rejected_before_writing(tmp_path: Path) -> None:
    source = tmp_path / "wire-contract.md"
    source.write_bytes(
        SOURCE.read_bytes().replace(
            b"# Foundation Wire Contract 1.0\n",
            b"# Foundation Wire Contract 1.0\rX\n",
            1,
        )
    )
    output = tmp_path / "generated"
    provenance = tmp_path / "wire-source.json"
    with pytest.raises(ContractError, match="isolated CR"):
        generate(source, output, provenance)
    assert not output.exists()
    assert not provenance.exists()


@pytest.mark.parametrize("kind", ["directory", "file", "broken"])
def test_output_symlinks_fail_before_source_or_external_writes(tmp_path: Path, kind: str) -> None:
    source = tmp_path / "wire-contract.md"
    source.write_bytes(SOURCE.read_bytes())
    original_source = source.read_bytes()
    output = tmp_path / "generated"
    provenance = tmp_path / "wire-source.json"
    output.mkdir()
    external = tmp_path / "external"
    external.mkdir()
    if kind == "directory":
        (output / "json-schema").symlink_to(external, target_is_directory=True)
    elif kind == "file":
        target = external / "user.json"
        target.write_bytes(b"preserve")
        (output / "file-link.json").symlink_to(target)
    else:
        (output / "broken-link.json").symlink_to(external / "missing")
    for check in (False, True):
        with pytest.raises(ContractError, match="symlink"):
            generate(source, output, provenance, check=check)
        assert source.read_bytes() == original_source
    if kind == "directory":
        assert list(external.iterdir()) == []
    elif kind == "file":
        assert (external / "user.json").read_bytes() == b"preserve"


def test_output_root_symlink_is_rejected(tmp_path: Path) -> None:
    source = tmp_path / "wire-contract.md"
    source.write_bytes(SOURCE.read_bytes())
    external = tmp_path / "external"
    external.mkdir()
    output = tmp_path / "generated"
    provenance = tmp_path / "wire-source.json"
    output.symlink_to(external, target_is_directory=True)
    with pytest.raises(ContractError, match="output root"):
        generate(source, output, provenance)
    assert list(external.iterdir()) == []


@pytest.mark.parametrize(
    "replacement",
    [
        ('  "source_id": "catalog.s04.v1"', '  "source_id": "schema.problem.v1"'),
        ('  "kind": "catalog",', '  "kind": "unknown",'),
        ('  "kind": "catalog",', '  "kind": "catalog",\n  "unknown_key": true,'),
        ('  "contract_version": "1.0",\n  "kind": "catalog",', '  "kind": "catalog",'),
        ('"additionalProperties": false', '"additionalProperties": true'),
        ('"workload_key_thumbprint": {"type": "string"}', '"workload_key_thumbprint": {}'),
        ('"workload_key_thumbprint": {"type": "string"}', '"workload_key_thumbprint": true'),
        (
            '"items": {"type": "string", "maxLength": 16384, "pattern": "^(?!.*[\\\\r\\\\n])[A-Za-z0-9_-]+\\\\.[A-Za-z0-9_-]+\\\\.[A-Za-z0-9_-]+$"}',
            '"prefixItems": [{"type": "string", "maxLength": 16384, "pattern": "^(?!.*[\\\\r\\\\n])[A-Za-z0-9_-]+\\\\.[A-Za-z0-9_-]+\\\\.[A-Za-z0-9_-]+$"}],\n          "unevaluatedItems": {}',
        ),
        (
            '"items": {"type": "string", "maxLength": 16384, "pattern": "^(?!.*[\\\\r\\\\n])[A-Za-z0-9_-]+\\\\.[A-Za-z0-9_-]+\\\\.[A-Za-z0-9_-]+$"}',
            '"prefixItems": [{"type": "string", "maxLength": 16384, "pattern": "^(?!.*[\\\\r\\\\n])[A-Za-z0-9_-]+\\\\.[A-Za-z0-9_-]+\\\\.[A-Za-z0-9_-]+$"}],\n          "unevaluatedItems": true',
        ),
        ('  "source_id": "catalog.s04.v1",', '  "source_id": "catalog.s04.v1",\n  "source_id": "duplicate",'),
        ('"artifact": "json-schema/problem.json"', '"artifact": "../problem.json"'),
        ('"artifact": "json-schema/problem.json"', '"artifact": "/tmp/problem.json"'),
        ('"artifact": "vectors/jcs.json"', '"artifact": "vectors/workload-registration.json"'),
        ('{"error_code": "invalid_urn", "status": 400, "retryable": false}', '{"error_code": "invalid_request", "status": 400, "retryable": false}'),
        ('{"error_code": "invalid_request", "status": 400, "retryable": false}', '{"error_code": "invalid_request", "status": 600, "retryable": false}'),
        ('{"error_code": "invalid_request", "status": 400, "retryable": false}', '{"error_code": "invalid_request", "status": 500, "retryable": false}'),
        ('{"error_code": "invalid_request", "status": 400, "retryable": false}', '{"error_code": "invalid_request", "status": 400, "retryable": "always"}'),
    ],
)
def test_machine_blocks_fail_closed(replacement: tuple[str, str]) -> None:
    source = SOURCE.read_text(encoding="utf-8")
    changed = source.replace(*replacement, 1)
    assert changed != source
    with pytest.raises(ContractError):
        parse_specification(changed)


def test_final_catalog_validates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(REPO_ROOT)
    validate_catalog(CATALOG, SOURCE, PROVENANCE)
    catalog = json.loads(CATALOG.read_bytes())
    assert catalog["machine_identity"] == {
        "algorithm": "omni.foundation.catalog-machine-identity.v1",
        "digest": MACHINE_IDENTITY_DIGEST,
    }
    assert catalog["generation_profile"] == {
        "profile_schema": "omni.foundation.generation-profile.v1",
        "profile_version": "1.0.0",
        "digest": GENERATION_PROFILE_DIGEST,
    }
    assert catalog["source"] == {"path": "docs/design/foundation/wire-contract.md"}
    assert {"catalog_digest", "digest_scope"}.isdisjoint(catalog)
    assert "artifact content hashes are excluded" in catalog["machine_identity_scope"]
    assert len(catalog["problem_errors"]) == 22
    assert len(catalog["artifacts"]) == 123
    assert catalog["manifest_digest_domain"] == "omni.foundation.manifest.v1"
    assert catalog["approval_request_operation_digest_domain"] == "omni.foundation.approval-request-operation.v1"
    assert all(path.is_file() for path in GENERATED.rglob("*.json"))


def test_manifest_schema_set_is_generated_without_custom_refs_or_empty_paths() -> None:
    specification = parse_specification(SOURCE.read_text(encoding="utf-8"))
    names = {schema.name for schema in specification.schemas}
    assert {
        "Manifest",
        "WorkloadDescriptor",
        "EnvironmentBinding",
        "ReconciliationDescriptor",
        "ResourceDescriptor",
        "ActionDescriptor",
        "EffectiveActionDescriptor",
        "ApiDescriptor",
        "HookDescriptor",
        "MicrofrontendDescriptor",
        "EventDescriptor",
        "EventSchema",
        "UsageMeterDescriptor",
        "NamespaceOwnership",
        "ManifestSet",
        "ApprovalRequestOperation",
    } <= names
    openapi = json.loads((GENERATED / "openapi/foundation.json").read_bytes())
    assert {
        "/v1/foundation/manifests",
        "/v1/foundation/manifests/{publisher_id}/{module_id}/revisions/{revision}",
        "/v1/foundation/workload-registrations",
        "/v1/foundation/workload-registrations/{workload_id}",
    } <= set(openapi["paths"])
    generated_schemas = {
        path.stem: json.loads(path.read_bytes())
        for path in (GENERATED / "json-schema").glob("*.json")
    }
    generated = json.dumps(generated_schemas)
    assert "schema://" not in generated
    assert generated_schemas["data-schema"]["properties"]["schema"]["$ref"] == "#/$defs/SchemaNode"
    assert "SchemaNode" in generated_schemas["event-schema"]["$defs"]
    event_type_pattern = generated_schemas["event-descriptor"]["properties"]["event_type"]["pattern"]
    assert event_type_pattern == r"^(?!.*[\r\n])(?:[a-z][a-z0-9-]{0,62}\.)+[a-z][a-z0-9-]{0,62}$"
    assert generated_schemas["manifest"]["properties"]["events"]["items"]["properties"]["event_type"]["pattern"] == event_type_pattern
    assert openapi["components"]["schemas"]["EventDescriptor"]["properties"]["event_type"]["pattern"] == event_type_pattern
    assert openapi["components"]["schemas"]["Manifest"]["properties"]["events"]["items"]["properties"]["event_type"]["pattern"] == event_type_pattern
    openapi_event_schema = openapi["components"]["schemas"]["EventSchema"]
    assert all("$id" not in schema for schema in openapi["components"]["schemas"].values())
    assert openapi_event_schema["$ref"] == "#/components/schemas/EventSchema/$defs/SchemaNode"
    object_branch = next(
        branch
        for branch in openapi_event_schema["$defs"]["SchemaNode"]["anyOf"]
        if branch.get("properties", {}).get("type") == {"const": "object"}
    )
    assert object_branch["properties"]["properties"]["additionalProperties"] == {
        "$ref": "#/components/schemas/EventSchema/$defs/SchemaNode"
    }
    manifest_vectors = next(block for block in specification.vector_blocks if block.source_id == "vectors.manifest.v1")
    assert len(manifest_vectors.vectors) == 103
    assert sum(vector["expected"]["accepted"] for vector in manifest_vectors.vectors) == 27


def test_openapi_components_resolve_concrete_schema_node_paths() -> None:
    openapi = json.loads((GENERATED / "openapi/foundation.json").read_bytes())
    for name, schema in openapi["components"]["schemas"].items():
        identifier = schema.get("$id")
        assert identifier is None, name
        Draft202012Validator.check_schema(schema)
    for path in sorted((GENERATED / "json-schema").glob("*.json")):
        schema = json.loads(path.read_bytes())
        parsed = urlsplit(schema["$id"])
        assert parsed.scheme == "https" and parsed.netloc and not parsed.fragment

    openapi_uri = "https://openapi.test/foundation.json"
    registry = Registry().with_resource(
        openapi_uri,
        Resource(contents=openapi, specification=DRAFT202012),
    )

    def component_validator(name: str) -> Draft202012Validator:
        return Draft202012Validator(
            {"$ref": f"{openapi_uri}#/components/schemas/{name}"},
            registry=registry,
        )

    event_validator = component_validator("EventSchema")
    event_validator.validate(
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "child": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"ids": {"type": "array", "items": {"type": "string"}}},
                }
            },
        }
    )
    for raw_value in ("raw", 1, [], True, None):
        with pytest.raises(ValidationError):
            event_validator.validate(
                {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {"bad": raw_value},
                }
            )

    manifest_vectors = json.loads((GENERATED / "vectors/manifest.json").read_bytes())["vectors"]
    base = next(vector for vector in manifest_vectors if vector["vector_id"] == "manifest.accept.base")["input"]["value"]
    component_validator("Manifest").validate(base)
    suffix_vector = next(
        vector for vector in manifest_vectors if vector["vector_id"] == "manifest.accept.event-type-63-byte-suffix"
    )
    component_validator("Manifest").validate(suffix_vector["input"]["value"])

    broken = copy.deepcopy(openapi)
    broken["components"]["schemas"]["EventSchema"]["$id"] = "#/components/schemas/EventSchema"
    with pytest.raises(ContractError, match="non-empty fragment"):
        validate_openapi_components(broken)


def test_registration_facts_machine_slice_preserves_contract_compatibility() -> None:
    specification = parse_specification(SOURCE.read_text(encoding="utf-8"))
    assert specification.catalog["reader_minor"] == 0
    assert specification.catalog["features"] == [
        "approval-grant-v1",
        "policy-ast-v1",
        "policy-rbac-v1",
        "resource-attributes-v1",
        "resource-instance-digest-v1",
    ]
    assert specification.catalog["registration_facts_digest_domain"] == "omni.foundation.registration-facts.v1"
    schema = next(block.schema for block in specification.schemas if block.name == "RegistrationFacts")
    assert set(schema["properties"]) == {"manifest", "workload"}
    manifest = schema["properties"]["manifest"]
    workload = schema["properties"]["workload"]
    assert manifest["properties"]["state"]["enum"] == ["ACCEPTED", "ACTIVE", "DISABLED", "REVOKED"]
    assert workload["properties"]["state"]["enum"] == ["ACTIVE", "DISABLED", "REVOKED"]
    assert manifest["additionalProperties"] is False
    assert workload["additionalProperties"] is False
    assert "microfrontends" not in schema["properties"]


def test_unknown_result_sentinel_is_a_result_side_variant_only() -> None:
    catalog = json.loads((GENERATED / "catalog.json").read_bytes())
    request = json.loads((GENERATED / "json-schema/policy-operation-request.json").read_bytes())
    result = json.loads((GENERATED / "json-schema/policy-operation-result.json").read_bytes())

    assert result["oneOf"][-1] == {"$ref": "#/$defs/UnknownResult"}
    assert len(result["oneOf"]) == 19
    unknown = result["$defs"]["UnknownResult"]
    assert unknown["type"] == "object"
    assert unknown["additionalProperties"] is False
    assert set(unknown["required"]) == {
        "operation",
        "accepted",
        "error_code",
        "canonical_hex",
        "digest",
        "value",
        "proof_kind",
        "provenance_proof",
        "decision",
        "matched_rule_ids",
        "suppressed_effects",
    }
    properties = unknown["properties"]
    assert properties["operation"] == {"type": "string", "const": "unknown"}
    assert properties["accepted"] == {"type": "boolean", "const": False}
    assert properties["error_code"] == {"type": "string", "const": "invalid_request"}
    for field in ("canonical_hex", "digest", "value", "proof_kind", "provenance_proof", "decision"):
        assert properties[field] == {"type": "null"}
    assert properties["matched_rule_ids"] == {"type": "array", "items": {"type": "string"}, "maxItems": 0}
    assert properties["suppressed_effects"] == {
        "type": "array",
        "items": {"type": "string", "enum": FORBIDDEN_SIDE_EFFECTS},
        "minItems": len(FORBIDDEN_SIDE_EFFECTS),
        "maxItems": len(FORBIDDEN_SIDE_EFFECTS),
        "uniqueItems": True,
        "x-unordered": True,
    }

    inventory = [item["operation"] for item in catalog["policy_operation_inventory"]]
    assert len(inventory) == 18
    assert "unknown" not in inventory
    assert "unknown" not in json.dumps(catalog["policy_operation_registry"])
    assert "unknown" not in json.dumps(request)

    validator = Draft202012Validator(result)
    sentinel = {
        "operation": "unknown",
        "accepted": False,
        "error_code": "invalid_request",
        "canonical_hex": None,
        "digest": None,
        "value": None,
        "proof_kind": None,
        "provenance_proof": None,
        "decision": None,
        "matched_rule_ids": [],
        "suppressed_effects": list(FORBIDDEN_SIDE_EFFECTS),
    }
    validator.validate(sentinel)
    for mutation in (
        {"accepted": True},
        {"error_code": "internal"},
        {"canonical_hex": "00"},
        {"matched_rule_ids": ["rule"]},
        {"suppressed_effects": FORBIDDEN_SIDE_EFFECTS[:4]},
        {"suppressed_effects": FORBIDDEN_SIDE_EFFECTS + ["business_write"]},
        {"decision": "DENY"},
        {"value": "leak"},
    ):
        with pytest.raises(ValidationError):
            validator.validate({**sentinel, **mutation})

    assert GENERATOR_VERSION == "0.8.0"
    assert catalog["generator_version"] == GENERATOR_VERSION
    assert catalog["catalog_version"] == "0.10.0"
    assert catalog["schema_version"] == "0.10.0"
    assert catalog["vector_version"] == "0.10.0"
    assert catalog["contract_version"] == "1.0"
    assert catalog["reader_minor"] == 0
    vector_identities = set()
    vector_profiles = set()
    for path in sorted((GENERATED / "vectors").glob("*.json")):
        document = json.loads(path.read_bytes())
        assert document["vector_version"] == "0.10.0", path
        assert document["contract_version"] == "1.0", path
        assert "catalog_digest" not in document
        vector_identities.add(json.dumps(document["machine_identity"], sort_keys=True))
        vector_profiles.add(json.dumps(document["generation_profile"], sort_keys=True))
    assert len(vector_identities) == 1
    assert len(vector_profiles) == 1


def test_identity_schema_and_vector_slice_is_closed_and_complete() -> None:
    specification = parse_specification(SOURCE.read_text(encoding="utf-8"))
    names = {schema.name for schema in specification.schemas}
    assert {
        "PrincipalContext",
        "ExecutionContext",
        "ActorContext",
        "ActorAssertionReference",
        "AssertionExecutionFacts",
        "AssertionActorContext",
        "ActorAssertionVerificationEvidence",
        "ActorAssertion",
        "ExternalSubject",
        "FieldProjection",
        "DelegationGrant",
    } <= names
    identity_vectors = next(
        block for block in specification.vector_blocks
        if block.source_id == "vectors.identity-context.v1"
    )
    assert len(identity_vectors.vectors) == 64
    assert sum(vector["expected"]["accepted"] for vector in identity_vectors.vectors) == 14
    identity_by_id = {vector["vector_id"]: vector for vector in identity_vectors.vectors}
    assert identity_by_id["identity.delegation.accept.same-workload-new-key"]["expected"]["accepted"] is True
    assert identity_by_id["identity.delegation.reject.signer-workload-mismatch"]["expected"] == {
        "accepted": False,
        "error_code": "integrity_error",
    }
    for vector in identity_vectors.vectors:
        if vector["operation"] != "delegation_validate":
            continue
        for entry in vector["input"]["test_only_proof_trust"]["keys"].values():
            assert isinstance(entry["signer_workload_id"], str) and entry["signer_workload_id"]
    assert {
        vector["expected"]["error_code"]
        for vector in identity_vectors.vectors
        if not vector["expected"]["accepted"]
    } == {"invalid_request", "integrity_error", "forbidden", "unauthenticated"}
    openapi = json.loads((GENERATED / "openapi/foundation.json").read_bytes())
    assert {
        "PrincipalContext",
        "ExecutionContext",
        "ActorContext",
        "ActorAssertion",
        "DelegationGrant",
        "FieldProjection",
    } <= set(openapi["components"]["schemas"])
    delegation = next(schema.schema for schema in specification.schemas if schema.name == "DelegationGrant")
    assert delegation["properties"]["audience"]["minItems"] == 1
    assert delegation["properties"]["resource_constraints"]["type"] == "null"
    assert delegation["properties"]["data_scope"]["type"] == "null"
    projection = next(schema.schema for schema in specification.schemas if schema.name == "FieldProjection")
    assert "minItems" not in projection["properties"]["fields"]
    assert projection["properties"]["fields"]["maxItems"] == 256
    assert projection["properties"]["fields"]["x-unordered"] is True
    assert projection["properties"]["fields"]["items"]["pattern"] == r"^(?!.*[\r\n])[a-z][a-z0-9_]{0,63}$"
    execution = next(schema.schema for schema in specification.schemas if schema.name == "ExecutionContext")
    assert execution["properties"]["session"]["anyOf"][0]["properties"]["state"]["enum"] == [
        "ACTIVE",
        "REVOKED",
        "DISABLED",
    ]
    chain_ref = execution["properties"]["delegation"]["anyOf"][0]["properties"]["chain_refs"]["items"]
    assert chain_ref["properties"]["state"]["enum"] == ["ACTIVE", "REVOKED", "DISABLED"]
    assert chain_ref["properties"]["delegation_revision"] == {
        "$ref": "schema://CommonTypes#/$defs/revision"
    }


def test_identity_digest_domains_are_fixed_in_catalog() -> None:
    catalog = json.loads(CATALOG.read_bytes())
    assert catalog["principal_context_digest_domain"] == "omni.foundation.principal-context.v1"
    assert catalog["execution_context_digest_domain"] == "omni.foundation.execution-context.v1"
    assert catalog["actor_context_digest_domain"] == "omni.foundation.actor-context.v1"
    assert catalog["actor_assertion_digest_domain"] == "omni.foundation.actor-assertion.v1"
    assert catalog["external_subject_digest_domain"] == "omni.foundation.external-subject.v1"
    assert catalog["field_projection_digest_domain"] == "omni.foundation.field-projection.v1"
    assert catalog["delegation_grant_digest_domain"] == "omni.foundation.delegation-grant.v1"
    assert catalog["delegation_chain_digest_domain"] == "omni.foundation.delegation-chain.v1"


def test_generate_refuses_extra_file_before_any_write(tmp_path: Path) -> None:
    source = tmp_path / "wire-contract.md"
    source.write_bytes(SOURCE.read_bytes())
    output = tmp_path / "generated"
    provenance = tmp_path / "wire-source.json"
    output.mkdir()
    (output / "user-owned.json").write_bytes(b"{}")
    before_source = source.read_bytes()
    before_output = (output / "user-owned.json").read_bytes()
    with pytest.raises(ContractError, match="refusing to delete"):
        generate(source, output, provenance)
    assert source.read_bytes() == before_source
    assert (output / "user-owned.json").read_bytes() == before_output
    assert not provenance.exists()
    assert (output / "user-owned.json").read_bytes() == b"{}"


def test_context_schema_and_vector_slice_is_closed_and_complete() -> None:
    specification = parse_specification(SOURCE.read_text(encoding="utf-8"))
    names = {schema.name for schema in specification.schemas}
    assert {
        "ContextEnvelope",
        "AuthorizationScope",
        "FieldProjection",
        "ResourceFacts",
        "ActionInvocation",
        "RequestBinding",
        "SemanticHeaders",
        "HTTPBody",
        "ReplayRecord",
        "NonceRecord",
        "AsyncContextRecord",
    } <= names
    envelope = next(schema.schema for schema in specification.schemas if schema.name == "ContextEnvelope")
    assert envelope["additionalProperties"] is False
    assert "scope_digest" not in envelope["properties"]
    async_record = next(schema.schema for schema in specification.schemas if schema.name == "AsyncContextRecord")
    assert async_record["additionalProperties"] is False
    assert "scope_digest" not in async_record["properties"]
    invocation = next(schema.schema for schema in specification.schemas if schema.name == "ActionInvocation")
    assert "expected_scope" not in invocation["properties"]
    vectors = next(
        block for block in specification.vector_blocks
        if block.source_id == "vectors.context-envelope.v1"
    )
    assert len(vectors.vectors) == 58
    assert sum(vector["expected"]["accepted"] for vector in vectors.vectors) == 16
    assert {
        "context.action-invocation.reject-self-reported-write",
        "context.async-context.reject-add-assertion",
        "context.async-context.reject-add-delegation",
        "context.async-context.reject-delegation-depth-change",
        "context.async-context.reject-session-revision-change",
        "context.async-context.verify.accept",
        "context.envelope.reject-camel-private-key",
        "context.envelope.reject-extension-structural-credential-key",
        "context.envelope.reject-numericdate-overflow",
        "context.http-body.reject-content-type-over-256",
        "context.semantic-headers.reject-auth-token-name",
        "context.semantic-headers.reject-structural-credential-name",
    } <= {vector["vector_id"] for vector in vectors.vectors}
    artifact = json.loads((GENERATED / "vectors/context-envelope.json").read_bytes())
    assert artifact["test_only"] is True
    assert artifact["production_trust_bundle"] == "UNCOVERED"
    assert artifact["production_trust_status"] == "UNVERIFIED/UNCOVERED"
    openapi = json.loads((GENERATED / "openapi/foundation.json").read_bytes())
    assert {
        "ContextEnvelope",
        "AuthorizationScope",
        "ResourceFacts",
        "ActionInvocation",
        "RequestBinding",
        "SemanticHeaders",
        "HTTPBody",
        "ReplayRecord",
        "NonceRecord",
        "AsyncContextRecord",
    } <= set(openapi["components"]["schemas"])
    catalog = json.loads(CATALOG.read_bytes())
    for field, domain in {
        "authorization_scope_digest_domain": "omni.foundation.authorization-scope.v1",
        "resource_facts_digest_domain": "omni.foundation.resource-facts.v1",
        "request_binding_digest_domain": "omni.foundation.request-binding.v1",
        "semantic_headers_digest_domain": "omni.foundation.semantic-headers.v1",
        "http_body_digest_domain": "omni.foundation.http-body.v1",
        "async_context_record_digest_domain": "omni.foundation.async-context-record.v1",
        "context_envelope_digest_domain": "omni.foundation.context-envelope.v1",
    }.items():
        assert catalog[field] == domain


def test_snapshot_error_code_registry_includes_reachable_staleness() -> None:
    assert "snapshot_stale" in SNAPSHOT_ERROR_CODES["bootstrap_pin_validate"]
    assert "snapshot_stale" in SNAPSHOT_ERROR_CODES["identity_snapshot_validate"]


def test_snapshot_error_code_registry_includes_reachable_revocation_errors() -> None:
    assert "invalid_request" in SNAPSHOT_ERROR_CODES["revocation_page_apply"]
    assert "cursor_stale" in SNAPSHOT_ERROR_CODES["snapshot_load"]


def test_closed_object_policy_only_allows_partial_objects_inside_conditionals() -> None:
    _check_closed_objects({
        "allOf": [{
            "if": {"type": "object", "properties": {"subject_type": {"const": "MANIFEST"}}},
            "then": {"type": "object", "properties": {"descriptor": {"type": "string"}}},
        }],
    })
    with pytest.raises(ContractError, match="every schema object must be closed"):
        _check_closed_objects({
            "type": "object",
            "properties": {"descriptor": {"type": "string"}},
        })
    with pytest.raises(ContractError, match="every schema object must be closed"):
        _check_closed_objects({
            "then": {
                "type": "object",
                "properties": {
                    "descriptor": {"type": "object", "properties": {"schema": {"type": "string"}}},
                },
            },
        })


def test_registration_snapshot_schema_binds_subject_type_to_descriptor_variant() -> None:
    schema = json.loads((GENERATED / "json-schema/registration-snapshot.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    vectors = json.loads((GENERATED / "vectors/snapshot.json").read_bytes())["vectors"]
    positive = next(
        vector for vector in vectors
        if vector["vector_id"] == "snapshot.registration.accept.complete-coverage"
    )["input"]["value"]
    validator = Draft202012Validator(schema)
    validator.validate(positive)
    descriptors = {
        entry["subject_type"]: entry["descriptor"] for entry in positive["entries"]
    }
    for subject_type, descriptor in descriptors.items():
        wrong = next(
            candidate for kind, candidate in descriptors.items() if kind != subject_type
        )
        invalid = copy.deepcopy(positive)
        next(
            entry for entry in invalid["entries"]
            if entry["subject_type"] == subject_type
        )["descriptor"] = copy.deepcopy(wrong)
        with pytest.raises(ValidationError):
            validator.validate(invalid)
