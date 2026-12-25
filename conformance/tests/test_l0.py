import base64
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from urllib.parse import quote

from jsonschema import Draft202012Validator
import pytest

import l0
from l0 import (
    ACTOR_ASSERTION_FIELDS,
    ACTOR_CONTEXT_FIELDS,
    ASYNC_CONTEXT_FIELDS,
    CONTEXT_ENVELOPE_FIELDS,
    CONTEXT_ENVELOPE_SOURCE_ID,
    DELEGATION_FIELDS,
    FINAL_POLICY_STAGE,
    FIELDS,
    IDENTITY_SOURCE_ID,
    REPLAY_FIELDS,
    REPOSITORY,
    SNAPSHOT_OPERATIONS,
    SNAPSHOT_SIGNED_OPERATIONS,
    SNAPSHOT_SOURCE_ID,
    SOURCE_ROUTES,
    ComparisonError,
    _identity_normalize,
    check_context_envelope_semantics,
    check_identity_context_semantics,
    check_manifest_semantics,
    check_registration_facts_semantics,
    check_snapshot_semantics,
    compare_problem_results,
    compare_probe_results,
    inspect_catalog,
    _commands,
    _check_final_policy_stage,
    _load_vectors,
    _projection_fields,
    validate_full_coverage,
)
from policy.oracle import runner
from policy.semantic_oracle.reference import evaluate, load_feature_catalog
from isolation import _node_exports


def assert_comparison_nonzero(tmp_path, vectors, python, typescript, *, function="probe", match=None):
    payload = tmp_path / "comparison.json"
    payload.write_text(json.dumps({"function": function, "vectors": vectors, "python": python, "typescript": typescript}))
    command = [
        sys.executable,
        "-c",
        "import json,sys; from l0 import compare_problem_results,compare_probe_results; "
        "d=json.load(open(sys.argv[1])); f={'probe':compare_probe_results,'problem':compare_problem_results}; "
        "f[d['function']](d['vectors'],d['python'],d['typescript'])",
        str(payload),
    ]
    completed = subprocess.run(command, cwd=Path(__file__).parents[1], text=True, capture_output=True)
    assert completed.returncode != 0, completed.stdout
    if match:
        assert match in completed.stderr


def item(vector_id: str, *, accepted: bool = True) -> dict:
    return {
        "vector_id": vector_id,
        "canonical_hex": "00" if accepted else None,
        "digest": "sha256:" + "0" * 64 if accepted else None,
        "accepted": accepted,
        "error_code": None if accepted else "invalid_request",
    }


def vector_for(result: dict, *, operation="digest", constrain_optional=True) -> dict:
    expected = {"accepted": result["accepted"], "error_code": result["error_code"]}
    if constrain_optional:
        expected.update(canonical_hex=result["canonical_hex"], digest=result["digest"])
    return {"vector_id": result["vector_id"], "operation": operation, "input": {}, "expected": expected}


@pytest.mark.parametrize("field,value,both", [
    (field, value, both)
    for field, value in [
        ("canonical_hex", "01"),
        ("digest", "sha256:" + "1" * 64),
        ("accepted", False),
        ("error_code", "integrity_error"),
    ]
    for both in [False, True]
])
def test_every_five_field_mutation_fails(tmp_path, field, value, both):
    python = [item("workload.golden.preimage")]
    typescript = deepcopy(python)
    for target in (python, typescript) if both else (python,):
        if field == "accepted":
            target[0].update(accepted=False, canonical_hex=None, digest=None, error_code="invalid_request")
        else:
            target[0][field] = value
    vectors = [vector_for(item("workload.golden.preimage"))]
    assert_comparison_nonzero(tmp_path, vectors, python, typescript, match=field)


@pytest.mark.parametrize("mutation", ["missing", "extra", "duplicate"])
def test_vector_id_set_mutations_fail(tmp_path, mutation):
    python = [item("a"), item("b", accepted=False)]
    typescript = deepcopy(python)
    vectors = [vector_for(value) for value in python]
    if mutation == "missing":
        python.pop()
    elif mutation == "extra":
        python.append(item("c"))
    else:
        python[1] = deepcopy(python[0])
    assert_comparison_nonzero(tmp_path, vectors, python, typescript, match=mutation)


@pytest.mark.parametrize("field", ["canonical_hex", "digest"])
def test_rejected_empty_projection_is_enforced_on_both_sides(tmp_path, field):
    python = [item("negative", accepted=False)]
    typescript = deepcopy(python)
    value = "00" if field == "canonical_hex" else "sha256:" + "1" * 64
    python[0][field] = typescript[0][field] = value
    vectors = [vector_for(item("negative", accepted=False))]
    assert_comparison_nonzero(tmp_path, vectors, python, typescript, match="empty canonical_hex/digest")


def test_expected_unconstrained_accepted_fields_are_not_forced_to_null():
    values = [item("workload.full-eight-compact-shapes")]
    vectors = [vector_for(values[0], operation="descriptor", constrain_optional=False)]
    comparison = compare_probe_results(vectors, values, deepcopy(values))[0]
    assert comparison["matched"] is True
    assert comparison["python"]["canonical_hex"] == "00"


def test_compatibility_diagnostic_is_excluded_from_closed_five_field_projection():
    values = [item("compatibility.minor-equality-and-exact-features")]
    values[0]["reason"] = "diagnostic only"
    vectors = [vector_for(values[0], operation="compatibility")]
    comparison = compare_probe_results(vectors, values, deepcopy(values))[0]
    assert tuple(comparison["python"]) == FIELDS


def test_unrecognized_ordinary_diagnostic_fails_closed(tmp_path):
    values = [item("manifest.validate")]
    values[0]["unexpected"] = "not part of the contract"
    vectors = [vector_for(values[0], operation="manifest_validate")]
    assert_comparison_nonzero(tmp_path, vectors, values, deepcopy(values), match="closed fields")


def test_digest_not_equal_is_enforced_for_both_sides(tmp_path):
    python = [item("workload.digest.revision-plus-one-changes-digest")]
    typescript = deepcopy(python)
    vector = vector_for(python[0], constrain_optional=False)
    vector["expected"]["digest_not_equal"] = python[0]["digest"]
    assert_comparison_nonzero(tmp_path, [vector], python, typescript, match="forbidden digest")


def test_digest_not_equal_accepts_a_different_digest():
    values = [item("workload.digest.revision-plus-one-changes-digest")]
    vector = vector_for(values[0], constrain_optional=False)
    vector["expected"]["digest_not_equal"] = "sha256:" + "1" * 64
    assert compare_probe_results([vector], values, deepcopy(values))[0]["matched"] is True


def jws_item(vector_id="workload.jws.golden.verify-one", *, operation="workload_jws_verify", accepted=True):
    result = item(vector_id, accepted=accepted)
    result["jws"] = (["compact-one", "compact-two"] if operation == "workload_jws_verify" else ["compact-one"]) if accepted else None
    result["verified_kids"] = (["kid-one", "kid-two"] if operation == "workload_jws_verify" else None) if accepted else None
    return result


def jws_vector(result: dict, *, operation="workload_jws_verify") -> dict:
    vector = vector_for(result, operation=operation)
    if result["accepted"]:
        vector["expected"]["jws"] = result["jws"]
        if operation == "workload_jws_verify":
            vector["expected"]["verified_kids"] = result["verified_kids"]
    return vector


@pytest.mark.parametrize("operation", ["workload_jws_sign", "workload_jws_verify"])
def test_jws_golden_and_cross_language_success(operation):
    values = [jws_item(operation=operation)]
    comparison = compare_probe_results([jws_vector(values[0], operation=operation)], values, deepcopy(values))[0]
    assert comparison["matched"] is True


@pytest.mark.parametrize("field,both", [
    (field, both) for field in ["jws", "verified_kids"] for both in [False, True]
])
def test_jws_golden_array_order_and_values_fail(tmp_path, field, both):
    python = [jws_item()]
    typescript = deepcopy(python)
    for target in (python, typescript) if both else (python,):
        target[0][field] = list(reversed(target[0][field]))
    assert_comparison_nonzero(tmp_path, [jws_vector(jws_item())], python, typescript, match=field)


@pytest.mark.parametrize("mutation,both", [
    (mutation, both)
    for mutation in ["missing_jws", "missing_verified_kids", "extra"]
    for both in [False, True]
])
def test_jws_probe_requires_closed_seven_keys(tmp_path, mutation, both):
    python = [jws_item()]
    typescript = deepcopy(python)
    for target in (python, typescript) if both else (python,):
        if mutation == "missing_jws":
            del target[0]["jws"]
        elif mutation == "missing_verified_kids":
            del target[0]["verified_kids"]
        else:
            target[0]["unexpected"] = None
    assert_comparison_nonzero(tmp_path, [jws_vector(jws_item())], python, typescript, match="closed fields")


@pytest.mark.parametrize("field,value", [
    ("canonical_hex", "00"),
    ("digest", "sha256:" + "0" * 64),
    ("jws", ["compact-one"]),
    ("verified_kids", ["kid-one"]),
])
def test_rejected_jws_cannot_retain_partial_valid_output(tmp_path, field, value):
    python = [jws_item("workload.jws.reject.signature.invalid", accepted=False)]
    typescript = deepcopy(python)
    python[0][field] = typescript[0][field] = value
    vectors = [jws_vector(jws_item("workload.jws.reject.signature.invalid", accepted=False))]
    assert_comparison_nonzero(tmp_path, vectors, python, typescript, match="empty")


def test_accepted_sign_must_have_null_verified_kids(tmp_path):
    python = [jws_item(operation="workload_jws_sign")]
    typescript = deepcopy(python)
    python[0]["verified_kids"] = typescript[0]["verified_kids"] = ["kid-one"]
    vectors = [jws_vector(jws_item(operation="workload_jws_sign"), operation="workload_jws_sign")]
    assert_comparison_nonzero(tmp_path, vectors, python, typescript, match="verified_kids=null")


@pytest.mark.parametrize("operation,field", [
    ("workload_jws_sign", "jws"),
    ("workload_jws_verify", "jws"),
    ("workload_jws_verify", "verified_kids"),
])
def test_accepted_jws_required_arrays_cannot_be_null(tmp_path, operation, field):
    python = [jws_item(operation=operation)]
    typescript = deepcopy(python)
    python[0][field] = typescript[0][field] = None
    vectors = [jws_vector(jws_item(operation=operation), operation=operation)]
    assert_comparison_nonzero(tmp_path, vectors, python, typescript, match="lacks")


def problem_vector(vector_id: str, *, accepted=True, status=400, equivalent_to=None) -> dict:
    expected = {"accepted": accepted, "error_code": None if accepted else "invalid_request", "status": status}
    if equivalent_to is not None:
        expected["equivalent_to"] = equivalent_to
    return {"vector_id": vector_id, "operation": "problem", "input": {}, "expected": expected}


def problem_response(status: int) -> dict:
    return {
        "body": {"status": status, "title": "Problem", "detail": "detail", "instance": "instance"},
        "headers": {"Content-Type": "application/problem+json", "X-Request-Id": "request-1", "X-Contract-Version": "1.0"},
    }


def problem_item(vector: dict) -> dict:
    accepted = vector["expected"]["accepted"]
    return {
        "vector_id": vector["vector_id"],
        "accepted": accepted,
        "error_code": vector["expected"]["error_code"],
        "response": problem_response(vector["expected"]["status"]) if accepted else None,
    }


def problem_fixture():
    vectors = [
        problem_vector("problem.invalid-request"),
        problem_vector("problem.integrity-error", status=409),
        problem_vector("problem.object-not-found", status=404),
        problem_vector("problem.object-forbidden-is-indistinguishable", status=404, equivalent_to="problem.object-not-found"),
        problem_vector("problem.cross-tenant-is-indistinguishable", status=404, equivalent_to="problem.object-not-found"),
        *[problem_vector(f"problem.negative-{index}", accepted=False) for index in range(10)],
    ]
    python = [problem_item(vector) for vector in vectors]
    return vectors, python, deepcopy(python)


def test_complete_problem_regression():
    vectors, python, typescript = problem_fixture()
    result = compare_problem_results(vectors, python, typescript)
    assert result["positive_count"] == 5
    assert result["negative_invalid_request_count"] == 10
    assert len(result["object_level_equivalences"]) == 2


@pytest.mark.parametrize("component", ["body", "headers", "status"])
def test_problem_body_header_and_status_mutations_fail(tmp_path, component):
    vectors, python, typescript = problem_fixture()
    if component == "body":
        python[0]["response"]["body"]["title"] = "changed"
        match = "full response mismatch"
    elif component == "headers":
        python[0]["response"]["headers"]["X-Request-Id"] = "changed"
        match = "full response mismatch"
    else:
        python[0]["response"]["body"]["status"] = 409
        typescript[0]["response"]["body"]["status"] = 409
        match = "Problem status mismatch"
    assert_comparison_nonzero(tmp_path, vectors, python, typescript, function="problem", match=match)


@pytest.mark.parametrize("field", ["accepted", "error_code", "response"])
def test_problem_negative_projection_mutations_fail(tmp_path, field):
    vectors, python, typescript = problem_fixture()
    for values in (python, typescript):
        if field == "accepted":
            values[5]["accepted"] = True
        elif field == "error_code":
            values[5]["error_code"] = "integrity_error"
        else:
            values[5]["response"] = problem_response(400)
    assert_comparison_nonzero(tmp_path, vectors, python, typescript, function="problem")


@pytest.mark.parametrize("vector_id,component", [
    (vector_id, component)
    for vector_id in ["problem.object-forbidden-is-indistinguishable", "problem.cross-tenant-is-indistinguishable"]
    for component in ["body", "headers"]
])
def test_object_level_404_compares_entire_response_on_both_sides(tmp_path, vector_id, component):
    vectors, python, typescript = problem_fixture()
    index = next(index for index, vector in enumerate(vectors) if vector["vector_id"] == vector_id)
    for values in (python, typescript):
        if component == "body":
            values[index]["response"]["body"]["title"] = "distinguishable"
        else:
            values[index]["response"]["headers"]["X-Request-Id"] = "distinguishable"
    assert_comparison_nonzero(tmp_path, vectors, python, typescript, function="problem", match="object-level 404")


@pytest.mark.parametrize("mutation", ["missing", "extra", "duplicate"])
def test_problem_id_set_mutations_fail(tmp_path, mutation):
    vectors, python, typescript = problem_fixture()
    if mutation == "missing":
        python.pop()
    elif mutation == "extra":
        python.append(problem_item(problem_vector("problem.extra")))
    else:
        python[1] = deepcopy(python[0])
    assert_comparison_nonzero(tmp_path, vectors, python, typescript, function="problem")


def _temporary_contract_repository(tmp_path):
    repository = Path(__file__).parents[2]
    temporary_repository = tmp_path / "repository"
    conformance = temporary_repository / "conformance"
    conformance.mkdir(parents=True)
    for filename in ("l0.py", "common.py"):
        shutil.copy2(repository / "conformance" / filename, conformance / filename)
    shutil.copytree(repository / "contract/generated", temporary_repository / "contract/generated")
    provenance = temporary_repository / "contract/provenance"
    provenance.mkdir(parents=True)
    shutil.copy2(
        repository / "contract/provenance/wire-source.json",
        provenance / "wire-source.json",
    )
    profile = temporary_repository / "contract/src/foundation_contract"
    profile.mkdir(parents=True)
    shutil.copy2(
        repository / "contract/src/foundation_contract/generation-profile.json",
        profile / "generation-profile.json",
    )
    source = temporary_repository / "docs/design/foundation/wire-contract.md"
    source.parent.mkdir(parents=True)
    shutil.copy2(repository / "docs/design/foundation/wire-contract.md", source)
    return temporary_repository


def _run_temporary_l0(repository, output):
    return subprocess.run(
        [sys.executable, str(repository / "conformance/l0.py"), "--output", str(output)],
        cwd=repository,
        text=True,
        capture_output=True,
    )


def _sync_artifact_sha(catalog, generated, path):
    artifact = next(artifact for artifact in catalog["artifacts"] if artifact["path"] == path)
    artifact["sha256"] = "sha256:" + hashlib.sha256((generated / path).read_bytes()).hexdigest()


def test_invalid_catalog_openapi_json_fails_cli(tmp_path):
    temporary_repository = _temporary_contract_repository(tmp_path)

    openapi_path = temporary_repository / "contract/generated/openapi/foundation.json"
    openapi_path.write_text("not-json\n", encoding="utf-8")
    catalog_path = temporary_repository / "contract/generated/catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    openapi_artifact = next(artifact for artifact in catalog["artifacts"] if artifact["kind"] == "openapi")
    openapi_artifact["sha256"] = "sha256:" + hashlib.sha256(openapi_path.read_bytes()).hexdigest()
    catalog_path.write_text(json.dumps(catalog), encoding="utf-8")

    output = tmp_path / "l0-report.json"
    completed = _run_temporary_l0(temporary_repository, output)
    assert completed.returncode == 1
    assert "FC/FS-00-L0 FAIL" in completed.stderr
    assert "Expecting value" in completed.stderr
    assert "artifact digest mismatch" not in completed.stderr
    assert not output.exists()


def test_synchronized_catalog_and_vector_digest_tamper_fails_cli(tmp_path):
    repository = _temporary_contract_repository(tmp_path)
    generated = repository / "contract/generated"
    catalog_path = generated / "catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    tampered_identity = {
        "algorithm": "omni.foundation.catalog-machine-identity.v1",
        "digest": "sha256:" + "0" * 64,
    }
    catalog["machine_identity"] = tampered_identity

    vector_path = generated / "vectors/jcs.json"
    vector_document = json.loads(vector_path.read_text(encoding="utf-8"))
    vector_document["machine_identity"] = tampered_identity
    vector_path.write_text(json.dumps(vector_document), encoding="utf-8")
    _sync_artifact_sha(catalog, generated, "vectors/jcs.json")
    catalog_path.write_text(json.dumps(catalog), encoding="utf-8")

    output = tmp_path / "synchronized-report.json"
    completed = _run_temporary_l0(repository, output)
    assert completed.returncode == 1
    assert "independently recomputed Wire identity" in completed.stderr
    assert not output.exists()


@pytest.mark.parametrize("mutation", ["info", "nested", "missing_nested"])
def test_openapi_machine_identity_binding_tamper_fails_cli(tmp_path, mutation):
    repository = _temporary_contract_repository(tmp_path)
    generated = repository / "contract/generated"
    openapi_path = generated / "openapi/foundation.json"
    openapi_document = json.loads(openapi_path.read_text(encoding="utf-8"))
    if mutation == "info":
        openapi_document["info"]["x-machine-identity"] = {
            "algorithm": "omni.foundation.catalog-machine-identity.v1",
            "digest": "sha256:" + "0" * 64,
        }
    else:
        component_schema = next(iter(openapi_document["components"]["schemas"].values()))
        if mutation == "nested":
            component_schema["x-machine-identity"] = {
                "algorithm": "omni.foundation.catalog-machine-identity.v1",
                "digest": "sha256:" + "0" * 64,
            }
        else:
            del component_schema["x-machine-identity"]
    openapi_path.write_text(json.dumps(openapi_document), encoding="utf-8")

    catalog_path = generated / "catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    _sync_artifact_sha(catalog, generated, "openapi/foundation.json")
    catalog_path.write_text(json.dumps(catalog), encoding="utf-8")

    output = tmp_path / "openapi-report.json"
    completed = _run_temporary_l0(repository, output)
    assert completed.returncode == 1
    assert "OpenAPI x-machine-identity bindings mismatch" in completed.stderr
    assert "artifact digest mismatch" not in completed.stderr
    assert not output.exists()


def test_catalog_identity_digest_matches_the_frozen_source_and_artifacts():
    inspected = inspect_catalog()
    assert inspected["machine_identity"]["digest"] == (
        "sha256:a36bd137eac6e9ec0f1c249a6e38bc86030c9099acacd730666c8dfd34fbc9e3"
    )
    assert inspected["generation_profile"]["digest"] == (
        "sha256:eae6266e15837ab6234aaa6108087a73657cd670247e2174907f9f6ea98ae45d"
    )
    assert inspected["provenance_digest"] == (
        "sha256:5ed8a8dc978f854b6baf140489a3404eee9a9231311d5eab3a60721a1cdbeb47"
    )


def test_actual_catalog_inventory_and_source_bindings_are_derived():
    inspected = inspect_catalog()
    assert inspected["schema_count"] == 109
    assert inspected["object_schema_count"] == 104
    assert inspected["title_count"] == 109
    assert inspected["vector_file_count"] == 13
    assert inspected["artifact_count"] == 123
    assert len(inspected["artifact_digests"]) == inspected["artifact_count"]
    assert inspected["source"]["file_sha256"] == inspected["source"]["actual_sha256"]
    assert inspected["machine_identity"] == inspected["catalog"]["machine_identity"]
    assert inspected["generation_profile"] == inspected["catalog"]["generation_profile"]
    assert inspected["openapi_summary"] == {
        "component_count": 109,
        "component_defs_count": 98,
        "component_id_count": 0,
        "component_ref_count": 4188,
        "draft_2020_12_validated": True,
        "document_root_refs_validated": True,
    }


def test_prose_change_without_sidecar_refresh_fails_provenance(tmp_path):
    repository = _temporary_contract_repository(tmp_path)
    source = repository / "docs/design/foundation/wire-contract.md"
    source.write_bytes(source.read_bytes() + b"\n")
    with pytest.raises(ComparisonError, match="provenance sidecar differs"):
        inspect_catalog(repository)


def test_common_types_time_pattern_must_explicitly_exclude_year_zero(tmp_path):
    repository = _temporary_contract_repository(tmp_path)
    generated = repository / "contract/generated"
    schema_path = generated / "json-schema/common-types.json"
    document = json.loads(schema_path.read_text())
    document["$defs"]["time"]["pattern"] = document["$defs"]["time"]["pattern"].replace("(?!0000)", "")
    schema_path.write_text(json.dumps(document), encoding="utf-8")
    catalog_path = generated / "catalog.json"
    catalog = json.loads(catalog_path.read_text())
    _sync_artifact_sha(catalog, generated, "json-schema/common-types.json")
    catalog_path.write_text(json.dumps(catalog), encoding="utf-8")
    with pytest.raises(ComparisonError, match="exclude year 0000"):
        inspect_catalog(repository)


@pytest.mark.parametrize("mutation", ["nonempty_fragment", "invalid_schema", "local_ref"])
def test_openapi_component_schema_regressions_fail(tmp_path, mutation):
    repository = _temporary_contract_repository(tmp_path)
    generated = repository / "contract/generated"
    openapi_path = generated / "openapi/foundation.json"
    document = json.loads(openapi_path.read_text())
    component = document["components"]["schemas"]["Manifest"]
    if mutation == "nonempty_fragment":
        component["$id"] = "https://omni.foundation/schemas/manifest.json#fragment"
        match = "non-empty fragment"
    elif mutation == "invalid_schema":
        component["type"] = "not-a-json-schema-type"
        match = "not a valid Draft 2020-12 schema"
    else:
        component["properties"]["schema"]["$ref"] = "#/$defs/string"
        match = "document root"
    openapi_path.write_text(json.dumps(document), encoding="utf-8")
    catalog_path = generated / "catalog.json"
    catalog = json.loads(catalog_path.read_text())
    _sync_artifact_sha(catalog, generated, "openapi/foundation.json")
    catalog_path.write_text(json.dumps(catalog), encoding="utf-8")
    with pytest.raises(ComparisonError, match=match):
        inspect_catalog(repository)


def test_run_l0_prepares_typescript_build_before_invoking_python():
    runner = Path(__file__).parents[1] / "run-l0.sh"
    syntax = subprocess.run(["bash", "-n", str(runner)], text=True, capture_output=True)
    assert syntax.returncode == 0, syntax.stderr
    script = runner.read_text(encoding="utf-8")
    npm_ci = script.index("npm ci --ignore-scripts --no-audit --no-fund")
    npm_build = script.index("npm run build")
    l0 = script.index('python "$HERE/l0.py"')
    assert 'cd "$HERE/../sdks/typescript"' in script
    assert npm_ci < npm_build < l0
    assert Path(__file__).parents[2].joinpath("sdks/typescript/src").is_dir()


def _registration_vector(
    vector_id,
    operation,
    *,
    accepted,
    error_code=None,
    manifest_state="ACTIVE",
    workload_state="ACTIVE",
):
    expected = {"accepted": accepted, "error_code": error_code}
    if accepted:
        expected.update(canonical_hex="00", digest="sha256:" + "0" * 64)
    return {
        "vector_id": vector_id,
        "operation": operation,
        "input": {"value": {"manifest": {"state": manifest_state}, "workload": {"state": workload_state}}},
        "expected": expected,
    }


def _registration_vectors():
    vectors = []
    for state in ("ACCEPTED", "ACTIVE", "DISABLED", "REVOKED"):
        suffix = state.lower()
        vectors.append(_registration_vector(
            f"registration.read.manifest.{suffix}", "registration_facts_read",
            accepted=True, manifest_state=state,
        ))
    for state in ("ACCEPTED", "ACTIVE", "DISABLED", "REVOKED"):
        suffix = state.lower()
        accepted = state == "ACTIVE"
        vectors.append(_registration_vector(
            f"registration.execute.manifest.{suffix}", "registration_facts_execute",
            accepted=accepted, error_code=None if accepted else "forbidden", manifest_state=state,
        ))
    for state in ("DISABLED", "REVOKED"):
        suffix = state.lower()
        vectors.append(_registration_vector(
            f"registration.read.workload.{suffix}", "registration_facts_read",
            accepted=True, workload_state=state,
        ))
        vectors.append(_registration_vector(
            f"registration.execute.workload.{suffix}", "registration_facts_execute",
            accepted=False, error_code="forbidden", workload_state=state,
        ))
    vectors.append(_registration_vector(
        "registration.read.workload.accepted-unknown", "registration_facts_read",
        accepted=False, error_code="invalid_request", workload_state="ACCEPTED",
    ))
    invalid_ids = (
        "registration.read.manifest.unknown-state",
        "registration.read.manifest.missing-state",
        "registration.read.workload.missing-state",
        "registration.read.extra-microfrontends",
        "registration.read.manifest.extra-field",
        "registration.read.manifest-binding-digest-syntax",
        "registration.read.facts-digest-syntax",
        "registration.read.workload-binding-id-syntax",
    )
    vectors.extend(
        _registration_vector(vector_id, "registration_facts_read", accepted=False, error_code="invalid_request")
        for vector_id in invalid_ids
    )
    integrity_ids = (
        "registration.read.digest-mismatch",
        "registration.read.manifest-binding-mismatch",
        "registration.read.workload-binding-mismatch",
    )
    vectors.extend(
        _registration_vector(vector_id, "registration_facts_read", accepted=False, error_code="integrity_error")
        for vector_id in integrity_ids
    )
    vectors.append(_registration_vector(
        "registration.execute.digest-mismatch", "registration_facts_execute",
        accepted=False, error_code="integrity_error",
    ))
    assert len(vectors) == 25
    return vectors


def test_registration_facts_semantic_inventory():
    check_registration_facts_semantics(_registration_vectors())


@pytest.mark.parametrize("mutation", ["duplicate", "disabled_read", "disabled_execute", "workload_accepted", "answer_boundary"])
def test_registration_facts_semantic_inventory_fails_closed(mutation):
    vectors = _registration_vectors()
    if mutation == "duplicate":
        vectors[1]["vector_id"] = vectors[0]["vector_id"]
    elif mutation == "disabled_read":
        vectors[2]["input"]["value"]["manifest"]["state"] = "UNKNOWN"
    elif mutation == "disabled_execute":
        vectors[6]["expected"] = {"accepted": True, "error_code": None, "canonical_hex": "00", "digest": "sha256:" + "0" * 64}
    elif mutation == "workload_accepted":
        vectors[12]["expected"]["error_code"] = "forbidden"
    else:
        del vectors[0]["expected"]["canonical_hex"]
    with pytest.raises(ComparisonError):
        check_registration_facts_semantics(vectors)


def _actual_manifest_vectors():
    inspected = inspect_catalog()
    artifact = next(
        item for item in inspected["vector_artifacts"]
        if item["source_id"] == "vectors.manifest.v1"
    )
    document = json.loads((inspected["catalog_path"].parent / artifact["path"]).read_text())
    return document["vectors"]


def test_manifest_semantic_inventory_is_exact():
    check_manifest_semantics(_actual_manifest_vectors())


@pytest.mark.parametrize(
    "mutation",
    [
        "operation_count", "submission_status", "approval_partial", "module_namespace",
        "event_namespace", "optional_key_thumbprints", "milliseconds", "crit_b64", "module_namespace_ownership",
        "event_property_schema", "event_segment",
    ],
)
def test_manifest_semantic_inventory_fails_closed(mutation):
    vectors = deepcopy(_actual_manifest_vectors())
    if mutation == "operation_count":
        vectors[0]["operation"] = "manifest_set_validate"
    elif mutation == "submission_status":
        vector = next(item for item in vectors if item["operation"] == "manifest_submission" and item["expected"]["accepted"])
        vector["expected"]["status"] = "REJECTED"
    elif mutation == "approval_partial":
        vector = next(item for item in vectors if item["operation"] == "approval_request_derive" and not item["expected"]["accepted"])
        vector["expected"]["payload_digest"] = "sha256:" + "0" * 64
    elif mutation == "module_namespace":
        vector = next(item for item in vectors if item["vector_id"] == "manifest.accept.base")
        del vector["input"]["value"]["module_namespace"]
    elif mutation == "event_namespace":
        vector = next(item for item in vectors if item["vector_id"] == "manifest.accept.base")
        vector["input"]["value"]["events"][0]["event_type"] = "com.other.docs.created"
    elif mutation == "optional_key_thumbprints":
        vector = next(item for item in vectors if item["vector_id"] == "manifest.accept.optional-key-thumbprints")
        vector["input"]["value"]["workload"]["key_thumbprints"] = ["unexpected"]
    elif mutation == "milliseconds":
        vector = next(item for item in vectors if item["vector_id"] == "manifest.accept.created-at-milliseconds")
        vector["input"]["value"]["created_at"] = "2026-11-23T10:00:00Z"
    elif mutation == "crit_b64":
        vector = next(item for item in vectors if item["vector_id"] == "manifest.reject.b64-false")
        vector["expected"]["accepted"] = True
        vector["expected"]["error_code"] = None
    elif mutation == "module_namespace_ownership":
        vector = next(item for item in vectors if item["vector_id"] == "manifest.accept.owned-namespaces")
        ownership = next(
            item for item in vector["input"]["namespace_ownerships"]
            if item["namespace"] == vector["input"]["value"]["module_namespace"]
        )
        ownership["owner_publisher_id"] = "pub_other"
    elif mutation == "event_property_schema":
        vector = next(item for item in vectors if item["vector_id"] == "manifest.reject.event-property-string")
        vector["expected"]["accepted"] = True
        vector["expected"]["error_code"] = None
    else:
        vector = next(item for item in vectors if item["vector_id"] == "manifest.accept.event-type-63-byte-suffix")
        vector["input"]["value"]["events"][0]["event_type"] += "a"
    with pytest.raises(ComparisonError):
        check_manifest_semantics(vectors)


def _actual_identity_vectors():
    inspected = inspect_catalog()
    artifact = next(
        item for item in inspected["vector_artifacts"]
        if item["source_id"] == IDENTITY_SOURCE_ID
    )
    document = json.loads(
        (inspected["catalog_path"].parent / artifact["path"]).read_text(encoding="utf-8")
    )
    return document["vectors"]


def test_identity_semantic_inventory_is_exact():
    vectors = _actual_identity_vectors()
    accepted = sum(vector["expected"]["accepted"] for vector in vectors)
    assert (len(vectors), accepted, len(vectors) - accepted) == (64, 14, 50)
    operation_counts = {}
    accepted_counts = {}
    for vector in vectors:
        operation_counts[vector["operation"]] = operation_counts.get(vector["operation"], 0) + 1
        if vector["expected"]["accepted"]:
            accepted_counts[vector["operation"]] = accepted_counts.get(vector["operation"], 0) + 1
    assert operation_counts == {
        "actor_assertion_digest": 3,
        "actor_assertion_verify": 7,
        "actor_context_validate": 3,
        "delegation_validate": 27,
        "execution_context_digest": 3,
        "external_subject_digest": 10,
        "field_projection_digest": 5,
        "principal_context_digest": 6,
    }
    assert accepted_counts == {
        "actor_assertion_digest": 1,
        "actor_assertion_verify": 1,
        "actor_context_validate": 2,
        "delegation_validate": 3,
        "execution_context_digest": 1,
        "external_subject_digest": 1,
        "field_projection_digest": 2,
        "principal_context_digest": 3,
    }
    check_identity_context_semantics(vectors)


@pytest.mark.parametrize(
    "mutation",
    [
        "duplicate_id",
        "missing_vector",
        "operation",
        "execution_reference",
        "assertion_self_digest",
        "assertion_issuer",
        "caller_only_reference",
        "delegation_expand",
        "trust_tuple",
        "signer_workload",
        "delegation_revoke",
    ],
)
def test_identity_semantic_inventory_fails_closed(mutation):
    vectors = deepcopy(_actual_identity_vectors())
    if mutation == "duplicate_id":
        vectors[1]["vector_id"] = vectors[0]["vector_id"]
    elif mutation == "missing_vector":
        vectors.pop()
    elif mutation == "operation":
        vectors[0]["operation"] = "execution_context_digest"
    elif mutation == "execution_reference":
        vector = next(item for item in vectors if item["vector_id"] == "identity.execution.accept.complete")
        vector["input"]["value"]["assertion_reference"] = None
    elif mutation == "assertion_self_digest":
        vector = next(item for item in vectors if item["vector_id"] == "identity.actor-assertion.accept.digest")
        vector["input"]["value"]["assertion_digest"] = "sha256:" + "0" * 64
    elif mutation == "assertion_issuer":
        vector = next(item for item in vectors if item["vector_id"] == "identity.actor-assertion-verify.accept.base")
        vector["expected"]["actor_assertion_reference"]["actor_issuer"] = "https://forged.example.test"
    elif mutation == "caller_only_reference":
        vector = next(item for item in vectors if item["vector_id"] == "identity.actor-context.accept.caller-only")
        vector["input"]["value"]["execution"]["assertion_reference"] = {
            "actor_issuer": "https://issuer.actor.example.test",
            "actor_issuer_key_thumbprint": "A" * 43,
            "assertion_digest": "sha256:" + "0" * 64,
        }
    elif mutation == "delegation_expand":
        vector = next(item for item in vectors if item["vector_id"] == "identity.delegation.accept.two-hop")
        vector["input"]["grants"][1]["allowed_actions"].append("urn:omni:action:foundation:delete")
    elif mutation == "trust_tuple":
        vector = next(item for item in vectors if item["vector_id"] == "identity.delegation.accept.same-workload-new-key")
        next(iter(vector["input"]["test_only_proof_trust"]["keys"].values())).pop("signer_workload_id")
    elif mutation == "signer_workload":
        vector = next(item for item in vectors if item["vector_id"] == "identity.delegation.accept.same-workload-new-key")
        parent_workload = vector["input"]["grants"][0]["delegate_workload_id"]
        key = next(
            item for item in vector["input"]["test_only_proof_trust"]["keys"].values()
            if item["signer_workload_id"] == parent_workload
        )
        key["signer_workload_id"] = "workload-forged"
    else:
        vector = next(item for item in vectors if item["vector_id"] == "identity.delegation.accept.two-hop")
        vector["input"]["current_states"][1]["state"] = "REVOKED"
    with pytest.raises(ComparisonError):
        check_identity_context_semantics(vectors)


@pytest.mark.parametrize(
    "operation,fields",
    [
        ("actor_context_validate", ACTOR_CONTEXT_FIELDS),
        ("actor_assertion_verify", ACTOR_ASSERTION_FIELDS),
        ("delegation_validate", DELEGATION_FIELDS),
    ],
)
def test_identity_operation_projections_are_closed(operation, fields):
    value = item("identity.accept", accepted=True)
    if operation == "actor_context_validate":
        value.update(actor_context_digest="sha256:" + "1" * 64, execution_digest="sha256:" + "2" * 64)
    elif operation == "actor_assertion_verify":
        value.update(
            actor_assertion_reference={"actor_issuer": "https://issuer.test"},
            actor_context_digest="sha256:" + "1" * 64,
            execution_digest="sha256:" + "2" * 64,
            verified_kid="kid-one",
        )
    else:
        value.update(
            chain_digest="sha256:" + "1" * 64,
            chain_refs=[{"delegation_id": "delegation-root"}],
            remaining_depth=1,
        )
    vector = vector_for(value, operation=operation, constrain_optional=False)
    comparison = compare_probe_results([vector], [value], deepcopy([value]))[0]
    assert tuple(comparison["python"]) == FIELDS + fields


def test_identity_normalization_preserves_opaque_extension_array_order():
    value = {
        "extensions": {
            "acme.identity": {
                "audience": ["second", "first"],
                "fields": ["z", "a"],
                "org_unit_ids": ["org-b", "org-a"],
            }
        },
        "audience": ["https://z.test", "https://a.test"],
    }
    normalized = _identity_normalize(value)
    assert normalized["extensions"] == value["extensions"]
    assert normalized["audience"] == ["https://a.test", "https://z.test"]


@pytest.mark.parametrize("operation,field", [
    ("actor_context_validate", "actor_context_digest"),
    ("actor_assertion_verify", "actor_assertion_reference"),
    ("delegation_validate", "chain_refs"),
])
def test_identity_projection_rejects_rejected_side_effects(tmp_path, operation, field):
    proxy = item("identity.reject", accepted=False)
    projection = {
        "actor_context_validate": {"actor_context_digest": None, "execution_digest": None},
        "actor_assertion_verify": {
            "actor_assertion_reference": None,
            "actor_context_digest": None,
            "execution_digest": None,
            "verified_kid": None,
        },
        "delegation_validate": {"chain_digest": None, "chain_refs": None, "remaining_depth": None},
    }[operation]
    proxy.update(projection)
    proxy[field] = {} if field == "actor_assertion_reference" else [] if field == "chain_refs" else "sha256:" + "0" * 64
    vector = vector_for(proxy, operation=operation, constrain_optional=False)
    vector["expected"] = {"accepted": False, "error_code": "invalid_request"}
    assert_comparison_nonzero(tmp_path, [vector], [proxy], [deepcopy(proxy)], match="must be empty")


def _actual_snapshot_vectors():
    inspected = inspect_catalog()
    artifact = next(
        item for item in inspected["vector_artifacts"]
        if item["source_id"] == SNAPSHOT_SOURCE_ID
    )
    document = json.loads(
        (inspected["catalog_path"].parent / artifact["path"]).read_text(encoding="utf-8")
    )
    assert document["test_only"] is True
    assert document["production_trust_bundle"] == "UNCOVERED"
    return document["vectors"]


def test_snapshot_semantic_inventory_is_exact():
    vectors = _actual_snapshot_vectors()
    accepted = sum(vector["expected"]["accepted"] for vector in vectors)
    assert (len(vectors), accepted, len(vectors) - accepted) == (98, 24, 74)
    operation_counts = {}
    for vector in vectors:
        operation_counts[vector["operation"]] = operation_counts.get(vector["operation"], 0) + 1
    assert set(operation_counts) == set(SNAPSHOT_OPERATIONS)
    assert len(operation_counts) == 16
    check_snapshot_semantics(vectors)
    # A four-state regression (T01) stays intact next to the S06 inventory.
    registration_document = json.loads((REPOSITORY / "contract/generated/vectors/registration-facts.json").read_text(encoding="utf-8"))
    registration = registration_document["vectors"]
    states = {
        (vector["input"].get("value") or {}).get("manifest", {}).get("state")
        for vector in registration
    } - {None}
    assert {"ACCEPTED", "ACTIVE", "DISABLED", "REVOKED"} <= states
    assert len(registration) == 25


@pytest.mark.parametrize(
    "mutation",
    ["missing_negative", "wrong_code", "accepted_with_output", "rejected_with_output", "unrouted_operation"],
)
def test_snapshot_semantic_inventory_fails_closed(mutation):
    vectors = deepcopy(_actual_snapshot_vectors())
    by_id = {vector["vector_id"]: vector for vector in vectors}
    if mutation == "missing_negative":
        vectors[:] = [vector for vector in vectors if vector["vector_id"] != "snapshot.bootstrap.reject.self-signed-root"]
    elif mutation == "wrong_code":
        by_id["snapshot.load.reject.offline-restart-without-anchor"]["expected"]["error_code"] = "invalid_request"
    elif mutation == "accepted_with_output":
        by_id["snapshot.trust-bundle.accept.current"]["expected"].pop("verified_kid")
    elif mutation == "rejected_with_output":
        by_id["snapshot.org-unit.reject.cross-tenant"]["expected"]["digest"] = "sha256:" + "0" * 64
    else:
        vectors.append({**deepcopy(by_id["snapshot.trust-bundle.accept.current"]), "vector_id": "snapshot.extra", "operation": "policy_bundle_validate"})
    with pytest.raises(ComparisonError):
        check_snapshot_semantics(vectors)


@pytest.mark.parametrize(
    "operation,extra",
    [(operation, ("verified_kid",)) for operation in sorted(SNAPSHOT_SIGNED_OPERATIONS)]
    + [(operation, ()) for operation in sorted(SNAPSHOT_OPERATIONS - SNAPSHOT_SIGNED_OPERATIONS - {"revocation_page_apply"})]
    + [("revocation_page_apply", ("next_cursor",))],
)
def test_snapshot_operation_projections_are_closed(operation, extra):
    value = item("snapshot.accept", accepted=True)
    if extra == ("verified_kid",):
        value["verified_kid"] = "attest-key-1"
    elif extra == ("next_cursor",):
        value["canonical_hex"] = None
        value["digest"] = None
        value["next_cursor"] = "rev:caller:acme:portal:2"
    vector = vector_for(value, operation=operation, constrain_optional=False)
    comparison = compare_probe_results([vector], [value], deepcopy([value]))[0]
    assert tuple(comparison["python"]) == FIELDS + extra
    assert _projection_fields(operation) == FIELDS + extra


def test_snapshot_route_executes_both_language_probes():
    inspected = inspect_catalog()
    artifact = next(item for item in inspected["vector_artifacts"] if item["source_id"] == SNAPSHOT_SOURCE_ID)
    route = SOURCE_ROUTES[SNAPSHOT_SOURCE_ID]
    assert route["adapter"] == "snapshot"
    assert route["operations"] == set(SNAPSHOT_OPERATIONS)
    python_command, typescript_command = _commands(
        route["adapter"],
        catalog_path=inspected["catalog_path"],
        vector_path=inspected["catalog_path"].parent / artifact["path"],
        artifacts={"typescript_probe": REPOSITORY / "sdks/typescript/dist/conformance.js"},
    )
    assert python_command[1].endswith("sdks/python/examples/snapshot.py")
    assert typescript_command[1].endswith("dist/conformance.js")


def _actual_context_vectors():
    inspected = inspect_catalog()
    artifact = next(
        item for item in inspected["vector_artifacts"]
        if item["source_id"] == CONTEXT_ENVELOPE_SOURCE_ID
    )
    document = json.loads(
        (inspected["catalog_path"].parent / artifact["path"]).read_text(encoding="utf-8")
    )
    return inspected["catalog"], document["vectors"]


def test_context_envelope_semantic_inventory_is_exact():
    catalog, vectors = _actual_context_vectors()
    accepted = sum(vector["expected"]["accepted"] for vector in vectors)
    assert (len(vectors), accepted, len(vectors) - accepted) == (58, 16, 42)
    check_context_envelope_semantics(vectors, catalog)


@pytest.mark.parametrize(
    "mutation",
    [
        "duplicate",
        "missing",
        "side_effect",
        "body_bytes",
        "body_rejection",
        "scope_digest_input",
        "replay_owner",
        "nonce_owner",
        "async_scope_digest",
        "accepted_async_scope_digest",
        "restore_without_actor",
        "verify_with_actor",
        "action_seal_bypass",
        "null_to_nonnull_restore",
        "content_type_limit",
        "credential_alias",
        "numericdate_overflow",
        "structural_header",
        "structural_extension",
        "session_revision",
        "delegation_depth",
        "digest_domain",
    ],
)
def test_context_envelope_semantic_inventory_fails_closed(mutation):
    catalog, vectors = _actual_context_vectors()
    vectors = deepcopy(vectors)
    if mutation == "duplicate":
        vectors[1]["vector_id"] = vectors[0]["vector_id"]
    elif mutation == "missing":
        vectors.pop()
    elif mutation == "side_effect":
        vectors[0]["forbidden_side_effects"].append("business_write")
    elif mutation == "body_bytes":
        vector = next(item for item in vectors if item["vector_id"] == "context.http-body.raw-bytes.accept")
        vector["expected"]["digest"] = "sha256:" + "0" * 64
    elif mutation == "body_rejection":
        vector = next(item for item in vectors if item["vector_id"] == "context.request-binding.reject.body-tamper")
        vector["expected"]["accepted"] = True
        vector["expected"]["error_code"] = None
    elif mutation == "scope_digest_input":
        vector = next(item for item in vectors if item["vector_id"] == "context.async-context.reject-scope-digest")
        vector["input"]["value"].pop("scope_digest")
    elif mutation == "replay_owner":
        vector = next(item for item in vectors if item["vector_id"] == "context.replay.local-read.reject-replay")
        vector["input"]["records"][0]["purpose"] = "FENCE"
    elif mutation == "nonce_owner":
        vector = next(item for item in vectors if item["vector_id"] == "context.nonce.reject-replay")
        vector["input"]["records"][0]["jti"] = "context-request-one"
    elif mutation == "async_scope_digest":
        vector = next(item for item in vectors if item["vector_id"] == "context.async-context.reject-scope-digest")
        vector["input"]["value"].pop("scope_digest")
    elif mutation == "accepted_async_scope_digest":
        vector = next(item for item in vectors if item["vector_id"] == "context.async-context.accept")
        vector["input"]["value"]["scope_digest"] = "sha256:" + "0" * 64
    elif mutation == "restore_without_actor":
        vector = next(item for item in vectors if item["vector_id"] == "context.async-context.accept")
        vector["input"].pop("current_actor")
    elif mutation == "verify_with_actor":
        vector = next(item for item in vectors if item["vector_id"] == "context.async-context.verify.accept")
        vector["input"]["current_actor"] = vectors[0]["input"]
    elif mutation == "action_seal_bypass":
        vector = next(item for item in vectors if item["vector_id"] == "context.action-invocation.accept")
        vector["input"]["expected_scope"] = {}
    elif mutation == "null_to_nonnull_restore":
        vector = next(item for item in vectors if item["vector_id"] == "context.async-context.reject-add-delegation")
        vector["input"]["value"]["actor"]["execution"]["delegation"] = vector["input"]["current_actor"]["execution"]["delegation"]
    elif mutation == "content_type_limit":
        vector = next(item for item in vectors if item["vector_id"] == "context.http-body.reject-content-type-over-256")
        vector["input"]["content_type"] = "a" * 256
    elif mutation == "credential_alias":
        vector = next(item for item in vectors if item["vector_id"] == "context.semantic-headers.reject-auth-token-name")
        vector["input"]["headers"] = {"accept": ["application/json"]}
    elif mutation == "numericdate_overflow":
        vector = next(item for item in vectors if item["vector_id"] == "context.envelope.reject-numericdate-overflow")
        vector["input"]["jws"] = next(
            item["input"]["jws"] for item in vectors if item["vector_id"] == "context.envelope.accept"
        )
    elif mutation == "structural_header":
        vector = next(item for item in vectors if item["vector_id"] == "context.semantic-headers.reject-structural-credential-name")
        vector["input"]["headers"] = {"accept": ["application/json"]}
    elif mutation == "structural_extension":
        vector = next(item for item in vectors if item["vector_id"] == "context.envelope.reject-extension-structural-credential-key")
        vector["input"]["jws"] = next(
            item["input"]["jws"] for item in vectors if item["vector_id"] == "context.envelope.accept"
        )
    elif mutation == "session_revision":
        vector = next(item for item in vectors if item["vector_id"] == "context.async-context.reject-session-revision-change")
        vector["input"]["current_actor"]["execution"]["session"]["session_revision"] = vector["input"]["value"]["actor"]["execution"]["session"]["session_revision"]
    elif mutation == "delegation_depth":
        vector = next(item for item in vectors if item["vector_id"] == "context.async-context.reject-delegation-depth-change")
        vector["input"]["current_actor"]["execution"]["delegation"]["remaining_depth"] = vector["input"]["value"]["actor"]["execution"]["delegation"]["remaining_depth"]
    else:
        vector = next(item for item in vectors if item["vector_id"] == "context.semantic-headers.accept")
        vector["expected"]["digest"] = "sha256:" + "0" * 64
    with pytest.raises(ComparisonError):
        check_context_envelope_semantics(vectors, catalog)


@pytest.mark.parametrize(
    "operation,fields,extra",
    [
        ("context_envelope_validate", CONTEXT_ENVELOPE_FIELDS, {
            "jti": "context-request",
            "raw_envelope_digest": "sha256:" + "1" * 64,
            "request_binding_digest": "sha256:" + "2" * 64,
            "scope_digest": "sha256:" + "3" * 64,
            "verified_kid": "context-envelope-test1",
        }),
        ("replay_consume", REPLAY_FIELDS, {"jti": None}),
        ("async_context_validate", ASYNC_CONTEXT_FIELDS, {
            "record_digest": "sha256:" + "4" * 64,
            "verified_kid": "async-record-test1",
        }),
        ("async_context_restore", ASYNC_CONTEXT_FIELDS, {
            "record_digest": "sha256:" + "4" * 64,
            "verified_kid": "async-record-test1",
        }),
    ],
)
def test_context_operation_projections_are_closed(operation, fields, extra):
    value = item("context.accept")
    if operation == "context_envelope_validate":
        value.update(canonical_hex=None, digest=None)
    value.update(extra)
    vector = vector_for(value, operation=operation, constrain_optional=False)
    comparison = compare_probe_results([vector], [value], deepcopy([value]))[0]
    assert tuple(comparison["python"]) == FIELDS + fields


def test_context_reported_fields_must_not_mix_across_operations(tmp_path):
    value = item("context.accept")
    value.update(canonical_hex=None, digest=None, record_digest="sha256:" + "1" * 64)
    vector = vector_for(value, operation="context_envelope_validate", constrain_optional=False)
    assert_comparison_nonzero(
        tmp_path,
        [vector],
        [value],
        [deepcopy(value)],
        match="closed fields",
    )


@pytest.mark.parametrize("size", [1, 2, 7])
def test_probe_comparison_generalizes_over_document_sizes(size):
    python = [item(f"digest-{index}") for index in range(size)]
    vectors = [vector_for(value) for value in python]
    result = compare_probe_results(vectors, python, deepcopy(python))
    assert len(result) == size
    assert all(comparison["matched"] for comparison in result)


def test_mixed_operation_projection_keeps_operation_specific_closed_outputs():
    standard = item("manifest.validate")
    submission = {**item("manifest.submission"), "status": "IDEMPOTENT"}
    approval = {**item("approval.derive"), "operation_digest": "sha256:" + "1" * 64, "payload_digest": "sha256:" + "2" * 64}
    jws = jws_item("workload.jws.verify")
    values = [standard, submission, approval, jws]
    vectors = [
        vector_for(standard, operation="manifest_validate"),
        {**vector_for(submission, operation="manifest_submission"), "expected": {**vector_for(submission, operation="manifest_submission")["expected"], "status": "IDEMPOTENT"}},
        {**vector_for(approval, operation="approval_request_derive"), "expected": {**vector_for(approval, operation="approval_request_derive")["expected"], "operation_digest": approval["operation_digest"], "payload_digest": approval["payload_digest"]}},
        jws_vector(jws),
    ]
    result = compare_probe_results(vectors, values, deepcopy(values))
    assert [tuple(comparison["python"]) for comparison in result] == [
        tuple(values[0]),
        tuple(values[1]),
        tuple(values[2]),
        tuple(values[3]),
    ]


@pytest.mark.parametrize(
    "operation,field,value",
    [
        ("manifest_submission", "status", "ACCEPTED"),
        ("approval_request_derive", "operation_digest", "sha256:" + "1" * 64),
        ("approval_request_derive", "payload_digest", "sha256:" + "2" * 64),
    ],
)
def test_rejected_operation_specific_outputs_must_be_empty(tmp_path, operation, field, value):
    result = item("rejected", accepted=False)
    if operation == "manifest_submission":
        result["status"] = None
    else:
        result.update(operation_digest=None, payload_digest=None)
    vector = vector_for(result, operation=operation)
    python = [deepcopy(result)]
    python[0][field] = value
    assert_comparison_nonzero(tmp_path, [vector], python, [deepcopy(result)], match="must be empty")


def test_unknown_or_incompatible_source_route_fails_closed():
    values = [item("manifest.validate")]
    vectors = [vector_for(values[0], operation="manifest_validate")]
    with pytest.raises(ComparisonError, match="unknown vector source route"):
        compare_probe_results(vectors, values, deepcopy(values), source_id="vectors.unknown.v1")
    with pytest.raises(ComparisonError, match="not routed"):
        compare_probe_results(vectors, values, deepcopy(values), source_id="vectors.jcs.v1")


def test_report_schema_is_valid():
    schema = json.loads((Path(__file__).parents[1] / "report.schema.json").read_text())
    Draft202012Validator.check_schema(schema)


def test_report_schema_freezes_every_closed_projection():
    schema = json.loads((Path(__file__).parents[1] / "report.schema.json").read_text())
    projection = schema["properties"]["test_profile"]["properties"]["closed_projections"]
    assert projection["additionalProperties"] is False
    assert len(projection["required"]) == 82
    assert set(projection["required"]) == set(projection["properties"])
    values = {
        operation: list(projection["properties"][operation]["const"])
        for operation in projection["required"]
    }
    validator = Draft202012Validator({"$defs": schema["$defs"], **projection})
    assert validator.is_valid(values)

    missing = deepcopy(values)
    missing.pop(projection["required"][0])
    assert not validator.is_valid(missing)

    forged = deepcopy(values)
    forged["UnrelatedPlaceholder"] = ["vector_id", "accepted", "error_code", "response"]
    assert not validator.is_valid(forged)

    tampered = deepcopy(values)
    tampered[projection["required"][0]].append("unexpected_projection")
    assert not validator.is_valid(tampered)


def test_report_schema_closes_artifact_and_source_expectations():
    schema = json.loads((Path(__file__).parents[1] / "report.schema.json").read_text())
    assert schema["$defs"]["artifactIdentity"]["additionalProperties"] is False
    assert schema["$defs"]["schemaArtifact"]["additionalProperties"] is False
    assert schema["$defs"]["vectorArtifact"]["additionalProperties"] is False
    assert schema["$defs"]["sourceExpected"]["additionalProperties"] is False


def test_report_schema_rejects_stale_s04_identity():
    schema = json.loads((Path(__file__).parents[1] / "report.schema.json").read_text())
    assert not Draft202012Validator(schema["properties"]["report_schema_version"]).is_valid("5.2.0")
    assert not Draft202012Validator(schema["properties"]["scope"]).is_valid(
        "S04 ContextEnvelope/AuthorizationScope catalog-driven Python and TypeScript L0"
    )
    kit_schema = {"$defs": schema["$defs"], **schema["properties"]["kit"]}
    stale_kit = {
        "name": "S04-L0",
        "version": "0.4.0",
        "implementation": {
            "algorithm": "path-sha256-v1",
            "digest": "0" * 64,
            "files": [{"path": "stale", "sha256": "0" * 64}],
        },
    }
    assert not Draft202012Validator(kit_schema).is_valid(stale_kit)
    profile = schema["properties"]["test_profile"]["properties"]
    assert not Draft202012Validator(profile["requirement"]).is_valid("S04/OP305")


def _final_policy_stage_report():
    return {
        "status": "PASS",
        "stage": "S05-06",
        "implemented_operation_count": 18,
        "runnable_operations": [f"operation-{index}" for index in range(18)],
        "dispatcher_callable_count": 18,
        "future_operation_count": 0,
        "stage_owned_case_count": 314,
        "fixture_count": 534,
        "effects": {"side_effect_count": 0},
        "cases": [{"case_id": f"case-{index}"} for index in range(314)],
    }


@pytest.mark.parametrize(
    "mutation,match",
    [
        ({"stage": "S05-05"}, "final Policy stage drift"),
        ({"stage_owned_case_count": 313}, "stage_owned_case_count"),
        ({"fixture_count": 533}, "fixture_count"),
        ({"future_operation_count": 1}, "future_operation_count"),
        ({"dispatcher_callable_count": 17}, "dispatcher callable count"),
        ({"effects": {"side_effect_count": 1}}, "side_effect_count"),
    ],
)
def test_final_policy_stage_drift_fails(monkeypatch, mutation, match):
    cases = [
        {
            "case_id": f"case-{index}",
            "oracle_controls": {"injected_ms": 0} if index < 18 else {},
        }
        for index in range(314)
    ]
    monkeypatch.setattr(runner, "stage_oracle_cases", lambda *args, **kwargs: cases)
    report = _final_policy_stage_report()
    report.update(mutation)
    with pytest.raises(ComparisonError, match=match):
        _check_final_policy_stage(report)


def test_final_policy_control_case_drift_fails(monkeypatch):
    cases = [
        {
            "case_id": f"case-{index}",
            "oracle_controls": {"injected_ms": 0} if index < 19 else {},
        }
        for index in range(314)
    ]
    monkeypatch.setattr(runner, "stage_oracle_cases", lambda *args, **kwargs: cases)
    with pytest.raises(ComparisonError, match="excluded_control_case_count"):
        _check_final_policy_stage(_final_policy_stage_report())


def _full_coverage_inputs():
    inspected = inspect_catalog()
    catalog_path = inspected["catalog_path"]
    catalog = inspected["catalog"]
    vector_documents = {
        artifact["source_id"]: (
            artifact,
            _load_vectors(catalog_path, artifact, catalog),
        )
        for artifact in inspected["vector_artifacts"]
    }
    policy = {
        "runnable_operations": catalog["policy_operation_registry"]["stage_allowlists"]["S05-06"]
    }
    return inspected, vector_documents, policy


@pytest.mark.parametrize(
    "mutation,match",
    [
        ("missing", "missing=1"),
        ("duplicate", "duplicate=1"),
        ("unknown", "unresolved mappings"),
        ("shell", "shells="),
        ("count", "authority differs"),
    ],
)
def test_full_coverage_rejects_incomplete_duplicate_unknown_and_shell(tmp_path, mutation, match):
    inspected, vector_documents, policy = _full_coverage_inputs()
    coverage = json.loads(l0.FULL_COVERAGE_PATH.read_text(encoding="utf-8"))
    if mutation == "missing":
        coverage["objects"].pop()
    elif mutation == "duplicate":
        coverage["objects"].append(deepcopy(coverage["objects"][0]))
    elif mutation == "unknown":
        coverage["objects"][0]["schemas"].append("schema.unknown.v1")
    elif mutation == "shell":
        coverage["objects"][0].update(schemas=[], operations=[], vector_sources=[])
    else:
        coverage["authority"]["catalog_artifact_count"] = 122
    path = tmp_path / "full-coverage.json"
    path.write_text(json.dumps(coverage), encoding="utf-8")
    with pytest.raises(ComparisonError, match=match):
        validate_full_coverage(
            REPOSITORY,
            inspected,
            vector_documents,
            policy,
            coverage_path=path,
        )


@pytest.mark.parametrize(
    "mutation,match",
    [
        ("placeholder", "authoritative object IDs differ"),
        ("swap", "schema-title"),
        ("no-intersection", "vector-source-no-operation-intersection"),
    ],
)
def test_full_coverage_rejects_forged_ids_swapped_mappings_and_unrelated_sources(
    tmp_path, mutation, match
):
    inspected, vector_documents, policy = _full_coverage_inputs()
    coverage = json.loads(l0.FULL_COVERAGE_PATH.read_text(encoding="utf-8"))
    if mutation == "placeholder":
        coverage["objects"][0]["id"] = "UnrelatedPlaceholder"
    elif mutation == "swap":
        manifest = next(item for item in coverage["objects"] if item["id"] == "Manifest")
        workload = next(
            item for item in coverage["objects"] if item["id"] == "WorkloadDescriptor"
        )
        for field in ("schemas", "operations", "vector_sources"):
            manifest[field], workload[field] = workload[field], manifest[field]
    else:
        dimensions = next(
            item for item in coverage["objects"] if item["id"] == "UsageDimensions"
        )
        dimensions["vector_sources"] = ["vectors.compatibility.v1"]
    path = tmp_path / "full-coverage.json"
    path.write_text(json.dumps(coverage), encoding="utf-8")
    with pytest.raises(ComparisonError, match=match):
        validate_full_coverage(
            REPOSITORY,
            inspected,
            vector_documents,
            policy,
            coverage_path=path,
        )


def test_full_coverage_schema_only_nested_objects_are_explicit():
    coverage = json.loads(l0.FULL_COVERAGE_PATH.read_text(encoding="utf-8"))
    schema_only = {
        item["id"]: tuple(item["schemas"])
        for item in coverage["objects"]
        if not item["operations"] and not item["vector_sources"]
    }
    assert schema_only == l0.FINAL_SCHEMA_ONLY_OBJECTS


def test_final_catalog_inventory_count_drift_fails(tmp_path):
    repository = _temporary_contract_repository(tmp_path)
    generated = repository / "contract/generated"
    catalog_path = generated / "catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    catalog["artifacts"].pop()
    catalog["artifact_identities"] = [
        {field: artifact[field] for field in l0.ARTIFACT_IDENTITY_FIELDS}
        for artifact in catalog["artifacts"]
    ]
    catalog_path.write_text(json.dumps(catalog), encoding="utf-8")
    with pytest.raises(ComparisonError, match="catalog inventory differs"):
        inspect_catalog(repository)


def test_node_export_parser_includes_runtime_functions_but_not_types():
    source = b"""
export function registrationFactsDigest(value) { return value; }
export async function validateRegistrationFacts(value) { return value; }
export interface RegistrationFactsValidationOptions { value: unknown; }
export type RegistrationFacts = unknown;
export type { ProblemDetails } from "./_generated/index.js";
export { canonicalize } from "./json.js";
"""
    assert _node_exports(source) == {
        "registrationFactsDigest",
        "validateRegistrationFacts",
        "canonicalize",
    }


POLICY_MODULES = {"contract": "foundation_contract", "python": "foundation_sdk"}
# OP443: an accepted vector without a fixture clock injection, rejected only
# because a loaded host let the real monotonic clock pass the 50-ms deadline.
L0_ACCEPTED_CASE = "case.rel-bundle-provenance-context"
# Same operation, deadline limit+1: the fixture injects 51 ms and must keep it.
L0_DEADLINE_CASE = "case.budget.s05-04.deadline-plus-one.policy_bundle_provenance_validate"


def _policy_stage_fixture(case_id):
    """Return one S05-04 case, its fixture and the fixture's verified raw bytes."""
    oracle = Path(__file__).parents[1] / "policy/oracle"
    index = json.loads((oracle / "fixture-index.json").read_text(encoding="utf-8"))
    fixtures = {fixture["fixture_id"]: fixture for fixture in index["fixtures"]}
    for filename in runner.STAGE_CASE_FILES["S05-04"]:
        cases = json.loads((oracle / "cases" / filename).read_text(encoding="utf-8"))["cases"]
        for case in cases:
            if case["case_id"] == case_id:
                fixture = fixtures[case["fixture_id"]]
                raw = base64.b64decode(fixture["raw_base64"], validate=True)
                assert "sha256:" + hashlib.sha256(raw).hexdigest() == fixture["input_sha256"]
                return case, fixture, raw
    raise AssertionError(f"{case_id} is not an S05-04 stage-owned case")


def _dispatch_python_with_real_clock_past_deadline(label, raw):
    """Call the public entry once in a subprocess on the production clock path.

    ``_TEST_CLOCK`` stays ``None``, so the public wrapper calls the private
    ``_execute_policy_operation(raw)`` without a clock. The private function is
    wrapped so that this default clock advances one second per reading, the
    way a loaded host makes the real monotonic clock pass the deadline; the
    public entry, the public request and the product sources stay untouched.
    """
    source = """
import base64, importlib, json, sys
module = importlib.import_module(sys.argv[1])
policy = importlib.import_module(sys.argv[1] + ".policy")
original = policy._execute_policy_operation

def execute_with_slow_clock(raw_bytes, *, clock=None):
    if clock is None:
        ticks = iter([0.0, 1.0])
        clock = lambda: next(ticks, 1.0)
    return original(raw_bytes, clock=clock)

policy._execute_policy_operation = execute_with_slow_clock
assert policy._TEST_CLOCK is None
print(json.dumps(module.execute_policy_operation(base64.b64decode(sys.argv[2], validate=True))))
"""
    command = (
        ["uv", "run", "--project", str(REPOSITORY / "contract"), "--frozen", "python"]
        if label == "contract"
        else [sys.executable]
    )
    env = dict(
        os.environ,
        PYTHONPATH=os.pathsep.join([str(REPOSITORY / "contract/src"), str(REPOSITORY / "sdks/python/src")]),
        PYTHONDONTWRITEBYTECODE="1",
    )
    completed = subprocess.run(
        [*command, "-c", source, POLICY_MODULES[label], base64.b64encode(raw).decode("ascii")],
        cwd=REPOSITORY,
        env=env,
        text=True,
        capture_output=True,
    )
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


def _typescript_real_clock_past_deadline(monkeypatch):
    # The dispatcher's control item keeps this real clock: every reading jumps
    # one second, so parse, schema and semantic work always miss the deadline.
    monkeypatch.setenv(
        "NODE_OPTIONS",
        "--import=data:text/javascript," + quote("let t=0;performance.now=()=>(t+=1000);"),
    )


@pytest.mark.parametrize("label", ["contract", "python", "typescript"])
def test_l0_policy_clock_keeps_accepted_vector_when_real_time_exceeds_deadline(label, monkeypatch):
    case, fixture, raw = _policy_stage_fixture(L0_ACCEPTED_CASE)
    assert fixture["oracle_controls"] == {}
    assert case["expected"]["accepted"] is True and case["expected"]["error_code"] is None
    item = {"raw": raw, "injected_ms": None, "fault": None}
    l0_item = l0.l0_policy_dispatch_items([item])[0]
    assert l0_item["injected_ms"] == 0

    if label == "typescript":
        _typescript_real_clock_past_deadline(monkeypatch)
        # One dispatcher run: the control item reads the jumping real clock,
        # the L0 item gets the frozen clock.
        control, observed = runner._dispatch_many_typescript_observed(REPOSITORY, [item, l0_item])["records"]
    else:
        control = {"result": _dispatch_python_with_real_clock_past_deadline(label, raw)}
        observed = runner._dispatch_many_python_observed(REPOSITORY, POLICY_MODULES[label], [l0_item])["records"][0]

    # Control: on the production clock path the same request misses the deadline.
    assert control["result"]["accepted"] is False
    assert control["result"]["error_code"] == "invalid_request"
    # L0: the frozen clock keeps the accepted result independent of host load.
    assert observed["result"]["accepted"] is True
    assert observed["result"]["error_code"] is None
    assert observed["result"]["digest"] == case["expected"]["digest"]
    assert observed["side_effects"] == []


@pytest.mark.parametrize("label", ["contract", "python", "typescript"])
def test_l0_policy_clock_keeps_deadline_rejection_deterministic(label):
    deadline_case, deadline_fixture, deadline_raw = _policy_stage_fixture(L0_DEADLINE_CASE)
    assert deadline_case["operation"] == "policy_bundle_provenance_validate"
    assert deadline_fixture["oracle_controls"]["budget_key"] == "deadline_ms"
    injected = deadline_fixture["oracle_controls"]["injected_monotonic_elapsed_ms"]
    assert injected == 51
    accepted_case, _, accepted_raw = _policy_stage_fixture(L0_ACCEPTED_CASE)
    assert accepted_case["operation"] == deadline_case["operation"]

    # The fixture's own injection survives the L0 policy unchanged, and it also
    # applies to a request that is accepted when its clock stays at 0 ms.
    items = l0.l0_policy_dispatch_items([
        {"raw": deadline_raw, "injected_ms": injected, "fault": None},
        {"raw": accepted_raw, "injected_ms": injected, "fault": None},
    ])
    assert [policy_item["injected_ms"] for policy_item in items] == [51, 51]
    if label == "typescript":
        records = runner._dispatch_many_typescript_observed(REPOSITORY, items)["records"]
    else:
        records = runner._dispatch_many_python_observed(REPOSITORY, POLICY_MODULES[label], items)["records"]
    assert [(record["result"]["accepted"], record["result"]["error_code"]) for record in records] == [
        (False, "invalid_request"),
        (False, "invalid_request"),
    ]


def test_l0_policy_clock_applies_to_run_stage_dispatch_items_and_restores_on_return(monkeypatch):
    received = []
    fakes = {}
    for name in l0.POLICY_STAGE_DISPATCHERS:
        fakes[name] = lambda repository, *args, name=name: received.append((name, args[-1])) or {"records": []}
        monkeypatch.setattr(runner, name, fakes[name])

    def run_stage(stage, *, repository):
        assert all(getattr(runner, name) is not fake for name, fake in fakes.items())
        # Same call shape as the real stage runner: module-level dispatchers.
        runner._dispatch_many_python_observed(repository, "foundation_contract", [{"raw": b"", "injected_ms": None}])
        runner._dispatch_many_python_observed(repository, "foundation_sdk", [{"raw": b"", "injected_ms": None}, {"raw": b"", "injected_ms": 51}])
        runner._dispatch_many_typescript_observed(repository, [{"raw": b"", "injected_ms": None}])
        return {"stage": stage}

    monkeypatch.setattr(runner, "run_stage", run_stage)
    assert l0.run_policy_stage("S05-04") == {"stage": "S05-04"}
    assert received == [
        ("_dispatch_many_python_observed", [{"raw": b"", "injected_ms": 0}]),
        ("_dispatch_many_python_observed", [{"raw": b"", "injected_ms": 0}, {"raw": b"", "injected_ms": 51}]),
        ("_dispatch_many_typescript_observed", [{"raw": b"", "injected_ms": 0}]),
    ]
    assert all(getattr(runner, name) is fake for name, fake in fakes.items())


@pytest.mark.parametrize("mutation", ["added", "renamed"])
def test_l0_policy_clock_rejects_unknown_observed_dispatcher_before_run_stage(
    monkeypatch, mutation
):
    originals = {
        name: getattr(runner, name) for name in l0.POLICY_STAGE_DISPATCHERS
    }
    called = []

    def run_stage(stage, *, repository):
        called.append((stage, repository))
        return {"stage": stage}

    monkeypatch.setattr(runner, "run_stage", run_stage)
    if mutation == "added":
        monkeypatch.setattr(
            runner,
            "_dispatch_many_future_observed",
            lambda *args, **kwargs: None,
            raising=False,
        )
    else:
        monkeypatch.delattr(runner, "_dispatch_many_typescript_observed")
        monkeypatch.setattr(
            runner,
            "_dispatch_many_typescript_observed_v2",
            lambda *args, **kwargs: None,
            raising=False,
        )

    with pytest.raises(ComparisonError, match="stage runner observed dispatchers drifted"):
        l0.run_policy_stage("S05-04")

    assert called == []
    for name, original in originals.items():
        if mutation == "renamed" and name == "_dispatch_many_typescript_observed":
            assert not hasattr(runner, name)
        else:
            assert getattr(runner, name) is original


@pytest.mark.parametrize("raises", [False, True], ids=["return", "exception"])
def test_l0_policy_clock_restores_original_dispatcher_bindings(monkeypatch, raises):
    originals = {
        name: getattr(runner, name) for name in l0.POLICY_STAGE_DISPATCHERS
    }
    stage_error = RuntimeError("stage failed")

    def run_stage(stage, *, repository):
        assert all(getattr(runner, name) is not original for name, original in originals.items())
        if raises:
            raise stage_error
        return {"stage": stage, "repository": repository}

    monkeypatch.setattr(runner, "run_stage", run_stage)
    if raises:
        with pytest.raises(RuntimeError) as exc_info:
            l0.run_policy_stage("S05-04")
        assert exc_info.value is stage_error
    else:
        assert l0.run_policy_stage("S05-04") == {
            "stage": "S05-04",
            "repository": l0.REPOSITORY,
        }

    assert all(getattr(runner, name) is original for name, original in originals.items())


# ---- OP498: AND/OR operand order must agree across the four ends ----


def _op498_public_rbac_compile_payload() -> dict:
    index = json.loads(
        (REPOSITORY / "conformance/policy/oracle/fixture-index.json").read_text(encoding="utf-8")
    )
    items = index["fixtures"] if isinstance(index, dict) and "fixtures" in index else index
    fixture = next(item for item in items if item.get("fixture_id") == "policy.rbac.compile.accept.public")
    return json.loads(base64.b64decode(fixture["raw_base64"]))


def _op498_membership(values) -> dict:
    return {
        "op": "IN",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING_SET", "value": list(values)},
        ],
    }


def _op498_verdict(result: dict) -> str:
    return "accept" if result.get("accepted") else f"reject:{result.get('error_code')}"


def _op498_oracle_verdict(request: dict, catalog) -> str:
    result = evaluate(
        "rbac_compile",
        {
            "scope": deepcopy(request["scope"]),
            "policy_revision": deepcopy(request["policy_revision"]),
            "evaluated_at": request["effective_now"],
            "role_definitions": deepcopy(request["role_definitions"]),
            "role_bindings": deepcopy(request["role_bindings"]),
        },
        feature_catalog=catalog,
    )
    return "accept" if result.accepted else f"reject:{result.error_code}"


def _op498_cases():
    payload = _op498_public_rbac_compile_payload()

    def request_with(conditions):
        request = deepcopy(payload)
        request["role_definitions"][0]["permissions"][0]["conditions"] = conditions
        return request

    declared = _op498_membership(["z", "a"])
    other = _op498_membership(["m"])
    canonical = _op498_membership(["a", "z"])
    single = _op498_membership(["a"])
    subtree = {"op": "OR", "args": [deepcopy(declared), deepcopy(other)]}
    later = {"op": "OR", "args": [_op498_membership(["m"]), _op498_membership(["n"])]}
    unsorted_subtree = {"op": "OR", "args": [_op498_membership(["m"]), deepcopy(declared)]}
    outer_partner = {"op": "OR", "args": [_op498_membership(["m"]), _op498_membership(["zz"])]}

    cases = [
        ("case0-unmodified-control", deepcopy(payload), "accept"),
        ("case1-declared-AB", request_with({"op": "AND", "args": [declared, other]}), "accept"),
        ("case2-declared-BA", request_with({"op": "AND", "args": [other, declared]}), "reject:invalid_request"),
        ("case3-canonical-control", request_with({"op": "AND", "args": [canonical, other]}), "accept"),
        ("case4-duplicate-operands", request_with({"op": "AND", "args": [single, single]}), "reject:invalid_request"),
        ("case1-declared-AB-or", request_with({"op": "OR", "args": [declared, other]}), "accept"),
        ("case2-declared-BA-or", request_with({"op": "OR", "args": [other, declared]}), "reject:invalid_request"),
        ("case3-canonical-control-or", request_with({"op": "OR", "args": [canonical, other]}), "accept"),
        ("case4-duplicate-operands-or", request_with({"op": "OR", "args": [single, single]}), "reject:invalid_request"),
        ("subtree-declared-AB", request_with({"op": "AND", "args": [subtree, later]}), "accept"),
        ("subtree-declared-BA", request_with({"op": "AND", "args": [later, subtree]}), "reject:invalid_request"),
        ("subtree-unsorted-nested", request_with({"op": "AND", "args": [unsorted_subtree, outer_partner]}), "reject:invalid_request"),
        ("normalized-duplicate-AB", request_with({"op": "AND", "args": [canonical, declared]}), "reject:invalid_request"),
        ("normalized-duplicate-BA", request_with({"op": "AND", "args": [declared, canonical]}), "reject:invalid_request"),
    ]
    return cases


def test_and_or_operand_order_agrees_across_contract_python_typescript_and_oracle():
    catalog = load_feature_catalog()
    cases = _op498_cases()
    raws = [
        json.dumps(request, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        for _, request, _ in cases
    ]
    contract = runner._dispatch_many_python(REPOSITORY, "foundation_contract", raws)
    python = runner._dispatch_many_python(REPOSITORY, "foundation_sdk", raws)
    typescript = runner._dispatch_many_typescript(REPOSITORY, raws)
    for (name, request, expected), contract_result, python_result, typescript_result in zip(
        cases, contract, python, typescript, strict=True
    ):
        observed = {
            "contract_python": _op498_verdict(contract_result),
            "python_sdk": _op498_verdict(python_result),
            "typescript": _op498_verdict(typescript_result),
            "semantic_oracle": _op498_oracle_verdict(request, catalog),
        }
        assert set(observed.values()) == {expected}, (name, observed)
