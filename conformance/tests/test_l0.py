from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

from jsonschema import Draft202012Validator
import pytest

from l0 import (
    EXPECTED_CATALOG_DIGEST,
    FIELDS,
    ComparisonError,
    _recompute_catalog_digest,
    check_registration_facts_semantics,
    compare_problem_results,
    compare_probe_results,
)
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


def test_non_jws_diagnostics_are_not_part_of_closed_five_field_projection():
    values = [item("compatibility.minor-equality-and-exact-features")]
    values[0]["reason"] = "diagnostic only"
    vectors = [vector_for(values[0], operation="compatibility")]
    comparison = compare_probe_results(vectors, values, deepcopy(values))[0]
    assert tuple(comparison["python"]) == FIELDS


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
    assert_comparison_nonzero(tmp_path, [jws_vector(jws_item())], python, typescript, match="seven closed fields")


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
    assert "FC-04B FAIL" in completed.stderr
    assert "Expecting value" in completed.stderr
    assert "artifact digest mismatch" not in completed.stderr
    assert not output.exists()


@pytest.mark.parametrize("self_consistent", [False, True])
def test_synchronized_catalog_and_vector_digest_tamper_fails_cli(tmp_path, self_consistent):
    repository = _temporary_contract_repository(tmp_path)
    generated = repository / "contract/generated"
    catalog_path = generated / "catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    if self_consistent:
        catalog["catalog_version"] = "9.9.9"
        tampered_digest = _recompute_catalog_digest(catalog)
    else:
        tampered_digest = "sha256:" + "0" * 64
    catalog["catalog_digest"] = tampered_digest

    vector_path = generated / "vectors/jcs.json"
    vector_document = json.loads(vector_path.read_text(encoding="utf-8"))
    vector_document["catalog_digest"] = tampered_digest
    vector_path.write_text(json.dumps(vector_document), encoding="utf-8")
    _sync_artifact_sha(catalog, generated, "vectors/jcs.json")
    catalog_path.write_text(json.dumps(catalog), encoding="utf-8")

    output = tmp_path / "synchronized-report.json"
    completed = _run_temporary_l0(repository, output)
    expected_error = "FC-04B baseline" if self_consistent else "independently recomputed identity"
    assert completed.returncode == 1
    assert expected_error in completed.stderr
    assert not output.exists()


@pytest.mark.parametrize("mutation", ["info", "nested", "missing_nested"])
def test_openapi_catalog_digest_binding_tamper_fails_cli(tmp_path, mutation):
    repository = _temporary_contract_repository(tmp_path)
    generated = repository / "contract/generated"
    openapi_path = generated / "openapi/foundation.json"
    openapi_document = json.loads(openapi_path.read_text(encoding="utf-8"))
    if mutation == "info":
        openapi_document["info"]["x-catalog-digest"] = "sha256:" + "0" * 64
    else:
        component_schema = next(iter(openapi_document["components"]["schemas"].values()))
        if mutation == "nested":
            component_schema["x-catalog-digest"] = "sha256:" + "0" * 64
        else:
            del component_schema["x-catalog-digest"]
    openapi_path.write_text(json.dumps(openapi_document), encoding="utf-8")

    catalog_path = generated / "catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    _sync_artifact_sha(catalog, generated, "openapi/foundation.json")
    catalog_path.write_text(json.dumps(catalog), encoding="utf-8")

    output = tmp_path / "openapi-report.json"
    completed = _run_temporary_l0(repository, output)
    assert completed.returncode == 1
    assert "OpenAPI x-catalog-digest bindings mismatch" in completed.stderr
    assert "artifact digest mismatch" not in completed.stderr
    assert not output.exists()


def test_catalog_identity_digest_known_answer():
    catalog_path = Path(__file__).parents[2] / "contract/generated/catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    assert _recompute_catalog_digest(catalog) == "sha256:4cede95d80e2df7bb9921ee820efc0d063a00e9bd700e78eb12aaa0648f190a4"
    assert EXPECTED_CATALOG_DIGEST == "sha256:4cede95d80e2df7bb9921ee820efc0d063a00e9bd700e78eb12aaa0648f190a4"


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


def test_report_schema_is_valid():
    schema = json.loads((Path(__file__).parents[1] / "report.schema.json").read_text())
    Draft202012Validator.check_schema(schema)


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
