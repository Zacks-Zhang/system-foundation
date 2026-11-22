from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from typing import Any

from jsonschema import Draft202012Validator
import rfc8785

from common import prepare_artifacts, artifact_metadata, run, sha256


HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent
FIELDS = ("vector_id", "canonical_hex", "digest", "accepted", "error_code")
JWS_FIELDS = ("jws", "verified_kids")
EXPECTED_COUNTS = {
    "jcs.json": 16,
    "compatibility.json": 11,
    "problem.json": 15,
    "workload-registration.json": 28,
    "registration-facts.json": 25,
    "workload-registration-jws.json": 75,
}
JWS_FILENAME = "workload-registration-jws.json"
REGISTRATION_FILENAME = "registration-facts.json"
EXPECTED_CATALOG_DIGEST = "sha256:4cede95d80e2df7bb9921ee820efc0d063a00e9bd700e78eb12aaa0648f190a4"
CATALOG_DIGEST_ALGORITHM = "artifact-identities-rfc8785-sha256-v1"
CATALOG_DIGEST_SCOPE = "catalog identity only; artifact content hashes are excluded to avoid a hash cycle"
ARTIFACT_IDENTITY_FIELDS = ("path", "kind", "source_id", "contract_version")
CRITICAL = {"workload.golden.preimage", "workload.digest.known-answer"}
PROBLEM_HEADERS = {"Content-Type", "X-Request-Id", "X-Contract-Version"}
UNCOVERED = [
    "生产 TrustBundle/bootstrap 与真实密钥管理",
    "registration_revision 首次分配值、并发与恢复分配规则",
    "真实 RegistrationFacts/Fence/Core 组件及完整 L2/L3 互操作",
    "生产部署清单、启动、真实副作用与生产准入",
    "生产安全、性能、灾备与容量验证",
    "签名发布、包仓库发布与供应链准入",
]


class ComparisonError(RuntimeError):
    pass


def _json(command: list[str], *, cwd: Path = REPOSITORY, env: dict[str, str] | None = None) -> Any:
    return json.loads(run(command, cwd=cwd, env=env))


def _five(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or any(field not in value for field in FIELDS):
        raise ComparisonError(f"probe item lacks required five fields: {value!r}")
    result = {field: value[field] for field in FIELDS}
    if not isinstance(result["vector_id"], str) or not result["vector_id"]:
        raise ComparisonError("vector_id must be a non-empty string")
    if not isinstance(result["accepted"], bool):
        raise ComparisonError(f"accepted must be boolean: {result['vector_id']}")
    for field in ("canonical_hex", "digest", "error_code"):
        if result[field] is not None and not isinstance(result[field], str):
            raise ComparisonError(f"{field} must be a string or null: {result['vector_id']}")
    if not result["accepted"] and (result["canonical_hex"] is not None or result["digest"] is not None):
        raise ComparisonError(f"rejected result must have empty canonical_hex/digest: {result['vector_id']}")
    return result


def _jws(value: Any) -> dict[str, Any]:
    fields = set(FIELDS + JWS_FIELDS)
    if not isinstance(value, dict) or set(value) != fields:
        raise ComparisonError(f"JWS probe item must have exactly seven closed fields: {value!r}")
    result = {**_five(value), **{field: value[field] for field in JWS_FIELDS}}
    for field in JWS_FIELDS:
        projection = result[field]
        if projection is not None and (
            not isinstance(projection, list)
            or not all(isinstance(item, str) for item in projection)
        ):
            raise ComparisonError(f"{field} must be a string array or null: {result['vector_id']}")
    if not result["accepted"] and any(result[field] is not None for field in JWS_FIELDS):
        raise ComparisonError(f"rejected JWS result must have empty JWS projections: {result['vector_id']}")
    return result


def _indexed(values: Any, side: str, *, jws: bool) -> dict[str, dict[str, Any]]:
    if not isinstance(values, list):
        raise ComparisonError(f"{side} probe output must be an array")
    result = {}
    for value in values:
        item = _jws(value) if jws else _five(value)
        vector_id = item["vector_id"]
        if vector_id in result:
            raise ComparisonError(f"{side} duplicate vector ID: {vector_id}")
        result[vector_id] = item
    return result


def _compare_expected(item: dict[str, Any], vector: dict[str, Any], side: str, *, jws: bool) -> None:
    vector_id = vector["vector_id"]
    expected = vector.get("expected")
    if not isinstance(expected, dict) or not isinstance(expected.get("accepted"), bool):
        raise ComparisonError(f"source expected is invalid: {vector_id}")
    if expected.get("error_code") is not None and not isinstance(expected["error_code"], str):
        raise ComparisonError(f"source expected error_code is invalid: {vector_id}")
    for field in ("accepted", "error_code"):
        if item[field] != expected[field]:
            raise ComparisonError(
                f"{side} source expected mismatch: {vector_id} field={field} "
                f"expected={expected[field]!r} actual={item[field]!r}"
            )
    for field in ("canonical_hex", "digest"):
        if field in expected and item[field] != expected[field]:
            raise ComparisonError(
                f"{side} source expected mismatch: {vector_id} field={field} "
                f"expected={expected[field]!r} actual={item[field]!r}"
            )
    if "digest_not_equal" in expected and item["digest"] == expected["digest_not_equal"]:
        raise ComparisonError(f"{side} forbidden digest matched: {vector_id}")
    if not jws:
        return
    operation = vector["operation"]
    if item["accepted"]:
        if item["jws"] is None:
            raise ComparisonError(f"{side} accepted JWS result lacks jws: {vector_id}")
        if operation == "workload_jws_sign" and item["verified_kids"] is not None:
            raise ComparisonError(f"{side} accepted sign result must have verified_kids=null: {vector_id}")
        if operation == "workload_jws_verify" and item["verified_kids"] is None:
            raise ComparisonError(f"{side} accepted verify result lacks verified_kids: {vector_id}")
    for field in JWS_FIELDS:
        if field in expected and item[field] != expected[field]:
            raise ComparisonError(
                f"{side} JWS golden mismatch: {vector_id} field={field} "
                f"expected={expected[field]!r} actual={item[field]!r}"
            )


def compare_probe_results(
    vectors: list[dict[str, Any]], python_values: Any, typescript_values: Any
) -> list[dict[str, Any]]:
    if not isinstance(vectors, list) or not all(isinstance(vector, dict) for vector in vectors):
        raise ComparisonError("source vectors must be an array of objects")
    expected_ids = [vector.get("vector_id") for vector in vectors]
    if any(not isinstance(vector_id, str) or not vector_id for vector_id in expected_ids):
        raise ComparisonError("source vector IDs must be non-empty strings")
    if len(expected_ids) != len(set(expected_ids)):
        raise ComparisonError("source vectors contain duplicate IDs")
    operations = [vector.get("operation") for vector in vectors]
    if any(not isinstance(operation, str) for operation in operations):
        raise ComparisonError("source vector operations must be strings")
    jws = any(operation.startswith("workload_jws_") for operation in operations)
    if jws and not all(operation.startswith("workload_jws_") for operation in operations):
        raise ComparisonError("JWS and non-JWS vectors cannot share one probe projection")
    python = _indexed(python_values, "python", jws=jws)
    typescript = _indexed(typescript_values, "typescript", jws=jws)
    expected = set(expected_ids)
    for side, values in (("python", python), ("typescript", typescript)):
        missing = sorted(expected - values.keys())
        extra = sorted(values.keys() - expected)
        if missing or extra or len(values) != len(expected_ids):
            raise ComparisonError(f"{side} vector IDs differ; missing={missing}, extra={extra}")
    comparisons = []
    mismatches = []
    for vector in vectors:
        vector_id = vector["vector_id"]
        for side, item in (("python", python[vector_id]), ("typescript", typescript[vector_id])):
            _compare_expected(item, vector, side, jws=jws)
        matched = python[vector_id] == typescript[vector_id]
        comparison = {
            "vector_id": vector_id,
            "operation": vector["operation"],
            "critical": vector_id in CRITICAL,
            "source_expected": dict(vector["expected"]),
            "python": python[vector_id],
            "typescript": typescript[vector_id],
            "expected_matched": {"python": True, "typescript": True},
            "cross_language_matched": matched,
            "matched": matched,
        }
        comparisons.append(comparison)
        if not matched:
            mismatches.append(comparison)
    if mismatches:
        raise ComparisonError("cross-language probe mismatches: " + json.dumps(mismatches, ensure_ascii=False))
    return comparisons


def check_registration_facts_semantics(vectors: list[dict[str, Any]]) -> None:
    """Independently pin the RegistrationFacts state machine before running either SDK."""

    if len(vectors) != 25:
        raise ComparisonError(f"RegistrationFacts expected 25 vectors, got {len(vectors)}")
    ids = [vector.get("vector_id") for vector in vectors]
    if any(not isinstance(vector_id, str) or not vector_id for vector_id in ids) or len(ids) != len(set(ids)):
        raise ComparisonError("RegistrationFacts vector IDs must be 25 unique non-empty strings")
    accepted = sum(vector["expected"]["accepted"] is True for vector in vectors)
    rejected = len(vectors) - accepted
    if (accepted, rejected) != (7, 18):
        raise ComparisonError(f"RegistrationFacts expected 7 accepted and 18 rejected, got {accepted}/{rejected}")
    errors = {
        vector["expected"]["error_code"]
        for vector in vectors
        if not vector["expected"]["accepted"]
    }
    if errors != {"invalid_request", "integrity_error", "forbidden"}:
        raise ComparisonError(f"RegistrationFacts rejection classes differ: {sorted(errors)}")
    by_id = {vector["vector_id"]: vector for vector in vectors}
    manifest_states = ("ACCEPTED", "ACTIVE", "DISABLED", "REVOKED")
    read_states = set()
    for state in manifest_states:
        suffix = state.lower()
        read = by_id.get(f"registration.read.manifest.{suffix}")
        execute = by_id.get(f"registration.execute.manifest.{suffix}")
        if read is None or execute is None:
            raise ComparisonError(f"RegistrationFacts missing manifest {state} read/execute pair")
        if read["operation"] != "registration_facts_read" or read["input"]["value"]["manifest"]["state"] != state:
            raise ComparisonError(f"RegistrationFacts manifest {state} read input/operation mismatch")
        if read["expected"]["accepted"] is not True or read["expected"]["error_code"] is not None:
            raise ComparisonError(f"RegistrationFacts manifest {state} must be readable")
        read_states.add(read["input"]["value"]["manifest"]["state"])
        if execute["operation"] != "registration_facts_execute" or execute["input"]["value"]["manifest"]["state"] != state:
            raise ComparisonError(f"RegistrationFacts manifest {state} execute input/operation mismatch")
        expected = execute["expected"]
        if state == "ACTIVE":
            if expected["accepted"] is not True or expected["error_code"] is not None:
                raise ComparisonError("RegistrationFacts only ACTIVE manifest must execute")
        elif expected["accepted"] is not False or expected["error_code"] != "forbidden":
            raise ComparisonError(f"RegistrationFacts manifest {state} execution must be forbidden")
    if read_states != set(manifest_states):
        raise ComparisonError(f"RegistrationFacts manifest read states differ: {sorted(read_states)}")
    for state in ("DISABLED", "REVOKED"):
        suffix = state.lower()
        read = by_id.get(f"registration.read.workload.{suffix}")
        execute = by_id.get(f"registration.execute.workload.{suffix}")
        if read is None or execute is None:
            raise ComparisonError(f"RegistrationFacts missing workload {state} read/execute pair")
        if read["input"]["value"]["workload"]["state"] != state or execute["input"]["value"]["workload"]["state"] != state:
            raise ComparisonError(f"RegistrationFacts workload {state} input mismatch")
        if read["expected"]["accepted"] is not True or read["expected"]["error_code"] is not None:
            raise ComparisonError(f"RegistrationFacts workload {state} must be readable")
        if execute["expected"]["accepted"] is not False or execute["expected"]["error_code"] != "forbidden":
            raise ComparisonError(f"RegistrationFacts workload {state} execution must be forbidden")
    accepted_workload = by_id.get("registration.read.workload.accepted-unknown")
    if (
        accepted_workload is None
        or accepted_workload["input"]["value"]["workload"]["state"] != "ACCEPTED"
        or accepted_workload["expected"]["accepted"] is not False
        or accepted_workload["expected"]["error_code"] != "invalid_request"
    ):
        raise ComparisonError("RegistrationFacts workload ACCEPTED must be invalid_request")
    for vector in vectors:
        expected = vector["expected"]
        has_answers = "canonical_hex" in expected or "digest" in expected
        if expected["accepted"] != has_answers:
            raise ComparisonError(f"RegistrationFacts canonical/digest answer boundary mismatch: {vector['vector_id']}")
        if expected["accepted"] and not all(expected.get(field) for field in ("canonical_hex", "digest")):
            raise ComparisonError(f"RegistrationFacts accepted vector lacks canonical/digest: {vector['vector_id']}")


def _problem_index(values: Any, side: str) -> dict[str, dict[str, Any]]:
    if not isinstance(values, list):
        raise ComparisonError(f"{side} Problem output must be an array")
    result = {}
    for item in values:
        if not isinstance(item, dict) or not isinstance(item.get("vector_id"), str):
            raise ComparisonError(f"invalid {side} Problem item")
        if item["vector_id"] in result:
            raise ComparisonError(f"{side} duplicate Problem ID: {item['vector_id']}")
        if set(item) != {"vector_id", "accepted", "error_code", "response"}:
            raise ComparisonError(f"{side} Problem item has an open field set: {item['vector_id']}")
        result[item["vector_id"]] = item
    return result


def compare_problem_results(vectors: list[dict[str, Any]], python_values: Any, typescript_values: Any) -> dict[str, Any]:
    python = _problem_index(python_values, "python")
    typescript = _problem_index(typescript_values, "typescript")
    expected_ids = [vector["vector_id"] for vector in vectors]
    if len(expected_ids) != len(set(expected_ids)):
        raise ComparisonError("source Problem vectors contain duplicate IDs")
    if set(python) != set(expected_ids) or set(typescript) != set(expected_ids) or len(python) != len(expected_ids) or len(typescript) != len(expected_ids):
        raise ComparisonError("Problem adapter IDs differ from source vectors")
    comparisons = []
    responses: dict[str, dict[str, Any]] = {"python": {}, "typescript": {}}
    positives = 0
    negatives = 0
    for vector in vectors:
        vector_id = vector["vector_id"]
        py, ts = python[vector_id], typescript[vector_id]
        expected_accepted = vector["expected"]["accepted"]
        if py["accepted"] is not expected_accepted or ts["accepted"] is not expected_accepted:
            raise ComparisonError(f"Problem acceptance mismatch: {vector_id}")
        expected_error = vector["expected"].get("error_code")
        if py["error_code"] != expected_error or ts["error_code"] != expected_error:
            raise ComparisonError(f"Problem source error_code mismatch: {vector_id}")
        if py["accepted"]:
            positives += 1
            for side, response in (("python", py["response"]), ("typescript", ts["response"])):
                if not isinstance(response, dict) or set(response) != {"body", "headers"}:
                    raise ComparisonError(f"{side} Problem response is not closed: {vector_id}")
                if not isinstance(response["body"], dict) or not isinstance(response["headers"], dict):
                    raise ComparisonError(f"{side} Problem body/headers must be objects: {vector_id}")
                if set(response["headers"]) != PROBLEM_HEADERS:
                    raise ComparisonError(f"{side} Problem headers differ from required set: {vector_id}")
                expected_status = vector["expected"].get("status")
                if not isinstance(expected_status, int) or isinstance(expected_status, bool):
                    raise ComparisonError(f"source Problem expected.status is invalid: {vector_id}")
                if response["body"].get("status") != expected_status:
                    raise ComparisonError(
                        f"{side} Problem status mismatch: {vector_id}; "
                        f"expected={expected_status}; actual={response['body'].get('status')}"
                    )
                responses[side][vector_id] = response
            matched = py["error_code"] == ts["error_code"] and py["response"] == ts["response"]
            body_matched = py["response"]["body"] == ts["response"]["body"]
            headers_matched = py["response"]["headers"] == ts["response"]["headers"]
            error_code = None
        else:
            negatives += 1
            matched = py["accepted"] == ts["accepted"] and py["error_code"] == ts["error_code"]
            body_matched = headers_matched = None
            error_code = py["error_code"]
            if py["error_code"] != "invalid_request" or ts["error_code"] != "invalid_request" or py["response"] is not None or ts["response"] is not None:
                raise ComparisonError(f"Problem negative must be invalid_request without response: {vector_id}")
        if not matched:
            raise ComparisonError(f"Problem full response mismatch: {vector_id}; python={py!r}; typescript={ts!r}")
        comparisons.append({
            "vector_id": vector_id,
            "accepted": py["accepted"],
            "error_code": error_code,
            "python": py,
            "typescript": ts,
            "body_matched": body_matched,
            "headers_matched": headers_matched,
            "matched": matched,
        })
    if negatives != 10:
        raise ComparisonError(f"expected 10 Problem negatives, got {negatives}")
    if positives != 5:
        raise ComparisonError(f"expected 5 Problem positives, got {positives}")
    equivalences = []
    for vector in vectors:
        target = vector["expected"].get("equivalent_to")
        if target is None:
            continue
        vector_id = vector["vector_id"]
        for side in ("python", "typescript"):
            if responses[side][vector_id] != responses[side][target]:
                raise ComparisonError(f"{side} object-level 404 is distinguishable: {vector_id} != {target}")
        equivalences.append({"vector_id": vector_id, "equivalent_to": target, "matched": True})
    return {"comparisons": comparisons, "positive_count": positives, "negative_invalid_request_count": negatives, "object_level_equivalences": equivalences}


def _source_digest(paths: list[Path], *, root: Path = REPOSITORY, prefix: str = "") -> dict[str, Any]:
    files = []
    for path in paths:
        if path.is_dir():
            files.extend(item for item in path.rglob("*") if item.is_file())
        else:
            files.append(path)
    entries = []
    aggregate = hashlib.sha256()
    for path in sorted(set(files)):
        relative = prefix + path.relative_to(root).as_posix()
        digest = sha256(path)
        entries.append({"path": relative, "sha256": digest})
        aggregate.update(relative.encode() + b"\0" + digest.encode() + b"\n")
    return {"algorithm": "path-sha256-v1", "digest": aggregate.hexdigest(), "files": entries}


def _catalog_artifacts(catalog: dict[str, Any], catalog_path: Path, kind: str) -> list[dict[str, Any]]:
    artifacts = [artifact for artifact in catalog["artifacts"] if artifact.get("kind") == kind]
    generated = catalog_path.parent.resolve()
    for artifact in artifacts:
        path = (catalog_path.parent / artifact["path"]).resolve()
        try:
            path.relative_to(generated)
        except ValueError as error:
            raise ComparisonError(f"catalog artifact escapes generated directory: {artifact['path']}") from error
        actual = "sha256:" + sha256(path)
        if artifact.get("sha256") != actual:
            raise ComparisonError(
                f"catalog artifact digest mismatch: {artifact['path']}; "
                f"expected={artifact.get('sha256')}; actual={actual}"
            )
    return artifacts


def _recompute_catalog_digest(catalog: dict[str, Any]) -> str:
    artifact_identities = [
        {field: artifact[field] for field in ARTIFACT_IDENTITY_FIELDS}
        for artifact in catalog["artifacts"]
    ]
    artifact_identities.sort(key=lambda item: item["path"])
    if catalog.get("artifact_identities") != artifact_identities:
        raise ComparisonError("catalog artifact_identities differ from artifacts")
    identity = {
        "contract_version": catalog["contract_version"],
        "generator_version": catalog["generator_version"],
        "catalog_version": catalog["catalog_version"],
        "schema_version": catalog["schema_version"],
        "vector_version": catalog["vector_version"],
        "reader_minor": catalog["reader_minor"],
        "features": catalog["features"],
        "source": {"path": catalog["source"]["path"], "sha256": catalog["source"]["sha256"]},
        "artifact_identities": artifact_identities,
        "digest_scope": CATALOG_DIGEST_SCOPE,
    }
    return "sha256:" + hashlib.sha256(rfc8785.dumps(identity)).hexdigest()


def _x_catalog_digests(value: Any) -> list[Any]:
    values = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "x-catalog-digest":
                values.append(item)
            values.extend(_x_catalog_digests(item))
    elif isinstance(value, list):
        for item in value:
            values.extend(_x_catalog_digests(item))
    return values


def _require_x_catalog_digests(document: Any, *, count: int, expected: str, label: str) -> None:
    values = _x_catalog_digests(document)
    if len(values) != count or any(value != expected for value in values):
        raise ComparisonError(
            f"{label} x-catalog-digest bindings mismatch: expected_count={count}; values={values!r}"
        )


def _versions() -> dict[str, str]:
    return {
        "python": sys.version.split()[0],
        "node": run(["node", "--version"], cwd=REPOSITORY).strip(),
        "uv": run(["uv", "--version"], cwd=REPOSITORY).strip(),
        "npm": run(["npm", "--version"], cwd=REPOSITORY).strip(),
        "platform": platform.platform(),
        "machine": platform.machine(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="FC-04B: compare Foundation Contract Python and TypeScript consumers at FC-S0+FP-00 L0")
    parser.add_argument("--output", type=Path, default=HERE / "reports/l0-report.json")
    args = parser.parse_args()
    started = datetime.now(timezone.utc)
    catalog_path = REPOSITORY / "contract/generated/catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    recomputed_catalog_digest = _recompute_catalog_digest(catalog)
    if catalog.get("catalog_digest") != recomputed_catalog_digest:
        raise ComparisonError(
            "catalog_digest differs from independently recomputed identity: "
            f"declared={catalog.get('catalog_digest')}; recomputed={recomputed_catalog_digest}"
        )
    if recomputed_catalog_digest != EXPECTED_CATALOG_DIGEST:
        raise ComparisonError(
            f"catalog digest differs from FC-04B baseline: {recomputed_catalog_digest}"
        )
    vector_artifacts = _catalog_artifacts(catalog, catalog_path, "vectors")
    vector_artifact_by_path = {artifact["path"]: artifact for artifact in vector_artifacts}
    expected_artifact_paths = {f"vectors/{filename}" for filename in EXPECTED_COUNTS}
    if len(vector_artifact_by_path) != len(vector_artifacts) or set(vector_artifact_by_path) != expected_artifact_paths:
        raise ComparisonError(
            f"catalog vector artifacts differ: actual={sorted(vector_artifact_by_path)}; "
            f"expected={sorted(expected_artifact_paths)}"
        )
    schema_artifacts = _catalog_artifacts(catalog, catalog_path, "json-schema")
    openapi_artifacts = _catalog_artifacts(catalog, catalog_path, "openapi")
    if len(openapi_artifacts) != 1:
        raise ComparisonError(f"expected exactly one OpenAPI artifact, got {len(openapi_artifacts)}")
    openapi_artifact = openapi_artifacts[0]
    for schema_artifact in schema_artifacts:
        schema_document = json.loads((catalog_path.parent / schema_artifact["path"]).read_text(encoding="utf-8"))
        _require_x_catalog_digests(
            schema_document, count=1, expected=recomputed_catalog_digest,
            label=f"JSON Schema {schema_artifact['path']}",
        )
    openapi_document = json.loads((catalog_path.parent / openapi_artifact["path"]).read_text(encoding="utf-8"))
    _require_x_catalog_digests(
        openapi_document, count=1 + len(schema_artifacts), expected=recomputed_catalog_digest, label="OpenAPI",
    )
    artifacts = prepare_artifacts(REPOSITORY)
    python_env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(REPOSITORY / "sdks/python/src"))
    comparisons = []
    vector_summaries = []
    jws_document = None
    jws_path = None
    for filename, expected_count in EXPECTED_COUNTS.items():
        vector_path = catalog_path.parent / "vectors" / filename
        document = json.loads(vector_path.read_text(encoding="utf-8"))
        vectors = document["vectors"]
        if len(vectors) != expected_count:
            raise ComparisonError(f"{filename}: expected {expected_count}, got {len(vectors)}")
        artifact = vector_artifact_by_path[f"vectors/{filename}"]
        for field, expected in (
            ("catalog_digest", catalog["catalog_digest"]),
            ("contract_version", catalog["contract_version"]),
            ("vector_version", catalog["vector_version"]),
            ("source_id", artifact["source_id"]),
        ):
            if document.get(field) != expected:
                raise ComparisonError(f"{filename}: {field} differs from catalog")
        if filename == JWS_FILENAME:
            if document.get("test_only") is not True or document.get("production_trust_bundle") != "UNCOVERED":
                raise ComparisonError("JWS golden must be test-only with production TrustBundle UNCOVERED")
            jws_document = document
            jws_path = vector_path
        if filename == REGISTRATION_FILENAME:
            check_registration_facts_semantics(vectors)
        common = ["--catalog", str(catalog_path), "--vector", str(vector_path)]
        if filename == REGISTRATION_FILENAME:
            python_command = [sys.executable, str(REPOSITORY / "sdks/python/examples/registration-facts.py"), *common]
        else:
            python_command = [sys.executable, "-m", "foundation_sdk.conformance_probe", *common]
        python_values = _json(python_command, env=python_env)
        typescript_values = _json(["node", str(artifacts["typescript_probe"]), *common])
        file_comparisons = compare_probe_results(vectors, python_values, typescript_values)
        comparisons.extend(file_comparisons)
        accepted = sum(comparison["python"]["accepted"] for comparison in file_comparisons)
        vector_summaries.append({
            "path": artifact["path"],
            "sha256": artifact["sha256"],
            "source_id": artifact["source_id"],
            "vector_count": len(file_comparisons),
            "accepted_count": accepted,
            "rejected_count": len(file_comparisons) - accepted,
        })
    if len(comparisons) != 170 or len({comparison["vector_id"] for comparison in comparisons}) != 170:
        raise ComparisonError(f"expected 170 unique vectors, got {len(comparisons)}")
    accepted_count = sum(comparison["python"]["accepted"] for comparison in comparisons)
    rejected_count = len(comparisons) - accepted_count
    if (accepted_count, rejected_count) != (41, 129):
        raise ComparisonError(f"expected 41 accepted and 129 rejected, got {accepted_count}/{rejected_count}")
    jws_comparisons = [
        comparison for comparison in comparisons
        if comparison["operation"].startswith("workload_jws_")
    ]
    jws_sign_accepted = sum(
        comparison["operation"] == "workload_jws_sign" and comparison["python"]["accepted"]
        for comparison in jws_comparisons
    )
    jws_verify_accepted = sum(
        comparison["operation"] == "workload_jws_verify" and comparison["python"]["accepted"]
        for comparison in jws_comparisons
    )
    jws_rejected = sum(not comparison["python"]["accepted"] for comparison in jws_comparisons)
    if (len(jws_comparisons), jws_sign_accepted, jws_verify_accepted, jws_rejected) != (75, 1, 5, 69):
        raise ComparisonError(
            "expected JWS 75=1 sign accepted+5 verify accepted+69 rejected, got "
            f"{len(jws_comparisons)}={jws_sign_accepted}+{jws_verify_accepted}+{jws_rejected}"
        )
    if jws_document is None or jws_path is None:
        raise ComparisonError("JWS golden was not executed")
    problem_path = catalog_path.parent / "vectors/problem.json"
    problem_vectors = json.loads(problem_path.read_text(encoding="utf-8"))["vectors"]
    python_problem = _json([sys.executable, str(HERE / "problem_probe.py"), "--vector", str(problem_path)], env=python_env)
    typescript_problem = _json(["node", str(HERE / "problem_probe.mjs"), "--vector", str(problem_path), "--sdk-entry", str(artifacts["typescript_entry"])])
    problem = compare_problem_results(problem_vectors, python_problem, typescript_problem)
    typescript_root = Path(artifacts["typescript_entry"]).parent.parent
    implementations = {
        "python": _source_digest([REPOSITORY / "sdks/python/src", REPOSITORY / "sdks/python/pyproject.toml", REPOSITORY / "sdks/python/uv.lock"]),
        "typescript": _source_digest(
            [typescript_root / "src", typescript_root / "dist", typescript_root / "package.json", typescript_root / "package-lock.json", typescript_root / "tsconfig.json"],
            root=typescript_root,
            prefix="sdks/typescript/",
        ),
    }
    report_schema_path = HERE / "report.schema.json"
    report = {
        "report_schema_version": "2.0.0",
        "status": "PASS",
        "scope": "FC-04B / FC-S0 L0: Foundation Contract + RegistrationFacts Python and TypeScript cross-language, source expected, independent JWS golden and complete Problem comparison on recorded artifacts",
        "kit": {"name": "FC-04B", "version": "0.1.0", "implementation": _source_digest([HERE / "l0.py", HERE / "common.py", HERE / "problem_probe.py", HERE / "problem_probe.mjs", HERE / "run-l0.sh", REPOSITORY / "sdks/python/examples/registration-facts.py", report_schema_path])},
        "contract_version": catalog["contract_version"],
        "schema_version": catalog["schema_version"],
        "vector_version": catalog["vector_version"],
        "catalog": {
            "path": str(catalog_path),
            "sha256": sha256(catalog_path),
            "catalog_version": catalog["catalog_version"],
            "catalog_digest": catalog["catalog_digest"],
            "recomputed_catalog_digest": recomputed_catalog_digest,
            "digest_algorithm": CATALOG_DIGEST_ALGORITHM,
        },
        "report_schema": {"path": str(report_schema_path), "sha256": sha256(report_schema_path)},
        "schemas": schema_artifacts,
        "openapi": openapi_artifact,
        "vector_artifacts": vector_summaries,
        "jws_golden": {
            "path": str(jws_path),
            "sha256": sha256(jws_path),
            "source_id": jws_document["source_id"],
            "catalog_digest": jws_document["catalog_digest"],
            "test_only": True,
            "production_trust_bundle": "UNCOVERED",
        },
        "generator": {"version": catalog["generator_version"], "implementation": _source_digest([REPOSITORY / "contract/src/foundation_contract/generator.py", REPOSITORY / "sdks/python/generator/src", REPOSITORY / "sdks/typescript/scripts/generate.mjs"])},
        "packages": {"python_version": "0.1.0", "typescript_version": "0.1.0", "artifacts": artifact_metadata(artifacts), "build": artifacts["build"]},
        "implementations": implementations,
        "git_head": run(["git", "rev-parse", "HEAD"], cwd=REPOSITORY).strip(),
        "test_profile": {
            "name": "foundation-contract-cross-language-l0-v2",
            "requirement": "FC-S0+FP-00",
            "level": "L0",
            "vector_count": 170,
            "accepted_count": accepted_count,
            "rejected_count": rejected_count,
            "five_fields": list(FIELDS),
            "jws_fields": list(JWS_FIELDS),
            "rejected_empty_projection": True,
            "jws": {
                "vector_count": 75,
                "sign_accepted_count": jws_sign_accepted,
                "verify_accepted_count": jws_verify_accepted,
                "rejected_count": jws_rejected,
            },
        },
        "vectors": comparisons,
        "problem": problem,
        "environment": _versions(),
        "time": {"started_at": started.isoformat(), "finished_at": datetime.now(timezone.utc).isoformat()},
        "UNCOVERED": UNCOVERED,
    }
    schema = json.loads(report_schema_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    errors = sorted(Draft202012Validator(schema).iter_errors(report), key=lambda error: list(error.absolute_path))
    if errors:
        raise RuntimeError("report schema validation failed: " + "; ".join(error.message for error in errors))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": "PASS",
        "scope": "FC-04B/FC-S0-L0",
        "vectors": 170,
        "accepted": accepted_count,
        "rejected": rejected_count,
        "jws": {"vectors": 75, "sign_accepted": jws_sign_accepted, "verify_accepted": jws_verify_accepted, "rejected": jws_rejected},
        "registration_facts": {"vectors": 25, "accepted": 7, "rejected": 18},
        "problem": problem["positive_count"],
        "problem_negatives": problem["negative_invalid_request_count"],
        "object_level_equivalences": len(problem["object_level_equivalences"]),
        "report": str(args.output),
        "sha256": sha256(args.output),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ComparisonError, RuntimeError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(f"FC-04B FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)
