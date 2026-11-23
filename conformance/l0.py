from __future__ import annotations

import argparse
import base64
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator
import rfc8785

from common import artifact_metadata, prepare_artifacts, run, sha256


HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent
FIELDS = ("vector_id", "canonical_hex", "digest", "accepted", "error_code")
JWS_FIELDS = ("jws", "verified_kids")
APPROVAL_FIELDS = ("operation_digest", "payload_digest")
SUBMISSION_FIELDS = ("status",)
JWS_OPERATIONS = {"workload_jws_sign", "workload_jws_verify"}
APPROVAL_OPERATIONS = {"approval_request_derive"}
SUBMISSION_OPERATIONS = {"manifest_submission"}
EXPECTED_CATALOG_DIGEST = "sha256:38711c475a68858e7d4c3ced0b36e3d71a822966e9f522ef740451b99b66cac8"
CATALOG_DIGEST_ALGORITHM = "artifact-identities-rfc8785-sha256-v1"
CATALOG_DIGEST_SCOPE = "catalog identity only; artifact content hashes are excluded to avoid a hash cycle"
ARTIFACT_IDENTITY_FIELDS = ("path", "kind", "source_id", "contract_version")
CRITICAL = {"workload.golden.preimage", "workload.digest.known-answer"}
PROBLEM_HEADERS = {"Content-Type", "X-Request-Id", "X-Contract-Version"}
MILLISECOND_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", re.ASCII)
PROBLEM_SOURCE_ID = "vectors.problem.v1"
REGISTRATION_SOURCE_ID = "vectors.registration-facts.v1"
MANIFEST_SOURCE_ID = "vectors.manifest.v1"
HISTORICAL_SOURCE_IDS = {
    "vectors.compatibility.v1",
    "vectors.jcs.v1",
    "vectors.problem.v1",
    "vectors.registration-facts.v1",
    "vectors.workload-registration-jws.v1",
    "vectors.workload-registration.v1",
}
SOURCE_ROUTES: dict[str, dict[str, Any]] = {
    "vectors.compatibility.v1": {
        "adapter": "standard",
        "operations": {"compatibility"},
    },
    "vectors.jcs.v1": {
        "adapter": "standard",
        "operations": {"jcs"},
    },
    PROBLEM_SOURCE_ID: {
        "adapter": "problem",
        "operations": {"problem"},
    },
    REGISTRATION_SOURCE_ID: {
        "adapter": "registration",
        "operations": {"registration_facts_read", "registration_facts_execute"},
    },
    MANIFEST_SOURCE_ID: {
        "adapter": "manifest",
        "operations": {
            "approval_request_derive",
            "effective_action_validate",
            "manifest_set_validate",
            "manifest_submission",
            "manifest_validate",
            "namespace_validate",
            "urn_validate",
        },
    },
    "vectors.workload-registration-jws.v1": {
        "adapter": "standard",
        "operations": {"workload_jws_sign", "workload_jws_verify"},
    },
    "vectors.workload-registration.v1": {
        "adapter": "standard",
        "operations": {"descriptor", "digest", "digest_without_separator"},
    },
}
UNCOVERED = [
    "Context/Policy/Trust/Fence 与 Approval 实装",
    "HTTP、Event、Audit、Usage 全量路径与真实组件",
    "registration_revision 首次分配值、并发与恢复分配规则",
    "真实 Foundation/Fence/Core、生产 TrustBundle/bootstrap 与密钥管理",
    "完整 L2/L3 互操作、生产部署、安全、性能、灾备和容量验证",
    "生产准入、签名发布、包仓库发布、供应链准入与 GA",
]


class ComparisonError(RuntimeError):
    pass


def _json(command: list[str], *, cwd: Path = REPOSITORY, env: dict[str, str] | None = None) -> Any:
    return json.loads(run(command, cwd=cwd, env=env))


def _projection_fields(operation: str) -> tuple[str, ...]:
    if operation in JWS_OPERATIONS:
        return FIELDS + JWS_FIELDS
    if operation in APPROVAL_OPERATIONS:
        return FIELDS + APPROVAL_FIELDS
    if operation in SUBMISSION_OPERATIONS:
        return FIELDS + SUBMISSION_FIELDS
    if operation == "problem":
        raise ComparisonError("Problem vectors require the dedicated Problem adapter")
    supported = set(SOURCE_ROUTES["vectors.manifest.v1"]["operations"])
    supported.update(SOURCE_ROUTES["vectors.compatibility.v1"]["operations"])
    supported.update(SOURCE_ROUTES["vectors.jcs.v1"]["operations"])
    supported.update(SOURCE_ROUTES["vectors.workload-registration.v1"]["operations"])
    supported.update(SOURCE_ROUTES["vectors.registration-facts.v1"]["operations"])
    if operation not in supported:
        raise ComparisonError(f"unsupported probe operation: {operation}")
    return FIELDS


def _nullable_string(value: Any, label: str) -> str | None:
    if value is not None and not isinstance(value, str):
        raise ComparisonError(f"{label} must be a string or null")
    return value


def _closed_probe(value: Any, operation: str) -> dict[str, Any]:
    fields = _projection_fields(operation)
    if not isinstance(value, dict) or not set(fields).issubset(value):
        label = "JWS probe item" if operation in JWS_OPERATIONS else f"{operation} probe item"
        raise ComparisonError(
            f"{label} must have exactly {len(fields)} closed fields; got {value!r}"
        )
    allowed_diagnostics = {"reason"} if operation == "compatibility" else set()
    if set(value) - set(fields) - allowed_diagnostics:
        raise ComparisonError(
            f"{operation} probe item has extra fields outside the {len(fields)} closed fields: {value!r}"
        )
    result = {field: value[field] for field in fields}
    vector_id = result["vector_id"]
    if not isinstance(vector_id, str) or not vector_id:
        raise ComparisonError("vector_id must be a non-empty string")
    if not isinstance(result["accepted"], bool):
        raise ComparisonError(f"accepted must be boolean: {vector_id}")
    for field in ("canonical_hex", "digest", "error_code"):
        _nullable_string(result[field], f"{field}: {vector_id}")
    for field in _projection_fields(operation)[len(FIELDS):]:
        if field in {"jws", "verified_kids"}:
            projection = result[field]
            if projection is not None and (
                not isinstance(projection, list) or not all(isinstance(item, str) for item in projection)
            ):
                raise ComparisonError(f"{field} must be a string array or null: {vector_id}")
        else:
            _nullable_string(result[field], f"{field}: {vector_id}")
    if not result["accepted"] and (
        result["canonical_hex"] is not None or result["digest"] is not None
    ):
        raise ComparisonError(f"rejected result must have empty canonical_hex/digest: {vector_id}")
    if not result["accepted"] and any(result[field] is not None for field in fields[len(FIELDS):]):
        raise ComparisonError(f"rejected result operation-specific fields must be empty: {vector_id}")
    return result


def _validate_semantics(item: dict[str, Any], vector: dict[str, Any]) -> None:
    vector_id = vector["vector_id"]
    operation = vector["operation"]
    if not item["accepted"]:
        return
    if operation == "workload_jws_sign":
        if item["jws"] is None or item["verified_kids"] is not None:
            raise ComparisonError(f"accepted sign result lacks jws or violates verified_kids=null: {vector_id}")
    elif operation == "workload_jws_verify":
        if item["jws"] is None or item["verified_kids"] is None:
            raise ComparisonError(f"accepted verify result lacks JWS projections: {vector_id}")
    elif operation in SUBMISSION_OPERATIONS:
        if not isinstance(item["status"], str) or not item["status"]:
            raise ComparisonError(f"accepted manifest submission lacks status: {vector_id}")
    elif operation in APPROVAL_OPERATIONS:
        if not all(isinstance(item[field], str) and item[field] for field in APPROVAL_FIELDS):
            raise ComparisonError(f"accepted approval derivation lacks both domain-separated digests: {vector_id}")


def _indexed(
    values: Any,
    side: str,
    vectors_by_id: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    if not isinstance(values, list):
        raise ComparisonError(f"{side} probe output must be an array")
    result: dict[str, dict[str, Any]] = {}
    for value in values:
        if not isinstance(value, dict) or not isinstance(value.get("vector_id"), str):
            raise ComparisonError(f"invalid {side} probe item")
        vector_id = value["vector_id"]
        vector = vectors_by_id.get(vector_id)
        if vector is None:
            raise ComparisonError(f"{side} returned extra/unknown vector ID: {vector_id}")
        item = _closed_probe(value, vector["operation"])
        _validate_semantics(item, vector)
        if vector_id in result:
            raise ComparisonError(f"{side} duplicate vector ID: {vector_id}")
        result[vector_id] = item
    return result


def _compare_expected(item: dict[str, Any], vector: dict[str, Any], side: str) -> None:
    vector_id = vector["vector_id"]
    operation = vector["operation"]
    expected = vector.get("expected")
    if not isinstance(expected, dict) or not isinstance(expected.get("accepted"), bool):
        raise ComparisonError(f"source expected is invalid: {vector_id}")
    if expected.get("error_code") is not None and not isinstance(expected["error_code"], str):
        raise ComparisonError(f"source expected error_code is invalid: {vector_id}")
    fields = set(_projection_fields(operation))
    allowed_expectations = fields | {"digest_not_equal"}
    if operation == "compatibility":
        allowed_expectations.add("reason")
    unknown = set(expected) - allowed_expectations
    if unknown:
        raise ComparisonError(
            f"source expected fields are outside the closed {operation} projection: "
            f"{vector_id}: {sorted(unknown)}"
        )
    for field in ("accepted", "error_code"):
        if item[field] != expected[field]:
            raise ComparisonError(
                f"{side} source expected mismatch: {vector_id} field={field} "
                f"expected={expected[field]!r} actual={item[field]!r}"
            )
    for field in fields - {"vector_id", "accepted", "error_code"}:
        if field in expected and item[field] != expected[field]:
            raise ComparisonError(
                f"{side} source expected mismatch: {vector_id} field={field} "
                f"expected={expected[field]!r} actual={item[field]!r}"
            )
    if "digest_not_equal" in expected and item["digest"] == expected["digest_not_equal"]:
        raise ComparisonError(f"{side} forbidden digest matched: {vector_id}")


def compare_probe_results(
    vectors: list[dict[str, Any]],
    python_values: Any,
    typescript_values: Any,
    *,
    source_id: str | None = None,
) -> list[dict[str, Any]]:
    if not isinstance(vectors, list) or not all(isinstance(vector, dict) for vector in vectors):
        raise ComparisonError("source vectors must be an array of objects")
    expected_ids = [vector.get("vector_id") for vector in vectors]
    if any(not isinstance(vector_id, str) or not vector_id for vector_id in expected_ids):
        raise ComparisonError("source vector IDs must be non-empty strings")
    if len(expected_ids) != len(set(expected_ids)):
        raise ComparisonError("source vectors contain duplicate IDs")
    for vector in vectors:
        operation = vector.get("operation")
        if not isinstance(operation, str):
            raise ComparisonError("source vector operations must be strings")
        _projection_fields(operation)
        if source_id is not None:
            route = SOURCE_ROUTES.get(source_id)
            if route is None:
                raise ComparisonError(f"unknown vector source route: {source_id}")
            if operation not in route["operations"]:
                raise ComparisonError(f"operation {operation} is not routed for {source_id}")
    by_id = {vector["vector_id"]: vector for vector in vectors}
    python = _indexed(python_values, "python", by_id)
    typescript = _indexed(typescript_values, "typescript", by_id)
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
            _compare_expected(item, vector, side)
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


def check_manifest_semantics(vectors: list[dict[str, Any]]) -> None:
    if len(vectors) != 103:
        raise ComparisonError(f"Manifest expected 103 vectors, got {len(vectors)}")
    ids = [vector.get("vector_id") for vector in vectors]
    if any(not isinstance(vector_id, str) or not vector_id for vector_id in ids) or len(ids) != len(set(ids)):
        raise ComparisonError("Manifest vector IDs must be 103 unique non-empty strings")
    counts = Counter(vector["operation"] for vector in vectors)
    accepted_counts = Counter(
        vector["operation"] for vector in vectors if vector["expected"]["accepted"]
    )
    expected_counts = {
        "approval_request_derive": 5,
        "effective_action_validate": 11,
        "manifest_set_validate": 4,
        "manifest_submission": 8,
        "manifest_validate": 51,
        "namespace_validate": 12,
        "urn_validate": 12,
    }
    expected_accepted = {
        "approval_request_derive": 2,
        "effective_action_validate": 3,
        "manifest_set_validate": 3,
        "manifest_submission": 3,
        "manifest_validate": 8,
        "namespace_validate": 4,
        "urn_validate": 4,
    }
    if dict(counts) != expected_counts or dict(accepted_counts) != expected_accepted:
        raise ComparisonError(
            f"Manifest operation inventory differs: counts={dict(counts)} accepted={dict(accepted_counts)}"
        )
    accepted = sum(accepted_counts.values())
    if (accepted, len(vectors) - accepted) != (27, 76):
        raise ComparisonError(f"Manifest expected 27 accepted and 76 rejected, got {accepted}/{len(vectors) - accepted}")
    for vector in vectors:
        operation = vector["operation"]
        expected = vector["expected"]
        if operation == "manifest_submission":
            if expected["accepted"]:
                if expected.get("status") not in {"ACCEPTED", "IDEMPOTENT"}:
                    raise ComparisonError(f"Manifest submission lacks accepted status: {vector['vector_id']}")
            elif "status" in expected:
                raise ComparisonError(f"Rejected Manifest submission has a status: {vector['vector_id']}")
        if operation == "approval_request_derive":
            derived = {"operation_digest", "payload_digest"} & set(expected)
            if expected["accepted"] and derived != {"operation_digest", "payload_digest"}:
                raise ComparisonError(f"Accepted approval derivation lacks both digests: {vector['vector_id']}")
            if not expected["accepted"] and derived:
                raise ComparisonError(f"Rejected approval derivation has partial digests: {vector['vector_id']}")
    by_id = {vector["vector_id"]: vector for vector in vectors}
    required_outcomes = {
        "approval-request.accept.unrestricted-target": (True, None),
        "approval-request.reject.empty-target-projection": (False, "forbidden"),
        "manifest.submission.lower-revision": (False, "revision_conflict"),
        "manifest.submission.min-reader-too-high": (False, "invalid_request"),
        "manifest.submission.unknown-feature": (False, "invalid_request"),
        "manifest.accept.optional-key-thumbprints": (True, None),
        "manifest.reject.duplicate-key-thumbprints": (False, "invalid_request"),
        "manifest.reject.created-at-non-utc": (False, "invalid_request"),
        "manifest.reject.foreign-event-namespace": (False, "invalid_request"),
        "manifest.reject.event-schema-open-object": (False, "invalid_request"),
        "manifest.reject.event-schema-required-missing": (False, "invalid_request"),
        "manifest.reject.data-scope-unknown-feature": (False, "invalid_request"),
        "manifest.reject.conflicting-approval-hooks": (False, "invalid_request"),
        "manifest.reject.foundation-delete-risk": (False, "invalid_request"),
        "manifest.reject.foundation-manage-risk": (False, "invalid_request"),
        "manifest.reject.foundation-execute-risk": (False, "invalid_request"),
        "manifest.reject.duplicate-signature-kid": (False, "invalid_request"),
        "manifest.reject.microfrontend-duplicate-signature-kid": (False, "invalid_request"),
        "namespace.reject.valid-until-non-utc": (False, "invalid_request"),
        "namespace.reject.effective-now-naive": (False, "invalid_request"),
        "manifest.accept.created-at-milliseconds": (True, None),
        "manifest.reject.created-at-no-milliseconds": (False, "invalid_request"),
        "manifest.reject.created-at-four-milliseconds": (False, "invalid_request"),
        "manifest.reject.created-at-year-zero": (False, "invalid_request"),
        "manifest.accept.registered-crit-b64": (True, None),
        "manifest.reject.b64-false": (False, "invalid_request"),
        "manifest.reject.unknown-crit": (False, "invalid_request"),
        "microfrontend.accept.registered-crit-b64": (True, None),
        "microfrontend.reject.b64-false": (False, "invalid_request"),
        "microfrontend.reject.unknown-crit": (False, "invalid_request"),
        "namespace.accept.effective-now-milliseconds": (True, None),
        "namespace.reject.effective-now-no-milliseconds": (False, "invalid_request"),
        "manifest.reject.module-namespace-not-owned": (False, "forbidden"),
        "namespace.accept.delegated-module-namespace": (True, None),
        "manifest.reject.event-property-string": (False, "invalid_request"),
        "manifest.reject.event-property-number": (False, "invalid_request"),
        "manifest.reject.event-property-array": (False, "invalid_request"),
        "manifest.reject.event-property-boolean": (False, "invalid_request"),
        "manifest.reject.event-property-null": (False, "invalid_request"),
        "manifest.accept.event-type-63-byte-suffix": (True, None),
        "manifest.reject.event-type-numeric-middle-segment": (False, "invalid_request"),
        "manifest.reject.event-type-numeric-final-segment": (False, "invalid_request"),
        "manifest.reject.event-type-64-byte-segment": (False, "invalid_request"),
        "manifest.reject.event-type-empty-segment": (False, "invalid_request"),
        "manifest.reject.event-type-trailing-dot": (False, "invalid_request"),
    }
    for vector_id, outcome in required_outcomes.items():
        vector = by_id.get(vector_id)
        if vector is None:
            raise ComparisonError(f"Manifest semantic vector is missing: {vector_id}")
        actual = (vector["expected"]["accepted"], vector["expected"]["error_code"])
        if actual != outcome:
            raise ComparisonError(f"Manifest semantic outcome differs: {vector_id}: {actual}")
    for vector in vectors:
        if vector["operation"] != "manifest_validate" or not vector["expected"]["accepted"]:
            continue
        manifest = vector["input"]["value"]
        created_at = manifest["created_at"]
        if not isinstance(created_at, str) or not MILLISECOND_UTC.fullmatch(created_at):
            raise ComparisonError(f"Accepted Manifest time lacks three millisecond digits: {vector['vector_id']}")
        datetime.fromisoformat(created_at[:-1] + "+00:00")
        namespace = manifest.get("module_namespace")
        if not isinstance(namespace, str) or not namespace:
            raise ComparisonError(f"Accepted Manifest lacks module_namespace: {vector['vector_id']}")
        for event in manifest.get("events", []):
            if not event["event_type"].startswith(namespace + "."):
                raise ComparisonError(f"Accepted event is outside module_namespace: {vector['vector_id']}")
        signature_groups = [manifest["signatures"]]
        signature_groups.extend(item["artifact_signatures"] for item in manifest["microfrontends"])
        for signatures in signature_groups:
            for signature in signatures:
                header = json.loads(
                    base64.urlsafe_b64decode(signature.split(".")[0] + "=" * (-len(signature.split(".")[0]) % 4))
                )
                if header.get("b64") is False:
                    raise ComparisonError(f"Accepted JWS uses b64=false: {vector['vector_id']}")
                if "crit" in header and (header["crit"] != ["b64"] or header.get("b64") is not True):
                    raise ComparisonError(f"Accepted JWS crit extension differs: {vector['vector_id']}")
    optional = by_id["manifest.accept.optional-key-thumbprints"]["input"]["value"]
    if "key_thumbprints" in optional["workload"]:
        raise ComparisonError("Optional workload key_thumbprints must remain omitted")
    unrestricted = by_id["approval-request.accept.unrestricted-target"]["input"]
    empty_target = by_id["approval-request.reject.empty-target-projection"]["input"]
    if unrestricted["target_field_projection"] is not None or empty_target["target_field_projection"] != []:
        raise ComparisonError("Approval target projection null/empty boundary differs")
    owned = by_id["manifest.accept.owned-namespaces"]["input"]
    module_namespace = owned["value"]["module_namespace"]
    publisher_id = owned["value"]["publisher_id"]
    module_ownerships = [
        ownership for ownership in owned.get("namespace_ownerships", [])
        if ownership["namespace"] == module_namespace
    ]
    if len(module_ownerships) != 1 or module_ownerships[0]["owner_publisher_id"] != publisher_id:
        raise ComparisonError("Accepted module_namespace lacks its exact publisher ownership")
    delegated = by_id["namespace.accept.delegated-module-namespace"]["input"]
    if (
        delegated["kind"] != "namespace"
        or delegated["value"] not in delegated["ownership"]["allowed_prefixes"]
        or delegated["ownership"]["delegation_revision"] != "2"
    ):
        raise ComparisonError("Delegated module namespace vector does not exercise its exact prefix")
    for vector_id in (
        "manifest.reject.event-property-string",
        "manifest.reject.event-property-number",
        "manifest.reject.event-property-array",
        "manifest.reject.event-property-boolean",
        "manifest.reject.event-property-null",
    ):
        properties = by_id[vector_id]["input"]["value"]["events"][0]["data_schema"]["schema"]["properties"]
        if not isinstance(properties, dict) or any(isinstance(value, dict) for value in properties.values()):
            raise ComparisonError(f"F-01 vector does not use a primitive property position: {vector_id}")
    accepted_manifest = by_id["manifest.accept.event-type-63-byte-suffix"]["input"]["value"]
    accepted_event = accepted_manifest["events"][0]
    accepted_suffix = accepted_event["event_type"].removeprefix(accepted_manifest["module_namespace"] + ".")
    if len(accepted_suffix.encode("ascii")) != 63 or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", accepted_suffix, re.ASCII):
        raise ComparisonError("F-02 accepted event suffix must be one valid 63-byte segment")
    for vector in vectors:
        if vector["operation"] != "namespace_validate" or not vector["expected"]["accepted"]:
            continue
        inputs = vector["input"]
        for field, value in (
            ("effective_now", inputs["effective_now"]),
            ("valid_until", inputs["ownership"]["valid_until"]),
        ):
            if not isinstance(value, str) or not MILLISECOND_UTC.fullmatch(value):
                raise ComparisonError(f"Accepted namespace {field} lacks three millisecond digits: {vector['vector_id']}")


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
                        f"{side} Problem status mismatch: {vector_id}; expected={expected_status}; actual={response['body'].get('status')}"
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
            "operation": "problem",
            "critical": False,
            "source_expected": dict(vector["expected"]),
            "python": py,
            "typescript": ts,
            "expected_matched": {"python": True, "typescript": True},
            "cross_language_matched": matched,
            "matched": matched,
            "body_matched": body_matched,
            "headers_matched": headers_matched,
            "error_code": error_code,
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
    return {
        "comparisons": comparisons,
        "positive_count": positives,
        "negative_invalid_request_count": negatives,
        "object_level_equivalences": equivalences,
    }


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


def _safe_generated_path(generated: Path, relative: str) -> Path:
    path = (generated / relative).resolve()
    try:
        path.relative_to(generated.resolve())
    except ValueError as error:
        raise ComparisonError(f"catalog artifact escapes generated directory: {relative}") from error
    return path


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


def _recursive_schema_ids(value: Any) -> list[str]:
    identifiers = []
    if isinstance(value, dict):
        if isinstance(value.get("$id"), str):
            identifiers.append(value["$id"])
        for item in value.values():
            identifiers.extend(_recursive_schema_ids(item))
    elif isinstance(value, list):
        for item in value:
            identifiers.extend(_recursive_schema_ids(item))
    return identifiers


def _require_x_catalog_digests(document: Any, *, count: int, expected: str, label: str) -> None:
    values = _x_catalog_digests(document)
    if len(values) != count or any(value != expected for value in values):
        raise ComparisonError(
            f"{label} x-catalog-digest bindings mismatch: expected_count={count}; values={values!r}"
        )


def inspect_catalog(repository: Path = REPOSITORY) -> dict[str, Any]:
    catalog_path = repository / "contract/generated/catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    generated = catalog_path.parent.resolve()
    source = catalog.get("source")
    if not isinstance(source, dict) or not isinstance(source.get("path"), str) or not isinstance(source.get("sha256"), str):
        raise ComparisonError("catalog source identity is invalid")
    source_path = (repository / source["path"]).resolve()
    try:
        source_path.relative_to(repository.resolve())
    except ValueError as error:
        raise ComparisonError("catalog source escapes repository") from error
    actual_source = sha256(source_path)
    if source["sha256"] != actual_source:
        raise ComparisonError(
            f"catalog source digest mismatch: expected={source['sha256']}; actual={actual_source}"
        )
    digest = _recompute_catalog_digest(catalog)
    if catalog.get("catalog_digest") != digest:
        raise ComparisonError(
            "catalog_digest differs from independently recomputed identity: "
            f"declared={catalog.get('catalog_digest')}; recomputed={digest}"
        )
    if digest != EXPECTED_CATALOG_DIGEST:
        raise ComparisonError(f"catalog digest differs from S02 baseline: {digest}")
    artifacts = catalog.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise ComparisonError("catalog artifacts must be a non-empty array")
    by_path = {}
    by_source_id = {}
    artifact_digests = {}
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise ComparisonError("catalog artifact must be an object")
        if set(ARTIFACT_IDENTITY_FIELDS + ("sha256",)) - set(artifact):
            raise ComparisonError(f"catalog artifact lacks required fields: {artifact!r}")
        relative = artifact["path"]
        if not isinstance(relative, str) or not relative:
            raise ComparisonError("catalog artifact path must be non-empty")
        if relative in by_path:
            raise ComparisonError(f"duplicate catalog artifact path: {relative}")
        source_id = artifact["source_id"]
        if source_id in by_source_id:
            raise ComparisonError(f"duplicate catalog artifact source_id: {source_id}")
        path = _safe_generated_path(generated, relative)
        actual = "sha256:" + sha256(path)
        if artifact["sha256"] != actual:
            raise ComparisonError(
                f"catalog artifact digest mismatch: {relative}; expected={artifact['sha256']}; actual={actual}"
            )
        by_path[relative] = artifact
        by_source_id[source_id] = artifact
        artifact_digests[relative] = artifact["sha256"]
    schema_artifacts = [artifact for artifact in artifacts if artifact["kind"] == "json-schema"]
    vector_artifacts = [artifact for artifact in artifacts if artifact["kind"] == "vectors"]
    openapi_artifacts = [artifact for artifact in artifacts if artifact["kind"] == "openapi"]
    known_kinds = {"json-schema", "vectors", "openapi"}
    if {artifact["kind"] for artifact in artifacts} - known_kinds:
        raise ComparisonError("catalog contains an unknown artifact kind")
    if len(openapi_artifacts) != 1:
        raise ComparisonError(f"expected exactly one OpenAPI artifact, got {len(openapi_artifacts)}")
    schema_inventory = []
    common_types_document = None
    for artifact in schema_artifacts:
        path = _safe_generated_path(generated, artifact["path"])
        document = json.loads(path.read_text(encoding="utf-8"))
        if artifact["source_id"] == "schema.common-types.v1":
            common_types_document = document
        _require_x_catalog_digests(document, count=1, expected=digest, label=f"JSON Schema {artifact['path']}")
        title = document.get("title")
        if not isinstance(title, str) or not title:
            raise ComparisonError(f"JSON Schema lacks title: {artifact['path']}")
        schema_inventory.append({**artifact, "title": title, "object": document.get("type") == "object"})
    if common_types_document is None:
        raise ComparisonError("catalog is missing CommonTypes")
    time_pattern = common_types_document.get("$defs", {}).get("time", {}).get("pattern")
    if not isinstance(time_pattern, str) or "(?!0000)" not in time_pattern or "\\.[0-9]{3}Z" not in time_pattern:
        raise ComparisonError("CommonTypes time pattern must require three milliseconds and exclude year 0000")
    titles = [schema["title"] for schema in schema_inventory]
    if len(titles) != len(set(titles)):
        raise ComparisonError("JSON Schema titles are not unique")
    openapi_artifact = openapi_artifacts[0]
    openapi_document = json.loads(_safe_generated_path(generated, openapi_artifact["path"]).read_text(encoding="utf-8"))
    _require_x_catalog_digests(
        openapi_document,
        count=1 + len(schema_artifacts),
        expected=digest,
        label="OpenAPI",
    )
    paths = openapi_document.get("paths")
    if not isinstance(paths, dict) or "/v1/foundation/manifests" not in paths:
        raise ComparisonError("OpenAPI is missing the delivered Manifest path")
    components = openapi_document.get("components", {}).get("schemas", {})
    if not isinstance(components, dict) or not components or "Manifest" not in components:
        raise ComparisonError("OpenAPI is missing the Manifest component")
    component_id_count = 0
    component_defs_count = 0
    for name, component in components.items():
        if not isinstance(component, dict):
            raise ComparisonError(f"OpenAPI component must be an object: {name}")
        for identifier in _recursive_schema_ids(component):
            component_id_count += 1
            if urlsplit(identifier).fragment:
                raise ComparisonError(
                    f"OpenAPI component $id must not contain a non-empty fragment: {name}"
                )
        try:
            Draft202012Validator.check_schema(component)
        except Exception as error:
            raise ComparisonError(f"OpenAPI component is not a valid Draft 2020-12 schema: {name}: {error}") from error
        if isinstance(component.get("$defs"), dict) and component["$defs"]:
            component_defs_count += 1
    if component_id_count:
        raise ComparisonError("OpenAPI components must not retain $id")
    return {
        "catalog_path": catalog_path,
        "catalog": catalog,
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
        "artifact_digests": artifact_digests,
        "schemas": schema_inventory,
        "vector_artifacts": sorted(vector_artifacts, key=lambda item: item["path"]),
        "openapi": openapi_artifact,
        "openapi_summary": {
            "component_count": len(components),
            "component_defs_count": component_defs_count,
            "component_id_count": component_id_count,
            "draft_2020_12_validated": True,
        },
        "schema_count": len(schema_artifacts),
        "object_schema_count": sum(schema["object"] for schema in schema_inventory),
        "title_count": len(titles),
        "vector_file_count": len(vector_artifacts),
        "source": {**source, "actual_sha256": actual_source},
        "catalog_digest": digest,
    }


def _load_vectors(catalog_path: Path, artifact: dict[str, Any], catalog: dict[str, Any]) -> list[dict[str, Any]]:
    document = json.loads((catalog_path.parent / artifact["path"]).read_text(encoding="utf-8"))
    for field, expected in (
        ("catalog_digest", catalog["catalog_digest"]),
        ("contract_version", catalog["contract_version"]),
        ("vector_version", catalog["vector_version"]),
        ("source_id", artifact["source_id"]),
    ):
        if document.get(field) != expected:
            raise ComparisonError(f"{artifact['path']}: {field} differs from catalog")
    vectors = document.get("vectors")
    if not isinstance(vectors, list) or not vectors or not all(isinstance(item, dict) for item in vectors):
        raise ComparisonError(f"{artifact['path']}: vectors must be a non-empty object array")
    route = SOURCE_ROUTES.get(artifact["source_id"])
    if route is None:
        raise ComparisonError(f"unknown vector source route: {artifact['source_id']}")
    for vector in vectors:
        if vector.get("operation") not in route["operations"]:
            raise ComparisonError(
                f"operation {vector.get('operation')!r} is not routed for {artifact['source_id']}"
            )
    if artifact["source_id"] == "vectors.workload-registration-jws.v1":
        if document.get("test_only") is not True or document.get("production_trust_bundle") != "UNCOVERED":
            raise ComparisonError("JWS golden must be test-only with production TrustBundle UNCOVERED")
    return vectors


def _commands(
    route: str,
    *,
    catalog_path: Path,
    vector_path: Path,
    artifacts: dict[str, object],
) -> tuple[list[str], list[str]]:
    common = ["--catalog", str(catalog_path), "--vector", str(vector_path)]
    if route == "standard":
        python = [sys.executable, "-m", "foundation_sdk.conformance_probe", *common]
        typescript = ["node", str(artifacts["typescript_probe"]), *common]
    elif route == "registration":
        python = [sys.executable, str(REPOSITORY / "sdks/python/examples/registration-facts.py"), *common]
        typescript = ["node", str(artifacts["typescript_probe"]), *common]
    elif route == "manifest":
        python = [sys.executable, str(REPOSITORY / "sdks/python/examples/manifest.py"), *common]
        typescript = ["node", str(REPOSITORY / "sdks/typescript/examples/manifest.mjs"), *common]
    elif route == "problem":
        python = [sys.executable, str(HERE / "problem_probe.py"), "--vector", str(vector_path)]
        typescript = [
            "node",
            str(HERE / "problem_probe.mjs"),
            "--vector",
            str(vector_path),
            "--sdk-entry",
            str(artifacts["typescript_entry"]),
        ]
    else:
        raise ComparisonError(f"unknown adapter route: {route}")
    return python, typescript


def _versions() -> dict[str, str]:
    return {
        "python": sys.version.split()[0],
        "node": run(["node", "--version"], cwd=REPOSITORY).strip(),
        "uv": run(["uv", "--version"], cwd=REPOSITORY).strip(),
        "npm": run(["npm", "--version"], cwd=REPOSITORY).strip(),
        "platform": platform.platform(),
        "machine": platform.machine(),
    }


def _operation_summary(vectors: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    operations = sorted({vector["operation"] for vector in vectors})
    return {
        operation: {
            "total": sum(vector["operation"] == operation for vector in vectors),
            "accepted": sum(vector["operation"] == operation and vector["expected"]["accepted"] for vector in vectors),
            "rejected": sum(vector["operation"] == operation and not vector["expected"]["accepted"] for vector in vectors),
        }
        for operation in operations
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="S02 Manifest/Resource/Action/URN cross-language L0")
    parser.add_argument("--output", type=Path, default=HERE / "reports/l0-report.json")
    args = parser.parse_args()
    started = datetime.now(timezone.utc)
    inspected = inspect_catalog(REPOSITORY)
    catalog_path = inspected["catalog_path"]
    catalog = inspected["catalog"]
    vector_documents = {}
    for artifact in inspected["vector_artifacts"]:
        vectors = _load_vectors(catalog_path, artifact, catalog)
        vector_documents[artifact["source_id"]] = (artifact, vectors)
        if artifact["source_id"] == REGISTRATION_SOURCE_ID:
            check_registration_facts_semantics(vectors)
        if artifact["source_id"] == MANIFEST_SOURCE_ID:
            check_manifest_semantics(vectors)
    artifacts = prepare_artifacts(REPOSITORY)
    python_env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(REPOSITORY / "sdks/python/src"))
    comparisons: list[dict[str, Any]] = []
    problem = None
    vector_summaries = []
    all_vectors = []
    domain_summaries = []
    for source_id, (artifact, vectors) in vector_documents.items():
        all_vectors.extend(vectors)
        route = SOURCE_ROUTES[source_id]
        vector_path = catalog_path.parent / artifact["path"]
        python_command, typescript_command = _commands(
            route["adapter"],
            catalog_path=catalog_path,
            vector_path=vector_path,
            artifacts=artifacts,
        )
        python_values = _json(python_command, env=python_env)
        typescript_values = _json(typescript_command, env=python_env)
        if route["adapter"] == "problem":
            problem = compare_problem_results(vectors, python_values, typescript_values)
            file_comparisons = problem["comparisons"]
        else:
            try:
                file_comparisons = compare_probe_results(
                    vectors,
                    python_values,
                    typescript_values,
                    source_id=source_id,
                )
            except ComparisonError as error:
                raise ComparisonError(f"{source_id}: {error}") from error
        for comparison in file_comparisons:
            comparison["source_id"] = source_id
        comparisons.extend(file_comparisons)
        accepted = sum(vector["expected"]["accepted"] for vector in vectors)
        vector_summaries.append({
            **artifact,
            "adapter": route["adapter"],
            "vector_count": len(vectors),
            "accepted_count": accepted,
            "rejected_count": len(vectors) - accepted,
            "operation_counts": _operation_summary(vectors),
        })
        domain_summaries.append({
            "source_id": source_id,
            "adapter": route["adapter"],
            "vector_count": len(vectors),
            "accepted_count": accepted,
            "rejected_count": len(vectors) - accepted,
            "operations": sorted(route["operations"]),
        })
    ids = [vector["vector_id"] for vector in all_vectors]
    if len(ids) != len(set(ids)):
        raise ComparisonError("vector IDs are not globally unique")
    accepted_count = sum(vector["expected"]["accepted"] for vector in all_vectors)
    rejected_count = len(all_vectors) - accepted_count
    legacy_vectors = [
        vector
        for source_id, (_, vectors) in vector_documents.items()
        if source_id in HISTORICAL_SOURCE_IDS
        for vector in vectors
    ]
    legacy_accepted = sum(vector["expected"]["accepted"] for vector in legacy_vectors)
    if (len(legacy_vectors), legacy_accepted, len(legacy_vectors) - legacy_accepted) != (170, 41, 129):
        raise ComparisonError(
            f"historical regression differs: {len(legacy_vectors)}={legacy_accepted}/{len(legacy_vectors) - legacy_accepted}"
        )
    manifest_vectors = vector_documents[MANIFEST_SOURCE_ID][1]
    manifest_accepted = sum(vector["expected"]["accepted"] for vector in manifest_vectors)
    registration_vectors = vector_documents[REGISTRATION_SOURCE_ID][1]
    registration_accepted = sum(vector["expected"]["accepted"] for vector in registration_vectors)
    if (len(manifest_vectors), manifest_accepted, len(manifest_vectors) - manifest_accepted) != (103, 27, 76):
        raise ComparisonError("Manifest inventory differs from 103=27/76")
    if (len(registration_vectors), registration_accepted, len(registration_vectors) - registration_accepted) != (25, 7, 18):
        raise ComparisonError("RegistrationFacts inventory differs from 25=7/18")
    if len(comparisons) != len(all_vectors):
        raise ComparisonError(f"expected {len(all_vectors)} executed comparisons, got {len(comparisons)}")
    jws_summary = _operation_summary(
        [vector for vector in all_vectors if vector["operation"] in JWS_OPERATIONS]
    )
    jws_artifact = vector_documents["vectors.workload-registration-jws.v1"][0]
    jws_path = catalog_path.parent / jws_artifact["path"]
    typescript_root = Path(artifacts["typescript_entry"]).parent.parent
    implementations = {
        "python": _source_digest([
            REPOSITORY / "sdks/python/src",
            REPOSITORY / "sdks/python/pyproject.toml",
            REPOSITORY / "sdks/python/uv.lock",
        ]),
        "typescript": _source_digest(
            [
                typescript_root / "src",
                typescript_root / "dist",
                typescript_root / "package.json",
                typescript_root / "package-lock.json",
                typescript_root / "tsconfig.json",
            ],
            root=typescript_root,
            prefix="sdks/typescript/",
        ),
    }
    samples = []
    sampled_operations = set()
    for comparison in comparisons:
        if comparison["operation"] in sampled_operations:
            continue
        sampled_operations.add(comparison["operation"])
        samples.append({
            "vector_id": comparison["vector_id"],
            "operation": comparison["operation"],
            "source_id": comparison["source_id"],
            "source_expected": comparison["source_expected"],
            "python": comparison["python"],
            "typescript": comparison["typescript"],
        })
    report_schema_path = HERE / "report.schema.json"
    report = {
        "report_schema_version": "3.0.0",
        "status": "PASS",
        "scope": "S02 Manifest/Resource/Action/URN catalog-driven Python and TypeScript L0 on recorded artifacts",
        "kit": {
            "name": "S02-L0",
            "version": "0.2.0",
            "implementation": _source_digest([
                HERE / "l0.py",
                HERE / "common.py",
                HERE / "problem_probe.py",
                HERE / "problem_probe.mjs",
                HERE / "run-l0.sh",
                REPOSITORY / "sdks/python/examples/manifest.py",
                REPOSITORY / "sdks/typescript/examples/manifest.mjs",
                report_schema_path,
            ]),
        },
        "contract_version": catalog["contract_version"],
        "schema_version": catalog["schema_version"],
        "vector_version": catalog["vector_version"],
        "catalog": {
            "path": str(catalog_path),
            "sha256": sha256(catalog_path),
            "source": inspected["source"],
            "catalog_version": catalog["catalog_version"],
            "catalog_digest": catalog["catalog_digest"],
            "recomputed_catalog_digest": inspected["catalog_digest"],
            "digest_algorithm": CATALOG_DIGEST_ALGORITHM,
            "artifact_count": inspected["artifact_count"],
            "artifact_digests": inspected["artifact_digests"],
        },
        "report_schema": {"path": str(report_schema_path), "sha256": sha256(report_schema_path)},
        "schema_inventory": {
            "schema_count": inspected["schema_count"],
            "object_schema_count": inspected["object_schema_count"],
            "title_count": inspected["title_count"],
            "artifacts": inspected["schemas"],
        },
        "openapi": inspected["openapi"],
        "openapi_summary": inspected["openapi_summary"],
        "vector_artifacts": vector_summaries,
        "vector_counts": {
            "total": len(all_vectors),
            "accepted": accepted_count,
            "rejected": rejected_count,
            "vector_file_count": inspected["vector_file_count"],
        },
        "operation_counts": _operation_summary(all_vectors),
        "domain_summaries": domain_summaries,
        "historical_regression": {
            "source_ids": sorted(HISTORICAL_SOURCE_IDS),
            "vector_count": len(legacy_vectors),
            "accepted_count": legacy_accepted,
            "rejected_count": len(legacy_vectors) - legacy_accepted,
        },
        "registration_facts": {
            "vector_count": len(registration_vectors),
            "accepted_count": registration_accepted,
            "rejected_count": len(registration_vectors) - registration_accepted,
        },
        "manifest": {
            "vector_count": len(manifest_vectors),
            "accepted_count": manifest_accepted,
            "rejected_count": len(manifest_vectors) - manifest_accepted,
            "operation_counts": _operation_summary(manifest_vectors),
        },
        "jws_golden": {
            "path": str(jws_path),
            "sha256": sha256(jws_path),
            "source_id": jws_artifact["source_id"],
            "catalog_digest": catalog["catalog_digest"],
            "test_only": True,
            "production_trust_bundle": "UNCOVERED",
            "operation_counts": jws_summary,
        },
        "generator": {
            "version": catalog["generator_version"],
            "implementation": _source_digest([
                REPOSITORY / "contract/src/foundation_contract/generator.py",
                REPOSITORY / "sdks/python/generator/src",
                REPOSITORY / "sdks/typescript/scripts/generate.mjs",
            ]),
        },
        "packages": {
            "python_version": "0.1.0",
            "typescript_version": "0.1.0",
            "artifacts": artifact_metadata(artifacts),
            "build": artifacts["build"],
        },
        "implementations": implementations,
        "git_head": run(["git", "rev-parse", "HEAD"], cwd=REPOSITORY).strip(),
        "test_profile": {
            "name": "foundation-s02-catalog-cross-language-l0-v3",
            "requirement": "S02/OP303",
            "level": "L0",
            "source_sha256": inspected["source"]["actual_sha256"],
            "vector_count": len(all_vectors),
            "accepted_count": accepted_count,
            "rejected_count": rejected_count,
            "closed_projections": {
                "standard": list(FIELDS),
                "jws": list(FIELDS + JWS_FIELDS),
                "approval_request_derive": list(FIELDS + APPROVAL_FIELDS),
                "manifest_submission": list(FIELDS + SUBMISSION_FIELDS),
                "problem": ["vector_id", "accepted", "error_code", "response"],
            },
        },
        "vectors": comparisons,
        "samples": samples,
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
        "scope": "S02/OP303-L0",
        "catalog_digest": catalog["catalog_digest"],
        "catalog": {
            "schemas": inspected["schema_count"],
            "objects": inspected["object_schema_count"],
            "titles": inspected["title_count"],
            "vector_files": inspected["vector_file_count"],
            "artifacts": inspected["artifact_count"],
        },
        "vectors": len(all_vectors),
        "accepted": accepted_count,
        "rejected": rejected_count,
        "historical": {"vectors": len(legacy_vectors), "accepted": legacy_accepted, "rejected": len(legacy_vectors) - legacy_accepted},
        "registration_facts": {"vectors": len(registration_vectors), "accepted": registration_accepted, "rejected": len(registration_vectors) - registration_accepted},
        "manifest": {"vectors": len(manifest_vectors), "accepted": manifest_accepted, "rejected": len(manifest_vectors) - manifest_accepted},
        "problem": {"positives": problem["positive_count"], "negatives": problem["negative_invalid_request_count"]},
        "report": str(args.output),
        "sha256": sha256(args.output),
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ComparisonError, RuntimeError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        print(f"S02-L0 FAIL: {error}", file=sys.stderr)
        raise SystemExit(1)
