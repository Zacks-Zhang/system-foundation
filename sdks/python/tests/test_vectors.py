from __future__ import annotations

import copy
import importlib.util
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from foundation_sdk import (
    ContractError,
    registration_facts_digest,
    validate_registration_facts,
)
from foundation_sdk.conformance_probe import run_vector
from foundation_sdk.contract import parse_json
from foundation_sdk.http_events import HTTP_EVENT_OPERATIONS, execute_http_event_operation


def test_raw_json_parser_rejects_integers_outside_rfc8785_safe_range() -> None:
    assert parse_json(b'{"max":9007199254740991,"min":-9007199254740991}') == {
        "max": 9007199254740991,
        "min": -9007199254740991,
    }
    for raw in (b'{"value":9007199254740992}', b'{"value":-9007199254740992}'):
        with pytest.raises(ContractError, match="safe integer range"):
            parse_json(raw)


def _registration_probe(repository_root: Path):
    path = repository_root / "sdks/python/examples/registration-facts.py"
    spec = importlib.util.spec_from_file_location("registration_facts_example", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_REGISTRATION_PROBE = _registration_probe(Path(__file__).resolve().parents[3])


def _manifest_probe(repository_root: Path):
    path = repository_root / "sdks/python/examples/manifest.py"
    spec = importlib.util.spec_from_file_location("manifest_example", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_MANIFEST_PROBE = _manifest_probe(Path(__file__).resolve().parents[3])
_MANIFEST_OPERATIONS = {
    "approval_request_derive",
    "effective_action_validate",
    "manifest_set_validate",
    "manifest_submission",
    "manifest_validate",
    "namespace_validate",
    "urn_validate",
}


def _identity_probe(repository_root: Path):
    path = repository_root / "sdks/python/examples/identity-context.py"
    spec = importlib.util.spec_from_file_location("identity_context_example", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_IDENTITY_PROBE = _identity_probe(Path(__file__).resolve().parents[3])
_IDENTITY_OPERATIONS = {
    "actor_assertion_digest",
    "actor_assertion_verify",
    "actor_context_validate",
    "delegation_validate",
    "execution_context_digest",
    "external_subject_digest",
    "field_projection_digest",
    "principal_context_digest",
}


def _context_probe(repository_root: Path):
    path = repository_root / "sdks/python/examples/context-envelope.py"
    spec = importlib.util.spec_from_file_location("context_envelope_example", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_CONTEXT_PROBE = _context_probe(Path(__file__).resolve().parents[3])
_SNAPSHOT_SIGNED_OPERATIONS = {
    "bootstrap_pin_validate", "identity_snapshot_validate", "policy_attestation_validate",
    "registration_snapshot_validate", "revocation_validate", "root_rotation_verify", "snapshot_head_validate",
    "trust_bundle_validate",
}


_CONTEXT_OPERATIONS = {
    "action_invocation_validate",
    "async_context_restore",
    "async_context_validate",
    "authorization_scope_validate",
    "context_envelope_validate",
    "http_body_digest",
    "nonce_consume",
    "raw_envelope_digest",
    "replay_consume",
    "request_binding_build",
    "request_binding_validate",
    "resource_facts_validate",
    "scope_attenuate",
    "semantic_headers_digest",
}


def _snapshot_probe(repository_root: Path):
    path = repository_root / "sdks/python/examples/snapshot.py"
    spec = importlib.util.spec_from_file_location("snapshot_example", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_SNAPSHOT_PROBE = _snapshot_probe(Path(__file__).resolve().parents[3])
_SNAPSHOT_OPERATIONS = {
    "attestation_request_digest", "bootstrap_pin_validate", "bootstrap_request_digest", "identity_org_unit_match",
    "identity_snapshot_validate", "policy_attestation_validate", "registration_coverage_digest",
    "registration_snapshot_validate", "revocation_page_apply", "revocation_validate", "root_rotation_verify",
    "snapshot_content_digest", "snapshot_head_validate", "snapshot_load", "trust_bundle_validate", "trust_root_digest",
}


def _fence_probe(repository_root: Path):
    path = repository_root / "sdks/python/examples/fence-approval.py"
    spec = importlib.util.spec_from_file_location("fence_approval_example", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_FENCE_PROBE = _fence_probe(Path(__file__).resolve().parents[3])
_FENCE_OPERATIONS = {
    "approval_operation_digest", "approval_request_scope_derive", "approval_case_create",
    "approval_case_decide", "approval_callback_apply", "approval_grant_revoke",
    "execution_permit_logical_digest", "execution_permit_digest",
    "execution_permit_issue_or_recover", "execution_permit_discover",
    "permit_consumption_register", "permit_send_start", "permit_send_outcome", "fence_state_digest",
}


def _run_vector(vector: dict) -> dict:
    if vector["operation"] in HTTP_EVENT_OPERATIONS:
        try:
            material = execute_http_event_operation(vector["operation"], vector["input"])
            return {"vector_id": vector["vector_id"], "canonical_hex": material.canonical.hex(), "digest": material.digest, "accepted": True, "error_code": None}
        except ContractError as error:
            return {"vector_id": vector["vector_id"], "canonical_hex": None, "digest": None, "accepted": False, "error_code": error.error_code}
    if vector["operation"] in _FENCE_OPERATIONS:
        return _FENCE_PROBE._run(vector)
    if vector["operation"] in _SNAPSHOT_OPERATIONS:
        return _SNAPSHOT_PROBE.run_vector(vector)
    if vector["operation"].startswith("registration_facts_"):
        return _REGISTRATION_PROBE.run_vector(vector)
    if vector["operation"] in _MANIFEST_OPERATIONS:
        return _MANIFEST_PROBE.run_vector(vector)
    if vector["operation"] in _IDENTITY_OPERATIONS:
        return _IDENTITY_PROBE.run_vector(vector)
    if vector["operation"] in _CONTEXT_OPERATIONS:
        return _CONTEXT_PROBE.run_vector(vector)
    return run_vector(vector)


def _assert_result(vector: dict, result: dict, vectors: dict[str, dict]) -> None:
    expected = vector["expected"]
    if vector["operation"].startswith("registration_facts_"):
        assert set(result) == {"vector_id", "canonical_hex", "digest", "accepted", "error_code"}
    if vector["operation"] == "manifest_submission":
        assert set(result) == {"vector_id", "canonical_hex", "digest", "accepted", "error_code", "status"}
    if vector["operation"] == "approval_request_derive":
        assert set(result) == {
            "vector_id", "canonical_hex", "digest", "accepted", "error_code",
            "operation_digest", "payload_digest",
        }
    if vector["operation"] == "actor_context_validate":
        assert set(result) == {
            "vector_id", "canonical_hex", "digest", "accepted", "error_code",
            "actor_context_digest", "execution_digest",
        }
    if vector["operation"] == "actor_assertion_verify":
        assert set(result) == {
            "vector_id", "canonical_hex", "digest", "accepted", "error_code",
            "actor_assertion_reference", "actor_context_digest", "execution_digest", "verified_kid",
        }
    if vector["operation"] == "delegation_validate":
        assert set(result) == {
            "vector_id", "canonical_hex", "digest", "accepted", "error_code",
            "chain_digest", "chain_refs", "remaining_depth",
        }
    if vector["operation"] in _SNAPSHOT_SIGNED_OPERATIONS:
        assert set(result) == {"vector_id", "canonical_hex", "digest", "accepted", "error_code", "verified_kid"}
    if vector["operation"] == "revocation_page_apply":
        assert set(result) == {"vector_id", "canonical_hex", "digest", "accepted", "error_code", "next_cursor"}
    if vector["operation"] in _SNAPSHOT_OPERATIONS - _SNAPSHOT_SIGNED_OPERATIONS - {"revocation_page_apply"}:
        assert set(result) == {"vector_id", "canonical_hex", "digest", "accepted", "error_code"}
    assert result["vector_id"] == vector["vector_id"]
    assert result["accepted"] is expected["accepted"]
    assert result["error_code"] == expected["error_code"]
    if not result["accepted"]:
        assert result["canonical_hex"] is None
        assert result["digest"] is None
        if "status" in result:
            assert result["status"] is None
        if "operation_digest" in result:
            assert result["operation_digest"] is None
            assert result["payload_digest"] is None
        for field in (
            "actor_assertion_reference", "actor_context_digest", "chain_digest", "chain_refs",
            "execution_digest", "remaining_depth", "verified_kid", "scope_digest",
            "request_binding_digest", "jti", "raw_envelope_digest", "record_digest", "next_cursor",
        ):
            if field in result:
                assert result[field] is None
        if vector["operation"].startswith("workload_jws_"):
            assert result["jws"] is None
            assert result["verified_kids"] is None
    if "canonical_hex" in expected:
        assert result["canonical_hex"] == expected["canonical_hex"]
    if "digest" in expected:
        assert result["digest"] == expected["digest"]
    if "digest_not_equal" in expected:
        assert result["digest"] != expected["digest_not_equal"]
    if "jws" in expected:
        assert result["jws"] == expected["jws"]
    if "verified_kids" in expected:
        assert result["verified_kids"] == expected["verified_kids"]
    if "reason" in expected:
        assert result.get("reason") == expected["reason"]
    if vector["operation"] == "manifest_submission" and "status" in expected:
        assert result["status"] == expected["status"]
    if "operation_digest" in expected:
        assert result["operation_digest"] == expected["operation_digest"]
    if "payload_digest" in expected:
        assert result["payload_digest"] == expected["payload_digest"]
    for field in (
        "actor_assertion_reference", "actor_context_digest", "chain_digest", "chain_refs",
        "execution_digest", "remaining_depth", "verified_kid", "scope_digest",
        "request_binding_digest", "jti", "raw_envelope_digest", "record_digest", "next_cursor",
    ):
        if field in expected:
            assert result[field] == expected[field]
    if vector["operation"] == "problem" and expected.get("status") is not None:
        assert result["problem"]["body"]["status"] == expected["status"]
    if "equivalent_to" in expected:
        assert result["problem"] == run_vector(vectors[expected["equivalent_to"]])["problem"]


def test_all_vectors_and_rejection_zero_side_effects(
    vectors: dict[str, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden_effect(*args, **kwargs):
        raise AssertionError("a vector attempted a file, process, audit or network side effect")

    for target, attribute in (
        (Path, "write_bytes"),
        (Path, "write_text"),
        (Path, "unlink"),
        (Path, "mkdir"),
        (os, "write"),
        (os, "replace"),
        (os, "remove"),
        (os, "unlink"),
        (subprocess, "Popen"),
        (subprocess, "run"),
        (os, "system"),
        (socket.socket, "send"),
        (socket.socket, "sendall"),
        (socket.socket, "sendto"),
    ):
        monkeypatch.setattr(target, attribute, forbidden_effect)
    monkeypatch.setattr("urllib.request.urlopen", forbidden_effect)
    monkeypatch.setattr("http.client.HTTPConnection.request", forbidden_effect)
    monkeypatch.setattr("http.client.HTTPSConnection.request", forbidden_effect)
    results = {vector_id: _run_vector(vector) for vector_id, vector in vectors.items()}
    assert len(results) == 619
    assert sum(result["accepted"] for result in results.values()) == 166
    assert sum(not result["accepted"] for result in results.values()) == 453
    registration = [
        result for vector_id, result in results.items()
        if vector_id.startswith("registration.")
    ]
    assert len(registration) == 25
    assert sum(result["accepted"] for result in registration) == 7
    assert sum(not result["accepted"] for result in registration) == 18
    historical = [
        result for vector_id, result in results.items()
        if vectors[vector_id]["operation"] not in _MANIFEST_OPERATIONS
        and vectors[vector_id]["operation"] not in _SNAPSHOT_OPERATIONS
            and vectors[vector_id]["operation"] not in _FENCE_OPERATIONS
                and vectors[vector_id]["operation"] not in HTTP_EVENT_OPERATIONS
    ]
    assert len(historical) == 292
    assert sum(result["accepted"] for result in historical) == 71
    assert sum(not result["accepted"] for result in historical) == 221
    manifest = [
        result for vector_id, result in results.items()
        if vectors[vector_id]["operation"] in _MANIFEST_OPERATIONS
    ]
    assert len(manifest) == 103
    assert sum(result["accepted"] for result in manifest) == 27
    assert sum(not result["accepted"] for result in manifest) == 76
    identity = [
        result for vector_id, result in results.items()
        if vectors[vector_id]["operation"] in _IDENTITY_OPERATIONS
    ]
    assert len(identity) == 64
    assert sum(result["accepted"] for result in identity) == 14
    assert sum(not result["accepted"] for result in identity) == 50
    context = [
        result for vector_id, result in results.items()
        if vectors[vector_id]["operation"] in _CONTEXT_OPERATIONS
    ]
    assert len(context) == 58
    assert sum(result["accepted"] for result in context) == 16
    assert sum(not result["accepted"] for result in context) == 42
    for vector_id, result in results.items():
        _assert_result(vectors[vector_id], result, vectors)


def test_known_rejected_digest_vectors_have_no_partial_projection(vectors: dict[str, dict]) -> None:
    expected_errors = {
        "workload.digest.full-object-is-not-preimage": "invalid_request",
        "workload.digest.wrong-domain": "integrity_error",
        "workload.digest.missing-domain-nul": "integrity_error",
    }

    for vector_id, error_code in expected_errors.items():
        result = run_vector(vectors[vector_id])
        assert result["accepted"] is False
        assert result["error_code"] == error_code
        assert result["canonical_hex"] is None
        assert result["digest"] is None


def test_probe_cli_emits_stable_json_for_every_file(
    repository_root: Path, vector_documents: dict[str, dict], vectors: dict[str, dict]
) -> None:
    seen = []
    for name, document in vector_documents.items():
        entry = (
            [sys.executable, str(repository_root / "sdks/python/examples/registration-facts.py")]
            if name == "registration-facts.json"
            else [sys.executable, str(repository_root / "sdks/python/examples/manifest.py")]
            if name == "manifest.json"
            else [sys.executable, str(repository_root / "sdks/python/examples/identity-context.py")]
            if name == "identity-context.json"
            else [sys.executable, str(repository_root / "sdks/python/examples/context-envelope.py")]
            if name == "context-envelope.json"
            else [sys.executable, str(repository_root / "sdks/python/examples/snapshot.py")]
            if name == "snapshot.json"
                    else [sys.executable, str(repository_root / "sdks/python/examples/http-events.py")]
                    if name == "http-events.json"
                else [sys.executable, str(repository_root / "sdks/python/examples/fence-approval.py")]
                if name == "fence-approval.json"
            else [sys.executable, "-m", "foundation_sdk.conformance_probe"]
        )
        completed = subprocess.run(
            [
                *entry,
                "--catalog",
                str(repository_root / "contract/generated/catalog.json"),
                "--vector",
                str(repository_root / "contract/generated/vectors" / name),
            ],
            check=True,
            capture_output=True,
        )
        assert completed.stderr == b""
        results = json.loads(completed.stdout)
        assert len(results) == len(document["vectors"])
        for vector, result in zip(document["vectors"], results, strict=True):
            assert set(result) >= {"vector_id", "canonical_hex", "digest", "accepted", "error_code"}
            _assert_result(vector, result, vectors)
            seen.append(result["vector_id"])
    assert len(seen) == 619
    assert "manifest.reject.event-schema-empty-node" in seen
    assert set(seen) == set(vectors)


def test_registration_facts_public_api_state_boundary(vectors: dict[str, dict]) -> None:
    source = next(
        vector for vector in vectors.values()
        if vector["operation"] == "registration_facts_read" and vector["expected"]["accepted"]
    )
    facts = copy.deepcopy(source["input"]["value"])
    facts["workload"]["state"] = "ACTIVE"
    states = (("ACCEPTED", False), ("ACTIVE", True), ("DISABLED", False), ("REVOKED", False))
    for state, executable in states:
        facts["manifest"]["state"] = state
        options = {
            "expected_manifest_digest": facts["manifest"]["manifest_digest"],
            "expected_workload_id": facts["workload"]["workload_id"],
            "registration_facts_digest": registration_facts_digest(facts),
        }
        assert validate_registration_facts(facts, **options) is facts
        if executable:
            assert validate_registration_facts(facts, **options, executable=True) is facts
        else:
            with pytest.raises(ContractError) as caught:
                validate_registration_facts(facts, **options, executable=True)
            assert caught.value.error_code == "forbidden"

    facts["workload"]["state"] = "ACCEPTED"
    with pytest.raises(ContractError) as caught:
        registration_facts_digest(facts)
    assert caught.value.error_code == "invalid_request"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("expected_manifest_digest", "sha256:" + "1" * 64 + "\n"),
        ("registration_facts_digest", "sha256:" + "g" * 64),
        ("expected_workload_id", "wl_example\n"),
        ("expected_workload_id", "Wl_example"),
    ],
)
def test_registration_facts_binding_grammar(
    vectors: dict[str, dict], field: str, value: str
) -> None:
    source = next(
        vector for vector in vectors.values()
        if vector["operation"] == "registration_facts_read" and vector["expected"]["accepted"]
    )
    facts = copy.deepcopy(source["input"]["value"])
    options = {
        "expected_manifest_digest": facts["manifest"]["manifest_digest"],
        "expected_workload_id": facts["workload"]["workload_id"],
        "registration_facts_digest": registration_facts_digest(facts),
        field: value,
    }
    with pytest.raises(ContractError) as caught:
        validate_registration_facts(facts, **options)
    assert caught.value.error_code == "invalid_request"
