from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from foundation_sdk.conformance_probe import run_vector


def _assert_result(vector: dict, result: dict, vectors: dict[str, dict]) -> None:
    expected = vector["expected"]
    assert result["vector_id"] == vector["vector_id"]
    assert result["accepted"] is expected["accepted"]
    assert result["error_code"] == expected["error_code"]
    if not result["accepted"]:
        assert result["canonical_hex"] is None
        assert result["digest"] is None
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
    if expected.get("status") is not None:
        assert result["problem"]["body"]["status"] == expected["status"]
    if "equivalent_to" in expected:
        assert result["problem"] == run_vector(vectors[expected["equivalent_to"]])["problem"]


def test_all_143_vectors_and_rejection_zero_side_effects(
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
        (socket.socket, "send"),
        (socket.socket, "sendall"),
        (socket.socket, "sendto"),
    ):
        monkeypatch.setattr(target, attribute, forbidden_effect)
    monkeypatch.setattr("urllib.request.urlopen", forbidden_effect)
    monkeypatch.setattr("http.client.HTTPConnection.request", forbidden_effect)
    monkeypatch.setattr("http.client.HTTPSConnection.request", forbidden_effect)
    results = {vector_id: run_vector(vector) for vector_id, vector in vectors.items()}
    assert len(results) == 143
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
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "foundation_sdk.conformance_probe",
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
    assert len(seen) == 143
    assert set(seen) == set(vectors)
