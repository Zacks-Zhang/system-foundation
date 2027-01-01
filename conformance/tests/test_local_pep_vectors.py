"""FS-03 LocalPep language-neutral vector suite wrapper."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPOSITORY = Path(__file__).resolve().parents[2]
LOCAL_PEP = REPOSITORY / "conformance" / "local_pep"
DECISIONS = LOCAL_PEP / "vectors" / "decisions.json"
SNAPSHOTS = LOCAL_PEP / "vectors" / "snapshots.json"
RUNNER = LOCAL_PEP / "runner.py"
README = LOCAL_PEP / "README.md"
SDK_ENTRY = REPOSITORY / "sdks" / "typescript" / "dist" / "index.js"
RESULT_FIELDS = {
    "decision",
    "effective_category",
    "approval_required",
    "data_scopes",
    "field_projection",
    "matched_rule_ids",
    "reason_code",
    "freshness_bound_ms",
    "valid_until",
    "effective_deadline",
}
SNAPSHOT_KINDS = {
    "bootstrap_accept",
    "bootstrap_reject",
    "bootstrap_reject_persisted",
    "refresh_accept",
    "refresh_reject",
    "restart_accept",
    "local_pep_accept",
    "local_pep_reject",
}


def _ensure_sdk_built() -> None:
    if SDK_ENTRY.is_file():
        return
    subprocess.run(
        ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
        cwd=REPOSITORY / "sdks" / "typescript",
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["npm", "run", "build"],
        cwd=REPOSITORY / "sdks" / "typescript",
        check=True,
        capture_output=True,
        text=True,
    )


def _node() -> str:
    node = shutil.which("node")
    assert node is not None, "node is required for the cross-language LocalPep runner"
    return node


def test_decision_vectors_are_closed_language_neutral_and_test_only() -> None:
    document = json.loads(DECISIONS.read_text(encoding="utf-8"))
    assert document["source_id"] == "conformance.local_pep.decisions.v1"
    assert document["test_only"] is True
    assert document["production_trust_bundle"] == "UNCOVERED"
    assert document["provenance"].startswith("TEST ONLY")
    vectors = document["vectors"]
    assert len(vectors) >= 24
    seen: set[str] = set()
    for vector in vectors:
        assert vector["vector_id"] not in seen
        seen.add(vector["vector_id"])
        assert vector["input"]["schema"] == "omni.foundation.local-pep-decision-input.v1"
        assert set(vector["input"]) == {
            "schema", "bundle", "type_map", "environment", "workload_id", "registration_snapshot",
            "effective_now", "authorization_baseline", "max_instructions", "max_duration_ms", "freshness",
        }
        expected = vector["expected"]
        if "error_code" in expected:
            assert set(expected) == {"error_code"}
        else:
            assert set(expected) <= RESULT_FIELDS
            assert EXPECTED_DECISIONS <= {"ALLOW", "DENY", "APPROVAL_REQUIRED"}
            assert expected["decision"] in {"ALLOW", "DENY", "APPROVAL_REQUIRED"}
    assert any("error_code" in vector["expected"] for vector in vectors)
    assert any(vector["expected"].get("reason_code") == "fresh_facts_required" for vector in vectors)
    assert any(vector["expected"].get("reason_code") == "approval_facts_required" for vector in vectors)


EXPECTED_DECISIONS = {"ALLOW", "DENY", "APPROVAL_REQUIRED"}


def test_snapshot_recipes_are_closed_test_only_and_cover_all_fs03_boundaries() -> None:
    document = json.loads(SNAPSHOTS.read_text(encoding="utf-8"))
    assert document["source_id"] == "conformance.local_pep.snapshots.v1"
    assert document["test_only"] is True
    assert document["production_trust_bundle"] == "UNCOVERED"
    vectors = document["vectors"]
    assert len(vectors) >= 20
    ids = {vector["vector_id"] for vector in vectors}
    assert len(ids) == len(vectors)
    assert {vector["kind"] for vector in vectors} == SNAPSHOT_KINDS
    assert "snapshot.bootstrap.accept.cold-start-1001-tombstone" in ids
    assert "snapshot.bootstrap.reject.warm-start-gap" in ids
    assert "snapshot.bootstrap.reject.same-revision-different-content" in ids
    assert "snapshot.bootstrap.reject.attestation-not-bound" in ids
    assert "snapshot.refresh.accept.same-revision" in ids
    assert {
        "snapshot.bootstrap.accept.multi-resource-types",
        "snapshot.bootstrap.reject.resource-type-conflict",
        "snapshot.bootstrap.reject.type-mismatch",
        "snapshot.bootstrap.accept.empty-revocation-genesis",
        "snapshot.refresh.accept.empty-revocation",
        "snapshot.restart.accept.empty-revocation",
        "snapshot.local-pep.accept.multi-resource",
        "snapshot.local-pep.reject.stale-scope-resource-type",
        "snapshot.local-pep.reject.stale-scope-category-escalation",
    } <= ids
    for vector in vectors:
        assert isinstance(vector["params"], dict)
        assert isinstance(vector["expected"], dict)
        assert ("accepted" in vector["expected"]) or ("authorized" in vector["expected"])


def test_generate_vectors_check_is_byte_identical() -> None:
    completed = subprocess.run(
        [sys.executable, str(LOCAL_PEP / "generate_vectors.py"), "--check"],
        cwd=REPOSITORY,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    assert "up to date" in completed.stdout


def test_cross_language_runner_matches_every_vector_exactly() -> None:
    _ensure_sdk_built()
    command = [
        sys.executable,
        str(RUNNER),
        "--node",
        _node(),
        "--vectors",
        str(DECISIONS),
        "--sdk-entry",
        str(SDK_ENTRY),
    ]
    first = subprocess.run(command, cwd=REPOSITORY, capture_output=True, text=True)
    assert first.returncode == 0, first.stdout + first.stderr
    report = json.loads(first.stdout)
    decisions = json.loads(DECISIONS.read_text(encoding="utf-8"))
    snapshots = json.loads(SNAPSHOTS.read_text(encoding="utf-8"))
    assert report["suite"] == "conformance.local_pep.decisions.v1"
    assert report["test_only"] is True
    assert report["vectors"] == len(decisions["vectors"])
    assert report["snapshot_vectors"] == len(snapshots["vectors"])
    assert report["identical_projections"] is True
    assert report["failures"] == []
    assert report["python_accepted"] == report["node_accepted"]
    assert report["python_rejected"] == report["node_rejected"]
    assert report["python_accepted"] + report["python_rejected"] == report["vectors"]
    assert report["side_effects"] == "none"
    assert set(report["uncovered"]) == {
        "REAL_FOUNDATION_ONLINE_ATTESTATION",
        "REAL_PLATFORM_INTEROP",
        "PRODUCTION_KMS",
        "FULL_PROVENANCE_CONTEXT",
        "FRESH_FACTS",
    }
    second = subprocess.run(command, cwd=REPOSITORY, capture_output=True, text=True)
    assert second.returncode == 0
    assert second.stdout == first.stdout


def test_local_pep_conformance_documentation_and_runner_script_exist() -> None:
    text = README.read_text(encoding="utf-8")
    assert "run-local-pep.sh" in text
    assert "decisions.json" in text
    assert "snapshots.json" in text
    assert "UNCOVERED" in text
    assert "test_only" in text
    script = (REPOSITORY / "conformance" / "run-local-pep.sh").read_text(encoding="utf-8")
    assert "sdks/typescript" in script
    assert "npm run build" in script
    assert "conformance/local_pep/runner.py" in script or "local_pep/runner.py" in script
