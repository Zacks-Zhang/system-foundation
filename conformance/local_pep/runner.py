#!/usr/bin/env python3
"""Cross-language LocalPep vector runner (Python SDK + sdk-core Node consumer).

Reads ``vectors/decisions.json``, evaluates every vector with the Python SDK
evaluator and the built TypeScript sdk-core evaluator through
``node_consumer.mjs``, and requires byte-identical decision projections or
identical stable error codes. It performs zero side effects (no network, no
writes) and prints a deterministic JSON report.

Real Foundation online attestation, platform interoperability and production
provenance proofs remain UNCOVERED.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[1]
sys.path.insert(0, str(REPOSITORY / "sdks" / "python" / "src"))

from foundation_sdk.contract import ContractError, canonicalize  # noqa: E402
from foundation_sdk.runtime.local_pep import evaluate_local_pep_decision  # noqa: E402

DECISIONS = HERE / "vectors" / "decisions.json"
SNAPSHOTS = HERE / "vectors" / "snapshots.json"
SDK_ENTRY = REPOSITORY / "sdks" / "typescript" / "dist" / "index.js"
NODE_CONSUMER = HERE / "node_consumer.mjs"

UNCOVERED = [
    "REAL_FOUNDATION_ONLINE_ATTESTATION",
    "REAL_PLATFORM_INTEROP",
    "PRODUCTION_KMS",
    "FULL_PROVENANCE_CONTEXT",
    "FRESH_FACTS",
]


def _python_results(document: dict[str, Any]) -> list[dict[str, Any]]:
    results = []
    for vector in document["vectors"]:
        try:
            projection = evaluate_local_pep_decision(vector["input"])
            results.append(
                {
                    "vector_id": vector["vector_id"],
                    "accepted": True,
                    "error_code": None,
                    "projection": projection,
                }
            )
        except ContractError as error:
            results.append(
                {
                    "vector_id": vector["vector_id"],
                    "accepted": False,
                    "error_code": error.error_code,
                    "projection": None,
                }
            )
    return results


def _node_results(node: str, document_path: Path, sdk_entry: Path) -> list[dict[str, Any]]:
    completed = subprocess.run(
        [node, str(NODE_CONSUMER), "--vectors", str(document_path), "--sdk-entry", str(sdk_entry)],
        check=True,
        capture_output=True,
        text=True,
    )
    parsed = json.loads(completed.stdout)
    if not isinstance(parsed, list):
        raise RuntimeError("node consumer did not emit a JSON array")
    return parsed


def _projection_bytes(value: Any) -> bytes:
    return canonicalize(value)


def _check_expected(vector: dict[str, Any], outcome: dict[str, Any], label: str) -> str | None:
    expected = vector["expected"]
    if "error_code" in expected:
        if outcome["accepted"] or outcome["error_code"] != expected["error_code"]:
            return f"{vector['vector_id']}: {label} expected error {expected['error_code']} got {outcome['error_code']}"
        return None
    if not outcome["accepted"]:
        return f"{vector['vector_id']}: {label} rejected with {outcome['error_code']}"
    projection = outcome["projection"]
    for field, expected_value in expected.items():
        actual = projection.get(field)
        if _projection_bytes(actual) != _projection_bytes(expected_value):
            return f"{vector['vector_id']}: {label} {field} differs from expected"
    return None


def run(*, node: str, vectors: Path, sdk_entry: Path) -> tuple[int, dict[str, Any]]:
    document = json.loads(vectors.read_text(encoding="utf-8"))
    snapshots = json.loads(SNAPSHOTS.read_text(encoding="utf-8"))
    if document.get("test_only") is not True or document.get("production_trust_bundle") != "UNCOVERED":
        raise RuntimeError("decisions vectors must be marked test_only with UNCOVERED production trust")
    if snapshots.get("test_only") is not True or snapshots.get("production_trust_bundle") != "UNCOVERED":
        raise RuntimeError("snapshot vectors must be marked test_only with UNCOVERED production trust")
    python_results = _python_results(document)
    node_results = _node_results(node, vectors, sdk_entry)
    failures: list[str] = []
    by_id: dict[str, dict[str, Any]] = {item["vector_id"]: item for item in node_results}
    if len(python_results) != len(node_results):
        failures.append("python and node result counts differ")
    for vector, py_outcome in zip(document["vectors"], python_results, strict=True):
        node_outcome = by_id.get(vector["vector_id"])
        if node_outcome is None:
            failures.append(f"{vector['vector_id']}: missing node result")
            continue
        if py_outcome["accepted"] != node_outcome["accepted"]:
            failures.append(f"{vector['vector_id']}: acceptance differs across languages")
            continue
        if py_outcome["accepted"]:
            if _projection_bytes(py_outcome["projection"]) != _projection_bytes(node_outcome["projection"]):
                failures.append(f"{vector['vector_id']}: decision projection differs across languages")
        elif py_outcome["error_code"] != node_outcome["error_code"]:
            failures.append(f"{vector['vector_id']}: error code differs across languages")
        for label, outcome in (("python", py_outcome), ("node", node_outcome)):
            failure = _check_expected(vector, outcome, label)
            if failure:
                failures.append(failure)
    report = {
        "suite": "conformance.local_pep.decisions.v1",
        "test_only": True,
        "vectors": len(document["vectors"]),
        "snapshot_vectors": len(snapshots["vectors"]),
        "python_accepted": sum(1 for item in python_results if item["accepted"]),
        "python_rejected": sum(1 for item in python_results if not item["accepted"]),
        "node_accepted": sum(1 for item in node_results if item["accepted"]),
        "node_rejected": sum(1 for item in node_results if not item["accepted"]),
        "identical_projections": not failures,
        "failures": failures,
        "uncovered": UNCOVERED,
        "side_effects": "none",
    }
    return (0 if not failures else 1), report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--node", default=shutil.which("node") or "node")
    parser.add_argument("--vectors", default=str(DECISIONS))
    parser.add_argument("--sdk-entry", default=str(SDK_ENTRY))
    arguments = parser.parse_args()
    status, report = run(node=arguments.node, vectors=Path(arguments.vectors), sdk_entry=Path(arguments.sdk_entry))
    print(json.dumps(report, indent=2, sort_keys=True))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
