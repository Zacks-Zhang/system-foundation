"""Compile and evaluate the S05 policy, RBAC and DataScope vertical slice."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from foundation_sdk import (
    ContractError,
    canonicalize,
    compile_data_scope,
    compile_policy_bundle,
    evaluate_policy_bundle,
    parse_json,
    run_policy_operation,
    validate_hook_expression,
)
from foundation_sdk._generated import CATALOG_DIGEST, CATALOG_FILE_SHA256, CONTRACT_VERSION


def run_vector(vector: dict[str, Any]) -> dict[str, Any]:
    """Execute one public-API policy vector without reading its expected output."""

    value = vector.get("input", {}).get("value")
    if not isinstance(value, dict):
        return {
            "vector_id": vector["vector_id"],
            "canonical_hex": None,
            "digest": None,
            "accepted": False,
            "error_code": "invalid_request",
        }
    return {
        "vector_id": vector["vector_id"],
        **run_policy_operation(vector["operation"], value),
    }


def _read_vectors(catalog_path: Path, vector_path: Path) -> list[dict[str, Any]]:
    raw_catalog = catalog_path.read_bytes()
    if "sha256:" + hashlib.sha256(raw_catalog).hexdigest() != CATALOG_FILE_SHA256:
        raise ContractError("invalid_request", "catalog file digest differs from generated constants")
    catalog = parse_json(raw_catalog)
    if not isinstance(catalog, dict) or catalog.get("catalog_digest") != CATALOG_DIGEST:
        raise ContractError("invalid_request", "catalog identity differs from generated constants")
    raw_vectors = vector_path.read_bytes()
    artifacts = catalog.get("artifacts")
    if not isinstance(artifacts, list):
        raise ContractError("invalid_request", "catalog artifacts must be an array")
    matching = [
        artifact
        for artifact in artifacts
        if isinstance(artifact, dict)
        and artifact.get("kind") == "vectors"
        and isinstance(artifact.get("path"), str)
        and (catalog_path.parent / artifact["path"]).resolve() == vector_path.resolve()
    ]
    if len(matching) != 1:
        raise ContractError("invalid_request", "policy vectors are not a unique catalog artifact")
    artifact = matching[0]
    if artifact.get("sha256") != "sha256:" + hashlib.sha256(raw_vectors).hexdigest():
        raise ContractError("invalid_request", "policy vector artifact digest mismatch")
    document = parse_json(raw_vectors)
    if (
        not isinstance(document, dict)
        or document.get("catalog_digest") != CATALOG_DIGEST
        or document.get("contract_version") != CONTRACT_VERSION
        or document.get("vector_version") != catalog.get("vector_version")
        or document.get("source_id") != artifact.get("source_id")
        or not isinstance(document.get("vectors"), list)
        or not all(isinstance(item, dict) for item in document["vectors"])
    ):
        raise ContractError("invalid_request", "policy vector envelope is invalid")
    return document["vectors"]


def _vector_map(vectors: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {vector["vector_id"]: vector for vector in vectors}


def _example() -> None:
    root = Path(__file__).resolve().parents[3]
    vectors = _read_vectors(
        root / "contract/generated/catalog.json",
        root / "contract/generated/vectors/policy.json",
    )
    by_id = _vector_map(vectors)
    compiled = compile_policy_bundle(by_id["policy.bundle.accept.compile"]["input"]["value"])
    decisions = []
    for vector_id in (
        "policy.decision.accept.allow",
        "policy.decision.accept.deny",
        "policy.decision.accept.approval-not-allow",
        "policy.decision.accept.no-rules-deny",
        "policy.decision.accept.error-deny",
    ):
        decision = evaluate_policy_bundle(**by_id[vector_id]["input"]["value"])
        decisions.append({
            "vector_id": vector_id,
            "decision": decision.decision,
            "error": decision.error,
            "digest": decision.digest,
            "matched_rule_ids": list(decision.matched_rule_ids),
        })
    data_scope_plan = compile_data_scope(**by_id["policy.ds.compile.accept"]["input"]["value"])
    legacy_true = validate_hook_expression({"operator": "TRUE"})
    accepted_count = sum(vector["expected"]["accepted"] is True for vector in vectors)
    print(json.dumps({
        "contract_version": CONTRACT_VERSION,
        "vector_inventory": {
            "total": len(vectors),
            "accepted": accepted_count,
            "rejected": len(vectors) - accepted_count,
        },
        "compiled_bundle": {
            "policy_revision": compiled.value["policy_revision"],
            "content_digest": compiled.digest,
            "composition_digest": compiled.value["composition_digest"],
        },
        "decisions": decisions,
        "data_scope": {
            "scope_digest": data_scope_plan.digest,
            "canonical_hex": data_scope_plan.canonical.hex(),
        },
        "legacy_true": canonicalize(legacy_true).decode("utf-8"),
        "UNCOVERED": [
            "真实 Policy 服务、持久策略库和在线发布接口",
            "真实业务数据源、SQL 编译器和查询执行器",
            "Trust/Fence/Approval、HTTP、生产部署和 GA",
        ],
    }, ensure_ascii=False, indent=2))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--vector", type=Path)
    args = parser.parse_args(argv)
    if args.catalog is None and args.vector is None:
        _example()
        return 0
    if args.catalog is None or args.vector is None:
        parser.error("--catalog and --vector must be supplied together")
    try:
        results = [run_vector(vector) for vector in _read_vectors(args.catalog, args.vector)]
    except (OSError, ContractError) as error:
        error_code = error.error_code if isinstance(error, ContractError) else "invalid_request"
        sys.stderr.buffer.write(canonicalize({"accepted": False, "error_code": error_code}) + b"\n")
        return 2
    sys.stdout.buffer.write(canonicalize(results) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
