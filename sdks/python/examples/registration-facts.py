"""RegistrationFacts example and test-only L0 vector probe."""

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
    parse_json,
    registration_facts_digest,
    validate_registration_facts,
)
from foundation_sdk._generated import (
    CATALOG_FILE_SHA256,
    CONTRACT_VERSION,
    GENERATION_PROFILE,
    MACHINE_IDENTITY,
)

_OPERATIONS = {"registration_facts_read", "registration_facts_execute"}
_INPUT_FIELDS = {
    "value",
    "expected_manifest_digest",
    "expected_workload_id",
    "registration_facts_digest",
}


def run_vector(vector: dict[str, Any]) -> dict[str, Any]:
    """Run the public API without consulting the vector's expected outcome."""

    result = {
        "vector_id": vector["vector_id"],
        "canonical_hex": None,
        "digest": None,
        "accepted": False,
        "error_code": None,
    }
    try:
        operation = vector["operation"]
        inputs = vector["input"]
        if operation not in _OPERATIONS or not isinstance(inputs, dict) or set(inputs) != _INPUT_FIELDS:
            raise ContractError("invalid_request", "invalid RegistrationFacts vector input")
        facts = validate_registration_facts(
            inputs["value"],
            expected_manifest_digest=inputs["expected_manifest_digest"],
            expected_workload_id=inputs["expected_workload_id"],
            registration_facts_digest=inputs["registration_facts_digest"],
            executable=operation == "registration_facts_execute",
        )
        result["canonical_hex"] = canonicalize(facts).hex()
        result["digest"] = registration_facts_digest(facts)
        result["accepted"] = True
    except ContractError as error:
        result["error_code"] = error.error_code
    except (KeyError, TypeError):
        result["error_code"] = "invalid_request"
    finally:
        if not result["accepted"]:
            result["canonical_hex"] = None
            result["digest"] = None
    return result


def _read_vectors(catalog_path: Path, vector_path: Path) -> list[dict[str, Any]]:
    raw_catalog = catalog_path.read_bytes()
    if "sha256:" + hashlib.sha256(raw_catalog).hexdigest() != CATALOG_FILE_SHA256:
        raise ContractError("invalid_request", "catalog file digest differs from generated types")
    catalog = parse_json(raw_catalog)
    if (
        not isinstance(catalog, dict)
        or catalog.get("machine_identity") != MACHINE_IDENTITY
        or catalog.get("generation_profile") != GENERATION_PROFILE
    ):
        raise ContractError("invalid_request", "catalog identity differs from generated types")
    raw_vectors = vector_path.read_bytes()
    artifacts = catalog.get("artifacts")
    if not isinstance(artifacts, list):
        raise ContractError("invalid_request", "catalog artifacts must be an array")
    matching = [
        artifact for artifact in artifacts
        if isinstance(artifact, dict)
        and artifact.get("kind") == "vectors"
        and isinstance(artifact.get("path"), str)
        and (catalog_path.parent / artifact["path"]).resolve() == vector_path.resolve()
    ]
    if len(matching) != 1:
        raise ContractError("invalid_request", "RegistrationFacts vector is not a unique catalog artifact")
    artifact = matching[0]
    if artifact.get("sha256") != "sha256:" + hashlib.sha256(raw_vectors).hexdigest():
        raise ContractError("invalid_request", "RegistrationFacts vector artifact digest mismatch")
    document = parse_json(raw_vectors)
    if (
        not isinstance(document, dict)
        or document.get("machine_identity") != MACHINE_IDENTITY
        or document.get("generation_profile") != GENERATION_PROFILE
        or document.get("contract_version") != CONTRACT_VERSION
        or document.get("vector_version") != catalog.get("vector_version")
        or document.get("source_id") != artifact.get("source_id")
        or not isinstance(document.get("vectors"), list)
        or not all(isinstance(item, dict) for item in document["vectors"])
    ):
        raise ContractError("invalid_request", "RegistrationFacts vector envelope is invalid")
    return document["vectors"]


def _example() -> None:
    results = []
    for state in ("ACCEPTED", "ACTIVE", "DISABLED", "REVOKED"):
        facts = {
            "manifest": {
                "publisher_id": "pub_example",
                "module_id": "mod_example",
                "manifest_revision": "42",
                "manifest_digest": "sha256:" + "1" * 64,
                "state": state,
            },
            "workload": {
                "workload_id": "wl_example",
                "state": "ACTIVE",
                "revision": "7",
            },
        }
        options = {
            "expected_manifest_digest": facts["manifest"]["manifest_digest"],
            "expected_workload_id": facts["workload"]["workload_id"],
            "registration_facts_digest": registration_facts_digest(facts),
        }
        assert validate_registration_facts(facts, **options) is facts
        executable = True
        error_code = None
        try:
            validate_registration_facts(facts, **options, executable=True)
        except ContractError as error:
            if error.error_code != "forbidden":
                raise
            executable = False
            error_code = error.error_code
        expected_executable = state == "ACTIVE"
        assert executable is expected_executable
        assert error_code == (None if expected_executable else "forbidden")
        results.append({
            "state": state,
            "readable": True,
            "executable": executable,
            "error_code": error_code,
        })
    print(json.dumps({"contract_version": "1.0", "results": results}, indent=2))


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
