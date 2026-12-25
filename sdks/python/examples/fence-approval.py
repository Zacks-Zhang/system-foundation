"""Executable Fence / Approval / Permit reference example and L0 vector probe."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from foundation_sdk import ContractError, canonicalize
from foundation_sdk.fence_approval import execute_fence_approval_operation


def _run(vector: dict) -> dict:
    result = {"vector_id": vector["vector_id"], "accepted": True, "error_code": None,
              "canonical_hex": None, "digest": None}
    try:
        material = execute_fence_approval_operation(
            vector["operation"], vector["input"], signer=lambda _payload, _domain: "fixture.signature.part"
        )
        result["canonical_hex"] = material.canonical.hex()
        result["digest"] = material.digest
    except ContractError as error:
        result.update(accepted=False, error_code=error.error_code)
    return result


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--vector", type=Path)
    args = parser.parse_args(argv)
    if (args.catalog is None) != (args.vector is None):
        parser.error("--catalog and --vector must be supplied together")
    if args.vector is None:
        print(canonicalize({"contract_version": "1.0", "surface": "fence-approval",
                            "production_integration": "UNCOVERED"}).decode())
        return 0
    catalog = json.loads(args.catalog.read_bytes())
    document = json.loads(args.vector.read_bytes())
    if (
        document.get("machine_identity") != catalog.get("machine_identity")
        or document.get("generation_profile") != catalog.get("generation_profile")
        or document.get("test_only") is not True
    ):
        raise ContractError("invalid_request", "S07 vector catalog binding or test-only marker mismatch")
    sys.stdout.buffer.write(canonicalize([_run(vector) for vector in document["vectors"]]) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
