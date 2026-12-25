#!/usr/bin/env python3
"""Executable S08 HTTP/event reference example and language-neutral vector probe."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from foundation_sdk import ContractError, canonicalize
from foundation_sdk.http_events import execute_http_event_operation


def run(vector: dict) -> dict:
    result = {"vector_id": vector["vector_id"], "canonical_hex": None, "digest": None, "accepted": True, "error_code": None}
    try:
        material = execute_http_event_operation(vector["operation"], vector["input"])
        result.update(canonical_hex=material.canonical.hex(), digest=material.digest)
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
        print(canonicalize({"contract_version": "1.0", "surface": "http-events", "production_http_collector": "UNCOVERED"}).decode())
        return 0
    catalog = json.loads(args.catalog.read_bytes())
    document = json.loads(args.vector.read_bytes())
    if (
        document.get("machine_identity") != catalog.get("machine_identity")
        or document.get("generation_profile") != catalog.get("generation_profile")
        or document.get("test_only") is not True
    ):
        raise ContractError("invalid_request", "S08 vector catalog binding or test-only marker mismatch")
    sys.stdout.buffer.write(canonicalize([run(vector) for vector in document["vectors"]]) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
