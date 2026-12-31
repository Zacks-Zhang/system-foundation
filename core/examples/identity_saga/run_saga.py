#!/usr/bin/env python3
"""Submit, run, and show one client mapping saga against a real isolated stack."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from datetime import datetime
from typing import Any

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import parse_json
from foundation_contract.snapshot import parse_snapshot_time

from foundation_core.identity_saga.config import load_saga_config
from foundation_core.identity_saga.models import SagaError, SagaRequest, SagaState
from foundation_core.identity_saga.service import ClientMappingSagaService


_MAX_JSON_BYTES = 1_048_576
_REQUEST_KEYS = frozenset(
    {
        "kind",
        "tenant_id",
        "idempotency_key",
        "mapping_id",
        "client_id",
        "caller_id",
        "not_before",
        "valid_until",
        "audience",
        "secret_output_path",
    }
)


def _emit(payload: dict[str, object], *, error: bool = False) -> None:
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True), file=sys.stderr if error else sys.stdout)


def _read_request(path: str) -> dict[str, Any]:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise SagaError("configuration_error", "request file is unavailable or is a symbolic link") from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or not 0 < metadata.st_size <= _MAX_JSON_BYTES:
            raise SagaError("configuration_error", "request file must be a bounded regular file")
        raw = os.read(descriptor, _MAX_JSON_BYTES + 1)
    except OSError:
        raise SagaError("configuration_error", "request file cannot be read") from None
    finally:
        os.close(descriptor)
    try:
        document = parse_json(raw)
    except ContractError:
        raise SagaError("validation_error", "request file must use strict UTF-8 JSON grammar") from None
    if not isinstance(document, dict) or not set(document).issubset(_REQUEST_KEYS):
        raise SagaError("validation_error", "request file contains unknown or invalid fields")
    return document


def _parse_time(value: Any, label: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SagaError("validation_error", f"{label} must be a canonical timestamp")
    try:
        return parse_snapshot_time(value, label)
    except ContractError:
        raise SagaError("validation_error", f"{label} must use YYYY-MM-DDTHH:mm:ss.sssZ") from None


def _request(document: dict[str, Any]) -> SagaRequest:
    return SagaRequest(
        kind=document["kind"],
        tenant_id=document["tenant_id"],
        idempotency_key=document["idempotency_key"],
        mapping_id=document.get("mapping_id"),
        client_id=document["client_id"],
        caller_id=document.get("caller_id"),
        not_before=_parse_time(document.get("not_before"), "not_before"),
        valid_until=_parse_time(document.get("valid_until"), "valid_until"),
        audience=document.get("audience"),
        secret_output_path=document.get("secret_output_path"),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_saga.py",
        description="Isolated-local example: submit, run, and show one client mapping saga.",
    )
    parser.add_argument("--request-file", required=True)
    parser.add_argument("--worker-id", default="example-worker")
    args = parser.parse_args(argv)
    try:
        config = load_saga_config()
        if config.profile != "isolated-local":
            raise SagaError("configuration_error", "this example only runs with the isolated-local profile")
        request = _request(_read_request(args.request_file))
        service = ClientMappingSagaService(config)
        submitted = service.submit(request)
        report = service.run_once(worker_id=args.worker_id, max_sagas=1)
        final = service.show(tenant_id=submitted.tenant_id, saga_id=submitted.saga_id)
        ok = (
            report.claimed == 1
            and final is not None
            and final.state is SagaState.COMPLETED
        )
        _emit(
            {
                "status": "ok" if ok else "error",
                "operation": "example",
                "submitted": submitted.as_dict(),
                "run": report.as_dict(),
                "saga": None if final is None else final.as_dict(),
            },
            error=not ok,
        )
        return 0 if ok else 1
    except SagaError as error:
        _emit({"status": "error", "error": error.code, "message": str(error)}, error=True)
        return 2 if error.code in {"configuration_error", "validation_error"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
