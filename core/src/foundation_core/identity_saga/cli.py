from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import parse_json
from foundation_contract.snapshot import parse_snapshot_time

from foundation_core.identity_saga.config import load_saga_config
from foundation_core.identity_saga.models import SagaError, SagaRequest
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
_REQUIRED_REQUEST_KEYS = frozenset({"kind", "tenant_id", "idempotency_key", "client_id"})


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="foundation-saga",
        description="Internal Foundation client mapping saga worker and reconciliation CLI.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    submit = commands.add_parser("submit", help="submit a durable client mapping saga request")
    submit.add_argument("--request-file", required=True)

    run = commands.add_parser("run", help="claim and execute due client mapping sagas")
    run.add_argument("--worker-id", required=True)
    run.add_argument("--max-sagas", type=int, default=100)

    reconcile = commands.add_parser("reconcile", help="scan and record client mapping drift")
    reconcile.add_argument("--once", action="store_true")
    reconcile.add_argument("--worker-id", required=True)
    reconcile.add_argument("--tenant-id")

    show = commands.add_parser("show", help="show one allowlisted client mapping saga record")
    show.add_argument("--tenant-id", required=True)
    show.add_argument("--saga-id", required=True)
    return parser


def _emit(payload: dict[str, object], *, error: bool = False) -> None:
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True), file=sys.stderr if error else sys.stdout)


def _read_json_file(path: str) -> dict[str, Any]:
    if not isinstance(path, str) or not path or "\x00" in path:
        raise SagaError("configuration_error", "request file path is invalid")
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
        if not stat.S_ISREG(metadata.st_mode):
            raise SagaError("configuration_error", "request file must be a regular file")
        if metadata.st_size <= 0 or metadata.st_size > _MAX_JSON_BYTES:
            raise SagaError("configuration_error", "request file size is outside the allowed range")
        chunks: list[bytes] = []
        remaining = _MAX_JSON_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(1_048_576, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    except OSError:
        raise SagaError("configuration_error", "request file cannot be read") from None
    finally:
        os.close(descriptor)
    if not raw or len(raw) > _MAX_JSON_BYTES:
        raise SagaError("configuration_error", "request file size is outside the allowed range")
    try:
        value = parse_json(raw)
    except ContractError:
        raise SagaError("validation_error", "request file must use strict UTF-8 JSON grammar") from None
    if not isinstance(value, dict):
        raise SagaError("validation_error", "request file must contain one object")
    return value


def _parse_time(value: Any, label: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SagaError("validation_error", f"{label} must be a canonical timestamp")
    try:
        return parse_snapshot_time(value, label)
    except ContractError:
        raise SagaError("validation_error", f"{label} must use YYYY-MM-DDTHH:mm:ss.sssZ") from None


def _request_from_document(document: dict[str, Any]) -> SagaRequest:
    if not set(document).issubset(_REQUEST_KEYS) or not _REQUIRED_REQUEST_KEYS.issubset(document):
        raise SagaError("validation_error", "request contains unknown or missing fields")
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


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        config = load_saga_config()
        service = ClientMappingSagaService(config)
        if args.command == "submit":
            request = _request_from_document(_read_json_file(args.request_file))
            record = service.submit(request)
            _emit({"status": "ok", "operation": "submit", "saga": record.as_dict()})
            return 0
        if args.command == "run":
            report = service.run_once(worker_id=args.worker_id, max_sagas=args.max_sagas)
            failed = report.failed > 0 or report.lease_lost > 0
            _emit(
                {
                    "status": "error" if failed else "ok",
                    "operation": "run",
                    **report.as_dict(),
                },
                error=failed,
            )
            return 1 if failed else 0
        if args.command == "reconcile":
            if not args.once:
                raise SagaError("configuration_error", "reconcile requires --once")
            if args.tenant_id is not None or len(config.scopes) == 1:
                report = service.reconcile_once(worker_id=args.worker_id, tenant_id=args.tenant_id)
                failed = report.state == "FAILED" or report.last_error_code == "lease_lost"
                _emit(
                    {
                        "status": "error" if failed else "ok",
                        "operation": "reconcile",
                        **report.as_dict(),
                    },
                    error=failed,
                )
                return 1 if failed else 0
            reports = [
                service.reconcile_once(worker_id=args.worker_id, tenant_id=scope.tenant_id)
                for scope in config.scopes
            ]
            failed = any(
                report.state == "FAILED" or report.last_error_code == "lease_lost"
                for report in reports
            )
            _emit(
                {
                    "status": "error" if failed else "ok",
                    "operation": "reconcile",
                    "reports": [report.as_dict() for report in reports],
                },
                error=failed,
            )
            return 1 if failed else 0
        if args.command == "show":
            record = service.show(tenant_id=args.tenant_id, saga_id=args.saga_id)
            _emit(
                {
                    "status": "ok",
                    "operation": "show",
                    "saga": None if record is None else record.as_dict(),
                }
            )
            return 0
        raise SagaError("configuration_error", "unsupported command")
    except SagaError as error:
        _emit(
            {"status": "error", "error": error.code, "message": str(error)},
            error=True,
        )
        return 2 if error.code in {"configuration_error", "validation_error"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
