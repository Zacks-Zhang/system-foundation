from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import parse_json
from foundation_contract.snapshot import parse_snapshot_time

from foundation_core.policy.config import load_policy_config, load_profile
from foundation_core.policy.errors import PolicyError
from foundation_core.policy.models import caller_scope, global_scope, tenant_scope
from foundation_core.policy.service import PolicyService, validate_provenance_value


_MAX_JSON_BYTES = 16_777_216


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="foundation-policy",
        description="Internal Foundation policy compiler, publication and recovery operations.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    rbac = commands.add_parser("rbac", help="versioned RBAC input management")
    rbac_commands = rbac.add_subparsers(dest="rbac_command", required=True)
    put = rbac_commands.add_parser("put", help="validate and persist one RBAC input revision")
    put.add_argument("--input", required=True)
    put.add_argument("--expected-input-revision")

    compile_command = commands.add_parser("compile", help="compile and sign a PolicyBundle without publishing")
    compile_command.add_argument("--input", required=True)

    publish = commands.add_parser("publish", help="compile, sign and atomically publish a PolicyBundle revision")
    publish.add_argument("--input", required=True)
    publish.add_argument("--expected-head-revision")

    head = commands.add_parser("head", help="read and revalidate a persisted policy head")
    head.add_argument("--scope-type", choices=("GLOBAL", "TENANT", "CALLER"), required=True)
    head.add_argument("--tenant-id")
    head.add_argument("--caller-id")
    head.add_argument("--now")

    checkpoint = commands.add_parser("checkpoint", help="recovery checkpoint operations")
    checkpoint_commands = checkpoint.add_subparsers(dest="checkpoint_command", required=True)
    verify = checkpoint_commands.add_parser("verify", help="verify checkpoints and rebuild compiler provenance")
    verify.add_argument("--scope-type", choices=("GLOBAL", "TENANT", "CALLER"), required=True)
    verify.add_argument("--tenant-id")
    verify.add_argument("--caller-id")
    verify.add_argument("--now")

    provenance = commands.add_parser("provenance", help="policy provenance proof operations")
    provenance_commands = provenance.add_subparsers(dest="provenance_command", required=True)
    validate = provenance_commands.add_parser("validate", help="validate a PolicyBundleValidationContext and signatures")
    validate.add_argument("--input", required=True)
    validate.add_argument("--trust-bundle", required=True)
    validate.add_argument("--now")

    return parser


def _emit(payload: dict[str, object], *, error: bool = False) -> None:
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True), file=sys.stderr if error else sys.stdout)


def _read_json_file(path: str | Path) -> dict[str, Any]:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        descriptor = os.open(Path(path), flags)
    except OSError:
        raise PolicyError("configuration_error", "JSON input is unavailable or is a symbolic link") from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise PolicyError("configuration_error", "JSON input must be a regular file")
        if metadata.st_size <= 0 or metadata.st_size > _MAX_JSON_BYTES:
            raise PolicyError("configuration_error", "JSON input size is outside the allowed range")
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
        raise PolicyError("configuration_error", "JSON input cannot be read") from None
    finally:
        os.close(descriptor)
    if not raw or len(raw) > _MAX_JSON_BYTES:
        raise PolicyError("configuration_error", "JSON input size is outside the allowed range")
    try:
        value = parse_json(raw)
    except ContractError as error:
        raise PolicyError(
            error.error_code if error.error_code == "invalid_request" else "invalid_request",
            "JSON input must use strict UTF-8 JSON grammar",
        ) from None
    if not isinstance(value, dict):
        raise PolicyError("invalid_request", "JSON input must contain one object")
    return value


def _effective_now(raw: str | None) -> datetime:
    if raw is None:
        return datetime.now(timezone.utc)
    try:
        return parse_snapshot_time(raw, "--now")
    except ContractError:
        raise PolicyError("configuration_error", "--now must use YYYY-MM-DDTHH:mm:ss.sssZ") from None


def _scope_from_args(args: argparse.Namespace) -> dict[str, Any]:
    tenant = getattr(args, "tenant_id", None)
    caller = getattr(args, "caller_id", None)
    if args.scope_type == "GLOBAL":
        if tenant is not None or caller is not None:
            raise PolicyError("configuration_error", "--tenant-id and --caller-id are forbidden for GLOBAL scope")
        return global_scope()
    if args.scope_type == "TENANT":
        if not tenant or caller is not None:
            raise PolicyError("configuration_error", "TENANT scope requires --tenant-id and forbids --caller-id")
        return tenant_scope(tenant)
    if not tenant or not caller:
        raise PolicyError("configuration_error", "CALLER scope requires --tenant-id and --caller-id")
    return caller_scope(tenant, caller)


def _revision_arg(raw: str | None, label: str) -> int | None:
    if raw is None:
        return None
    from foundation_core.policy.models import parse_revision

    return parse_revision(raw, label)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "rbac" and args.rbac_command == "put":
            config = load_policy_config()
            service = PolicyService(config)
            spec = _read_json_file(args.input)
            outcome = service.put_rbac_input(
                spec,
                expected_input_revision=_revision_arg(
                    args.expected_input_revision, "--expected-input-revision"
                ),
            )
            _emit(outcome.as_dict())
            return 0

        if args.command == "compile":
            config = load_policy_config()
            service = PolicyService(config)
            spec = _read_json_file(args.input)
            compiled = service.compile(spec)
            _emit(compiled.as_dict())
            return 0

        if args.command == "publish":
            config = load_policy_config()
            service = PolicyService(config)
            spec = _read_json_file(args.input)
            outcome = service.publish(
                spec,
                expected_head_revision=_revision_arg(
                    args.expected_head_revision, "--expected-head-revision"
                ),
            )
            _emit(outcome.as_dict())
            return 0

        if args.command == "head":
            config = load_policy_config()
            service = PolicyService(config)
            scope = _scope_from_args(args)
            record = service.get_head(scope, effective_now=_effective_now(args.now))
            if record is None:
                _emit(
                    {
                        "status": "ok",
                        "operation": "head",
                        "scope_key": scope["scope_key"],
                        "head": None,
                        "verified_kid": None,
                    }
                )
            else:
                _emit(record.as_dict())
            return 0

        if args.command == "checkpoint" and args.checkpoint_command == "verify":
            config = load_policy_config()
            service = PolicyService(config)
            scope = _scope_from_args(args)
            result = service.verify_recovery(scope, effective_now=_effective_now(args.now))
            _emit(result.as_dict())
            return 0

        if args.command == "provenance" and args.provenance_command == "validate":
            load_profile()
            context = _read_json_file(args.input)
            trust_bundle = _read_json_file(args.trust_bundle)
            now = _effective_now(args.now) if args.now is not None else None
            _emit(
                validate_provenance_value(
                    context,
                    trust_bundle=trust_bundle,
                    effective_now=now,
                )
            )
            return 0

        _emit({"status": "error", "error": "configuration_error", "message": "unsupported command"}, error=True)
        return 2
    except PolicyError as error:
        _emit({"status": "error", "error": error.code, "message": str(error)}, error=True)
        return 2 if error.code == "configuration_error" else 1


if __name__ == "__main__":
    raise SystemExit(main())
