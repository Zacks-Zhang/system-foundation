from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import parse_json
from foundation_contract.snapshot import parse_snapshot_time

from foundation_core.trust import TrustError, load_protected_pin_file, validate_pin_value
from foundation_core.trust_config import load_profile, load_reader_config, load_trust_config
from foundation_core.trust_service import TrustService
from foundation_core.trust_signing import FileEd25519Signer


_MAX_JSON_BYTES = 16_777_216
_UINT64 = re.compile(r"^(?:0|[1-9][0-9]{0,19})$", re.ASCII)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="foundation-trust",
        description="Internal Foundation trust validation and controlled isolated-local publication.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    validate = commands.add_parser("validate", help="validate a signed bundle against an explicit pin")
    validate.add_argument("--bundle-file", required=True)
    validate.add_argument("--pin-file", required=True)
    validate.add_argument("--effective-time")

    publish = commands.add_parser("publish", help="sign and atomically publish a TrustBundle revision")
    publish.add_argument("--bundle-body-file", required=True)
    publish.add_argument("--pin-file", required=True)
    publish.add_argument("--signer-file", required=True)
    publish.add_argument("--signer-kid", required=True)
    publish.add_argument("--expected-head-revision")
    publish.add_argument("--effective-time")

    head = commands.add_parser("head", help="read a trust scope head with foundation_core_app")
    head.add_argument("--trust-domain", required=True)
    head.add_argument("--trust-scope", choices=("GLOBAL", "TENANT"), required=True)
    head.add_argument("--tenant-id")

    bundle = commands.add_parser("bundle", help="read and revalidate a persisted bundle")
    bundle.add_argument("--trust-domain", required=True)
    bundle.add_argument("--trust-scope", choices=("GLOBAL", "TENANT"), required=True)
    bundle.add_argument("--tenant-id")
    bundle.add_argument("--trust-revision", required=True)
    bundle.add_argument("--effective-time")
    return parser


def _emit(payload: dict[str, object], *, error: bool = False) -> None:
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True), file=sys.stderr if error else sys.stdout)


def _effective_time(raw: str | None) -> datetime:
    if raw is None:
        return datetime.now(timezone.utc)
    try:
        return parse_snapshot_time(raw, "effective-time")
    except ContractError:
        raise TrustError("configuration_error", "--effective-time must use YYYY-MM-DDTHH:mm:ss.sssZ") from None


def _uint64_arg(raw: str, label: str) -> int:
    if not _UINT64.fullmatch(raw):
        raise TrustError("configuration_error", f"{label} must be a canonical uint64 decimal")
    value = int(raw)
    if value > 18_446_744_073_709_551_615:
        raise TrustError("configuration_error", f"{label} is outside uint64")
    return value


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
        raise TrustError("configuration_error", "JSON input is unavailable or is a symbolic link") from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise TrustError("configuration_error", "JSON input must be a regular file")
        if metadata.st_size <= 0 or metadata.st_size > _MAX_JSON_BYTES:
            raise TrustError("configuration_error", "JSON input size is outside the allowed range")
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
        raise TrustError("configuration_error", "JSON input cannot be read") from None
    finally:
        os.close(descriptor)
    if not raw or len(raw) > _MAX_JSON_BYTES:
        raise TrustError("configuration_error", "JSON input size is outside the allowed range")
    try:
        value = parse_json(raw)
    except ContractError:
        raise TrustError("configuration_error", "JSON input must use strict UTF-8 JSON grammar") from None
    if not isinstance(value, dict):
        raise TrustError("configuration_error", "JSON input must contain one object")
    return value


def _tenant_id(args: argparse.Namespace) -> str | None:
    tenant = getattr(args, "tenant_id", None)
    if args.trust_scope == "GLOBAL" and tenant is not None:
        raise TrustError("configuration_error", "--tenant-id is forbidden for GLOBAL scope")
    if args.trust_scope == "TENANT" and not tenant:
        raise TrustError("configuration_error", "--tenant-id is required for TENANT scope")
    return tenant


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "validate":
            load_profile()
            bundle = _read_json_file(args.bundle_file)
            pin = load_protected_pin_file(args.pin_file)
            result = validate_pin_value(
                pin,
                bundle,
                effective_now=_effective_time(args.effective_time),
            )
            _emit(
                {
                    "status": "ok",
                    "operation": "validate",
                    "trust_domain": result.trust_domain,
                    "root_id": result.root_id,
                    "min_root_revision": result.min_root_revision,
                    "pinned_root_revision": result.pinned_root_revision,
                    "content_digest": result.content_digest,
                    "verified_kid": result.verified_kid,
                }
            )
            return 0

        if args.command == "publish":
            config = load_trust_config()
            if config.db_user != "foundation_trust_publisher":
                raise TrustError(
                    "configuration_error",
                    "publish requires FOUNDATION_DB_USER=foundation_trust_publisher and a separate app reader",
                )
            reader = load_reader_config()
            service = TrustService(config, reader_config=reader)
            body = _read_json_file(args.bundle_body_file)
            pin = load_protected_pin_file(args.pin_file)
            signer = FileEd25519Signer(
                args.signer_file,
                kid=args.signer_kid,
                profile=config.profile,
            )
            expected = (
                None
                if args.expected_head_revision is None
                else _uint64_arg(args.expected_head_revision, "--expected-head-revision")
            )
            result = service.publish_bundle(
                bundle_body=body,
                signers=[signer],
                pin=pin,
                expected_head_revision=expected,
                now=_effective_time(args.effective_time),
            )
            _emit(result.as_dict())
            return 0

        if args.command == "head":
            config = load_trust_config()
            if config.db_user != "foundation_core_app":
                raise TrustError("configuration_error", "head reads require FOUNDATION_DB_USER=foundation_core_app")
            service = TrustService(config)
            tenant_id = _tenant_id(args)
            head = service.get_head(
                trust_domain=args.trust_domain,
                trust_scope=args.trust_scope,
                tenant_id=tenant_id,
            )
            _emit(
                {
                    "status": "ok",
                    "operation": "head",
                    "trust_domain": args.trust_domain,
                    "trust_scope": args.trust_scope,
                    "tenant_id": tenant_id,
                    "head": None
                    if head is None
                    else {
                        "trust_revision": head.trust_revision,
                        "content_digest": head.content_digest,
                    },
                }
            )
            return 0

        if args.command == "bundle":
            config = load_trust_config()
            if config.db_user != "foundation_core_app":
                raise TrustError("configuration_error", "bundle reads require FOUNDATION_DB_USER=foundation_core_app")
            service = TrustService(config)
            tenant_id = _tenant_id(args)
            revision = _uint64_arg(args.trust_revision, "--trust-revision")
            bundle = service.get_bundle(
                trust_domain=args.trust_domain,
                trust_scope=args.trust_scope,
                tenant_id=tenant_id,
                trust_revision=revision,
                effective_now=_effective_time(args.effective_time),
            )
            _emit(
                {
                    "status": "ok",
                    "operation": "bundle",
                    "trust_domain": args.trust_domain,
                    "trust_scope": args.trust_scope,
                    "tenant_id": tenant_id,
                    "trust_revision": revision,
                    "bundle": None if bundle is None else bundle.document,
                }
            )
            return 0

        _emit({"status": "error", "error": "configuration_error", "message": "unsupported command"}, error=True)
        return 2
    except TrustError as error:
        _emit({"status": "error", "error": error.code, "message": str(error)}, error=True)
        return 2 if error.code == "configuration_error" else 1


if __name__ == "__main__":
    raise SystemExit(main())
