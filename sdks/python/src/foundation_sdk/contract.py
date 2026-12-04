from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from dataclasses import dataclass
from decimal import Decimal
from functools import lru_cache
from importlib.resources import files
from typing import Any

import rfc8785
from jsonschema import Draft202012Validator, FormatChecker

from ._generated._constants import (
    CATALOG_FILE_SHA256,
    CONTRACT_VERSION,
    DESCRIPTOR_PREIMAGE_FIELDS,
    SCHEMA_DIGESTS,
    SCHEMA_PATHS,
    WORKLOAD_DIGEST_DOMAIN,
)

_COMPACT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", re.ASCII)
_VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
MAX_SAFE_INTEGER = (1 << 53) - 1
NUMBER_TOKEN = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


class ContractError(ValueError):
    """Stable public error classification; messages are diagnostic only."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code


def _invalid(message: str) -> ContractError:
    return ContractError("invalid_request", message)


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _invalid(f"duplicate object key: {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise _invalid(f"non-finite JSON number: {value}")


def _parse_integer(value: str) -> int:
    parsed = int(value)
    if abs(parsed) > MAX_SAFE_INTEGER:
        raise _invalid("JSON integer exceeds the RFC 8785 safe integer range")
    return parsed


def _string_end(text: str, start: int) -> int | None:
    index = start + 1
    escaped = False
    while index < len(text):
        character = text[index]
        if escaped:
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == '"':
            return index + 1
        elif ord(character) < 0x20:
            return None
        index += 1
    return None


def contains_unsafe_number(raw: bytes) -> bool:
    """Detect a JSON number whose parsed IEEE-754 value leaves the safe range.

    The decision uses the parsed double, not an integer predicate: a token such
    as 9007199254740991.5 rounds to 9007199254740992 and is rejected, while
    9007199254740991.4 rounds back to the safe bound and is accepted. Non-finite
    results such as 1e400 are rejected as well.
    """

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    index = 0
    while index < len(text):
        if text[index] == '"':
            end = _string_end(text, index)
            if end is None:
                return False
            index = end
            continue
        match = NUMBER_TOKEN.match(text, index)
        if match is None:
            index += 1
            continue
        try:
            value = float(match.group(0))
        except ValueError:
            index = match.end()
            continue
        if not math.isfinite(value) or abs(value) > MAX_SAFE_INTEGER:
            return True
        index = match.end()
    return False


def _check_scalars(value: Any) -> None:
    if isinstance(value, str):
        if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
            raise _invalid("lone UTF-16 surrogate is not a Unicode scalar sequence")
        return
    if isinstance(value, float) and not math.isfinite(value):
        raise _invalid("non-finite numbers cannot be canonicalized")
    if isinstance(value, list):
        for item in value:
            _check_scalars(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise _invalid("JSON object keys must be strings")
            _check_scalars(key)
            _check_scalars(item)


def parse_json(raw: bytes) -> Any:
    """Parse UTF-8 JSON while duplicate-key information still exists."""

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise _invalid("JSON input is not valid UTF-8") from error
    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_int=_parse_integer,
            parse_constant=_reject_constant,
        )
    except ContractError:
        raise
    except (ValueError, UnicodeError) as error:
        raise _invalid("malformed JSON input") from error
    _check_scalars(value)
    return value


def canonicalize(value: Any) -> bytes:
    """Serialize with the locked RFC 8785 implementation, never json.dumps."""

    _check_scalars(value)
    try:
        return rfc8785.dumps(value)
    except ContractError:
        raise
    except (TypeError, ValueError, OverflowError, UnicodeError) as error:
        raise _invalid("value cannot be serialized with RFC 8785") from error


def canonicalize_json(raw: bytes) -> bytes:
    return canonicalize(parse_json(raw))


def _resource(path: str) -> bytes:
    return files("foundation_sdk._generated").joinpath(path).read_bytes()


@lru_cache(maxsize=1)
def _catalog() -> dict[str, Any]:
    raw = _resource("catalog.json")
    if "sha256:" + hashlib.sha256(raw).hexdigest() != CATALOG_FILE_SHA256:
        raise ContractError("integrity_error", "packaged catalog digest mismatch")
    value = parse_json(raw)
    if not isinstance(value, dict):
        raise ContractError("integrity_error", "packaged catalog must be an object")
    return value


@lru_cache(maxsize=None)
def _validator(name: str) -> Draft202012Validator:
    path = SCHEMA_PATHS[name]
    raw = _resource(path)
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    if digest != SCHEMA_DIGESTS[path.removeprefix("schemas/")]:
        raise ContractError("integrity_error", f"packaged schema digest mismatch: {name}")
    schema = parse_json(raw)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    validator.check_schema(schema)
    return validator


def _validate_schema(value: Any, name: str) -> None:
    errors = sorted(_validator(name).iter_errors(value), key=lambda error: list(error.absolute_path))
    if errors:
        path = ".".join(str(part) for part in errors[0].absolute_path) or "<root>"
        raise _invalid(f"{name} validation failed at {path}")


def _check_compact(value: str) -> None:
    if not _COMPACT.fullmatch(value):
        raise _invalid("signature is not three-segment compact base64url")
    for segment in value.split("."):
        if len(segment) % 4 == 1:
            raise _invalid("signature contains an impossible base64url length")
        try:
            decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        except (ValueError, UnicodeError) as error:
            raise _invalid("signature contains invalid base64url") from error
        if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != segment:
            raise _invalid("signature base64url is not canonical")


def validate_descriptor(value: Any, *, full: bool = False) -> dict[str, Any]:
    """Validate closed structure, digest and Compact shape without reading JWS payloads."""

    parsed = parse_json(value) if isinstance(value, bytes) else value
    _check_scalars(parsed)
    if not isinstance(parsed, dict):
        raise _invalid("Descriptor must be an object")
    name = "WorkloadRegistrationDescriptor" if full else "WorkloadRegistrationDescriptorPreimage"
    _validate_schema(parsed, name)
    if full:
        for signature in parsed["signatures"]:
            _check_compact(signature)
        preimage = {field: parsed[field] for field in DESCRIPTOR_PREIMAGE_FIELDS}
        if parsed["descriptor_digest"] != descriptor_digest(preimage):
            raise ContractError("integrity_error", "descriptor_digest does not match the closed preimage")
    return parsed


def descriptor_digest(value: Any, *, domain: str | None = None) -> str:
    parsed = parse_json(value) if isinstance(value, bytes) else value
    validate_descriptor(parsed)
    actual_domain = WORKLOAD_DIGEST_DOMAIN if domain is None else domain
    if actual_domain != WORKLOAD_DIGEST_DOMAIN:
        raise ContractError("integrity_error", "Workload descriptor digest domain mismatch")
    canonical = canonicalize(parsed)
    digest = hashlib.sha256(WORKLOAD_DIGEST_DOMAIN.encode("ascii") + b"\x00" + canonical).hexdigest()
    return "sha256:" + digest


@dataclass(frozen=True)
class CompatibilityResult:
    accepted: bool
    error_code: str | None
    reason: str | None


def check_compatibility(
    contract_version: str,
    reader_major: int,
    reader_minor: int,
    min_reader_minor: int,
    required_features: list[str],
    reader_features: list[str],
) -> CompatibilityResult:
    """Check an application's declared compatibility, without request negotiation."""

    if not isinstance(contract_version, str) or not _VERSION.fullmatch(contract_version):
        raise _invalid("contract_version is not canonical major.minor")
    integers = (reader_major, reader_minor, min_reader_minor)
    if any(isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in integers):
        raise _invalid("reader versions must be non-negative integers")
    if min_reader_minor > 65535:
        raise _invalid("min_reader_minor exceeds 65535")
    if not isinstance(required_features, list) or not all(isinstance(item, str) for item in required_features):
        raise _invalid("required_features must be a string array")
    if not isinstance(reader_features, list) or not all(isinstance(item, str) for item in reader_features):
        raise _invalid("reader_features must be a string array")
    if any(not item or item.lower() != item for item in [*required_features, *reader_features]):
        raise _invalid("feature names must be non-empty and contain no uppercase characters")
    if len(set(required_features)) != len(required_features) or len(set(reader_features)) != len(reader_features):
        raise _invalid("feature arrays must be unique")
    major = contract_version.split(".", 1)[0]
    if major != format(Decimal(reader_major), "f"):
        return CompatibilityResult(False, "invalid_request", "major")
    if reader_minor < min_reader_minor:
        return CompatibilityResult(False, "invalid_request", "minor")
    if not set(required_features).issubset(reader_features):
        return CompatibilityResult(False, "invalid_request", "feature")
    return CompatibilityResult(True, None, None)


def map_error(
    error_code: str,
    *,
    request_id: str,
    instance: str | None = None,
    detail: str | None = None,
    revision: str | None = None,
    retry_after_ms: int | None = None,
    object_level: bool = False,
    idempotent: bool = False,
) -> dict[str, Any]:
    """Project a stable cause into the generated closed Problem schema."""

    if not isinstance(object_level, bool) or not isinstance(idempotent, bool):
        raise _invalid("object_level and idempotent must be boolean")
    mappings = {entry["error_code"]: entry for entry in _catalog()["problem_errors"]}
    if object_level and error_code in {"forbidden", "not_found", "cross_tenant", "approval_required", "grant_invalid"}:
        error_code = "not_found"
        detail = "not_found"
        revision = None
        retry_after_ms = None
        if instance is None:
            instance = "urn:omni:request:not_found"
    if error_code not in mappings:
        raise _invalid("unknown public Problem error_code")
    mapping = mappings[error_code]
    retryable_rule = mapping["retryable"]
    retryable = idempotent if retryable_rule == "idempotent" else retryable_rule
    if not isinstance(retryable, bool):
        raise ContractError("integrity_error", "invalid retryable mapping in packaged catalog")
    if retry_after_ms is not None and not (retryable or error_code == "rate_limited"):
        raise _invalid("retry_after_ms is only valid for retryable or rate-limited errors")
    body = {
        "type": f"urn:omni:error:foundation:{error_code}",
        "title": error_code,
        "status": mapping["status"],
        "detail": error_code if detail is None else detail,
        "instance": f"urn:omni:request:{error_code}" if instance is None else instance,
        "contract_version": CONTRACT_VERSION,
        "error_code": error_code,
        "request_id": request_id,
        "retryable": retryable,
        "revision": revision,
        "retry_after_ms": retry_after_ms,
        "outcome_unknown": error_code == "outcome_unknown" and not idempotent,
    }
    _check_scalars(body)
    _validate_schema(body, "Problem")
    return {
        "body": body,
        "headers": {
            "Content-Type": "application/problem+json",
            "X-Request-Id": request_id,
            "X-Contract-Version": CONTRACT_VERSION,
        },
    }
