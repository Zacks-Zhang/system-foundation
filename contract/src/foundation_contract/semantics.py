from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from .errors import ContractError
from .jsonio import canonicalize, parse_json

DEFAULT_CATALOG = Path("contract/generated/catalog.json")
PREIMAGE_FIELDS = (
    "schema",
    "contract_version",
    "workload_id",
    "registration_revision",
    "manifest_digest",
    "workload_key_thumbprint",
)
REVISION = re.compile(r"0|[1-9][0-9]*")
COMPACT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", re.ASCII)
UINT64_MAX = 18446744073709551615
SHA256_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)


def _catalog_path(path: Path | None) -> Path:
    return path or DEFAULT_CATALOG


def _catalog(path: Path | None) -> dict[str, Any]:
    value = parse_json(_catalog_path(path).read_bytes())
    if not isinstance(value, dict):
        raise ContractError("invalid_request", "catalog must be an object")
    return value


def _schema(name: str, catalog_path: Path | None) -> dict[str, Any]:
    root = _catalog_path(catalog_path).parent
    for path in sorted((root / "json-schema").glob("*.json")):
        value = parse_json(path.read_bytes())
        if value.get("title") == name:
            return value
    raise ContractError("invalid_request", f"generated schema not found: {name}")


def _validate_schema(value: Any, name: str, catalog_path: Path | None) -> None:
    validator = Draft202012Validator(_schema(name, catalog_path), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(value), key=lambda error: list(error.absolute_path))
    if errors:
        path = ".".join(str(part) for part in errors[0].absolute_path) or "<root>"
        raise ContractError("invalid_request", f"{name} validation failed at {path}")


def _check_revision(value: str) -> None:
    if not isinstance(value, str) or not REVISION.fullmatch(value) or int(value) > UINT64_MAX:
        raise ContractError("invalid_request", "revision is outside the canonical uint64 string grammar")


def _check_compact(value: str) -> None:
    if not COMPACT.fullmatch(value):
        raise ContractError("invalid_request", "signature is not three-segment compact base64url")
    for segment in value.split("."):
        if len(segment) % 4 == 1:
            raise ContractError("invalid_request", "signature contains an impossible base64url length")
        try:
            decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        except (ValueError, UnicodeError) as error:
            raise ContractError("invalid_request", "signature contains invalid base64url") from error
        if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != segment:
            raise ContractError("invalid_request", "signature base64url is not canonical")


def validate_descriptor(value: Any, *, full: bool = False, catalog_path: Path | None = None) -> dict[str, Any]:
    """Validate closed structure, digest, and Compact shape only; never parse a JWS payload."""

    parsed = parse_json(value) if isinstance(value, bytes) else value
    if not isinstance(parsed, dict):
        raise ContractError("invalid_request", "Descriptor must be an object")
    name = "WorkloadRegistrationDescriptor" if full else "WorkloadRegistrationDescriptorPreimage"
    _validate_schema(parsed, name, catalog_path)
    _check_revision(parsed["registration_revision"])
    if full:
        for signature in parsed["signatures"]:
            _check_compact(signature)
        preimage = {field: parsed[field] for field in PREIMAGE_FIELDS}
        expected = descriptor_digest(preimage, catalog_path=catalog_path)
        if parsed["descriptor_digest"] != expected:
            raise ContractError("integrity_error", "descriptor_digest does not match the closed preimage")
    return parsed


def domain_separated_digest(domain: str, value: Any) -> str:
    if not isinstance(domain, str) or not domain or not domain.isascii() or "\x00" in domain:
        raise ContractError("invalid_request", "digest domain must be non-empty ASCII without NUL")
    canonical = canonicalize(value)
    return "sha256:" + hashlib.sha256(domain.encode("utf-8") + b"\x00" + canonical).hexdigest()


def descriptor_digest(
    value: Any,
    *,
    domain: str | None = None,
    catalog_path: Path | None = None,
) -> str:
    parsed = parse_json(value) if isinstance(value, bytes) else value
    validate_descriptor(parsed, full=False, catalog_path=catalog_path)
    expected_domain = _catalog(catalog_path)["workload_digest_domain"]
    actual_domain = expected_domain if domain is None else domain
    if actual_domain != expected_domain:
        raise ContractError("integrity_error", "Workload descriptor digest domain mismatch")
    return domain_separated_digest(expected_domain, parsed)


@dataclass(frozen=True)
class RegistrationFactsValidation:
    value: dict[str, Any]
    canonical: bytes
    digest: str


def _registration_facts_material(value: Any, catalog_path: Path | None) -> tuple[dict[str, Any], bytes, str]:
    parsed = parse_json(value) if isinstance(value, bytes) else value
    if not isinstance(parsed, dict):
        raise ContractError("invalid_request", "RegistrationFacts must be an object")
    _validate_schema(parsed, "RegistrationFacts", catalog_path)
    _check_revision(parsed["manifest"]["manifest_revision"])
    _check_revision(parsed["workload"]["revision"])
    canonical = canonicalize(parsed)
    domain = _catalog(catalog_path)["registration_facts_digest_domain"]
    digest = domain_separated_digest(domain, parsed)
    return parsed, canonical, digest


def registration_facts_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    """Return the exact-facts digest after closed-schema validation."""

    return _registration_facts_material(value, catalog_path)[2]


def validate_registration_facts(
    value: Any,
    *,
    expected_manifest_digest: str,
    expected_workload_id: str,
    registration_facts_digest: str,
    execute: bool = False,
    catalog_path: Path | None = None,
) -> RegistrationFactsValidation:
    """Validate exact facts and bindings; execution additionally requires both ACTIVE states."""

    if not isinstance(execute, bool):
        raise ContractError("invalid_request", "execute must be boolean")
    parsed, canonical, digest = _registration_facts_material(value, catalog_path)
    if not isinstance(expected_manifest_digest, str) or not SHA256_DIGEST.fullmatch(expected_manifest_digest):
        raise ContractError("invalid_request", "expected_manifest_digest is not a canonical SHA-256 digest")
    if not isinstance(registration_facts_digest, str) or not SHA256_DIGEST.fullmatch(registration_facts_digest):
        raise ContractError("invalid_request", "registration_facts_digest is not a canonical SHA-256 digest")
    if not isinstance(expected_workload_id, str) or not ID.fullmatch(expected_workload_id):
        raise ContractError("invalid_request", "expected_workload_id is not a canonical id")
    if registration_facts_digest != digest:
        raise ContractError("integrity_error", "registration_facts_digest does not match the closed facts")
    if parsed["manifest"]["manifest_digest"] != expected_manifest_digest:
        raise ContractError("integrity_error", "RegistrationFacts manifest does not match the effective action")
    if parsed["workload"]["workload_id"] != expected_workload_id:
        raise ContractError("integrity_error", "RegistrationFacts workload does not match the request")
    if execute and (parsed["manifest"]["state"] != "ACTIVE" or parsed["workload"]["state"] != "ACTIVE"):
        raise ContractError("forbidden", "RegistrationFacts manifest and workload must both be ACTIVE for execution")
    return RegistrationFactsValidation(parsed, canonical, digest)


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
    """Conformance-only probe; reason is diagnostic, never a new public error code."""

    if not isinstance(contract_version, str) or not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", contract_version):
        raise ContractError("invalid_request", "contract_version is not canonical major.minor")
    integers = (reader_major, reader_minor, min_reader_minor)
    if any(isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in integers):
        raise ContractError("invalid_request", "reader versions must be non-negative integers")
    if min_reader_minor > 65535:
        raise ContractError("invalid_request", "min_reader_minor exceeds 65535")
    if not isinstance(required_features, list) or not all(isinstance(item, str) for item in required_features):
        raise ContractError("invalid_request", "required_features must be a string array")
    if not isinstance(reader_features, list) or not all(isinstance(item, str) for item in reader_features):
        raise ContractError("invalid_request", "reader_features must be a string array")
    if any(not item or item.lower() != item for item in [*required_features, *reader_features]):
        raise ContractError("invalid_request", "feature names must be non-empty and contain no uppercase characters")
    if len(set(required_features)) != len(required_features) or len(set(reader_features)) != len(reader_features):
        raise ContractError("invalid_request", "feature arrays must be unique")
    major, _ = (int(part) for part in contract_version.split("."))
    if reader_major != major:
        return CompatibilityResult(False, "invalid_request", "major")
    if reader_minor < min_reader_minor:
        return CompatibilityResult(False, "invalid_request", "minor")
    if not set(required_features).issubset(reader_features):
        return CompatibilityResult(False, "invalid_request", "feature")
    return CompatibilityResult(True, None, None)


def problem_details(
    error_code: str,
    *,
    request_id: str,
    instance: str | None = None,
    detail: str | None = None,
    revision: str | None = None,
    retry_after_ms: int | None = None,
    object_level: bool = False,
    idempotent: bool = False,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    if not isinstance(object_level, bool) or not isinstance(idempotent, bool):
        raise ContractError("invalid_request", "object_level and idempotent must be boolean")
    catalog = _catalog(catalog_path)
    mappings = {entry["error_code"]: entry for entry in catalog["problem_errors"]}
    if object_level and error_code in {"forbidden", "not_found", "cross_tenant", "approval_required", "grant_invalid"}:
        error_code = "not_found"
        detail = "not_found"
        revision = None
        retry_after_ms = None
        if instance is None:
            instance = "urn:omni:request:not_found"
    if error_code not in mappings:
        raise ContractError("invalid_request", "unknown public Problem error_code")
    mapping = mappings[error_code]
    retryable_rule = mapping["retryable"]
    retryable = idempotent if retryable_rule == "idempotent" else retryable_rule
    if not isinstance(retryable, bool):
        raise ContractError("invalid_request", "invalid retryable mapping")
    if retry_after_ms is not None and not (retryable or error_code == "rate_limited"):
        raise ContractError("invalid_request", "retry_after_ms is only valid for retryable or rate-limited errors")
    if revision is not None:
        _check_revision(revision)
    # These literals are implementation-stable safe text, not normative cross-implementation strings.
    body = {
        "type": f"urn:omni:error:foundation:{error_code}",
        "title": error_code,
        "status": mapping["status"],
        "detail": error_code if detail is None else detail,
        "instance": f"urn:omni:request:{error_code}" if instance is None else instance,
        "contract_version": "1.0",
        "error_code": error_code,
        "request_id": request_id,
        "retryable": retryable,
        "revision": revision,
        "retry_after_ms": retry_after_ms,
        "outcome_unknown": error_code == "outcome_unknown" and not idempotent,
    }
    _validate_schema(body, "Problem", catalog_path)
    return {
        "body": body,
        "headers": {
            "Content-Type": "application/problem+json",
            "X-Request-Id": request_id,
            "X-Contract-Version": "1.0",
        },
    }
