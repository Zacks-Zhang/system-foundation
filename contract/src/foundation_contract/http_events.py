"""HTTP, event, audit, usage, cursor and compatibility semantics for Contract 1.0.

The module is a deterministic language-neutral reference model.  It owns no
production transport, database, collector, signing key or delivery outbox.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Callable, Iterable, Mapping

from .errors import ContractError
from .jsonio import canonicalize
from .semantics import _validate_schema, check_compatibility, problem_details


IDEMPOTENCY_RECORD_DOMAIN = "omni.foundation.idempotency-record.v1"
CURSOR_BINDING_DOMAIN = "omni.foundation.cursor-binding.v1"
HTTP_REQUEST_DOMAIN = "omni.foundation.http-request.v1"
CLOUD_EVENT_DOMAIN = "omni.foundation.cloud-event.v1"
AUDIT_RECORD_DOMAIN = "omni.foundation.audit-record.v1"
USAGE_RECORD_DOMAIN = "omni.foundation.usage-record.v1"
USAGE_DIMENSIONS_DOMAIN = "omni.foundation.usage-dimensions.v1"
CORRECTION_SCOPE_DOMAIN = "omni.foundation.correction-scope.v1"
HTTP_EVENT_RESULT_DOMAIN = "omni.foundation.http-event-reference-result.v1"

HTTP_EVENT_OPERATIONS = {
    "http_request_digest",
    "idempotency_key_validate",
    "idempotency_record_validate",
    "idempotency_replay",
    "cursor_issue",
    "cursor_verify",
    "cloud_event_validate",
    "cloud_event_inbox_apply",
    "audit_record_validate",
    "usage_record_validate",
    "usage_ledger_apply",
    "compatibility_check",
    "rolling_upgrade_check",
}

_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9._~-]{16,128}", re.ASCII)
_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_REVISION = re.compile(r"(?:0|[1-9][0-9]{0,19})", re.ASCII)
_TIME = re.compile(
    r"(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",
    re.ASCII,
)
_SAFE_HEADER = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+", re.ASCII)
_SENSITIVE_ATTRIBUTE = re.compile(
    r"(prompt|document|body|response|token|cookie|secret|password|api[_-]?key|private[_-]?key)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class HttpEventMaterial:
    canonical: bytes
    digest: str
    value: Any


@dataclass(frozen=True)
class IdempotencyDecision:
    action: str
    record: dict[str, Any] | None


@dataclass(frozen=True)
class CloudEventInboxResult:
    action: str
    state: dict[str, Any]
    digest: str


@dataclass(frozen=True)
class UsageProjection:
    value: str
    charge: str
    reversal: str
    adjustment: str


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _without(value: Mapping[str, Any], *keys: str) -> dict[str, Any]:
    return {key: item for key, item in value.items() if key not in keys}


def _validate(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _invalid(f"{name} must be an object")
    _validate_schema(value, name, None)
    return value


def _digest(domain: str, value: Any) -> str:
    return "sha256:" + hashlib.sha256(domain.encode("ascii") + b"\x00" + canonicalize(value)).hexdigest()


def _material(value: Any) -> HttpEventMaterial:
    canonical = canonicalize(copy.deepcopy(value))
    digest = "sha256:" + hashlib.sha256(canonical).hexdigest()
    return HttpEventMaterial(canonical, digest, copy.deepcopy(value))


def _parse_time(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or _TIME.fullmatch(value) is None:
        raise _invalid(f"{label} must be canonical UTC time")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise _invalid(f"{label} is not a valid calendar time") from error


def _revision(value: Any, label: str, *, minimum: int = 0) -> int:
    if not isinstance(value, str) or _REVISION.fullmatch(value) is None:
        raise _invalid(f"{label} is not a canonical revision")
    number = int(value)
    if number < minimum or number > 18446744073709551615:
        raise _invalid(f"{label} is outside the uint64 range")
    return number


def validate_idempotency_key(value: Any) -> str:
    if not isinstance(value, str) or _IDEMPOTENCY_KEY.fullmatch(value) is None:
        raise _invalid("Idempotency-Key must be 16..128 ASCII characters from [A-Za-z0-9._~-]")
    return value


def http_request_digest(request: Any, body: bytes | None = None) -> str:
    """Digest the normalized HTTP request fields in the Wire 10.4 scope."""

    if not isinstance(request, dict):
        raise _invalid("HttpRequestBinding must be an object")
    required = {"method", "path", "query", "semantic_headers", "body_digest", "action"}
    if set(request) != required:
        raise _invalid("HttpRequestBinding must contain exactly the request digest fields")
    value = request
    method = value["method"]
    if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}:
        raise _invalid("method is not an allowed uppercase HTTP method")
    path = value["path"]
    if not path.startswith("/") or "?" in path or "#" in path or "\r" in path or "\n" in path:
        raise _invalid("path must be an absolute request path without query or fragment")
    headers = value["semantic_headers"]
    header_names = [item.get("name") for item in headers if isinstance(item, dict)]
    if len(header_names) != len(headers) or len(set(header_names)) != len(header_names):
        raise _invalid("semantic_headers contains duplicates")
    for header in headers:
        name = header.get("name") if isinstance(header, dict) else None
        vals = header.get("values") if isinstance(header, dict) else None
        if not isinstance(name, str) or _SAFE_HEADER.fullmatch(name) is None:
            raise _invalid("semantic header name is invalid")
        if not isinstance(vals, list) or not vals or any(not isinstance(item, str) for item in vals):
            raise _invalid("semantic header values must be a non-empty string array")
    body_digest = value["body_digest"]
    if body is not None:
        if not isinstance(body, bytes):
            raise _invalid("body must be bytes")
        body_digest = "sha256:" + hashlib.sha256(body).hexdigest()
    if body_digest is not None and (not isinstance(body_digest, str) or _DIGEST.fullmatch(body_digest) is None):
        raise _invalid("body_digest must be canonical SHA-256 or null")
    normalized = {
        "method": method,
        "path": path,
        "query": value["query"],
        "semantic_headers": sorted(copy.deepcopy(headers), key=lambda item: item["name"].lower()),
        "body_digest": body_digest,
        "action": value["action"],
    }
    return _digest(HTTP_REQUEST_DOMAIN, normalized)


def idempotency_record_digest(record: Mapping[str, Any]) -> str:
    parsed = _validate(dict(record), "IdempotencyRecord")
    return _digest(IDEMPOTENCY_RECORD_DOMAIN, _without(parsed, "record_digest"))


def create_idempotency_record(
    *,
    tenant_id: str,
    caller_id: str,
    operation_id: str,
    idempotency_key: str,
    request_digest: str,
    state: str,
    created_at: str,
    expires_at: str,
    response_status: int | None = None,
    response_headers: Mapping[str, str] | None = None,
    response_body_base64: str | None = None,
    logical_digest_kind: str = "REQUEST",
) -> dict[str, Any]:
    validate_idempotency_key(idempotency_key)
    if not isinstance(request_digest, str) or _DIGEST.fullmatch(request_digest) is None:
        raise _invalid("request_digest must be a canonical SHA-256 digest")
    created = _parse_time(created_at, "created_at")
    expires = _parse_time(expires_at, "expires_at")
    if expires <= created:
        raise _invalid("expires_at must be later than created_at")
    if state == "IN_PROGRESS":
        if response_status is not None or response_headers or response_body_base64 is not None:
            raise _invalid("an in-progress record cannot contain a terminal response")
    elif state != "COMPLETED":
        raise _invalid("state must be IN_PROGRESS or COMPLETED")
    value: dict[str, Any] = {
        "schema": "omni.foundation.idempotency-record.v1",
        "contract_version": "1.0",
        "tenant_id": tenant_id,
        "caller_id": caller_id,
        "operation_id": operation_id,
        "idempotency_key": idempotency_key,
        "digest_kind": logical_digest_kind,
        "request_digest": request_digest,
        "state": state,
        "response_status": response_status,
        "response_headers": dict(response_headers or {}),
        "response_body_base64": response_body_base64,
        "created_at": created_at,
        "expires_at": expires_at,
        "record_digest": "sha256:" + "0" * 64,
    }
    value["record_digest"] = _digest(IDEMPOTENCY_RECORD_DOMAIN, _without(value, "record_digest"))
    _validate(value, "IdempotencyRecord")
    return value


def evaluate_idempotency(
    record: Any,
    *,
    tenant_id: str,
    caller_id: str,
    operation_id: str,
    idempotency_key: str,
    request_digest: str,
    logical_operation_digest: str | None = None,
) -> IdempotencyDecision:
    """Apply the original-response rule, including Permit's logical digest priority."""

    validate_idempotency_key(idempotency_key)
    if record is None:
        return IdempotencyDecision("EXECUTE", None)
    parsed = _validate(record, "IdempotencyRecord")
    if parsed["record_digest"] != _digest(IDEMPOTENCY_RECORD_DOMAIN, _without(parsed, "record_digest")):
        raise _invalid("IdempotencyRecord digest mismatch", "integrity_error")
    actual_scope = (parsed["tenant_id"], parsed["caller_id"], parsed["operation_id"], parsed["idempotency_key"])
    expected_scope = (tenant_id, caller_id, operation_id, idempotency_key)
    if actual_scope != expected_scope:
        raise _invalid("IdempotencyRecord scope does not match the request")
    specialized = logical_operation_digest is not None
    if specialized:
        if not isinstance(logical_operation_digest, str) or _DIGEST.fullmatch(logical_operation_digest) is None:
            raise _invalid("logical_operation_digest must be canonical SHA-256")
        expected_digest = logical_operation_digest
        digest_matches = parsed["digest_kind"] == "LOGICAL_OPERATION" and parsed["request_digest"] == expected_digest
    else:
        if not isinstance(request_digest, str) or _DIGEST.fullmatch(request_digest) is None:
            raise _invalid("request_digest must be canonical SHA-256")
        expected_digest = request_digest
        digest_matches = parsed["digest_kind"] == "REQUEST" and parsed["request_digest"] == expected_digest
    if not digest_matches:
        raise _invalid("same idempotency key carries a different request digest", "idempotency_conflict")
    if parsed["state"] == "IN_PROGRESS":
        raise _invalid("the original idempotent request is still in progress", "idempotency_in_progress")
    return IdempotencyDecision("REPLAY", copy.deepcopy(parsed))


def replay_headers(record: Mapping[str, Any]) -> dict[str, str]:
    parsed = _validate(dict(record), "IdempotencyRecord")
    if parsed["state"] != "COMPLETED":
        raise _invalid("only a completed idempotency record can be replayed", "idempotency_in_progress")
    headers = dict(parsed["response_headers"])
    headers["Idempotency-Replayed"] = "true"
    return headers


def cursor_binding_digest(binding: Any) -> str:
    parsed = _validate(binding, "CursorBinding")
    _parse_time(parsed["issued_at"], "issued_at")
    _parse_time(parsed["expires_at"], "expires_at")
    return _digest(CURSOR_BINDING_DOMAIN, parsed)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64url(value: str) -> bytes:
    if not isinstance(value, str) or not value or not re.fullmatch(r"[A-Za-z0-9_-]+", value, re.ASCII):
        raise _invalid("cursor is malformed", "invalid_cursor")
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, UnicodeError) as error:
        raise _invalid("cursor is malformed", "invalid_cursor") from error


def _cursor_secret(value: Any) -> bytes:
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        raw = value.encode("utf-8")
    else:
        raise _invalid("cursor secret must be bytes or text")
    if len(raw) < 16:
        raise _invalid("cursor secret must contain at least 16 bytes")
    return raw


def _xor_cursor(data: bytes, secret: bytes, nonce: bytes) -> bytes:
    output = bytearray()
    counter = 0
    while len(output) < len(data):
        block = hmac.new(secret, b"cursor-stream\x00" + nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        output.extend(block)
        counter += 1
    return bytes(left ^ right for left, right in zip(data, output))


def issue_cursor(binding: Any, secret: bytes | str, *, nonce: bytes, now: str | None = None) -> str:
    parsed = _validate(binding, "CursorBinding")
    key = _cursor_secret(secret)
    if not isinstance(nonce, bytes) or len(nonce) != 16:
        raise _invalid("cursor nonce must contain exactly 16 bytes")
    issued = _parse_time(parsed["issued_at"], "issued_at")
    expires = _parse_time(parsed["expires_at"], "expires_at")
    if expires <= issued or (now is not None and _parse_time(now, "now") >= expires):
        raise _invalid("cursor expiry is not later than its issue/check time", "cursor_stale")
    plain = canonicalize(parsed)
    ciphertext = _xor_cursor(plain, key, nonce)
    tag = hmac.new(key, b"cursor-tag\x00" + nonce + ciphertext, hashlib.sha256).digest()
    token = f"v1.{_b64url(nonce + ciphertext)}.{_b64url(tag)}"
    if len(token.encode("ascii")) > 1024:
        raise _invalid("cursor exceeds 1024 bytes")
    return token


def verify_cursor(
    cursor: str,
    secret: bytes | str,
    *,
    now: str,
    tenant_id: str,
    caller_id: str | None,
    operation_id: str,
    filter_digest: str,
    authorization_digest: str,
    head_revision: str,
    query_version: str,
    page_size: int,
) -> dict[str, Any]:
    if isinstance(page_size, bool) or not isinstance(page_size, int) or not 1 <= page_size <= 200:
        raise _invalid("page size must be between 1 and 200")
    key = _cursor_secret(secret)
    if not isinstance(cursor, str):
        raise _invalid("cursor is malformed", "invalid_cursor")
    parts = cursor.split(".")
    if len(parts) != 3 or parts[0] != "v1":
        raise _invalid("cursor envelope is malformed", "invalid_cursor")
    payload = _unb64url(parts[1])
    tag = _unb64url(parts[2])
    if len(payload) < 17 or len(tag) != 32:
        raise _invalid("cursor envelope is malformed", "invalid_cursor")
    nonce, ciphertext = payload[:16], payload[16:]
    expected_tag = hmac.new(key, b"cursor-tag\x00" + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise _invalid("cursor authentication failed", "invalid_cursor")
    try:
        binding = json.loads(_xor_cursor(ciphertext, key, nonce).decode("utf-8"))
        parsed = _validate(binding, "CursorBinding")
    except (UnicodeDecodeError, json.JSONDecodeError, ContractError) as error:
        raise _invalid("cursor binding is malformed", "invalid_cursor") from error
    context = (
        parsed["tenant_id"],
        parsed["caller_id"],
        parsed["operation_id"],
        parsed["filter_digest"],
        parsed["query_version"],
    )
    requested = (tenant_id, caller_id, operation_id, filter_digest, query_version)
    if context != requested:
        raise _invalid("cursor belongs to another tenant, caller, filter or query", "cursor_binding_mismatch")
    if _parse_time(now, "now") >= _parse_time(parsed["expires_at"], "expires_at"):
        raise _invalid("cursor has expired", "cursor_stale")
    if parsed["head_revision"] != head_revision or parsed["authorization_digest"] != authorization_digest:
        raise _invalid("cursor authorization or snapshot revision changed", "cursor_stale")
    return parsed


def cloud_event_digest(event: Any) -> str:
    parsed = _validate(event, "CloudEvent")
    return _digest(CLOUD_EVENT_DOMAIN, _without(parsed, "omnisignature"))


def _event_matches_major(event: Mapping[str, Any]) -> None:
    match = re.search(r"\.v([1-9][0-9]*)$", event["type"])
    if match is None:
        raise _invalid("CloudEvent type must carry a reverse-DNS major version")
    major = match.group(1)
    schema = event["dataschema"]
    if not re.search(rf"-v{major}\.json$", schema):
        raise _invalid("dataschema major does not match CloudEvent type", "integrity_error")


def _critical_extension_lists(
    critical_extensions: list[str] | None,
    supported_critical_extensions: list[str] | None,
) -> tuple[list[str], list[str]]:
    critical = [] if critical_extensions is None else critical_extensions
    supported = [] if supported_critical_extensions is None else supported_critical_extensions
    if not isinstance(critical, list) or not isinstance(supported, list):
        raise _invalid("critical extension declarations must be string arrays")
    if any(not isinstance(name, str) or not name for name in [*critical, *supported]):
        raise _invalid("critical extension names must be non-empty strings")
    return critical, supported


def validate_cloud_event(
    event: Any,
    *,
    critical_extensions: list[str] | None = None,
    supported_critical_extensions: list[str] | None = None,
    audit_attribute_allowlist: Iterable[str] = (),
    expected_redaction_profile: str | None = None,
    signature_verifier: Callable[[Mapping[str, Any], str], bool] | None = None,
) -> dict[str, Any]:
    parsed = _validate(event, "CloudEvent")
    _event_matches_major(parsed)
    seq = _revision(parsed["omnisequence"], "omnisequence", minimum=1)
    _revision(parsed["omnisourceposition"], "omnisourceposition")
    previous = parsed.get("omniprevioussequence")
    if seq == 1 and previous is not None:
        raise _invalid("the first aggregate event cannot carry omniprevioussequence", "integrity_error")
    if seq > 1 and (previous is None or _revision(previous, "omniprevioussequence", minimum=1) != seq - 1):
        raise _invalid("omniprevioussequence does not connect to the previous sequence", "integrity_error")
    critical, supported = _critical_extension_lists(critical_extensions, supported_critical_extensions)
    unknown = set(critical) - set(supported)
    if unknown:
        raise _invalid(f"unknown critical extension: {sorted(unknown)[0]}", "integrity_error")
    if signature_verifier is not None and not signature_verifier(parsed, CLOUD_EVENT_DOMAIN):
        raise _invalid("CloudEvent signature verification failed", "integrity_error")
    data = parsed["data"]
    schema = data.get("schema") if isinstance(data, dict) else None
    if schema == "omni.foundation.audit-record.v1":
        audit = validate_audit_record(
            data,
            allowed_attributes=audit_attribute_allowlist,
        )
        if expected_redaction_profile is not None and audit["redaction_profile"] != expected_redaction_profile:
            raise _invalid("AuditRecord redaction_profile does not match the trusted context", "integrity_error")
        if parsed["dataschema"] != "https://omni.foundation/schemas/audit-record-v1.json":
            raise _invalid("audit dataschema does not match AuditRecord", "integrity_error")
        if parsed["id"] != audit["audit_id"] or parsed["omniaggregateid"] != audit["aggregate_id"]:
            raise _invalid("CloudEvent identity fields do not match AuditRecord", "integrity_error")
        if parsed["omnisequence"] != audit["sequence"] or parsed["omnisourceposition"] != audit["source_position"]:
            raise _invalid("CloudEvent sequence fields do not match AuditRecord", "integrity_error")
        if parsed["omniproducer"] != audit["source_id"]:
            raise _invalid("CloudEvent producer does not match AuditRecord source", "integrity_error")
        if audit["tenant_id"] is not None and parsed.get("omnitenant") != audit["tenant_id"]:
            raise _invalid("CloudEvent tenant does not match AuditRecord", "integrity_error")
        if audit["caller_id"] is not None and parsed.get("omnicaller") != audit["caller_id"]:
            raise _invalid("CloudEvent caller does not match AuditRecord", "integrity_error")
    elif schema == "omni.foundation.usage-record.v1":
        usage = validate_usage_record(data)
        if parsed["dataschema"] != "https://omni.foundation/schemas/usage-record-v1.json":
            raise _invalid("usage dataschema does not match UsageRecord", "integrity_error")
        if parsed["id"] != usage["usage_id"] or parsed["omniaggregateid"] != usage["aggregate_id"]:
            raise _invalid("CloudEvent identity fields do not match UsageRecord", "integrity_error")
        if parsed["omnisequence"] != usage["sequence"] or parsed["omnisourceposition"] != usage["source_position"]:
            raise _invalid("CloudEvent sequence fields do not match UsageRecord", "integrity_error")
        if parsed["omniproducer"] != usage["source_id"]:
            raise _invalid("CloudEvent producer does not match UsageRecord source", "integrity_error")
        if parsed.get("omnitenant") != usage["tenant_id"] or parsed.get("omnicaller") != usage["caller_id"]:
            raise _invalid("CloudEvent tenant/caller does not match UsageRecord", "integrity_error")
    else:
        raise _invalid("unsupported event data schema", "integrity_error")
    return parsed


def apply_cloud_event(
    state: Any,
    event: Any,
    *,
    critical_extensions: list[str] | None = None,
    supported_critical_extensions: list[str] | None = None,
    audit_attribute_allowlist: Iterable[str] = (),
    expected_redaction_profile: str | None = None,
    signature_verifier: Callable[[Mapping[str, Any], str], bool] | None = None,
) -> CloudEventInboxResult:
    current = copy.deepcopy(state)
    if not isinstance(current, dict):
        raise _invalid("inbox state must be an object")
    parsed = validate_cloud_event(
        event,
        critical_extensions=critical_extensions,
        supported_critical_extensions=supported_critical_extensions,
        audit_attribute_allowlist=audit_attribute_allowlist,
        expected_redaction_profile=expected_redaction_profile,
        signature_verifier=signature_verifier,
    )
    event_digest = cloud_event_digest(parsed)
    key = f"{parsed['source']}\x00{parsed['omniaggregateid']}"
    stream = current.get("streams", {}).get(key, {
        "expected_sequence": "1",
        "paused": False,
        "events": {},
        "sequences": {},
    })
    event_id = parsed["id"]
    sequence = parsed["omnisequence"]
    stored = stream["events"].get(event_id)
    if stored is not None:
        if stored["digest"] == event_digest:
            return CloudEventInboxResult("DUPLICATE", current, event_digest)
        raise _invalid("same event ID carries different content", "integrity_error")
    by_sequence = stream["sequences"].get(sequence)
    if by_sequence is not None and by_sequence != event_digest:
        raise _invalid("same aggregate sequence carries different content", "integrity_error")
    if stream.get("paused"):
        if sequence == stream["expected_sequence"]:
            stream["paused"] = False
        else:
            current.setdefault("streams", {})[key] = stream
            return CloudEventInboxResult("PAUSED", current, event_digest)
    expected = stream["expected_sequence"]
    if int(sequence) > int(expected):
        stream["paused"] = True
        current.setdefault("streams", {})[key] = stream
        return CloudEventInboxResult("REPLAY_REQUIRED", current, event_digest)
    if int(sequence) < int(expected):
        raise _invalid("aggregate sequence moved backwards", "integrity_error")
    stream["events"][event_id] = {"digest": event_digest, "sequence": sequence}
    stream["sequences"][sequence] = event_digest
    stream["expected_sequence"] = str(int(sequence) + 1)
    stream["paused"] = False
    current.setdefault("streams", {})[key] = stream
    return CloudEventInboxResult("PROJECT", current, event_digest)


def audit_record_digest(record: Mapping[str, Any]) -> str:
    parsed = _validate(dict(record), "AuditRecord")
    return _digest(AUDIT_RECORD_DOMAIN, _without(parsed, "record_digest", "signatures"))


def validate_audit_record(
    record: Any,
    *,
    allowed_attributes: Iterable[str] | None = None,
    require_signatures: bool = True,
) -> dict[str, Any]:
    parsed = _validate(record, "AuditRecord")
    if parsed["record_digest"] != audit_record_digest(parsed):
        raise _invalid("AuditRecord digest mismatch", "integrity_error")
    if require_signatures and not parsed["signatures"]:
        raise _invalid("production AuditRecord requires signatures", "unauthenticated")
    allowed = set(allowed_attributes or ())
    for key, value in parsed["attributes"].items():
        if _SENSITIVE_ATTRIBUTE.search(key):
            raise _invalid("AuditRecord attributes contain a forbidden sensitive key")
        if key not in allowed:
            raise _invalid(f"AuditRecord attribute is not allowlisted: {key}")
        if not isinstance(value, (str, int, float, bool)):
            raise _invalid("AuditRecord attribute value is outside the allowed scalar set")
    return parsed


def usage_dimensions_digest(dimensions: Any) -> str:
    parsed = _validate(dimensions, "UsageDimensions")
    return _digest(USAGE_DIMENSIONS_DOMAIN, parsed)


def correction_scope(value: Any) -> dict[str, Any]:
    parsed = _validate(value, "CorrectionScope")
    return parsed


def usage_record_digest(record: Mapping[str, Any]) -> str:
    parsed = _validate(dict(record), "UsageRecord")
    return _digest(USAGE_RECORD_DOMAIN, _without(parsed, "record_digest", "signatures"))


_DECIMAL_SCALE = 10**18


def _decimal(value: Any, value_type: str, label: str) -> int:
    if not isinstance(value, str) or value == "" or re.fullmatch(r"-0(?:\.0+)?", value, re.ASCII):
        raise _invalid(f"{label} is not a canonical decimal")
    if value_type == "INTEGER" and re.fullmatch(r"0|-?[1-9][0-9]*", value, re.ASCII) is None:
        raise _invalid(f"{label} is not a canonical integer string")
    if value_type == "DECIMAL_STRING" and re.fullmatch(
        r"0|-[1-9][0-9]*(?:\.[0-9]{1,18})?|[1-9][0-9]*(?:\.[0-9]{1,18})?|-[0-9]+\.0*[1-9][0-9]*|0\.0*[1-9][0-9]*",
        value,
        re.ASCII,
    ) is None:
        raise _invalid(f"{label} is not a canonical decimal string")
    negative = value.startswith("-")
    unsigned = value[1:] if negative else value
    whole, _, fraction = unsigned.partition(".")
    scaled = int(whole) * _DECIMAL_SCALE + int((fraction + "0" * 18)[:18])
    return -scaled if negative else scaled


def _format_decimal(number: int) -> str:
    if number == 0:
        return "0"
    negative = number < 0
    absolute = -number if negative else number
    whole, fraction = divmod(absolute, _DECIMAL_SCALE)
    rendered = f"{whole}"
    if fraction:
        rendered += "." + f"{fraction:018d}".rstrip("0")
    return ("-" if negative else "") + rendered


def validate_usage_record(
    record: Any,
    *,
    records: Mapping[str, Mapping[str, Any]] | None = None,
    require_signatures: bool = True,
    _seen: frozenset[tuple[str, str]] = frozenset(),
) -> dict[str, Any]:
    parsed = _validate(record, "UsageRecord")
    if parsed["record_digest"] != usage_record_digest(parsed):
        raise _invalid("UsageRecord digest mismatch", "integrity_error")
    if require_signatures and not parsed["signatures"]:
        raise _invalid("UsageRecord requires signatures", "unauthenticated")
    actual_dimensions_digest = usage_dimensions_digest(parsed["dimensions"])
    kind = parsed["record_kind"]
    amount = _decimal(parsed["value"], parsed["value_type"], "value")
    if kind == "CHARGE" and amount < 0:
        raise _invalid("CHARGE value cannot be negative")
    if kind == "REVERSAL" and amount <= 0:
        raise _invalid("REVERSAL value must be positive")
    if kind == "ADJUSTMENT" and amount == 0:
        raise _invalid("ADJUSTMENT value must be non-zero")
    corrected = None
    if records and parsed.get("corrects_usage_id") is not None:
        for candidate in records.values():
            if (
                isinstance(candidate, dict)
                and candidate.get("source_id") == parsed["source_id"]
                and candidate.get("usage_id") == parsed["corrects_usage_id"]
            ):
                corrected = candidate
                break
    if kind != "CHARGE":
        if corrected is None:
            raise _invalid("every correction must reference an available original record")
        current_key = (parsed["source_id"], parsed["usage_id"])
        referenced_key = (parsed["source_id"], parsed["corrects_usage_id"])
        if referenced_key in _seen or referenced_key == current_key:
            raise _invalid("usage correction cycle detected")
        original = validate_usage_record(
            corrected,
            records=records,
            require_signatures=False,
            _seen=_seen | {current_key},
        )
        if original["record_kind"] != "CHARGE" and not (kind == "ADJUSTMENT" and original["record_kind"] == "ADJUSTMENT"):
            raise _invalid("REVERSAL may only target CHARGE; ADJUSTMENT may target CHARGE or ADJUSTMENT")
        for field in ("tenant_id", "caller_id", "source_id", "meter", "unit"):
            if original[field] != parsed[field]:
                raise _invalid(f"correction scope mismatch for {field}")
        expected_scope = {
            "schema": "omni.foundation.correction-scope.v1",
            "contract_version": "1.0",
            "meter": original["meter"],
            "unit": original["unit"],
            "dimensions_digest": usage_dimensions_digest(original["dimensions"]),
        }
        if parsed["correction_scope"] != expected_scope:
            raise _invalid("correction_scope does not equal the original record scope")
        if _revision(parsed["source_position"], "source_position") <= _revision(original["source_position"], "original source_position"):
            raise _invalid("correction source_position must be strictly greater than the original")
    else:
        if parsed["corrects_usage_id"] is not None or parsed["correction_reason_code"] is not None or parsed["correction_scope"] is not None:
            raise _invalid("CHARGE cannot carry correction references or scope")
    return parsed


class UsageLedger:
    """Append-only, immutable-on-rejection reference ledger for usage facts."""

    def __init__(self, records: Iterable[Mapping[str, Any]] = ()) -> None:
        self._records: dict[str, dict[str, Any]] = {}
        self._idempotency: dict[tuple[str, str], str] = {}
        for item in records:
            self.append(item)

    @property
    def records(self) -> dict[str, dict[str, Any]]:
        return copy.deepcopy(self._records)

    def append(self, record: Any) -> UsageProjection:
        candidate_records = copy.deepcopy(self._records)
        parsed = validate_usage_record(record, records=candidate_records, require_signatures=False)
        key = (parsed["source_id"], parsed["usage_id"])
        idem_key = (parsed["source_id"], parsed["idempotency_key"])
        if idem_key in self._idempotency and self._idempotency[idem_key] != parsed["usage_id"]:
            raise _invalid("idempotency key was reused for another usage record", "idempotency_conflict")
        prior = self._records.get(key)
        if prior is not None:
            if prior["record_digest"] == parsed["record_digest"]:
                return self._projection()
            raise _invalid("same usage ID carries different content", "integrity_error")
        if parsed["record_kind"] == "REVERSAL":
            root = parsed["corrects_usage_id"]
            original = candidate_records[(parsed["source_id"], root)]
            already = sum(
                (_decimal(item["value"], item["value_type"], "value") for item in candidate_records.values()
                 if item["source_id"] == parsed["source_id"] and item["record_kind"] == "REVERSAL" and item["corrects_usage_id"] == root),
                0,
            )
            original_amount = _decimal(original["value"], original["value_type"], "value")
            if already + _decimal(parsed["value"], parsed["value_type"], "value") > original_amount:
                raise _invalid("cumulative REVERSAL exceeds the original CHARGE")
        self._raise_for_cycle(parsed, self._records)
        self._records[key] = copy.deepcopy(parsed)
        self._idempotency[idem_key] = parsed["usage_id"]
        return self._projection()

    @staticmethod
    def _raise_for_cycle(record: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]]) -> None:
        seen = {record["usage_id"]}
        cursor = record.get("corrects_usage_id")
        while cursor is not None:
            if cursor in seen:
                raise _invalid("usage correction cycle detected")
            seen.add(cursor)
            original = next(
                (
                    item
                    for item in records.values()
                    if item.get("source_id") == record["source_id"] and item.get("usage_id") == cursor
                ),
                None,
            )
            if original is None:
                break
            cursor = original.get("corrects_usage_id")

    def _projection(self) -> UsageProjection:
        total = charge = reversal = adjustment = 0
        for item in self._records.values():
            amount = _decimal(item["value"], item["value_type"], "value")
            if item["record_kind"] == "CHARGE":
                charge += amount
                total += amount
            elif item["record_kind"] == "REVERSAL":
                reversal += amount
                total -= amount
            else:
                adjustment += amount
                total += amount
        return UsageProjection(_format_decimal(total), _format_decimal(charge), _format_decimal(reversal), _format_decimal(adjustment))

    def projection(self) -> UsageProjection:
        return self._projection()


def check_wire_compatibility(
    *,
    contract_version: str,
    reader_major: int,
    reader_minor: int,
    min_reader_minor: int,
    required_features: list[str],
    reader_features: list[str],
    critical_extensions: list[str] | None = None,
    supported_critical_extensions: list[str] | None = None,
    enum_value: str | None = None,
    supported_enum_values: list[str] | None = None,
    enum_feature: str | None = None,
) -> None:
    result = check_compatibility(
        contract_version, reader_major, reader_minor, min_reader_minor, required_features, reader_features
    )
    if not result.accepted:
        raise _invalid(f"wire compatibility rejected: {result.reason}")
    critical = [] if critical_extensions is None else critical_extensions
    supported = [] if supported_critical_extensions is None else supported_critical_extensions
    if not isinstance(critical, list) or not isinstance(supported, list):
        raise _invalid("critical extension declarations must be string arrays")
    if any(not isinstance(item, str) or not item for item in [*critical, *supported]):
        raise _invalid("critical extension names must be non-empty strings")
    if not set(critical).issubset(supported):
        raise _invalid("unknown critical extension is not compatible", "integrity_error")
    if enum_value is not None and enum_value not in (supported_enum_values or []) and (enum_feature is None or enum_feature not in reader_features):
        raise _invalid("unknown enum value requires its reader feature", "integrity_error")


def validate_rolling_upgrade(phases: Any) -> list[str]:
    required = [
        "database-expand",
        "control-plane-compatible",
        "sdk-compatible",
        "business-manifest",
        "data-migration",
        "contract",
    ]
    if not isinstance(phases, list) or phases != required:
        raise _invalid("rolling upgrade must follow the fixed expand-to-contract phase order")
    return required


def execute_http_event_operation(operation: str, value: Any) -> HttpEventMaterial:
    if not isinstance(value, dict):
        raise _invalid("S08 vector input must be an object")
    if operation == "http_request_digest":
        result = http_request_digest(value["request"])
        material = _material({"request_digest": result})
    elif operation == "idempotency_key_validate":
        result = validate_idempotency_key(value["idempotency_key"])
        material = _material({"idempotency_key": result})
    elif operation == "idempotency_record_validate":
        record = _validate(value["record"], "IdempotencyRecord")
        if record["record_digest"] != idempotency_record_digest(record):
            raise _invalid("IdempotencyRecord digest mismatch", "integrity_error")
        material = _material(record)
    elif operation == "idempotency_replay":
        decision = evaluate_idempotency(
            value["record"],
            tenant_id=value["tenant_id"],
            caller_id=value["caller_id"],
            operation_id=value["operation_id"],
            idempotency_key=value["idempotency_key"],
            request_digest=value["request_digest"],
            logical_operation_digest=value.get("logical_operation_digest"),
        )
        material = _material({"action": decision.action, "record": decision.record})
    elif operation == "cursor_issue":
        token = issue_cursor(
            value["binding"],
            value["test_only_secret"],
            nonce=bytes.fromhex(value["test_only_nonce_hex"]),
            now=value.get("now"),
        )
        material = _material({"cursor": token})
    elif operation == "cursor_verify":
        binding = verify_cursor(
            value["cursor"],
            value["test_only_secret"],
            now=value["now"],
            tenant_id=value["tenant_id"],
            caller_id=value["caller_id"],
            operation_id=value["operation_id"],
            filter_digest=value["filter_digest"],
            authorization_digest=value["authorization_digest"],
            head_revision=value["head_revision"],
            query_version=value["query_version"],
            page_size=value["page_size"],
        )
        material = _material(binding)
    elif operation == "cloud_event_validate":
        event = validate_cloud_event(
            value["event"],
            critical_extensions=value.get("critical_extensions", []),
            supported_critical_extensions=value.get("supported_critical_extensions", []),
            audit_attribute_allowlist=value.get("audit_attribute_allowlist", []),
            expected_redaction_profile=value.get("expected_redaction_profile"),
        )
        material = _material({"event_digest": cloud_event_digest(event), "event": event})
    elif operation == "cloud_event_inbox_apply":
        outcome = apply_cloud_event(
            value["state"],
            value["event"],
            critical_extensions=value.get("critical_extensions", []),
            supported_critical_extensions=value.get("supported_critical_extensions", []),
            audit_attribute_allowlist=value.get("audit_attribute_allowlist", []),
            expected_redaction_profile=value.get("expected_redaction_profile"),
        )
        material = _material({"action": outcome.action, "digest": outcome.digest, "state": outcome.state})
    elif operation == "audit_record_validate":
        record = validate_audit_record(value["record"], allowed_attributes=value.get("allowed_attributes", []))
        material = _material({"record_digest": audit_record_digest(record), "record": record})
    elif operation == "usage_record_validate":
        record = validate_usage_record(value["record"], records=value.get("records"))
        material = _material({"record_digest": usage_record_digest(record), "record": record})
    elif operation == "usage_ledger_apply":
        ledger = UsageLedger(value.get("records", []))
        projection = ledger.append(value["record"])
        records = [ledger.records[key] for key in sorted(ledger.records)]
        material = _material({"projection": projection.__dict__, "records": records})
    elif operation == "compatibility_check":
        check_wire_compatibility(**value)
        material = _material({"compatible": True})
    elif operation == "rolling_upgrade_check":
        phases = validate_rolling_upgrade(value["phases"])
        material = _material({"phases": phases})
    else:
        raise _invalid(f"unknown S08 vector operation: {operation}")
    return material


def _material_value(value: Any) -> Any:
    return value


__all__ = [
    "CloudEventInboxResult",
    "HTTP_EVENT_OPERATIONS",
    "HttpEventMaterial",
    "IdempotencyDecision",
    "UsageLedger",
    "UsageProjection",
    "apply_cloud_event",
    "audit_record_digest",
    "check_wire_compatibility",
    "cloud_event_digest",
    "correction_scope",
    "create_idempotency_record",
    "cursor_binding_digest",
    "evaluate_idempotency",
    "execute_http_event_operation",
    "http_request_digest",
    "idempotency_record_digest",
    "issue_cursor",
    "problem_details",
    "replay_headers",
    "usage_dimensions_digest",
    "usage_record_digest",
    "validate_audit_record",
    "validate_cloud_event",
    "validate_idempotency_key",
    "validate_rolling_upgrade",
    "validate_usage_record",
    "verify_cursor",
]
