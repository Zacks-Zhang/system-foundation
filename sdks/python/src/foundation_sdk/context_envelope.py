from __future__ import annotations

import base64
import copy
import hashlib
import math
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Protocol, Sequence
from urllib.parse import unquote_to_bytes, urlsplit
from weakref import WeakKeyDictionary

from cryptography.exceptions import InvalidSignature
from jsonschema import Draft202012Validator, FormatChecker

from ._generated._constants import SCHEMA_PATHS
from .contract import ContractError, _catalog as _packaged_catalog, _resource, canonicalize, parse_json
from .identity_context import field_projection_digest, parse_time, validate_actor_context
from .manifest import effective_action_digest
from .workload_jws import (
    _decode_base64url,
    _encode_base64url,
    _private_key,
    _public_key,
    _segments,
)

CATEGORY_RANK = {
    "PUBLIC_NONSECURITY": 0,
    "LOCAL_READ": 1,
    "LOCAL_WRITE": 2,
    "FRESH_SENSITIVE": 3,
    "CRITICAL_APPROVAL": 4,
}
NONCE_PURPOSES = {"ATTESTATION", "BOOTSTRAP", "FENCE", "PERMIT_ISSUE"}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
METHOD = re.compile(r"[A-Z][A-Z0-9!#$%&'*+.^_`|~-]{0,15}", re.ASCII)
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]+", re.ASCII)
TRACEPARENT = re.compile(r"00-(?!0{32})[0-9a-f]{32}-(?!0{16})[0-9a-f]{16}-0[01]", re.ASCII)
_CREDENTIAL_COMPONENTS = {
    "auth",
    "authentication",
    "authorization",
    "bearer",
    "cookie",
    "credential",
    "jwt",
    "password",
    "secret",
    "token",
}
_CREDENTIAL_COMPACTS = {
    "accesstoken",
    "apikey",
    "authtoken",
    "clientsecret",
    "idtoken",
    "opaquetoken",
    "privatekey",
    "rawtoken",
    "refreshtoken",
    "setcookie",
    "usertoken",
}
_STRUCTURAL_CREDENTIAL_PATHS = {
    ("ContextEnvelope", "authorization_scope"),
    ("AsyncContextRecord", "authorization_scope"),
    ("ActorAssertion", "verification_evidence", "token_id_digest"),
    ("ActorAssertionVerificationEvidence", "token_id_digest"),
}
ACTOR_UNORDERED_FIELDS = {"org_unit_ids"}
CONTEXT_ENVELOPE_TYP = "omni-context-envelope+jws"
ASYNC_CONTEXT_RECORD_TYP = "omni-async-context-record+jws"
MAX_HTTP_BODY_BYTES = 16 * 1024 * 1024
REQUIRED_JWS_HEADER = {"alg", "contract_version", "digest_domain", "kid", "typ"}
ALLOWED_JWS_HEADER = REQUIRED_JWS_HEADER | {"b64", "crit"}


class ContextEnvelopeTrustView(Protocol):
    def get_context_envelope_key(
        self,
        kid: str,
        *,
        issuer: str,
        workload_id: str,
        effective_now: datetime,
    ) -> Mapping[str, str]: ...


class AsyncContextRecordTrustView(Protocol):
    def get_async_context_record_key(
        self,
        kid: str,
        *,
        workload_id: str,
        effective_now: datetime,
    ) -> Mapping[str, str]: ...


@dataclass(frozen=True)
class ContextMaterial:
    value: dict[str, Any]
    canonical: bytes
    digest: str


_HTTP_BODY_CREATE_SEAL = object()


class HTTPBody:
    """Bounded body metadata with private bytes used only during binding."""

    __slots__ = ("__raw", "__content_type", "__digest", "__byte_length")

    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        raise TypeError("HTTPBody instances must be created with HTTPBody.create")

    @classmethod
    def _create(
        cls,
        seal: object,
        raw: bytes,
        content_type: str | None,
        digest: str,
    ) -> "HTTPBody":
        if seal is not _HTTP_BODY_CREATE_SEAL:
            raise TypeError("HTTPBody private seal mismatch")
        body = object.__new__(cls)
        object.__setattr__(body, "_HTTPBody__raw", raw)
        object.__setattr__(body, "_HTTPBody__content_type", content_type)
        object.__setattr__(body, "_HTTPBody__digest", digest)
        object.__setattr__(body, "_HTTPBody__byte_length", len(raw))

        return body

    @property
    def content_type(self) -> str | None:
        return object.__getattribute__(self, "_HTTPBody__content_type")

    @property
    def digest(self) -> str:
        return object.__getattribute__(self, "_HTTPBody__digest")

    @property
    def byte_length(self) -> int:
        return object.__getattribute__(self, "_HTTPBody__byte_length")

    def __repr__(self) -> str:
        return (
            f"HTTPBody(content_type={self.content_type!r}, "
            f"byte_length={self.byte_length}, digest={self.digest!r})"
        )

    @classmethod
    def create(cls, raw: bytes | bytearray | memoryview, *, content_type: str | None = None) -> "HTTPBody":
        if not isinstance(raw, (bytes, bytearray, memoryview)):
            raise _invalid("HTTP body must be supplied as raw bytes")
        body = bytes(raw)
        if len(body) > MAX_HTTP_BODY_BYTES:
            raise _invalid("HTTP body exceeds the 16 MiB schema limit")
        normalized_type = None if content_type is None else _normalize_content_type(content_type)
        if normalized_type is not None and len(normalized_type) > 256:
            raise _invalid("HTTPBody content_type exceeds 256 characters")
        if body and normalized_type is None:
            raise _invalid("non-empty HTTP body requires content-type")
        digest = "sha256:" + hashlib.sha256(b"omni.foundation.http-body.v1\x00" + body).hexdigest()
        return cls._create(_HTTP_BODY_CREATE_SEAL, body, normalized_type, digest)


@dataclass(frozen=True)
class _ContextPayloadValidation:
    payload: dict[str, Any]
    effective_action: dict[str, Any]
    actor: ContextMaterial
    scope: ContextMaterial
    request_binding: dict[str, Any]
    request_binding_digest: str
    expires_at: datetime


@dataclass(frozen=True)
class ActionInvocationValidation:
    invocation: dict[str, Any]
    scope_digest: str


@dataclass(frozen=True)
class _VerifiedAuthorizationScopeSnapshot:
    scope_json: bytes
    canonical: bytes
    digest: str
    provenance: str
    raw_envelope_digest: str


class VerifiedAuthorizationScope:
    """Opaque scope provenance produced only while verifying a signed Envelope."""

    __slots__ = ("__weakref__",)

    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        raise TypeError("VerifiedAuthorizationScope can only be created by trusted verification")

    @property
    def value(self) -> dict[str, Any]:
        return parse_json(_read_verified_scope_snapshot(self).scope_json)

    @property
    def canonical(self) -> bytes:
        return bytes(_read_verified_scope_snapshot(self).canonical)

    @property
    def digest(self) -> str:
        return _read_verified_scope_snapshot(self).digest

    @property
    def provenance(self) -> str:
        return _read_verified_scope_snapshot(self).provenance

    @property
    def raw_envelope_digest(self) -> str:
        return _read_verified_scope_snapshot(self).raw_envelope_digest


_VERIFIED_REGISTRY_LOCK = threading.Lock()
_VERIFIED_SCOPE_REGISTRY: WeakKeyDictionary[
    VerifiedAuthorizationScope, _VerifiedAuthorizationScopeSnapshot
] = WeakKeyDictionary()


def _make_verified_authorization_scope(
    *,
    material: ContextMaterial,
    raw_envelope_digest: str,
) -> VerifiedAuthorizationScope:
    snapshot = _VerifiedAuthorizationScopeSnapshot(
        scope_json=canonicalize(material.value),
        canonical=bytes(material.canonical),
        digest=material.digest,
        provenance="context_envelope",
        raw_envelope_digest=raw_envelope_digest,
    )
    scope = object.__new__(VerifiedAuthorizationScope)
    with _VERIFIED_REGISTRY_LOCK:
        _VERIFIED_SCOPE_REGISTRY[scope] = snapshot
    return scope


def _read_verified_scope_snapshot(value: Any) -> _VerifiedAuthorizationScopeSnapshot:
    if type(value) is not VerifiedAuthorizationScope:
        raise _invalid("expected_scope must be a VerifiedAuthorizationScope")
    with _VERIFIED_REGISTRY_LOCK:
        snapshot = _VERIFIED_SCOPE_REGISTRY.get(value)
    if type(snapshot) is not _VerifiedAuthorizationScopeSnapshot:
        raise _invalid("forged VerifiedAuthorizationScope has no trusted snapshot")
    return snapshot


@dataclass(frozen=True)
class _VerifiedContextSnapshot:
    payload_json: bytes
    effective_action_json: bytes
    actor_json: bytes
    actor_canonical: bytes
    actor_digest: str
    scope_json: bytes
    scope_canonical: bytes
    scope_digest: str
    request_binding_json: bytes
    request_binding_digest: str
    audience: str
    expires_at: datetime
    raw_jws: str
    raw_envelope_digest: str
    payload_digest: str
    verified_kid: str


class VerifiedContext:
    __slots__ = ("__weakref__",)

    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        raise _invalid("VerifiedContext must be created by verify_context_envelope")

    @property
    def payload(self) -> dict[str, Any]:
        return parse_json(_verified_snapshot(self).payload_json)

    @property
    def effective_action(self) -> dict[str, Any]:
        return parse_json(_verified_snapshot(self).effective_action_json)

    @property
    def actor(self) -> ContextMaterial:
        snapshot = _verified_snapshot(self)
        return ContextMaterial(parse_json(snapshot.actor_json), bytes(snapshot.actor_canonical), snapshot.actor_digest)

    @property
    def scope(self) -> VerifiedAuthorizationScope:
        snapshot = _verified_snapshot(self)
        return _make_verified_authorization_scope(
            material=ContextMaterial(
                parse_json(snapshot.scope_json),
                bytes(snapshot.scope_canonical),
                snapshot.scope_digest,
            ),
            raw_envelope_digest=snapshot.raw_envelope_digest,
        )

    @property
    def request_binding(self) -> dict[str, Any]:
        return parse_json(_verified_snapshot(self).request_binding_json)

    @property
    def request_binding_digest(self) -> str:
        return _verified_snapshot(self).request_binding_digest

    @property
    def audience(self) -> str:
        return _verified_snapshot(self).audience

    @property
    def expires_at(self) -> datetime:
        return _verified_snapshot(self).expires_at

    @property
    def raw_jws(self) -> str:
        return _verified_snapshot(self).raw_jws

    @property
    def raw_envelope_digest(self) -> str:
        return _verified_snapshot(self).raw_envelope_digest

    @property
    def payload_digest(self) -> str:
        return _verified_snapshot(self).payload_digest

    @property
    def verified_kid(self) -> str:
        return _verified_snapshot(self).verified_kid


_VERIFIED_CONTEXT_REGISTRY: WeakKeyDictionary[
    VerifiedContext, _VerifiedContextSnapshot
] = WeakKeyDictionary()


def _make_verified_context(snapshot: _VerifiedContextSnapshot) -> VerifiedContext:
    verified = object.__new__(VerifiedContext)
    with _VERIFIED_REGISTRY_LOCK:
        _VERIFIED_CONTEXT_REGISTRY[verified] = snapshot
    return verified


def _verified_snapshot(value: Any) -> _VerifiedContextSnapshot:
    if type(value) is not VerifiedContext:
        raise _invalid("operation accepts only a VerifiedContext")
    with _VERIFIED_REGISTRY_LOCK:
        snapshot = _VERIFIED_CONTEXT_REGISTRY.get(value)
    if type(snapshot) is not _VerifiedContextSnapshot:
        raise _invalid("VerifiedContext security snapshot is missing")
    if not all(
        isinstance(field, bytes)
        for field in (
            snapshot.payload_json,
            snapshot.effective_action_json,
            snapshot.actor_json,
            snapshot.actor_canonical,
            snapshot.scope_json,
            snapshot.scope_canonical,
            snapshot.request_binding_json,
        )
    ):
        raise _invalid("VerifiedContext security snapshot is not immutable", "integrity_error")
    return snapshot


@dataclass(frozen=True)
class AsyncContextValidation:
    record: dict[str, Any]
    canonical: bytes
    digest: str
    scope_digest: str
    verified_kids: tuple[str, ...]
    signed_payload: bytes


@dataclass(frozen=True)
class ReplayRecord:
    iss: str
    aud: str
    jti: str
    request_binding_digest: str
    first_consumed_at: str
    expires_at: str
    retain_until: str

    def as_dict(self) -> dict[str, str]:
        return {
            "iss": self.iss,
            "aud": self.aud,
            "jti": self.jti,
            "request_binding_digest": self.request_binding_digest,
            "first_consumed_at": self.first_consumed_at,
            "expires_at": self.expires_at,
            "retain_until": self.retain_until,
        }


@dataclass(frozen=True)
class NonceRecord:
    purpose: str
    nonce: str
    consumed_at: str
    valid_until: str
    retain_until: str

    def as_dict(self) -> dict[str, str]:
        return {
            "purpose": self.purpose,
            "nonce": self.nonce,
            "consumed_at": self.consumed_at,
            "valid_until": self.valid_until,
            "retain_until": self.retain_until,
        }


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _catalog(path: Path | None) -> dict[str, Any]:
    value = _packaged_catalog() if path is None else parse_json(path.read_bytes())
    if not isinstance(value, dict):
        raise _invalid("catalog must be an object")
    return value


def _schema(name: str, catalog_path: Path | None) -> dict[str, Any]:
    if catalog_path is None:
        return parse_json(_resource(SCHEMA_PATHS[name]))
    root = catalog_path.parent
    for path in sorted((root / "json-schema").glob("*.json")):
        value = parse_json(path.read_bytes())
        if isinstance(value, dict) and value.get("title") == name:
            return value
    raise _invalid(f"generated schema not found: {name}")


def domain_separated_digest(domain: str, value: Any) -> str:
    if not isinstance(domain, str) or not domain or not domain.isascii() or "\x00" in domain:
        raise _invalid("digest domain must be non-empty ASCII without NUL")
    return "sha256:" + hashlib.sha256(domain.encode("ascii") + b"\x00" + canonicalize(value)).hexdigest()


def _parsed_object(value: Any, name: str) -> dict[str, Any]:
    parsed = parse_json(value) if isinstance(value, bytes) else copy.deepcopy(value)
    if not isinstance(parsed, dict):
        raise _invalid(f"{name} must be an object")
    # This also rejects NaN/Infinity before JSON Schema can coerce their meaning.
    canonicalize(parsed)
    return parsed


def _validate_schema(value: Any, name: str, catalog_path: Path | None) -> dict[str, Any]:
    parsed = _parsed_object(value, name)
    _credential_guard(parsed, path=name, root_name=name)
    validator = Draft202012Validator(_schema(name, catalog_path), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(parsed), key=lambda error: list(error.absolute_path))
    if errors:
        path = ".".join(str(part) for part in errors[0].absolute_path) or "<root>"
        raise _invalid(f"{name} validation failed at {path}: {errors[0].message}")
    return parsed


def _credential_key_parts(value: str) -> tuple[str, str, set[str]]:
    separated = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", value)
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", separated)
    normalized = re.sub(r"[^a-z0-9]+", "_", separated.lower()).strip("_")
    parts = {part for part in normalized.split("_") if part}
    return normalized, normalized.replace("_", ""), parts


def _credential_key_rejected(value: str) -> bool:
    normalized, compact, parts = _credential_key_parts(value)
    if compact in _CREDENTIAL_COMPACTS or parts & _CREDENTIAL_COMPONENTS:
        return True
    ordered = normalized.split("_")
    return any(
        part in {"api", "private"} and ordered[index + 1] == "key"
        for index, part in enumerate(ordered[:-1])
    )


def _credential_guard(
    value: Any,
    *,
    path: str,
    root_name: str,
    relative_path: tuple[str, ...] = (),
    field: str | None = None,
) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = relative_path + (key,) if isinstance(key, str) else relative_path
            structurally_allowed = (root_name, *child_path) in _STRUCTURAL_CREDENTIAL_PATHS
            if not structurally_allowed and (not isinstance(key, str) or _credential_key_rejected(key)):
                raise _invalid(f"{path} contains a forbidden credential field: {key}")
            _credential_guard(
                child,
                path=f"{path}.{key}",
                root_name=root_name,
                relative_path=child_path,
                field=key,
            )
        return
    if isinstance(value, list):
        for index, child in enumerate(value):
            _credential_guard(
                child,
                path=f"{path}[{index}]",
                root_name=root_name,
                relative_path=relative_path,
                field=field,
            )
        return
    if isinstance(value, str):
        stripped = value.strip()
        lowered = stripped.lower()
        if lowered.startswith(("bearer ", "basic ", "authorization:", "cookie:", "cookie=", "set-cookie:", "x-api-key:")):
            raise _invalid(f"{path} contains a raw credential value")
        if field not in {"signatures", "record_signatures"} and stripped.startswith("eyJ") and stripped.count(".") == 2:
            raise _invalid(f"{path} contains a raw JWT")
        if "-----BEGIN " in stripped and "PRIVATE KEY" in stripped:
            raise _invalid(f"{path} contains a private key")


def _reject_semantic_header_credential(value: str) -> None:
    lowered = value.lower()
    if re.search(r"(?:^|[\s,;])bearer\s+\S+", lowered, re.ASCII):
        raise _invalid("semantic header value contains a raw Bearer credential")
    if re.search(r"(?:^|[\s;])cookie\s*=", lowered, re.ASCII):
        raise _invalid("semantic header value contains a raw cookie")
    if re.search(
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])",
        value,
        re.ASCII,
    ):
        raise _invalid("semantic header value contains a raw JWT")
    if re.search(r"-----BEGIN (?:(?:RSA|EC|OPENSSH) )?PRIVATE KEY-----", value, re.ASCII):
        raise _invalid("semantic header value contains a private key")


def _check_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise _invalid(f"{label} is not a canonical SHA-256 digest", "integrity_error")
    return value


def _check_id(value: Any, label: str) -> str:
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise _invalid(f"{label} is not a canonical id")
    return value


def _check_time(value: Any, label: str) -> datetime:
    if not isinstance(value, str):
        raise _invalid(f"{label} must be a UTC millisecond timestamp")
    return parse_time(value)


def _wire_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _numeric_date(value: int, label: str) -> datetime:
    try:
        return datetime.fromtimestamp(value, timezone.utc)
    except (OverflowError, OSError, ValueError) as error:
        raise _invalid(f"{label} is outside the representable UTC calendar") from error


def _check_control_free_ascii(value: str, label: str) -> None:
    if not value or not value.isascii() or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise _invalid(f"{label} must be non-empty ASCII without control characters")


def _check_percent_encoding(value: str, label: str) -> None:
    index = 0
    while index < len(value):
        if value[index] == "%":
            if index + 2 >= len(value) or not all(char in "0123456789abcdefABCDEF" for char in value[index + 1 : index + 3]):
                raise _invalid(f"{label} contains invalid percent encoding")
            index += 3
        else:
            index += 1


def _remove_dot_segments(path: str) -> str:
    if any(
        "%" in segment and re.sub(r"(?i)%2e", ".", segment) in {".", ".."}
        for segment in path.split("/")
    ):
        raise _invalid("URI path must not contain percent-encoded dot segments")
    remaining = path
    output = ""
    while remaining:
        if remaining.startswith("../"):
            remaining = remaining[3:]
        elif remaining.startswith("./"):
            remaining = remaining[2:]
        elif remaining.startswith("/./"):
            remaining = "/" + remaining[3:]
        elif remaining == "/.":
            remaining = "/"
        elif remaining.startswith("/../"):
            remaining = "/" + remaining[4:]
            output = output.rsplit("/", 1)[0] if "/" in output else ""
        elif remaining == "/..":
            remaining = "/"
            output = output.rsplit("/", 1)[0] if "/" in output else ""
        elif remaining in {".", ".."}:
            remaining = ""
        else:
            if remaining.startswith("/"):
                boundary = remaining.find("/", 1)
            else:
                boundary = remaining.find("/")
            if boundary == -1:
                output += remaining
                remaining = ""
            else:
                output += remaining[:boundary]
                remaining = remaining[boundary:]
    return output or "/"


def normalize_request_uri(value: str) -> str:
    """Canonicalize only transport-level URI components, preserving query order."""

    if not isinstance(value, str):
        raise _invalid("request URI must be a string")
    _check_control_free_ascii(value, "request URI")
    if any(char.isspace() for char in value):
        raise _invalid("request URI must not contain whitespace")
    if any(char in value for char in "#\\"):
        raise _invalid("request URI must not contain fragment or backslash")
    _check_percent_encoding(value, "request URI")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as error:
        raise _invalid("request URI has an invalid authority") from error
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https", "ws", "wss"} or not parsed.netloc or parsed.hostname is None:
        raise _invalid("request URI must use http, https, ws or wss with an absolute host")
    if parsed.username is not None or parsed.password is not None:
        raise _invalid("request URI must not contain userinfo")
    if port == 0:
        raise _invalid("request URI port must not be zero")
    host = parsed.hostname.lower()
    if ":" in host:
        try:
            # Reject malformed IPv6 literals before rebuilding the authority.
            import ipaddress

            ipaddress.IPv6Address(host)
        except ValueError as error:
            raise _invalid("request URI contains an invalid IPv6 host") from error
        rendered_host = f"[{host}]"
    else:
        if not re.fullmatch(r"[a-z0-9.-]+", host, re.ASCII) or any(not part or len(part) > 63 for part in host.split(".")):
            raise _invalid("request URI host is not canonical ASCII DNS")
        rendered_host = host
    default_port = {"http": 80, "https": 443, "ws": 80, "wss": 443}[scheme]
    authority = rendered_host if port is None or port == default_port else f"{rendered_host}:{port}"
    path = _remove_dot_segments(parsed.path or "/")
    query = parsed.query
    if "?" in value and query == "":
        raise _invalid("request URI contains an ambiguous empty query")
    if query:
        names: set[bytes] = set()
        for item in query.split("&"):
            if not item:
                raise _invalid("request URI query contains an empty ambiguous item")
            raw_name = item.split("=", 1)[0]
            name = unquote_to_bytes(raw_name)
            if name in names:
                raise _invalid("request URI query repeats a field name and is ambiguous")
            names.add(name)
    return f"{scheme}://{authority}{path}" + (f"?{query}" if query else "")


def _normalize_content_type(value: Any) -> str:
    if not isinstance(value, str):
        raise _invalid("content-type must be a string")
    _check_control_free_ascii(value, "content-type")
    pieces = [piece.strip(" \t") for piece in value.split(";")]
    media_type = pieces[0].lower()
    if not re.fullmatch(r"[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+", media_type, re.ASCII):
        raise _invalid("content-type media type is invalid")
    parameters: dict[str, str] = {}
    for piece in pieces[1:]:
        name, separator, parameter_value = piece.partition("=")
        name = name.strip(" \t").lower()
        parameter_value = parameter_value.strip(" \t")
        if not separator or not re.fullmatch(r"[a-z0-9!#$&^_.+-]+", name, re.ASCII) or not parameter_value:
            raise _invalid("content-type parameter is invalid")
        if name in parameters:
            raise _invalid("content-type repeats a parameter")
        parameters[name] = parameter_value
    return media_type + "".join(f";{name}={parameters[name]}" for name in sorted(parameters))


def normalize_semantic_headers(value: Any) -> dict[str, list[str]]:
    if not isinstance(value, Mapping):
        raise _invalid("semantic headers must be an object")
    if len(value) > 32:
        raise _invalid("semantic headers contain more than 32 names")
    result: dict[str, list[str]] = {}
    for name, raw_values in value.items():
        if not isinstance(name, str) or not HEADER_NAME.fullmatch(name):
            raise _invalid("semantic header names must be lowercase HTTP tokens")
        if _credential_key_rejected(name):
            raise _invalid("raw credential headers cannot enter semantic headers")
        if not isinstance(raw_values, Sequence) or isinstance(raw_values, (str, bytes, bytearray)):
            raise _invalid("semantic header values must be string arrays")
        if not 1 <= len(raw_values) <= 16:
            raise _invalid("semantic header value arrays must contain 1..16 values")
        normalized: list[str] = []
        for item in raw_values:
            if not isinstance(item, str):
                raise _invalid("semantic header values must be strings")
            item = item.strip(" \t")
            if not item:
                raise _invalid("semantic header values cannot be empty")
            if any((ord(char) < 0x20 and char != "\t") or ord(char) == 0x7F for char in item):
                raise _invalid("semantic header values contain control characters")
            if len(item.encode("utf-8")) > 4096:
                raise _invalid("semantic header value exceeds 4096 UTF-8 bytes")
            _reject_semantic_header_credential(item)
            _credential_guard(
                item,
                path=f"semantic_headers.{name}",
                root_name="SemanticHeaders",
                field=name,
            )
            normalized.append(item)
        if name == "content-type" and len(normalized) != 1:
            raise _invalid("content-type must have one unambiguous value")
        result[name] = normalized
    return result


def semantic_headers_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    normalized = normalize_semantic_headers(value)
    domain = _catalog(catalog_path)["semantic_headers_digest_domain"]
    return domain_separated_digest(domain, normalized)


def http_body_digest(value: bytes | bytearray | memoryview) -> str:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise _invalid("HTTP body digest requires raw bytes")
    return "sha256:" + hashlib.sha256(b"omni.foundation.http-body.v1\x00" + bytes(value)).hexdigest()


def _validate_resource_attribute_value(value: Any, declared_type: str, name: str) -> Any:
    if declared_type == "STRING":
        if not isinstance(value, str) or len(value.encode("utf-8")) > 16384:
            raise _invalid(f"resource attribute {name} is not a bounded STRING")
        return value
    if declared_type == "NUMBER":
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise _invalid(f"resource attribute {name} is not a finite NUMBER")
        return value
    if declared_type == "BOOLEAN":
        if not isinstance(value, bool):
            raise _invalid(f"resource attribute {name} is not a BOOLEAN")
        return value
    if declared_type == "TIME":
        _check_time(value, f"resource attribute {name}")
        return value
    if declared_type == "STRING_SET":
        if not isinstance(value, list) or not value or not all(isinstance(item, str) for item in value):
            raise _invalid(f"resource attribute {name} is not a non-empty STRING_SET")
        if len(set(value)) != len(value):
            raise _invalid(f"resource attribute {name} STRING_SET contains duplicates")
        if any(len(item.encode("utf-8")) > 16384 for item in value):
            raise _invalid(f"resource attribute {name} STRING_SET value is too large")
        return sorted(value)
    raise _invalid(f"resource attribute {name} has an unsupported declared type")


def validate_resource_facts(
    value: Any,
    *,
    resource_descriptor: Any,
    catalog_path: Path | None = None,
) -> ContextMaterial:
    parsed = _validate_schema(value, "ResourceFacts", catalog_path)
    descriptor = _validate_schema(resource_descriptor, "ResourceDescriptor", catalog_path)
    declared = {attribute["name"]: attribute for attribute in descriptor["attributes"]}
    unknown = set(parsed["attributes"]) - set(declared)
    if unknown:
        raise _invalid(f"ResourceFacts contains undeclared attributes: {sorted(unknown)}")
    missing = {name for name, attribute in declared.items() if attribute["required"]} - set(parsed["attributes"])
    if missing:
        raise _invalid(f"ResourceFacts omits required attributes: {sorted(missing)}")
    _check_id(parsed["resource_id"], "resource_facts.resource_id")
    if not isinstance(parsed["version"], str) or not re.fullmatch(r"0|[1-9][0-9]*", parsed["version"], re.ASCII):
        raise _invalid("resource_facts.version is not a canonical uint64 string")
    if int(parsed["version"]) > 18446744073709551615:
        raise _invalid("resource_facts.version exceeds uint64")
    normalized = copy.deepcopy(parsed)
    for name, attribute in declared.items():
        if name in normalized["attributes"]:
            normalized["attributes"][name] = _validate_resource_attribute_value(
                normalized["attributes"][name], attribute["type"], name
            )
    canonical = canonicalize(normalized)
    domain = _catalog(catalog_path)["resource_facts_digest_domain"]
    return ContextMaterial(normalized, canonical, domain_separated_digest(domain, normalized))


def resource_facts_digest(
    value: Any,
    *,
    resource_descriptor: Any,
    catalog_path: Path | None = None,
) -> str:
    return validate_resource_facts(
        value, resource_descriptor=resource_descriptor, catalog_path=catalog_path
    ).digest


def _validate_resource(
    resource: dict[str, Any],
    *,
    effective_action: dict[str, Any],
    resource_descriptor: dict[str, Any],
    expected_resource_instance_digest: str | None,
) -> None:
    if resource["resource_type"] != effective_action["resource_type"]:
        raise _invalid("scope resource_type differs from effective action")
    if resource["resource_type"] != resource_descriptor["resource_type"]:
        raise _invalid("scope resource_type differs from ResourceDescriptor")
    selector = resource["selector"]
    if selector["kind"] == "COLLECTION":
        if selector["resource_instance_digest"] is not None:
            raise _invalid("COLLECTION selector must have a null instance digest")
        if expected_resource_instance_digest is not None:
            raise _invalid("COLLECTION scope cannot replace the actual instance", "context_mismatch")
        return
    if selector["resource_instance_digest"] is None:
        raise _invalid("INSTANCE selector requires a resource instance digest")
    if expected_resource_instance_digest is None:
        raise _invalid("INSTANCE selector requires independently derived instance facts")
    _check_digest(expected_resource_instance_digest, "expected_resource_instance_digest")
    if selector["resource_instance_digest"] != expected_resource_instance_digest:
        raise _invalid("resource instance digest does not match the actual resource", "context_mismatch")
    if "resource-instance-digest-v1" not in resource_descriptor["data_scope_features"]:
        raise _invalid("INSTANCE selector requires resource-instance-digest-v1")


def _validate_projection_fields(projection: dict[str, Any] | None, declared_fields: Iterable[str]) -> None:
    allowed = set(declared_fields)
    if any(not isinstance(field, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", field, re.ASCII) for field in allowed):
        raise _invalid("declared fields contain an invalid field name")
    if projection is not None and not set(projection["fields"]).issubset(allowed):
        raise _invalid("AuthorizationScope projects an undeclared field")


def _validate_effective_action_fact(value: Any, catalog_path: Path | None) -> dict[str, Any]:
    effective = _validate_schema(value, "EffectiveActionDescriptor", catalog_path)
    expected = effective_action_digest(effective)
    if effective["action_descriptor_digest"] != expected:
        raise _invalid("EffectiveActionDescriptor self digest mismatch", "integrity_error")
    return effective


def _validate_context_data_scope(
    value: dict[str, Any],
    catalog_path: Path | None,
) -> dict[str, Any]:
    """Validate one AuthorizationScope DataScope without a reader type map."""

    from .policy import (
        _canonical_sorted,
        _elapsed_ms,
        _enforce_local_budget,
        _instruction_count,
        _normalize_expr,
        _source_features,
        _walk_expr,
    )

    started = time.monotonic()
    scope = copy.deepcopy(value)
    required = _canonical_sorted(scope["required_features"])
    features = set(_catalog(catalog_path).get("features", []))
    if len(required) != len(set(required)) or any(item not in features for item in required):
        raise _invalid("DataScope required_features contains an unsupported feature")
    expression = _normalize_expr(scope["expression"], None, data_scope=True)
    _walk_expr(expression, None, data_scope=True)
    scope["expression"] = expression
    scope["required_features"] = required
    if set(required) != _source_features(expression):
        raise _invalid(
            "DataScope required_features do not match expression semantics",
            "integrity_error",
        )
    body = {key: item for key, item in scope.items() if key != "scope_digest"}
    if scope["scope_digest"] != domain_separated_digest(
        "omni.foundation.data-scope.v1", body
    ):
        raise _invalid(
            "DataScope scope_digest does not match its body",
            "integrity_error",
        )
    _enforce_local_budget(
        "DataScope",
        _instruction_count(expression),
        _elapsed_ms(started, time.monotonic),
    )
    return scope


def validate_authorization_scope(
    value: Any,
    *,
    effective_action: Any,
    resource_descriptor: Any,
    declared_fields: Iterable[str],
    expected_resource_instance_digest: str | None = None,
    catalog_path: Path | None = None,
) -> ContextMaterial:
    parsed = _validate_schema(value, "AuthorizationScope", catalog_path)
    effective = _validate_effective_action_fact(effective_action, catalog_path)
    descriptor = _validate_schema(resource_descriptor, "ResourceDescriptor", catalog_path)
    if parsed["action"] != effective["action"]:
        raise _invalid("AuthorizationScope action differs from effective action")
    _validate_resource(
        parsed["resource"],
        effective_action=effective,
        resource_descriptor=descriptor,
        expected_resource_instance_digest=expected_resource_instance_digest,
    )
    if (parsed["data_scope"] is None) != (parsed["data_scope_digest"] is None):
        raise _invalid("data_scope and data_scope_digest must be paired")
    if parsed["data_scope"] is not None:
        parsed["data_scope"] = _validate_context_data_scope(
            parsed["data_scope"], catalog_path
        )
        if parsed["data_scope_digest"] != parsed["data_scope"]["scope_digest"]:
            raise _invalid(
                "data_scope_digest does not match data_scope.scope_digest",
                "integrity_error",
            )
        if parsed["data_scope"]["resource_type"] != effective["resource_type"]:
            raise _invalid(
                "DataScope resource_type differs from effective action",
                "integrity_error",
            )
    _validate_projection_fields(parsed["field_projection"], declared_fields)
    if parsed["field_projection"] is None:
        if parsed["field_projection_digest"] is not None:
            raise _invalid("null field projection requires a null digest")
    else:
        expected_projection = field_projection_digest(parsed["field_projection"])
        if parsed["field_projection_digest"] != expected_projection:
            raise _invalid("field_projection_digest does not match the projection", "integrity_error")
    if CATEGORY_RANK[parsed["effective_freshness_class"]] < CATEGORY_RANK[effective["effective_category"]]:
        raise _invalid("AuthorizationScope lowers the effective freshness class")
    if effective["effective_category"] == "CRITICAL_APPROVAL" and not parsed["approval_required"]:
        raise _invalid("CRITICAL_APPROVAL scope must require approval")
    _check_time(parsed["not_after"], "authorization_scope.not_after")
    for field in ("operation_digest", "request_payload_digest", "resource_attribute_digest"):
        _check_digest(parsed[field], field)
    if parsed["parent_scope_digest"] is not None:
        _check_digest(parsed["parent_scope_digest"], "parent_scope_digest")
    normalized = copy.deepcopy(parsed)
    if normalized["field_projection"] is not None:
        normalized["field_projection"]["fields"] = sorted(normalized["field_projection"]["fields"])
    canonical = canonicalize(normalized)
    domain = _catalog(catalog_path)["authorization_scope_digest_domain"]
    return ContextMaterial(normalized, canonical, domain_separated_digest(domain, normalized))


def authorization_scope_digest(
    value: Any,
    *,
    effective_action: Any,
    resource_descriptor: Any,
    declared_fields: Iterable[str],
    expected_resource_instance_digest: str | None = None,
    catalog_path: Path | None = None,
) -> str:
    return validate_authorization_scope(
        value,
        effective_action=effective_action,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_resource_instance_digest=expected_resource_instance_digest,
        catalog_path=catalog_path,
    ).digest


def attenuate_authorization_scope(
    parent: Any,
    child: Any,
    *,
    effective_action: Any,
    resource_descriptor: Any,
    declared_fields: Iterable[str],
    expected_resource_instance_digest: str | None = None,
    catalog_path: Path | None = None,
) -> ContextMaterial:
    parent_material = validate_authorization_scope(
        parent,
        effective_action=effective_action,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_resource_instance_digest=expected_resource_instance_digest,
        catalog_path=catalog_path,
    )
    child_material = validate_authorization_scope(
        child,
        effective_action=effective_action,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_resource_instance_digest=expected_resource_instance_digest,
        catalog_path=catalog_path,
    )
    if child_material.value["parent_scope_digest"] != parent_material.digest:
        raise _invalid("child parent_scope_digest does not match the complete parent scope", "integrity_error")
    for field in (
        "action",
        "resource",
        "operation_digest",
        "request_payload_digest",
        "resource_attribute_digest",
    ):
        if child_material.value[field] != parent_material.value[field]:
            raise _invalid(f"child scope changes {field}")
    from .policy import _data_scope_attenuates

    if not _data_scope_attenuates(
        parent_material.value["data_scope"], child_material.value["data_scope"]
    ):
        raise _invalid("child scope does not mechanically attenuate data_scope")
    parent_fields = parent_material.value["field_projection"]
    child_fields = child_material.value["field_projection"]
    if parent_fields is not None and (
        child_fields is None or not set(child_fields["fields"]).issubset(parent_fields["fields"])
    ):
        raise _invalid("child scope widens field projection")
    if CATEGORY_RANK[child_material.value["effective_freshness_class"]] < CATEGORY_RANK[parent_material.value["effective_freshness_class"]]:
        raise _invalid("child scope lowers freshness")
    if parent_material.value["approval_required"] and not child_material.value["approval_required"]:
        raise _invalid("child scope removes approval requirement")
    if _check_time(child_material.value["not_after"], "child.not_after") > _check_time(parent_material.value["not_after"], "parent.not_after"):
        raise _invalid("child scope extends deadline")
    return child_material


def validate_action_invocation(
    value: Any,
    *,
    expected_scope: VerifiedAuthorizationScope,
    effective_action: Any,
    resource_descriptor: Any,
    declared_fields: Iterable[str],
    expected_resource_instance_digest: str | None = None,
    catalog_path: Path | None = None,
) -> ActionInvocationValidation:
    invocation = _validate_schema(value, "ActionInvocation", catalog_path)
    snapshot = _read_verified_scope_snapshot(expected_scope)
    scope = ContextMaterial(parse_json(snapshot.scope_json), snapshot.canonical, snapshot.digest)
    effective = _validate_effective_action_fact(effective_action, catalog_path)
    descriptor = _validate_schema(resource_descriptor, "ResourceDescriptor", catalog_path)
    if invocation["resource"]["resource_type"] != descriptor["resource_type"]:
        raise _invalid("ActionInvocation resource_type differs from ResourceDescriptor")
    if scope.value["action"] != effective["action"]:
        raise _invalid("VerifiedAuthorizationScope action differs from current effective action", "context_mismatch")
    if scope.value["resource"]["resource_type"] != effective["resource_type"]:
        raise _invalid("VerifiedAuthorizationScope resource type differs from current effective action", "context_mismatch")
    if CATEGORY_RANK[scope.value["effective_freshness_class"]] < CATEGORY_RANK[effective["effective_category"]]:
        raise _invalid("VerifiedAuthorizationScope lowers the current effective freshness class")
    if effective["effective_category"] == "CRITICAL_APPROVAL" and not scope.value["approval_required"]:
        raise _invalid("current CRITICAL_APPROVAL requires scope approval")
    if invocation["action"] != scope.value["action"]:
        raise _invalid("ActionInvocation action differs from the signed scope", "context_mismatch")
    if invocation["resource"] != scope.value["resource"]:
        raise _invalid("ActionInvocation resource differs from the signed scope", "context_mismatch")
    if invocation["operation_digest"] != scope.value["operation_digest"]:
        raise _invalid("ActionInvocation operation differs from the signed scope", "context_mismatch")
    if invocation["request_payload_digest"] != scope.value["request_payload_digest"]:
        raise _invalid("ActionInvocation payload differs from the signed scope", "context_mismatch")
    allowed = set(declared_fields)
    actual_projection = invocation["field_projection"]
    if actual_projection is not None and not set(actual_projection["fields"]).issubset(allowed):
        raise _invalid("ActionInvocation projects an undeclared field")
    expected_projection = scope.value["field_projection"]
    if expected_projection is not None and (
        actual_projection is None or not set(actual_projection["fields"]).issubset(expected_projection["fields"])
    ):
        raise _invalid("ActionInvocation widens the signed field projection", "forbidden")
    facts = validate_resource_facts(
        invocation["resource_facts"],
        resource_descriptor=resource_descriptor,
        catalog_path=catalog_path,
    )
    if facts.digest != scope.value["resource_attribute_digest"]:
        raise _invalid("ActionInvocation ResourceFacts differ from the signed scope", "integrity_error")
    return ActionInvocationValidation(copy.deepcopy(invocation), scope.digest)


def _normalize_request_binding(binding: dict[str, Any]) -> dict[str, Any]:
    return {
        "method": binding["method"],
        "uri": normalize_request_uri(binding["uri"]),
        "body_digest": binding["body_digest"],
        "semantic_headers_digest": binding["semantic_headers_digest"],
        "operation_digest": binding["operation_digest"],
    }


def request_binding_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    parsed = _validate_schema(value, "RequestBinding", catalog_path)
    if not METHOD.fullmatch(parsed["method"]):
        raise _invalid("request binding method must be uppercase ASCII")
    for field in ("body_digest", "semantic_headers_digest", "operation_digest"):
        _check_digest(parsed[field], field)
    normalized = _normalize_request_binding(parsed)
    domain = _catalog(catalog_path)["request_binding_digest_domain"]
    return domain_separated_digest(domain, normalized)


def _validated_http_body(body: Any) -> tuple[bytes, str | None]:
    if type(body) is not HTTPBody:
        raise _invalid("request binding requires explicit HTTPBody bytes")
    raw = object.__getattribute__(body, "_HTTPBody__raw")
    if not isinstance(raw, bytes):
        raise _invalid("HTTPBody raw value must be bytes")
    if len(raw) > MAX_HTTP_BODY_BYTES:
        raise _invalid("HTTP body exceeds the 16 MiB schema limit")
    if body.byte_length != len(raw):
        raise _invalid("HTTPBody byte length does not match private storage", "integrity_error")
    expected_digest = http_body_digest(raw)
    if body.digest != expected_digest:
        raise _invalid("HTTPBody digest does not match the actual raw bytes", "integrity_error")
    if body.content_type is not None:
        normalized_type = _normalize_content_type(body.content_type)
        if body.content_type != normalized_type:
            raise _invalid("HTTPBody content-type must be canonical")
        if len(normalized_type) > 256:
            raise _invalid("HTTPBody content_type exceeds 256 characters")
    else:
        normalized_type = None
    if raw and normalized_type is None:
        raise _invalid("non-empty HTTP body requires content-type")
    return raw, normalized_type


def build_request_binding(
    *,
    method: str,
    uri: str,
    body: HTTPBody,
    semantic_headers: Mapping[str, Sequence[str]],
    operation_digest: str,
    catalog_path: Path | None = None,
) -> dict[str, str]:
    raw, body_content_type = _validated_http_body(body)
    if not isinstance(method, str) or not METHOD.fullmatch(method):
        raise _invalid("method must be uppercase ASCII HTTP token")
    _check_digest(operation_digest, "operation_digest")
    headers = normalize_semantic_headers(semantic_headers)
    content_types = headers.get("content-type")
    if raw and content_types is None:
        raise _invalid("non-empty HTTP body requires semantic content-type")
    if content_types is not None and body_content_type != _normalize_content_type(content_types[0]):
        raise _invalid("HTTPBody content-type differs from semantic headers", "context_mismatch")
    return {
        "method": method,
        "uri": normalize_request_uri(uri),
        "body_digest": http_body_digest(raw),
        "semantic_headers_digest": semantic_headers_digest(headers, catalog_path=catalog_path),
        "operation_digest": operation_digest,
    }


def verify_request_binding(
    binding: Any,
    *,
    method: str,
    uri: str,
    body: HTTPBody,
    semantic_headers: Mapping[str, Sequence[str]],
    operation_digest: str,
    catalog_path: Path | None = None,
) -> str:
    parsed = _validate_schema(binding, "RequestBinding", catalog_path)
    actual = build_request_binding(
        method=method,
        uri=uri,
        body=body,
        semantic_headers=semantic_headers,
        operation_digest=operation_digest,
        catalog_path=catalog_path,
    )
    if canonicalize(parsed) != canonicalize(actual):
        raise _invalid("bound request bytes differ from the actual request", "integrity_error")
    return request_binding_digest(parsed, catalog_path=catalog_path)


def _normalize_actor(value: dict[str, Any]) -> dict[str, Any]:
    def normalize(item: Any, field: str | None = None) -> Any:
        if isinstance(item, dict):
            return {key: normalize(child, key) for key, child in item.items()}
        if isinstance(item, list):
            result = [normalize(child, field) for child in item]
            if field in ACTOR_UNORDERED_FIELDS:
                unique = {canonicalize(child): child for child in result}
                return [unique[key] for key in sorted(unique)]
            return result
        return copy.deepcopy(item)

    return normalize(value)


def context_envelope_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    payload = _validate_schema(value, "ContextEnvelope", catalog_path)
    return domain_separated_digest(
        _catalog(catalog_path)["context_envelope_digest_domain"], payload
    )


def raw_envelope_digest(value: str) -> str:
    if not isinstance(value, str) or not value.isascii() or not value:
        raise _invalid("raw Context Envelope must be non-empty ASCII compact JWS")
    return "sha256:" + hashlib.sha256(value.encode("ascii")).hexdigest()


def _protected_header(segment: str, expected_domain: str) -> dict[str, Any]:
    header = parse_json(_decode_base64url(segment, "protected header"))
    if not isinstance(header, dict):
        raise _invalid("protected header must be an object")
    if set(header) - ALLOWED_JWS_HEADER or REQUIRED_JWS_HEADER - set(header):
        raise _invalid("protected header is not the closed Ed25519 envelope")
    if header["alg"] != "EdDSA":
        raise _invalid("only EdDSA is allowed")
    if not isinstance(header["kid"], str) or not ID.fullmatch(header["kid"]):
        raise _invalid("protected kid is not a canonical id")
    if not isinstance(header["typ"], str) or not header["typ"]:
        raise _invalid("protected typ must be a non-empty string")
    if header["contract_version"] != "1.0" or header["digest_domain"] != expected_domain:
        raise _invalid("protected contract or digest domain mismatch")
    if "crit" in header or "b64" in header:
        if header.get("crit") != ["b64"] or header.get("b64") is not True:
            raise _invalid("only registered crit=[b64] with b64=true is supported")
    return header


def _sign_compact(header: dict[str, str], payload: bytes, private_key_jwk: Mapping[str, str]) -> str:
    protected = _encode_base64url(canonicalize(header))
    encoded_payload = _encode_base64url(payload)
    signing_input = protected.encode("ascii") + b"." + encoded_payload.encode("ascii")
    compact = f"{protected}.{encoded_payload}.{_encode_base64url(_private_key(private_key_jwk).sign(signing_input))}"
    if not compact.isascii() or len(compact) > 16384:
        raise _invalid("compact JWS exceeds 16384 ASCII bytes")
    return compact


def _verify_compact(
    protected_segment: str,
    payload_segment: str,
    signature_segment: str,
    public_key_jwk: Mapping[str, str],
) -> bytes:
    signing_input = protected_segment.encode("ascii") + b"." + payload_segment.encode("ascii")
    signature = _decode_base64url(signature_segment, "signature")
    if len(signature) != 64:
        raise _invalid("Ed25519 signature must contain 64 bytes")
    try:
        _public_key(public_key_jwk).verify(signature, signing_input)
    except InvalidSignature as error:
        raise _invalid("Ed25519 signature mismatch", "integrity_error") from error
    return _decode_base64url(payload_segment, "payload")


@dataclass(frozen=True)
class ContextEnvelopeSigningInput:
    """Immutable signing material for a closed, validated ContextEnvelope payload."""

    protected_segment: str
    payload_segment: str
    signing_input: bytes

    def finalize(self, signature: bytes) -> str:
        if not isinstance(signature, (bytes, bytearray, memoryview)):
            raise _invalid("Ed25519 signature must be supplied as raw bytes")
        raw = bytes(signature)
        if len(raw) != 64:
            raise _invalid("Ed25519 signature must contain 64 bytes")
        compact = f"{self.protected_segment}.{self.payload_segment}.{_encode_base64url(raw)}"
        if not compact.isascii() or len(compact) > 16384:
            raise _invalid("compact JWS exceeds 16384 ASCII bytes")
        return compact


def context_envelope_signing_input(
    value: Any,
    *,
    kid: str,
    catalog_path: Path | None = None,
) -> ContextEnvelopeSigningInput:
    """Validate the closed ContextEnvelope and prepare KeyProvider signing material."""

    payload = _validate_schema(value, "ContextEnvelope", catalog_path)
    if not isinstance(kid, str) or not ID.fullmatch(kid):
        raise _invalid("kid is not a canonical id")
    domain = _catalog(catalog_path)["context_envelope_digest_domain"]
    header = {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": domain,
        "kid": kid,
        "typ": CONTEXT_ENVELOPE_TYP,
    }
    protected = _encode_base64url(canonicalize(header))
    encoded_payload = _encode_base64url(canonicalize(payload))
    return ContextEnvelopeSigningInput(
        protected_segment=protected,
        payload_segment=encoded_payload,
        signing_input=protected.encode("ascii") + b"." + encoded_payload.encode("ascii"),
    )


def sign_context_envelope(
    value: Any,
    *,
    private_key_jwk: Mapping[str, str],
    kid: str,
    catalog_path: Path | None = None,
) -> str:
    prepared = context_envelope_signing_input(value, kid=kid, catalog_path=catalog_path)
    return prepared.finalize(_private_key(private_key_jwk).sign(prepared.signing_input))


def _validate_context_envelope_payload(
    value: Any,
    *,
    effective_action: Any,
    resource_descriptor: Any,
    declared_fields: Iterable[str],
    expected_issuer: str,
    expected_workload_id: str,
    expected_audience: str,
    effective_now: datetime,
    expected_resource_instance_digest: str | None = None,
    enforce_time: bool = True,
    catalog_path: Path | None = None,
) -> _ContextPayloadValidation:
    payload = _validate_schema(value, "ContextEnvelope", catalog_path)
    effective = _validate_effective_action_fact(effective_action, catalog_path)
    if not isinstance(effective_now, datetime) or effective_now.tzinfo is None:
        raise _invalid("effective_now must be a timezone-aware datetime")
    if not isinstance(enforce_time, bool):
        raise _invalid("enforce_time must be boolean")
    if payload["iss"] != expected_issuer:
        raise _invalid("ContextEnvelope issuer is not the registered issuer", "unauthenticated")
    if payload["sub"] != expected_workload_id:
        raise _invalid("ContextEnvelope subject is not the registered workload", "unauthenticated")
    _check_id(payload["jti"], "jti")
    _check_id(payload["sub"], "sub")
    for field in ("iat", "nbf", "exp"):
        if isinstance(payload[field], bool) or not isinstance(payload[field], int):
            raise _invalid(f"{field} must be a NumericDate integer")
    if not (payload["iat"] <= payload["nbf"] < payload["exp"]):
        raise _invalid("ContextEnvelope requires iat <= nbf < exp")
    if payload["exp"] - payload["iat"] > 120:
        raise _invalid("ContextEnvelope lifetime exceeds 120 seconds")
    expires_at = _numeric_date(payload["exp"], "exp")
    not_before = _numeric_date(payload["nbf"], "nbf")
    if enforce_time and not (not_before <= effective_now < expires_at):
        raise _invalid("ContextEnvelope is outside its validity window", "unauthenticated")
    envelope_deadline = _check_time(payload["not_after"], "ContextEnvelope.not_after")
    if envelope_deadline > expires_at or (enforce_time and envelope_deadline <= effective_now):
        raise _invalid("ContextEnvelope not_after is outside the active authorization window", "forbidden")
    audiences = [payload["aud"]] if isinstance(payload["aud"], str) else payload["aud"]
    if expected_audience not in audiences:
        raise _invalid("ContextEnvelope does not contain the receiving audience", "unauthenticated")
    actor = validate_actor_context(payload["actor"])
    execution = actor.value["execution"]
    if execution["session"] is not None and execution["session"]["state"] != "ACTIVE":
        raise _invalid("ContextEnvelope session must be ACTIVE", "forbidden")
    if execution["delegation"] is not None and any(
        entry["state"] != "ACTIVE" for entry in execution["delegation"]["chain_refs"]
    ):
        raise _invalid("ContextEnvelope delegation chain must be ACTIVE", "forbidden")
    reference = execution["assertion_reference"]
    expected_assertion_digest = reference["assertion_digest"] if reference is not None else None
    if payload["assertion_digest"] != expected_assertion_digest:
        raise _invalid("ContextEnvelope assertion_digest does not bind the ActorAssertion reference", "integrity_error")
    if payload["identity_revision"] != execution["identity_revision"]:
        raise _invalid("ContextEnvelope identity_revision differs from ActorContext", "context_mismatch")
    scope = validate_authorization_scope(
        payload["authorization_scope"],
        effective_action=effective,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_resource_instance_digest=expected_resource_instance_digest,
        catalog_path=catalog_path,
    )
    scope_deadline = _check_time(scope.value["not_after"], "authorization_scope.not_after")
    if scope_deadline > envelope_deadline:
        raise _invalid("AuthorizationScope extends beyond ContextEnvelope.not_after")
    binding = _validate_schema(payload["request_binding"], "RequestBinding", catalog_path)
    binding_digest = request_binding_digest(binding, catalog_path=catalog_path)
    if binding["operation_digest"] != scope.value["operation_digest"]:
        raise _invalid("RequestBinding operation differs from AuthorizationScope", "context_mismatch")
    if payload["hop"] == 0 and payload["parent_envelope_digest"] is not None:
        raise _invalid("first-hop ContextEnvelope must have a null parent digest")
    if payload["hop"] == 0 and scope.value["parent_scope_digest"] is not None:
        raise _invalid("first-hop AuthorizationScope must have a null parent_scope_digest")
    if payload["hop"] > 0 and payload["parent_envelope_digest"] is None:
        raise _invalid("subsequent ContextEnvelope requires a parent digest")
    if not TRACEPARENT.fullmatch(payload["traceparent"]):
        raise _invalid("traceparent is not canonical W3C version 00 without zero IDs")
    for field in ("policy_revision", "trust_revision", "identity_revision"):
        if not re.fullmatch(r"0|[1-9][0-9]*", payload[field], re.ASCII) or int(payload[field]) > 18446744073709551615:
            raise _invalid(f"{field} is not a canonical uint64 string")
    if payload["fence_epoch"] is not None and (
        not re.fullmatch(r"0|[1-9][0-9]*", payload["fence_epoch"], re.ASCII)
        or int(payload["fence_epoch"]) > 18446744073709551615
    ):
        raise _invalid("fence_epoch is not a canonical uint64 string")
    return _ContextPayloadValidation(
        payload=copy.deepcopy(payload),
        effective_action=copy.deepcopy(effective),
        actor=actor,
        scope=scope,
        request_binding=copy.deepcopy(binding),
        request_binding_digest=binding_digest,
        expires_at=expires_at,
    )


def _validate_context_continuation(
    parent: VerifiedContext,
    child: _ContextPayloadValidation,
    *,
    effective_action: dict[str, Any],
    resource_descriptor: dict[str, Any],
    declared_fields: Iterable[str],
    expected_resource_instance_digest: str | None,
    catalog_path: Path | None,
) -> None:
    parent_snapshot = _verified_snapshot(parent)
    parent_payload = parse_json(parent_snapshot.payload_json)
    parent_actor = parse_json(parent_snapshot.actor_json)
    parent_scope = parse_json(parent_snapshot.scope_json)
    if child.payload["hop"] != parent_payload["hop"] + 1:
        raise _invalid("ContextEnvelope hop must strictly increment by one")
    if child.payload["parent_envelope_digest"] != parent_snapshot.raw_envelope_digest:
        raise _invalid("parent_envelope_digest differs from the raw parent JWS bytes", "integrity_error")
    child_actor = child.actor.value
    if canonicalize(_normalize_actor(parent_actor["principal"])) != canonicalize(_normalize_actor(child_actor["principal"])):
        raise _invalid("ContextEnvelope continuation replaces principal", "forbidden")
    parent_execution = parent_actor["execution"]
    child_execution = child_actor["execution"]
    if child_execution["identity_epoch"] != parent_execution["identity_epoch"]:
        raise _invalid("ContextEnvelope continuation changes identity_epoch", "forbidden")
    if int(child_execution["identity_revision"]) < int(parent_execution["identity_revision"]):
        raise _invalid("ContextEnvelope continuation regresses identity_revision", "forbidden")
    if child_execution["session"] != parent_execution["session"]:
        raise _invalid("ContextEnvelope continuation changes session", "forbidden")
    if child_execution["assertion_reference"] != parent_execution["assertion_reference"]:
        raise _invalid("ContextEnvelope continuation replaces assertion reference", "forbidden")
    parent_delegation = parent_execution["delegation"]
    child_delegation = child_execution["delegation"]
    if parent_delegation is None and child_delegation is not None:
        raise _invalid("ContextEnvelope continuation adds delegation", "forbidden")
    if parent_delegation is not None:
        if child_delegation is None:
            raise _invalid("ContextEnvelope continuation removes delegation", "forbidden")
        for field in ("root_delegation_id", "leaf_delegation_id", "leaf_grant_digest", "chain_digest", "chain_refs"):
            if child_delegation[field] != parent_delegation[field]:
                raise _invalid(f"ContextEnvelope continuation changes {field}", "forbidden")
        if child_delegation["remaining_depth"] > parent_delegation["remaining_depth"]:
            raise _invalid("ContextEnvelope continuation increases remaining depth", "forbidden")
    attenuate_authorization_scope(
        parent_scope,
        child.scope.value,
        effective_action=effective_action,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_resource_instance_digest=expected_resource_instance_digest,
        catalog_path=catalog_path,
    )
    parent_audiences = (
        {parent_payload["aud"]}
        if isinstance(parent_payload["aud"], str)
        else set(parent_payload["aud"])
    )
    child_audiences = {child.payload["aud"]} if isinstance(child.payload["aud"], str) else set(child.payload["aud"])
    if not child_audiences.issubset(parent_audiences):
        raise _invalid("ContextEnvelope continuation widens audience", "forbidden")
    if child.expires_at > parent_snapshot.expires_at:
        raise _invalid("ContextEnvelope continuation extends exp", "forbidden")


def verify_context_envelope(
    value: Any,
    *,
    trust_view: ContextEnvelopeTrustView,
    effective_action: Any,
    resource_descriptor: Any,
    declared_fields: Iterable[str],
    expected_issuer: str,
    expected_workload_id: str,
    expected_audience: str,
    effective_now: datetime,
    expected_resource_instance_digest: str | None = None,
    enforce_time: bool = True,
    parent_context: VerifiedContext | None = None,
    catalog_path: Path | None = None,
) -> VerifiedContext:
    if not isinstance(value, str):
        raise _invalid("ContextEnvelope wire value must be one compact JWS string")
    if not isinstance(effective_now, datetime) or effective_now.tzinfo is None:
        raise _invalid("effective_now must be timezone-aware")
    domain = _catalog(catalog_path)["context_envelope_digest_domain"]
    header_segment, payload_segment, signature_segment = _segments(value)
    header = _protected_header(header_segment, domain)
    if header["typ"] != CONTEXT_ENVELOPE_TYP:
        raise _invalid("Context Envelope protected typ must be omni-context-envelope+jws")
    public_key = trust_view.get_context_envelope_key(
        header["kid"],
        issuer=expected_issuer,
        workload_id=expected_workload_id,
        effective_now=effective_now,
    )
    verified_payload = _verify_compact(header_segment, payload_segment, signature_segment, public_key)
    payload = parse_json(verified_payload)
    if not isinstance(payload, dict) or canonicalize(payload) != verified_payload:
        raise _invalid("Context Envelope signed payload is not the canonical RFC 8785 payload", "integrity_error")
    validated = _validate_context_envelope_payload(
        payload,
        effective_action=effective_action,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_issuer=expected_issuer,
        expected_workload_id=expected_workload_id,
        expected_audience=expected_audience,
        effective_now=effective_now,
        expected_resource_instance_digest=expected_resource_instance_digest,
        enforce_time=enforce_time,
        catalog_path=catalog_path,
    )
    raw_digest = raw_envelope_digest(value)
    snapshot = _VerifiedContextSnapshot(
        payload_json=canonicalize(validated.payload),
        effective_action_json=canonicalize(validated.effective_action),
        actor_json=canonicalize(validated.actor.value),
        actor_canonical=bytes(validated.actor.canonical),
        actor_digest=validated.actor.digest,
        scope_json=canonicalize(validated.scope.value),
        scope_canonical=bytes(validated.scope.canonical),
        scope_digest=validated.scope.digest,
        request_binding_json=canonicalize(validated.request_binding),
        request_binding_digest=validated.request_binding_digest,
        audience=expected_audience,
        expires_at=validated.expires_at,
        raw_jws=value,
        raw_envelope_digest=raw_digest,
        payload_digest=context_envelope_digest(validated.payload, catalog_path=catalog_path),
        verified_kid=header["kid"],
    )
    verified = _make_verified_context(snapshot)
    if validated.payload["hop"] == 0:
        if parent_context is not None:
            raise _invalid("first-hop ContextEnvelope must not receive a parent VerifiedContext")
        if validated.payload["parent_envelope_digest"] is not None:
            raise _invalid("first-hop ContextEnvelope parent digest must be null")
    else:
        if parent_context is None:
            raise _invalid("subsequent ContextEnvelope requires the verified parent context")
        _validate_context_continuation(
            parent_context,
            validated,
            effective_action=parse_json(_verified_snapshot(verified).effective_action_json),
            resource_descriptor=_validate_schema(resource_descriptor, "ResourceDescriptor", catalog_path),
            declared_fields=declared_fields,
            expected_resource_instance_digest=expected_resource_instance_digest,
            catalog_path=catalog_path,
        )
    return verified


def _validate_replay_record_value(value: Mapping[str, Any]) -> ReplayRecord:
    parsed = _validate_schema(dict(value), "ReplayRecord", None)
    consumed = _check_time(parsed["first_consumed_at"], "first_consumed_at")
    expires = _check_time(parsed["expires_at"], "expires_at")
    retain = _check_time(parsed["retain_until"], "retain_until")
    if consumed >= expires or retain != expires + timedelta(seconds=120):
        raise _invalid("ReplayRecord lifetime or retain_until is inconsistent")
    return ReplayRecord(**parsed)


def _validate_nonce_material(nonce: Any) -> str:
    if not isinstance(nonce, str) or not re.fullmatch(r"[A-Za-z0-9_-]{22,43}", nonce, re.ASCII):
        raise _invalid("nonce must be canonical base64url for 16..32 random bytes")
    try:
        decoded = base64.urlsafe_b64decode(nonce + "=" * (-len(nonce) % 4))
    except (ValueError, TypeError) as error:
        raise _invalid("nonce is not canonical base64url") from error
    if not 16 <= len(decoded) <= 32 or base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != nonce:
        raise _invalid("nonce is not canonical base64url for 16..32 random bytes")
    return nonce


def _validate_nonce_record_value(value: Mapping[str, Any]) -> NonceRecord:
    parsed = _validate_schema(dict(value), "NonceRecord", None)
    _validate_nonce_material(parsed["nonce"])
    consumed = _check_time(parsed["consumed_at"], "consumed_at")
    valid_until = _check_time(parsed["valid_until"], "valid_until")
    retain = _check_time(parsed["retain_until"], "retain_until")
    if consumed >= valid_until or retain != valid_until + timedelta(seconds=120):
        raise _invalid("NonceRecord lifetime or retain_until is inconsistent")
    return NonceRecord(**parsed)


class InMemoryReplayStore:
    """Atomic test adapter. It is deliberately not a production ReplayStore."""

    def __init__(self, *, unavailable: bool = False, initial_records: Sequence[Mapping[str, Any]] = ()) -> None:
        self._lock = threading.Lock()
        self._records: dict[tuple[str, str, str], ReplayRecord] = {}
        self.unavailable = unavailable
        for raw_record in initial_records:
            record = _validate_replay_record_value(raw_record)
            key = (record.iss, record.aud, record.jti)
            if key in self._records:
                raise _invalid("initial ReplayStore records contain a duplicate owner key", "integrity_error")
            self._records[key] = record

    @property
    def records(self) -> tuple[ReplayRecord, ...]:
        with self._lock:
            return tuple(self._records[key] for key in sorted(self._records))

    def consume(
        self,
        *,
        iss: str,
        aud: str,
        jti: str,
        request_binding_digest: str,
        expires_at: datetime,
        effective_now: datetime,
    ) -> ReplayRecord:
        if self.unavailable:
            raise _invalid("ReplayStore unavailable; protected request must fail closed", "unavailable")
        if not isinstance(effective_now, datetime) or effective_now.tzinfo is None:
            raise _invalid("effective_now must be timezone-aware")
        if not isinstance(expires_at, datetime) or expires_at.tzinfo is None:
            raise _invalid("expires_at must be timezone-aware")
        _check_id(jti, "jti")
        _check_digest(request_binding_digest, "request_binding_digest")
        if effective_now >= expires_at:
            raise _invalid("context has expired", "unauthenticated")
        record = ReplayRecord(
            iss=iss,
            aud=aud,
            jti=jti,
            request_binding_digest=request_binding_digest,
            first_consumed_at=_wire_time(effective_now),
            expires_at=_wire_time(expires_at),
            retain_until=_wire_time(expires_at + timedelta(seconds=120)),
        )
        # Validate the record's complete lifetime before it can become observable state.
        _validate_replay_record_value(record.as_dict())
        key = (iss, aud, jti)
        with self._lock:
            if key in self._records:
                raise _invalid("jti has already been consumed for this owner", "integrity_error")
            self._records[key] = record
        return record


class ReplayGuard:
    def __init__(self, store: InMemoryReplayStore) -> None:
        self.store = store

    def consume(
        self,
        verified: VerifiedContext,
        *,
        effective_now: datetime,
    ) -> ReplayRecord | None:
        snapshot = _verified_snapshot(verified)
        payload = parse_json(snapshot.payload_json)
        scope = parse_json(snapshot.scope_json)
        effective = parse_json(snapshot.effective_action_json)
        actor = parse_json(snapshot.actor_json)
        execution = actor["execution"]
        public_without_security_facts = (
            scope["effective_freshness_class"] == "PUBLIC_NONSECURITY"
            and effective["effective_category"] == "PUBLIC_NONSECURITY"
            and scope["action"] == effective["action"]
            and scope["resource"]["resource_type"] == effective["resource_type"]
            and actor["principal"]["actor_kind"] == "CALLER_ONLY"
            and execution["session"] is None
            and execution["delegation"] is None
            and execution["assertion_reference"] is None
        )
        if public_without_security_facts:
            return None
        return self.store.consume(
            iss=payload["iss"],
            aud=snapshot.audience,
            jti=payload["jti"],
            request_binding_digest=snapshot.request_binding_digest,
            expires_at=snapshot.expires_at,
            effective_now=effective_now,
        )


class InMemoryNonceStore:
    """Atomic test adapter. Foundation production ownership is out of scope."""

    def __init__(self, *, unavailable: bool = False, initial_records: Sequence[Mapping[str, Any]] = ()) -> None:
        self._lock = threading.Lock()
        self._records: dict[tuple[str, str], NonceRecord] = {}
        self.unavailable = unavailable
        for raw_record in initial_records:
            record = _validate_nonce_record_value(raw_record)
            key = (record.purpose, record.nonce)
            if key in self._records:
                raise _invalid("initial NonceStore records contain a duplicate owner key", "integrity_error")
            self._records[key] = record

    @property
    def records(self) -> tuple[NonceRecord, ...]:
        with self._lock:
            return tuple(self._records[key] for key in sorted(self._records))

    def consume(
        self,
        *,
        purpose: str,
        nonce: str,
        valid_until: datetime,
        effective_now: datetime,
    ) -> NonceRecord:
        if self.unavailable:
            raise _invalid("NonceStore unavailable; signing path must fail closed", "unavailable")
        if purpose not in NONCE_PURPOSES:
            raise _invalid("nonce purpose is not registered")
        nonce = _validate_nonce_material(nonce)
        if not isinstance(effective_now, datetime) or effective_now.tzinfo is None:
            raise _invalid("effective_now must be timezone-aware")
        if not isinstance(valid_until, datetime) or valid_until.tzinfo is None or valid_until <= effective_now:
            raise _invalid("nonce valid_until must be later than the consumption time")
        record = NonceRecord(
            purpose=purpose,
            nonce=nonce,
            consumed_at=_wire_time(effective_now),
            valid_until=_wire_time(valid_until),
            retain_until=_wire_time(valid_until + timedelta(seconds=120)),
        )
        _validate_nonce_record_value(record.as_dict())
        with self._lock:
            key = (purpose, nonce)
            if key in self._records:
                raise _invalid("nonce has already been consumed for this purpose", "integrity_error")
            self._records[key] = record
        return record


def _async_record_body(record: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: copy.deepcopy(value)
        for key, value in record.items()
        if key not in {"record_digest", "record_signatures"}
    }


def _verify_async_record_signatures(
    record: dict[str, Any],
    *,
    trust_view: AsyncContextRecordTrustView,
    workload_id: str,
    effective_now: datetime,
    catalog_path: Path | None,
) -> tuple[tuple[str, ...], bytes]:
    domain = _catalog(catalog_path)["async_context_record_digest_domain"]
    kids: list[str] = []
    payloads: list[bytes] = []
    for signature in record["record_signatures"]:
        header_segment, payload_segment, signature_segment = _segments(signature)
        header = _protected_header(header_segment, domain)
        if header["typ"] != ASYNC_CONTEXT_RECORD_TYP:
            raise _invalid("AsyncContextRecord protected typ must be omni-async-context-record+jws")
        if header["kid"] in kids:
            raise _invalid("AsyncContextRecord signature kid values must be unique")
        kids.append(header["kid"])
        public_key = trust_view.get_async_context_record_key(
            header["kid"], workload_id=workload_id, effective_now=effective_now
        )
        payloads.append(
            _verify_compact(header_segment, payload_segment, signature_segment, public_key)
        )
    if not payloads:
        raise _invalid("AsyncContextRecord requires at least one signature")
    payload = payloads[0]
    if any(item != payload for item in payloads[1:]):
        raise _invalid("all AsyncContextRecord signatures must cover identical payload bytes", "integrity_error")
    expected_payload = canonicalize(_normalize_async_record(_async_record_body(record)))
    if payload != expected_payload:
        raise _invalid(
            "AsyncContextRecord signed payload differs from the complete record body",
            "integrity_error",
        )
    return tuple(kids), payload


def _normalize_async_record(record: dict[str, Any]) -> dict[str, Any]:
    normalized = copy.deepcopy(record)
    normalized["actor"] = _normalize_actor(normalized["actor"])
    if normalized["authorization_scope"]["field_projection"] is not None:
        normalized["authorization_scope"]["field_projection"]["fields"] = sorted(
            normalized["authorization_scope"]["field_projection"]["fields"]
        )
    return normalized


def async_context_record_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    record = _validate_schema(value, "AsyncContextRecord", catalog_path)
    body = {key: child for key, child in record.items() if key not in {"record_digest", "record_signatures"}}
    normalized = _normalize_async_record(body)
    domain = _catalog(catalog_path)["async_context_record_digest_domain"]
    return domain_separated_digest(domain, normalized)
def sign_async_context_record(
    value: Any,
    *,
    private_key_jwk: Mapping[str, str],
    kid: str,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    record = _validate_schema(value, "AsyncContextRecord", catalog_path)
    if not isinstance(kid, str) or not ID.fullmatch(kid):
        raise _invalid("kid is not a canonical id")
    expected_digest = async_context_record_digest(record, catalog_path=catalog_path)
    if record["record_digest"] != expected_digest:
        raise _invalid("AsyncContextRecord record_digest must be computed before signing", "integrity_error")
    domain = _catalog(catalog_path)["async_context_record_digest_domain"]
    header = {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": domain,
        "kid": kid,
        "typ": ASYNC_CONTEXT_RECORD_TYP,
    }
    payload = canonicalize(_normalize_async_record(_async_record_body(record)))
    return {**copy.deepcopy(record), "record_signatures": [_sign_compact(header, payload, private_key_jwk)]}


def _validate_actor_continuation(record_actor: dict[str, Any], current_actor: Any, catalog_path: Path | None) -> None:
    current = validate_actor_context(current_actor)
    if current.value["principal_digest"] != record_actor["principal_digest"]:
        raise _invalid("async continuation replaces the principal", "forbidden")
    record_execution = record_actor["execution"]
    current_execution = current.value["execution"]
    if current_execution["identity_epoch"] != record_execution["identity_epoch"]:
        raise _invalid("async continuation changes identity_epoch", "forbidden")
    if int(current_execution["identity_revision"]) < int(record_execution["identity_revision"]):
        raise _invalid("async continuation regresses identity_revision", "forbidden")
    for field in ("session", "delegation", "assertion_reference"):
        recorded = record_execution[field]
        restored = current_execution[field]
        if recorded is None and restored is not None:
            raise _invalid(f"async continuation must preserve null {field}", "forbidden")
        if recorded is not None and restored is None:
            raise _invalid(f"async continuation removes {field}", "forbidden")
        if recorded is not None and restored != recorded:
            raise _invalid(f"async continuation changes {field}", "forbidden")


def _verify_async_context_record(
    value: Any,
    *,
    trust_view: AsyncContextRecordTrustView,
    effective_action: Any,
    resource_descriptor: Any,
    declared_fields: Iterable[str],
    expected_original_workload_id: str,
    effective_now: datetime,
    current_actor: Any | None = None,
    expected_resource_instance_digest: str | None = None,
    catalog_path: Path | None = None,
) -> AsyncContextValidation:
    record = _validate_schema(value, "AsyncContextRecord", catalog_path)
    if not isinstance(effective_now, datetime) or effective_now.tzinfo is None:
        raise _invalid("effective_now must be timezone-aware")
    verified_kids, signed_payload = _verify_async_record_signatures(
        record,
        trust_view=trust_view,
        workload_id=expected_original_workload_id,
        effective_now=effective_now,
        catalog_path=catalog_path,
    )
    if record["original_workload_id"] != expected_original_workload_id:
        raise _invalid("AsyncContextRecord was issued by a different workload", "unauthenticated")
    issued_at = _check_time(record["record_issued_at"], "record_issued_at")
    original_not_after = _check_time(record["original_not_after"], "original_not_after")
    if issued_at > effective_now:
        raise _invalid("AsyncContextRecord was issued in the future", "unauthenticated")
    if issued_at > original_not_after:
        raise _invalid("AsyncContextRecord was issued after its authorization deadline", "forbidden")
    if original_not_after <= effective_now:
        raise _invalid("AsyncContextRecord authorization deadline has expired", "forbidden")
    actor = validate_actor_context(record["actor"])
    record_execution = actor.value["execution"]
    if record_execution["session"] is not None and record_execution["session"]["state"] != "ACTIVE":
        raise _invalid("AsyncContextRecord session must be ACTIVE", "forbidden")
    if record_execution["delegation"] is not None and any(
        entry["state"] != "ACTIVE" for entry in record_execution["delegation"]["chain_refs"]
    ):
        raise _invalid("AsyncContextRecord delegation chain must be ACTIVE", "forbidden")
    reference = actor.value["execution"]["assertion_reference"]
    expected_assertion = reference["assertion_digest"] if reference is not None else None
    if record["assertion_digest"] != expected_assertion:
        raise _invalid("AsyncContextRecord assertion_digest mismatches actor execution", "integrity_error")
    scope = validate_authorization_scope(
        record["authorization_scope"],
        effective_action=effective_action,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_resource_instance_digest=expected_resource_instance_digest,
        catalog_path=catalog_path,
    )
    scope_deadline = _check_time(scope.value["not_after"], "authorization_scope.not_after")
    if scope_deadline > original_not_after or issued_at > scope_deadline:
        raise _invalid("AsyncContextRecord scope or issue time is outside original_not_after")
    _check_digest(record["request_binding_digest"], "request_binding_digest")
    if record["record_digest"] != async_context_record_digest(record, catalog_path=catalog_path):
        raise _invalid("AsyncContextRecord record_digest mismatch", "integrity_error")
    if current_actor is not None:
        _validate_actor_continuation(actor.value, current_actor, catalog_path)
    return AsyncContextValidation(
        copy.deepcopy(record),
        signed_payload,
        record["record_digest"],
        scope.digest,
        verified_kids,
        signed_payload,
    )


def verify_async_context_record(
    value: Any,
    *,
    trust_view: AsyncContextRecordTrustView,
    effective_action: Any,
    resource_descriptor: Any,
    declared_fields: Iterable[str],
    expected_original_workload_id: str,
    effective_now: datetime,
    expected_resource_instance_digest: str | None = None,
    catalog_path: Path | None = None,
) -> AsyncContextValidation:
    """Verify the signed record itself without asserting worker restore admission."""

    return _verify_async_context_record(
        value,
        trust_view=trust_view,
        effective_action=effective_action,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_original_workload_id=expected_original_workload_id,
        effective_now=effective_now,
        current_actor=None,
        expected_resource_instance_digest=expected_resource_instance_digest,
        catalog_path=catalog_path,
    )


def restore_async_context_record(
    value: Any,
    *,
    trust_view: AsyncContextRecordTrustView,
    current_actor: Any,
    effective_action: Any,
    resource_descriptor: Any,
    declared_fields: Iterable[str],
    expected_original_workload_id: str,
    effective_now: datetime,
    expected_resource_instance_digest: str | None = None,
    catalog_path: Path | None = None,
) -> AsyncContextValidation:
    """Admit a worker continuation only when current identity facts still match."""

    return _verify_async_context_record(
        value,
        trust_view=trust_view,
        effective_action=effective_action,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_original_workload_id=expected_original_workload_id,
        effective_now=effective_now,
        current_actor=current_actor,
        expected_resource_instance_digest=expected_resource_instance_digest,
        catalog_path=catalog_path,
    )
