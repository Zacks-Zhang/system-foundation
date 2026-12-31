"""Bounded OIDC JWKS trust configuration and RS256 access-token verification.

This slice consumes an injected ``JwksFetcher`` port; production HTTP/TLS
deployment adapters remain UNCOVERED. Keys are cached per configured issuer,
never decisions, and unknown-kid refreshes are bounded singleflight work.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import math
import re
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Mapping, Protocol
from urllib.parse import SplitResult, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from ..contract import ContractError, canonicalize, parse_json
from ..identity_context import external_subject_digest
from ..ports import Cancellation, Clock, Deadline
from ..ports.contracts import _await_port, _ensure_monotonic_progress, _monotonic_sample

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_PLACEHOLDER = re.compile(r"(?i)(?:change[_-]?me|replace[_-]?me|placeholder|^<.*>$)")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+", re.ASCII)
_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
_PRIVATE_JWK_FIELDS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth"})
_RSA_JWK_FIELDS = frozenset(
    {
        "kid",
        "kty",
        "alg",
        "use",
        "key_ops",
        "n",
        "e",
        "x5c",
        "x5t",
        "x5t#S256",
    }
)
_HEADER_FIELDS = frozenset({"alg", "kid", "typ"})
_JSON_MEDIA_TYPES = frozenset({"application/json", "application/jwk-set+json"})


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _config_invalid(message: str) -> ContractError:
    return ContractError("invalid_configuration", message)


def _single_line(name: str, value: object, *, maximum: int) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise _config_invalid(f"{name} must be a non-empty single-line string")
    if len(value) > maximum or _CONTROL.search(value) or _PLACEHOLDER.search(value):
        raise _config_invalid(f"{name} contains an invalid value")
    return value


def _bounded_int(name: str, value: object, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise _config_invalid(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def _bounded_float(name: str, value: object, *, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _config_invalid(f"{name} must be numeric")
    try:
        parsed = float(value)
    except OverflowError:
        raise _config_invalid(f"{name} must be between {minimum} and {maximum}") from None
    if not math.isfinite(parsed) or not minimum <= parsed <= maximum:
        raise _config_invalid(f"{name} must be between {minimum} and {maximum}")
    return parsed


def _split_url(name: str, value: object) -> SplitResult:
    if not isinstance(value, str):
        raise _config_invalid(f"{name} is not a valid URL")
    try:
        return urlsplit(value)
    except (ValueError, UnicodeError):
        raise _config_invalid(f"{name} is not a valid URL") from None


def _origin_of_parts(parts: SplitResult, *, name: str, allow_loopback_http: bool) -> tuple[str, str, int | None]:
    try:
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        port = parts.port
        parts.username
        parts.password
    except (ValueError, UnicodeError):
        raise _config_invalid(f"{name} is not a valid URL") from None
    if scheme not in {"http", "https"} or not host:
        raise _config_invalid(f"{name} must use http(s) and include a host")
    if scheme == "http" and not (allow_loopback_http and host in _LOOPBACK_HOSTS):
        raise _config_invalid(f"{name} requires HTTPS outside loopback tests")
    return scheme, host, port


def _validate_oidc_url(name: str, value: object, *, allow_loopback_http: bool) -> tuple[str, tuple[str, str, int | None]]:
    text = _single_line(name, value, maximum=2048)
    if any(char.isspace() for char in text) or "\\" in text:
        raise _config_invalid(f"{name} contains an invalid URL character")
    parts = _split_url(name, text)
    try:
        username = parts.username
        password = parts.password
    except (ValueError, UnicodeError):
        raise _config_invalid(f"{name} is not a valid URL") from None
    if username is not None or password is not None:
        raise _config_invalid(f"{name} must not contain userinfo")
    if parts.query or parts.fragment or text.endswith("?") or text.endswith("#"):
        raise _config_invalid(f"{name} must not contain a query or fragment")
    origin = _origin_of_parts(parts, name=name, allow_loopback_http=allow_loopback_http)
    if not parts.path.startswith("/") or parts.path == "/" or "//" in parts.path:
        raise _config_invalid(f"{name} must contain a canonical absolute path")
    return text, origin


@dataclass(frozen=True)
class OidcTrustConfig:
    """Closed, fail-closed OIDC trust configuration for one issuer."""

    issuer: str
    allowed_audiences: tuple[str, ...]
    jwks_url: str
    allowed_client_ids: tuple[str, ...] | None = None
    allowed_algorithms: tuple[str, ...] = ("RS256",)
    timeout_seconds: float = 5.0
    cache_ttl_seconds: int = 300
    refresh_cooldown_seconds: int = 5
    max_unknown_kid_refreshes: int = 3
    refresh_window_seconds: int = 60
    max_clock_skew_seconds: int = 30
    max_token_bytes: int = 16_384
    max_jwks_bytes: int = 1_048_576
    max_keys: int = 128
    allow_loopback_http_for_tests: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.allow_loopback_http_for_tests, bool):
            raise _config_invalid("allow_loopback_http_for_tests must be boolean")
        loopback_http = self.allow_loopback_http_for_tests
        issuer, issuer_origin = _validate_oidc_url("issuer", self.issuer, allow_loopback_http=loopback_http)
        if issuer.endswith("/"):
            raise _config_invalid("issuer must not end with a slash")
        jwks_url, jwks_origin = _validate_oidc_url(
            "jwks_url", self.jwks_url, allow_loopback_http=loopback_http
        )
        if jwks_origin != issuer_origin:
            raise _config_invalid("jwks_url must be same-origin with issuer")

        audiences_value = self.allowed_audiences
        if not isinstance(audiences_value, (tuple, list)) or not 1 <= len(audiences_value) <= 64:
            raise _config_invalid("allowed_audiences must contain 1..64 values")
        audiences = tuple(
            _single_line("allowed audience", item, maximum=512) for item in audiences_value
        )
        if any(any(char.isspace() for char in item) for item in audiences):
            raise _config_invalid("allowed audience must not contain whitespace")
        if len(set(audiences)) != len(audiences):
            raise _config_invalid("allowed_audiences must be unique")

        client_ids_value = self.allowed_client_ids
        client_ids: tuple[str, ...] | None
        if client_ids_value is None:
            client_ids = None
        else:
            if not isinstance(client_ids_value, (tuple, list)) or not 1 <= len(client_ids_value) <= 256:
                raise _config_invalid("allowed_client_ids must contain 1..256 values or be None")
            for item in client_ids_value:
                _single_line("allowed client_id", item, maximum=128)
                if not isinstance(item, str) or _ID.fullmatch(item) is None:
                    raise _config_invalid("allowed_client_ids contains an invalid identifier")
            client_ids = tuple(client_ids_value)
            if len(set(client_ids)) != len(client_ids):
                raise _config_invalid("allowed_client_ids must be unique")

        algorithms_value = self.allowed_algorithms
        if not isinstance(algorithms_value, (tuple, list)) or tuple(algorithms_value) != ("RS256",):
            raise _config_invalid("allowed_algorithms must be exactly ('RS256',)")

        _bounded_float("timeout_seconds", self.timeout_seconds, minimum=0.5, maximum=30.0)
        _bounded_int("cache_ttl_seconds", self.cache_ttl_seconds, minimum=1, maximum=3600)
        _bounded_int("refresh_cooldown_seconds", self.refresh_cooldown_seconds, minimum=1, maximum=60)
        _bounded_int("max_unknown_kid_refreshes", self.max_unknown_kid_refreshes, minimum=1, maximum=5)
        _bounded_int("refresh_window_seconds", self.refresh_window_seconds, minimum=1, maximum=3600)
        _bounded_int("max_clock_skew_seconds", self.max_clock_skew_seconds, minimum=0, maximum=120)
        _bounded_int("max_token_bytes", self.max_token_bytes, minimum=256, maximum=65_536)
        _bounded_int("max_jwks_bytes", self.max_jwks_bytes, minimum=1024, maximum=4_194_304)
        _bounded_int("max_keys", self.max_keys, minimum=1, maximum=512)

        object.__setattr__(self, "issuer", issuer)
        object.__setattr__(self, "jwks_url", jwks_url)
        object.__setattr__(self, "allowed_audiences", audiences)
        object.__setattr__(self, "allowed_client_ids", client_ids)
        object.__setattr__(self, "allowed_algorithms", ("RS256",))


@dataclass(frozen=True)
class JwksFetchLimits:
    max_jwks_bytes: int
    timeout_seconds: float


@dataclass(frozen=True)
class JwksHttpResponse:
    """Injected JWKS HTTP response; the fetcher enforces redirects and headers."""

    status: int
    content_type: str | None
    body: bytes
    final_url: str


class JwksFetcher(Protocol):
    """Injected JWKS transport port; production HTTP/TLS adapters are UNCOVERED."""

    fetch: Callable[..., Awaitable[JwksHttpResponse]]


class OidcCredential:
    """Opaque compact-JWT wrapper whose public representation never echoes the token."""

    __slots__ = ("__compact",)

    def __init__(self, compact: str) -> None:
        if not isinstance(compact, str) or not compact:
            raise _invalid("OIDC credential must be a non-empty compact JWT string")
        self.__compact = compact

    def _compact_value(self) -> str:
        return self.__compact

    def __repr__(self) -> str:
        return "OidcCredential(<redacted>)"

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(frozen=True)
class _JwksKey:
    kid: str
    public_key: rsa.RSAPublicKey
    thumbprint: str


@dataclass(frozen=True)
class ParsedOidcToken:
    issuer: str
    subject_digest: str
    client_id: str
    audiences: tuple[str, ...]
    issued_at: datetime
    not_before: datetime
    expires_at: datetime
    verified_kid: str
    key_thumbprint: str


def _decode_base64url_segment(segment: Any, label: str, *, maximum: int, code: str) -> bytes:
    if not isinstance(segment, str) or not segment or len(segment) > maximum or not _BASE64URL.fullmatch(segment):
        raise _invalid(f"{label} is not canonical base64url", code)
    if len(segment) % 4 == 1:
        raise _invalid(f"{label} is not canonical base64url", code)
    try:
        decoded = base64.b64decode(
            segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True
        )
    except (binascii.Error, ValueError):
        raise _invalid(f"{label} is not valid base64url", code) from None
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != segment:
        raise _invalid(f"{label} is not canonical base64url", code)
    return decoded


def _strict_json(raw: bytes, label: str, *, code: str) -> Any:
    try:
        return parse_json(raw)
    except ContractError:
        raise _invalid(f"{label} is not strict JSON", code) from None


def _rsa_thumbprint(jwk: Mapping[str, str]) -> str:
    canonical = canonicalize({"e": jwk["e"], "kty": "RSA", "n": jwk["n"]})
    return base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b"=").decode("ascii")


def _parse_rsa_jwk(entry: Any) -> _JwksKey:
    if not isinstance(entry, dict):
        raise _invalid("JWKS entry is not an object", "integrity_error")
    if _PRIVATE_JWK_FIELDS.intersection(entry):
        raise _invalid("JWKS contains private key material", "integrity_error")
    if entry.get("kty") != "RSA":
        raise _invalid("JWKS entry is not an RSA key", "integrity_error")
    if entry.get("use", "sig") != "sig":
        raise _invalid("JWKS entry is not a signing key", "integrity_error")
    if entry.get("alg", "RS256") != "RS256":
        raise _invalid("JWKS entry algorithm is not RS256", "integrity_error")
    if set(entry) - _RSA_JWK_FIELDS:
        raise _invalid("JWKS RSA entry contains an unsupported field", "integrity_error")
    kid = entry.get("kid")
    if (
        not isinstance(kid, str)
        or not 1 <= len(kid) <= 256
        or kid != kid.strip()
        or _CONTROL.search(kid)
    ):
        raise _invalid("JWKS entry kid has an invalid type or value", "integrity_error")
    modulus_raw = _decode_base64url_segment(entry.get("n"), "JWKS modulus", maximum=2048, code="integrity_error")
    exponent_raw = _decode_base64url_segment(entry.get("e"), "JWKS exponent", maximum=16, code="integrity_error")
    modulus = int.from_bytes(modulus_raw, "big")
    exponent = int.from_bytes(exponent_raw, "big")
    if modulus.bit_length() < 2048 or exponent < 3 or exponent % 2 == 0:
        raise _invalid("RSA public key is too weak or malformed", "integrity_error")
    try:
        public_key = rsa.RSAPublicNumbers(exponent, modulus).public_key()
    except ValueError:
        raise _invalid("RSA public key is malformed", "integrity_error") from None
    thumbprint = _rsa_thumbprint({"e": entry["e"], "kty": "RSA", "n": entry["n"]})
    return _JwksKey(kid=kid, public_key=public_key, thumbprint=thumbprint)


def _parse_jwks_document(document: Any, *, max_keys: int) -> dict[str, _JwksKey]:
    if not isinstance(document, dict) or set(document) != {"keys"} or not isinstance(document["keys"], list):
        raise _invalid("JWKS document is malformed", "integrity_error")
    entries = document["keys"]
    if not entries:
        raise _invalid("JWKS document contains no keys", "integrity_error")
    if len(entries) > max_keys:
        raise _invalid("JWKS key count exceeds the configured limit", "limit_exceeded")
    keys: dict[str, _JwksKey] = {}
    for entry in entries:
        parsed = _parse_rsa_jwk(entry)
        if parsed.kid in keys:
            raise _invalid("JWKS contains duplicate kid values", "integrity_error")
        keys[parsed.kid] = parsed
    return keys


def _non_empty_single_line(value: Any, *, maximum: int) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and value == value.strip()
        and len(value) <= maximum
        and not _CONTROL.search(value)
    )


def _numeric_date(value: Any, name: str) -> datetime:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _invalid(f"token claim {name} must be a finite positive NumericDate")
    try:
        numeric = float(value)
    except OverflowError:
        raise _invalid(f"token claim {name} is out of range") from None
    if not math.isfinite(numeric) or numeric <= 0:
        raise _invalid(f"token claim {name} must be a finite positive NumericDate")
    try:
        return datetime.fromtimestamp(numeric, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        raise _invalid(f"token claim {name} is out of range") from None


def _decode_compact_token(compact: str, *, max_token_bytes: int) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    if not isinstance(compact, str) or not compact:
        raise _invalid("OIDC credential is malformed")
    if len(compact.encode("utf-8")) > max_token_bytes:
        raise _invalid("OIDC credential exceeds max_token_bytes", "limit_exceeded")
    if _CONTROL.search(compact) or any(char.isspace() for char in compact):
        raise _invalid("OIDC credential is malformed")
    parts = compact.split(".")
    if len(parts) != 3:
        raise _invalid("OIDC credential is not a compact JWS")
    header_raw = _decode_base64url_segment(
        parts[0], "OIDC protected header", maximum=max_token_bytes, code="invalid_request"
    )
    payload_raw = _decode_base64url_segment(
        parts[1], "OIDC payload", maximum=max_token_bytes, code="invalid_request"
    )
    signature = _decode_base64url_segment(parts[2], "OIDC signature", maximum=2048, code="invalid_request")
    header = _strict_json(header_raw, "OIDC protected header", code="invalid_request")
    payload = _strict_json(payload_raw, "OIDC payload", code="invalid_request")
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise _invalid("OIDC header and payload must be JSON objects")
    if set(header) - _HEADER_FIELDS:
        raise _invalid("OIDC JWS header contains an unsupported parameter")
    if "alg" not in header or "kid" not in header:
        raise _invalid("OIDC JWS header omits alg or kid")
    if not isinstance(header["alg"], str):
        raise _invalid("OIDC JWS alg must be a string")
    if not _non_empty_single_line(header["kid"], maximum=256):
        raise _invalid("OIDC JWS kid is invalid")
    if "typ" in header and not isinstance(header["typ"], str):
        raise _invalid("OIDC JWS typ must be a string")
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    return header, payload, signing_input, signature


def _validate_oidc_claims(
    payload: dict[str, Any],
    *,
    config: OidcTrustConfig,
    expectation_issuer: str,
    expected_audience: str,
    now: datetime,
) -> dict[str, Any]:
    issuer = payload.get("iss")
    if not isinstance(issuer, str) or not _non_empty_single_line(issuer, maximum=2048):
        raise _invalid("OIDC token iss claim is invalid", "unauthenticated")
    if issuer != config.issuer or issuer != expectation_issuer:
        raise _invalid("OIDC token issuer does not match the trusted issuer", "unauthenticated")
    subject = payload.get("sub")
    if not _non_empty_single_line(subject, maximum=512):
        raise _invalid("OIDC token sub claim is invalid")
    token_type = payload.get("typ")
    if token_type != "Bearer":
        raise _invalid("OIDC token must be a Bearer access token", "unauthenticated")
    authorized_party = payload.get("azp")
    if not isinstance(authorized_party, str) or not _ID.fullmatch(authorized_party):
        raise _invalid("OIDC token azp claim is invalid", "unauthenticated")
    if config.allowed_client_ids is not None and authorized_party not in config.allowed_client_ids:
        raise _invalid("OIDC token azp is not allowed for this issuer", "unauthenticated")
    for claim_name in ("client_id", "clientId"):
        if claim_name in payload and payload[claim_name] != authorized_party:
            raise _invalid("OIDC token client claims are inconsistent", "unauthenticated")

    audience_value = payload.get("aud")
    if isinstance(audience_value, str):
        audiences = [audience_value]
    elif isinstance(audience_value, list) and audience_value:
        audiences = list(audience_value)
    else:
        raise _invalid("OIDC token aud claim is invalid", "unauthenticated")
    if not all(_non_empty_single_line(item, maximum=512) for item in audiences):
        raise _invalid("OIDC token aud claim contains an invalid value", "unauthenticated")
    if len(set(audiences)) != len(audiences):
        raise _invalid("OIDC token aud claim contains duplicates", "unauthenticated")
    if expected_audience not in audiences:
        raise _invalid("OIDC token does not contain the expected audience", "unauthenticated")

    issued_at = _numeric_date(payload.get("iat"), "iat")
    expires_at = _numeric_date(payload.get("exp"), "exp")
    not_before = _numeric_date(payload["nbf"], "nbf") if "nbf" in payload else issued_at
    issued_number = issued_at.timestamp()
    expires_number = expires_at.timestamp()
    not_before_number = not_before.timestamp()
    now_number = now.timestamp()
    skew = float(config.max_clock_skew_seconds)
    if issued_number > now_number + skew:
        raise _invalid("OIDC token iat is unreasonably in the future", "unauthenticated")
    if expires_number <= issued_number:
        raise _invalid("OIDC token exp must follow iat", "unauthenticated")
    if now_number >= expires_number:
        raise _invalid("OIDC token has expired", "unauthenticated")
    if not_before_number > now_number + skew:
        raise _invalid("OIDC token is not yet valid", "unauthenticated")
    if not_before_number >= expires_number:
        raise _invalid("OIDC token nbf must precede exp", "unauthenticated")
    subject_digest = external_subject_digest({"issuer": issuer, "subject": subject})
    return {
        "issuer": issuer,
        "subject_digest": subject_digest,
        "client_id": authorized_party,
        "audiences": tuple(audiences),
        "issued_at": issued_at,
        "not_before": not_before,
        "expires_at": expires_at,
    }


def _validate_effective_now(effective_now: Any) -> datetime:
    if (
        not isinstance(effective_now, datetime)
        or effective_now.tzinfo is None
        or effective_now.utcoffset() is None
    ):
        raise _invalid("effective_now must be a timezone-aware datetime")
    return effective_now.astimezone(timezone.utc)


class OidcJwksClient:
    """Per-issuer bounded JWKS cache with singleflight unknown-kid refresh."""

    def __init__(self, config: OidcTrustConfig, fetcher: JwksFetcher, *, clock: Clock) -> None:
        self._config = config
        self._fetcher = fetcher
        self._clock = clock
        self._keys: dict[str, _JwksKey] | None = None
        self._fetched_at: float | None = None
        self._last_refresh_attempt: float | None = None
        self._unknown_kid_attempts: deque[float] = deque()
        self._lock: asyncio.Lock | None = None
        self._lock_loop: asyncio.AbstractEventLoop | None = None

    @property
    def config(self) -> OidcTrustConfig:
        return self._config

    def _lock_for_loop(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._lock is None or self._lock_loop is not loop:
            self._lock = asyncio.Lock()
            self._lock_loop = loop
        return self._lock

    def _parse_response(self, response: Any) -> dict[str, _JwksKey]:
        if not isinstance(response, JwksHttpResponse):
            raise _invalid("JwksFetcher must return JwksHttpResponse", "integrity_error")
        final_url = response.final_url
        if not isinstance(final_url, str) or final_url != self._config.jwks_url:
            raise _invalid("JWKS endpoint redirect or final URL mismatch was rejected", "integrity_error")
        if isinstance(response.status, bool) or not isinstance(response.status, int):
            raise _invalid("JWKS response status is invalid", "integrity_error")
        if response.status != 200:
            raise _invalid("JWKS endpoint did not return HTTP 200", "unavailable")
        content_type = response.content_type
        if not isinstance(content_type, str):
            raise _invalid("JWKS endpoint returned no JSON content type", "integrity_error")
        media_type = content_type.split(";", 1)[0].strip().lower()
        if media_type not in _JSON_MEDIA_TYPES:
            raise _invalid("JWKS endpoint returned a non-JSON content type", "integrity_error")
        body = response.body
        if not isinstance(body, bytes):
            raise _invalid("JWKS response body must be bytes", "integrity_error")
        if len(body) > self._config.max_jwks_bytes:
            raise _invalid("JWKS response exceeds max_jwks_bytes", "limit_exceeded")
        if not body:
            raise _invalid("JWKS response body is empty", "integrity_error")
        document = _strict_json(body, "JWKS response", code="integrity_error")
        return _parse_jwks_document(document, max_keys=self._config.max_keys)

    async def _key_for(
        self,
        kid: str,
        now: datetime,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> _JwksKey:
        config = self._config
        now_number = now.timestamp()
        async with self._lock_for_loop():
            fresh = (
                self._keys is not None
                and self._fetched_at is not None
                and now_number >= self._fetched_at
                and now_number - self._fetched_at < config.cache_ttl_seconds
            )
            if fresh and self._keys is not None and kid in self._keys:
                return self._keys[kid]

            if self._last_refresh_attempt is not None:
                elapsed = now_number - self._last_refresh_attempt
                if elapsed < 0:
                    raise _invalid("OIDC verification clock moved backwards", "clock_regression")
                if elapsed < config.refresh_cooldown_seconds:
                    if fresh:
                        raise _invalid("OIDC signing key kid is unknown", "unauthenticated")
                    raise _invalid("JWKS refresh is rate limited", "rate_limited")

            cache_present = self._keys is not None
            if cache_present and fresh:
                cutoff = now_number - config.refresh_window_seconds
                while self._unknown_kid_attempts and self._unknown_kid_attempts[0] < cutoff:
                    self._unknown_kid_attempts.popleft()
                if len(self._unknown_kid_attempts) >= config.max_unknown_kid_refreshes:
                    raise _invalid("unknown-kid refresh budget is exhausted", "rate_limited")
                self._unknown_kid_attempts.append(now_number)

            self._last_refresh_attempt = now_number
            try:
                limits = JwksFetchLimits(
                    max_jwks_bytes=config.max_jwks_bytes,
                    timeout_seconds=float(config.timeout_seconds),
                )
                transport_call = getattr(self._fetcher, "fetch")
                response, _, _ = await _await_port(
                    "JwksFetcher",
                    lambda: transport_call(
                        config.jwks_url,
                        limits,
                        deadline=deadline,
                        cancellation=cancellation,
                    ),
                    clock=self._clock,
                    deadline=deadline,
                    cancellation=cancellation,
                )
                keys = self._parse_response(response)
            except ContractError:
                self._keys = None
                self._fetched_at = None
                raise
            self._keys = keys
            self._fetched_at = now_number
            if kid not in keys:
                raise _invalid("OIDC signing key kid is unknown", "unauthenticated")
            return keys[kid]

    async def verify_token(
        self,
        compact: str,
        *,
        expectation_issuer: str,
        expected_audience: str,
        effective_now: datetime,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> ParsedOidcToken:
        now = _validate_effective_now(effective_now)
        if not isinstance(deadline, Deadline):
            raise _invalid("deadline must be a Deadline")
        if not isinstance(cancellation, Cancellation):
            raise _invalid("cancellation must be a Cancellation")
        started = _monotonic_sample(self._clock, "IdentityVerifier")
        deadline.ensure_open(started, cancellation)
        config = self._config
        header, payload, signing_input, signature = _decode_compact_token(
            compact, max_token_bytes=config.max_token_bytes
        )
        if header["alg"] != "RS256":
            raise _invalid("OIDC JWS algorithm is not RS256", "unauthenticated")
        if "typ" in header and header["typ"] != "JWT":
            raise _invalid("OIDC JWS typ is not JWT", "unauthenticated")
        claims = _validate_oidc_claims(
            payload,
            config=config,
            expectation_issuer=expectation_issuer,
            expected_audience=expected_audience,
            now=now,
        )
        kid = header["kid"]
        key = await self._key_for(kid, now, deadline=deadline, cancellation=cancellation)
        try:
            key.public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
        except (InvalidSignature, ValueError, TypeError):
            raise _invalid("OIDC JWS signature is invalid", "unauthenticated") from None
        finished = _monotonic_sample(self._clock, "IdentityVerifier")
        _ensure_monotonic_progress(started, finished, "IdentityVerifier")
        cancellation.raise_if_cancelled()
        deadline.ensure_open(finished, cancellation)
        return ParsedOidcToken(
            issuer=claims["issuer"],
            subject_digest=claims["subject_digest"],
            client_id=claims["client_id"],
            audiences=claims["audiences"],
            issued_at=claims["issued_at"],
            not_before=claims["not_before"],
            expires_at=claims["expires_at"],
            verified_kid=kid,
            key_thumbprint=key.thumbprint,
        )


__all__ = [
    "JwksFetchLimits",
    "JwksFetcher",
    "JwksHttpResponse",
    "OidcCredential",
    "OidcTrustConfig",
]
