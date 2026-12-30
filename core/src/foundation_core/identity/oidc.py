from __future__ import annotations

import base64
import binascii
import json
import re
import threading
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa

from foundation_core.identity.config import OidcConfig, load_oidc_config
from foundation_core.identity.models import TrustedTenantScope, VerifiedOidcIdentity


_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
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


class OidcVerificationError(RuntimeError):
    """A token or key lookup failed closed without echoing protected material."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class _RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise OidcVerificationError("oidc_redirect_rejected", "OIDC endpoint redirect was rejected")


@dataclass
class _IssuerState:
    config: OidcConfig
    jwks_url: str | None
    keys: dict[str, rsa.RSAPublicKey] | None = None
    fetched_at: float | None = None
    last_refresh_attempt: float | None = None
    unknown_kid_attempts: deque[float] = field(default_factory=deque)
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)


def _origin(url: str) -> tuple[str, str, int | None]:
    if not isinstance(url, str):
        raise OidcVerificationError("oidc_endpoint_invalid", "OIDC endpoint is invalid")
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except (ValueError, UnicodeError):
        raise OidcVerificationError("oidc_endpoint_invalid", "OIDC endpoint is invalid") from None
    return parts.scheme.lower(), host, port


def _validated_endpoint(url: object, *, allowed_origin: str | None = None) -> str:
    if not isinstance(url, str) or not url or url != url.strip() or len(url) > 2048:
        raise OidcVerificationError("oidc_endpoint_invalid", "OIDC endpoint is invalid")
    if any(char.isspace() for char in url) or "\\" in url or _CONTROL.search(url):
        raise OidcVerificationError("oidc_endpoint_invalid", "OIDC endpoint is invalid")
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
        username = parts.username
        password = parts.password
    except (ValueError, UnicodeError):
        raise OidcVerificationError("oidc_endpoint_invalid", "OIDC endpoint is invalid") from None
    scheme = parts.scheme.lower()
    if not host or scheme not in {"http", "https"}:
        raise OidcVerificationError("oidc_endpoint_invalid", "OIDC endpoint is invalid")
    if scheme == "http" and host not in {"127.0.0.1", "::1", "localhost"}:
        raise OidcVerificationError("oidc_endpoint_invalid", "OIDC endpoint requires HTTPS")
    if username is not None or password is not None or parts.query or parts.fragment:
        raise OidcVerificationError("oidc_endpoint_invalid", "OIDC endpoint is invalid")
    if not parts.path.startswith("/") or parts.path == "/" or "//" in parts.path:
        raise OidcVerificationError("oidc_endpoint_invalid", "OIDC endpoint is invalid")
    if allowed_origin is not None:
        try:
            trusted_origin = _origin(allowed_origin)
        except OidcVerificationError:
            raise OidcVerificationError("oidc_endpoint_origin", "OIDC endpoint origin is not trusted") from None
        if (scheme, host, port) != trusted_origin:
            raise OidcVerificationError("oidc_endpoint_origin", "OIDC endpoint origin is not trusted")
    return url


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise OidcVerificationError("invalid_json", "duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> Any:
    raise OidcVerificationError("invalid_json", "non-finite JSON number")


def _strict_json(raw: bytes) -> Any:
    try:
        text = raw.decode("utf-8")
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
    except OidcVerificationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        raise OidcVerificationError("invalid_json", "malformed JSON") from None


def _b64url_decode(value: str, *, maximum: int) -> bytes:
    if not isinstance(value, str) or not value or len(value) > maximum or not _B64URL.fullmatch(value):
        raise OidcVerificationError("invalid_encoding", "invalid base64url value")
    if len(value) % 4 == 1:
        raise OidcVerificationError("invalid_encoding", "invalid base64url value")
    padded = value + "=" * ((4 - len(value) % 4) % 4)
    try:
        decoded = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise OidcVerificationError("invalid_encoding", "invalid base64url value") from None
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        raise OidcVerificationError("invalid_encoding", "non-canonical base64url value")
    return decoded


def _text(value: object, *, name: str, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > maximum
        or _CONTROL.search(value)
    ):
        raise OidcVerificationError("invalid_token_claims", f"{name} has an invalid type or value")
    return value


def _numeric_date(value: object, *, name: str) -> datetime:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OidcVerificationError("invalid_token_claims", f"{name} must be a numeric date")
    try:
        numeric = float(value)
    except OverflowError:
        raise OidcVerificationError("invalid_token_claims", f"{name} is out of range") from None
    if not (numeric == numeric and abs(numeric) != float("inf")) or numeric <= 0:
        raise OidcVerificationError("invalid_token_claims", f"{name} must be a finite positive date")
    try:
        parsed = datetime.fromtimestamp(numeric, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        raise OidcVerificationError("invalid_token_claims", f"{name} is out of range") from None
    return parsed


def _number(value: datetime) -> float:
    return value.timestamp()


def _fetch_json(config: OidcConfig, url: str, *, maximum: int) -> Any:
    _validated_endpoint(url, allowed_origin=config.issuer)
    request = Request(url, headers={"Accept": "application/json"}, method="GET")
    opener = build_opener(ProxyHandler({}), _RejectRedirect())
    try:
        with opener.open(request, timeout=config.timeout_seconds) as response:
            if getattr(response, "status", 0) != 200:
                raise OidcVerificationError("oidc_http_failure", "OIDC endpoint did not return HTTP 200")
            final_url = response.geturl()
            _validated_endpoint(final_url, allowed_origin=config.issuer)
            if final_url != url:
                raise OidcVerificationError("oidc_redirect_rejected", "OIDC endpoint redirected")
            content_type = (response.headers.get_content_type() or "").lower()
            if content_type not in {"application/json", "application/jwk-set+json"}:
                raise OidcVerificationError("oidc_http_failure", "OIDC endpoint returned a non-JSON type")
            declared_length = response.headers.get("Content-Length")
            if declared_length is not None:
                try:
                    if int(declared_length) > maximum:
                        raise OidcVerificationError("oidc_response_too_large", "OIDC response is too large")
                except ValueError:
                    raise OidcVerificationError("oidc_http_failure", "OIDC response length is invalid") from None
            raw = response.read(maximum + 1)
            if not raw or len(raw) > maximum:
                raise OidcVerificationError("oidc_response_too_large", "OIDC response is empty or too large")
            return _strict_json(raw)
    except OidcVerificationError:
        raise
    except HTTPError as error:
        raise OidcVerificationError("oidc_http_failure", "OIDC endpoint request failed") from None
    except Exception:
        raise OidcVerificationError("oidc_endpoint_unavailable", "OIDC endpoint is unavailable") from None


def _discover_jwks_url(config: OidcConfig) -> str:
    if config.jwks_url is not None:
        return _validated_endpoint(config.jwks_url, allowed_origin=config.issuer)
    discovery_url = _validated_endpoint(config.discovery_url, allowed_origin=config.issuer)
    document = _fetch_json(config, discovery_url, maximum=262_144)
    if not isinstance(document, dict) or document.get("issuer") != config.issuer:
        raise OidcVerificationError("oidc_discovery_invalid", "discovery issuer is invalid")
    supported = document.get("id_token_signing_alg_values_supported")
    if supported is not None and (
        not isinstance(supported, list)
        or not all(isinstance(item, str) for item in supported)
        or "RS256" not in supported
    ):
        raise OidcVerificationError("oidc_discovery_invalid", "discovery does not advertise RS256")
    jwks_url = document.get("jwks_uri")
    return _validated_endpoint(jwks_url, allowed_origin=config.issuer)


def _public_rsa_key(jwk: object) -> tuple[str, rsa.RSAPublicKey] | None:
    if not isinstance(jwk, dict):
        raise OidcVerificationError("invalid_jwks", "JWKS entry is not an object")
    if _PRIVATE_JWK_FIELDS.intersection(jwk):
        raise OidcVerificationError("invalid_jwks", "JWKS contains private key material")
    if jwk.get("kty") != "RSA":
        return None
    if jwk.get("use", "sig") != "sig" or jwk.get("alg", "RS256") != "RS256":
        return None
    if set(jwk) - _RSA_JWK_FIELDS:
        raise OidcVerificationError("invalid_jwks", "RSA JWK contains an unsupported field")
    kid = _text(jwk.get("kid"), name="kid", maximum=256)
    modulus_raw = _b64url_decode(jwk.get("n"), maximum=2048)
    exponent_raw = _b64url_decode(jwk.get("e"), maximum=16)
    modulus = int.from_bytes(modulus_raw, "big")
    exponent = int.from_bytes(exponent_raw, "big")
    if modulus.bit_length() < 2048 or exponent < 3 or exponent % 2 == 0:
        raise OidcVerificationError("invalid_jwks", "RSA public key is too weak or malformed")
    try:
        public_key = rsa.RSAPublicNumbers(exponent, modulus).public_key()
    except ValueError:
        raise OidcVerificationError("invalid_jwks", "RSA public key is malformed") from None
    return kid, public_key


def _parse_jwks(document: object, *, maximum_keys: int) -> dict[str, rsa.RSAPublicKey]:
    if not isinstance(document, dict) or set(document) != {"keys"} or not isinstance(document["keys"], list):
        raise OidcVerificationError("invalid_jwks", "JWKS document is malformed")
    entries = document["keys"]
    if not entries or len(entries) > maximum_keys:
        raise OidcVerificationError("invalid_jwks", "JWKS key count is out of bounds")
    keys: dict[str, rsa.RSAPublicKey] = {}
    for entry in entries:
        parsed = _public_rsa_key(entry)
        if parsed is None:
            continue
        kid, key = parsed
        if kid in keys:
            raise OidcVerificationError("invalid_jwks", "JWKS contains duplicate kid values")
        keys[kid] = key
    if not keys:
        raise OidcVerificationError("invalid_jwks", "JWKS contains no usable RS256 signing key")
    return keys


def _parse_token(token: object, *, maximum_bytes: int) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    if not isinstance(token, str) or not token or len(token.encode("utf-8")) > maximum_bytes:
        raise OidcVerificationError("invalid_token", "access token is malformed")
    if _CONTROL.search(token) or any(char.isspace() for char in token):
        raise OidcVerificationError("invalid_token", "access token is malformed")
    parts = token.split(".")
    if len(parts) != 3:
        raise OidcVerificationError("invalid_token", "access token is not a compact JWS")
    header_raw = _b64url_decode(parts[0], maximum=maximum_bytes)
    payload_raw = _b64url_decode(parts[1], maximum=maximum_bytes)
    signature = _b64url_decode(parts[2], maximum=2048)
    header = _strict_json(header_raw)
    payload = _strict_json(payload_raw)
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise OidcVerificationError("invalid_token", "JWS header and payload must be objects")
    if set(header) - {"alg", "typ", "kid"}:
        raise OidcVerificationError("forbidden_jws_header", "JWS header contains an unsupported parameter")
    if header.get("alg") != "RS256":
        raise OidcVerificationError("unsupported_algorithm", "JWS algorithm is not allowed")
    if "typ" in header and header.get("typ") != "JWT":
        raise OidcVerificationError("invalid_jws_header", "JWS typ is invalid")
    _text(header.get("kid"), name="kid", maximum=256)
    return header, payload, f"{parts[0]}.{parts[1]}".encode("ascii"), signature


class OidcTokenVerifier:
    """Verify Keycloak access tokens with bounded, issuer-isolated JWKS caching."""

    def __init__(self, configs: OidcConfig | Iterable[OidcConfig]) -> None:
        values = (configs,) if isinstance(configs, OidcConfig) else tuple(configs)
        if not values:
            raise ValueError("at least one OidcConfig is required")
        states: dict[str, _IssuerState] = {}
        for config in values:
            if not isinstance(config, OidcConfig):
                raise TypeError("OidcTokenVerifier accepts OidcConfig instances")
            if config.issuer in states:
                raise ValueError("duplicate OIDC issuer configuration")
            states[config.issuer] = _IssuerState(config=config, jwks_url=config.jwks_url)
        self._states = states
        self._rs256 = jwt.algorithms.RSAAlgorithm(hashes.SHA256)

    @classmethod
    def from_env(cls) -> OidcTokenVerifier:
        return cls(load_oidc_config())

    def verify(
        self,
        *,
        tenant_scope: TrustedTenantScope,
        access_token: str,
        expected_audience: str,
        now: datetime,
    ) -> VerifiedOidcIdentity:
        if not isinstance(tenant_scope, TrustedTenantScope):
            raise OidcVerificationError("invalid_tenant_scope", "trusted tenant scope is required")
        state = self._states.get(tenant_scope.issuer)
        if state is None:
            raise OidcVerificationError("invalid_issuer", "issuer is not configured")
        config = state.config
        if expected_audience not in config.allowed_audiences:
            raise OidcVerificationError("invalid_audience", "expected audience is not configured")
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise OidcVerificationError("invalid_time", "verification time must be timezone-aware")
        now = now.astimezone(timezone.utc)

        header, claims, signing_input, signature = _parse_token(
            access_token, maximum_bytes=config.max_token_bytes
        )
        kid = header["kid"]
        self._validate_claims(
            claims,
            config=config,
            tenant_scope=tenant_scope,
            expected_audience=expected_audience,
            now=now,
        )
        public_key = self._key_for(state, kid, now)
        try:
            verified = self._rs256.verify(signing_input, public_key, signature)
        except (InvalidSignature, jwt.InvalidSignatureError, jwt.InvalidKeyError, ValueError, TypeError):
            verified = False
        if verified is not True:
            raise OidcVerificationError("invalid_signature", "JWS signature is invalid") from None

        audiences_value = claims["aud"]
        audiences = (audiences_value,) if isinstance(audiences_value, str) else tuple(audiences_value)
        issued_at = _numeric_date(claims["iat"], name="iat")
        not_before = _numeric_date(claims["nbf"], name="nbf") if "nbf" in claims else issued_at
        return VerifiedOidcIdentity(
            issuer=claims["iss"],
            subject=claims["sub"],
            client_id=claims["azp"],
            audiences=audiences,
            issued_at=issued_at,
            not_before=not_before,
            expires_at=_numeric_date(claims["exp"], name="exp"),
            token_type="Bearer",
        )

    def _validate_claims(
        self,
        claims: dict[str, Any],
        *,
        config: OidcConfig,
        tenant_scope: TrustedTenantScope,
        expected_audience: str,
        now: datetime,
    ) -> None:
        issuer = _text(claims.get("iss"), name="iss", maximum=2048)
        if issuer != config.issuer or issuer != tenant_scope.issuer:
            raise OidcVerificationError("invalid_issuer", "issuer does not match the trusted tenant scope")
        _text(claims.get("sub"), name="sub", maximum=512)
        token_type = _text(claims.get("typ"), name="typ", maximum=64)
        if token_type != "Bearer":
            raise OidcVerificationError("invalid_token_type", "only Bearer access tokens are accepted")
        authorized_party = _text(claims.get("azp"), name="azp", maximum=256)
        if re.fullmatch(r"[a-z][a-z0-9_-]{0,127}", authorized_party) is None:
            raise OidcVerificationError("invalid_client", "azp is not a valid Foundation client identifier")
        if config.allowed_client_ids is not None and authorized_party not in config.allowed_client_ids:
            raise OidcVerificationError("invalid_client", "client is not allowed for this issuer")
        for claim_name in ("client_id", "clientId"):
            if claim_name in claims and claims[claim_name] != authorized_party:
                raise OidcVerificationError("invalid_client", "client claims are inconsistent")

        audience_value = claims.get("aud")
        if isinstance(audience_value, str):
            audiences = [audience_value]
        elif isinstance(audience_value, list) and audience_value:
            audiences = audience_value
        else:
            raise OidcVerificationError("invalid_audience", "aud claim has an invalid type")
        if not all(isinstance(item, str) and item and len(item) <= 512 and not _CONTROL.search(item) for item in audiences):
            raise OidcVerificationError("invalid_audience", "aud claim contains an invalid value")
        if len(set(audiences)) != len(audiences):
            raise OidcVerificationError("invalid_audience", "aud claim contains duplicates")
        if expected_audience not in audiences:
            raise OidcVerificationError("invalid_audience", "required audience is absent")

        issued_at = _numeric_date(claims.get("iat"), name="iat")
        expires_at = _numeric_date(claims.get("exp"), name="exp")
        issued_number = _number(issued_at)
        expires_number = _number(expires_at)
        now_number = _number(now)
        skew = float(config.max_clock_skew_seconds)
        if issued_number > now_number + skew:
            raise OidcVerificationError("invalid_iat", "iat is unreasonably in the future")
        if expires_number <= issued_number:
            raise OidcVerificationError("invalid_token_claims", "exp must follow iat")
        if now_number >= expires_number:
            raise OidcVerificationError("token_expired", "token has expired")
        if "nbf" in claims:
            not_before = _numeric_date(claims["nbf"], name="nbf")
            if now_number + skew < _number(not_before):
                raise OidcVerificationError("token_not_yet_valid", "token is not yet valid")
            if _number(not_before) >= expires_number:
                raise OidcVerificationError("invalid_token_claims", "nbf must precede exp")

    def _key_for(self, state: _IssuerState, kid: str, now: datetime) -> rsa.RSAPublicKey:
        config = state.config
        now_number = _number(now)
        with state.lock:
            fresh = (
                state.keys is not None
                and state.fetched_at is not None
                and now_number >= state.fetched_at
                and now_number - state.fetched_at < config.cache_ttl_seconds
            )
            if fresh and state.keys is not None and kid in state.keys:
                return state.keys[kid]

            if state.last_refresh_attempt is not None:
                elapsed = now_number - state.last_refresh_attempt
                if elapsed < 0:
                    raise OidcVerificationError("clock_regression", "verification clock moved backwards")
                if elapsed < config.refresh_cooldown_seconds:
                    if fresh:
                        raise OidcVerificationError("unknown_kid", "signing key is unknown")
                    raise OidcVerificationError("jwks_refresh_limited", "JWKS refresh is rate limited")

            cache_present = state.keys is not None
            if cache_present and fresh:
                cutoff = now_number - config.refresh_window_seconds
                while state.unknown_kid_attempts and state.unknown_kid_attempts[0] < cutoff:
                    state.unknown_kid_attempts.popleft()
                if len(state.unknown_kid_attempts) >= config.max_unknown_kid_refreshes:
                    raise OidcVerificationError("jwks_refresh_limited", "unknown-kid refresh budget is exhausted")
                state.unknown_kid_attempts.append(now_number)

            state.last_refresh_attempt = now_number
            try:
                jwks_url = state.jwks_url or _discover_jwks_url(config)
                state.jwks_url = jwks_url
                document = _fetch_json(config, jwks_url, maximum=config.max_jwks_bytes)
                keys = _parse_jwks(document, maximum_keys=config.max_keys)
            except OidcVerificationError:
                state.keys = None
                state.fetched_at = None
                raise
            state.keys = keys
            state.fetched_at = now_number
            if kid not in keys:
                raise OidcVerificationError("unknown_kid", "signing key is unknown")
            return keys[kid]
