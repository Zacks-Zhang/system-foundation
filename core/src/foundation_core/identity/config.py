from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass
from typing import Mapping
from urllib.parse import SplitResult, urlsplit


_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_PLACEHOLDER = re.compile(r"(?i)(?:change[_-]?me|replace[_-]?me|placeholder|^<.*>$)")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


class OidcConfigurationError(ValueError):
    """OIDC configuration is missing, unsafe, or internally inconsistent."""


def _single_line(name: str, value: object, *, maximum: int) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise OidcConfigurationError(f"{name} must be a non-empty single-line string")
    if len(value) > maximum or _CONTROL.search(value) or _PLACEHOLDER.search(value):
        raise OidcConfigurationError(f"{name} contains an invalid value")
    return value


def _bounded_int(name: str, value: object, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise OidcConfigurationError(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def _bounded_float(name: str, value: object, *, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OidcConfigurationError(f"{name} must be numeric")
    try:
        parsed = float(value)
    except OverflowError:
        raise OidcConfigurationError(f"{name} must be between {minimum} and {maximum}") from None
    if not math.isfinite(parsed) or not minimum <= parsed <= maximum:
        raise OidcConfigurationError(f"{name} must be between {minimum} and {maximum}")
    return parsed


def _split_url(name: str, value: object) -> SplitResult:
    if not isinstance(value, str):
        raise OidcConfigurationError(f"{name} is not a valid URL")
    try:
        return urlsplit(value)
    except (ValueError, UnicodeError):
        raise OidcConfigurationError(f"{name} is not a valid URL") from None


def _origin(value: str | SplitResult, *, name: str = "OIDC URL") -> tuple[str, str, int | None]:
    parts = _split_url(name, value) if isinstance(value, str) else value
    if not isinstance(parts, SplitResult):
        raise OidcConfigurationError(f"{name} is not a valid URL")
    try:
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        port = parts.port
        # Accessing these properties can fail for malformed authorities even
        # when urlsplit returned a SplitResult.
        parts.username
        parts.password
    except (ValueError, UnicodeError):
        raise OidcConfigurationError(f"{name} is not a valid URL") from None
    if scheme == "http" and host not in _LOOPBACK_HOSTS:
        raise OidcConfigurationError("OIDC URLs require HTTPS outside loopback tests")
    if scheme not in {"http", "https"} or not host:
        raise OidcConfigurationError("OIDC URL must use http(s) and include a host")
    return scheme, host, port


def _validate_url(name: str, value: object) -> str:
    text = _single_line(name, value, maximum=2048)
    if any(char.isspace() for char in text) or "\\" in text:
        raise OidcConfigurationError(f"{name} contains an invalid URL character")
    parts = _split_url(name, text)
    try:
        username = parts.username
        password = parts.password
    except (ValueError, UnicodeError):
        raise OidcConfigurationError(f"{name} is not a valid URL") from None
    if username is not None or password is not None:
        raise OidcConfigurationError(f"{name} must not contain userinfo")
    if parts.query or parts.fragment or text.endswith("?") or text.endswith("#"):
        raise OidcConfigurationError(f"{name} must not contain a query or fragment")
    _origin(parts, name=name)
    if not parts.path.startswith("/") or parts.path == "/" or "//" in parts.path:
        raise OidcConfigurationError(f"{name} must contain a canonical absolute path")
    return text


def _same_origin(left: str, right: str) -> bool:
    return _origin(left, name="issuer") == _origin(right, name="OIDC endpoint")


@dataclass(frozen=True)
class OidcConfig:
    issuer: str
    allowed_audiences: tuple[str, ...]
    allowed_client_ids: tuple[str, ...] | None = None
    discovery_url: str | None = None
    jwks_url: str | None = None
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

    def __post_init__(self) -> None:
        issuer = _validate_url("issuer", self.issuer)
        if issuer.endswith("/"):
            raise OidcConfigurationError("issuer must not end with a slash")

        if not isinstance(self.allowed_audiences, tuple) or not self.allowed_audiences:
            raise OidcConfigurationError("allowed_audiences must be a non-empty tuple")
        if len(self.allowed_audiences) > 64:
            raise OidcConfigurationError("allowed_audiences contains too many values")
        audiences = tuple(
            _single_line("allowed audience", item, maximum=512)
            for item in self.allowed_audiences
        )
        if any(any(char.isspace() for char in item) for item in audiences):
            raise OidcConfigurationError("allowed audience must not contain whitespace")
        if len(set(audiences)) != len(audiences):
            raise OidcConfigurationError("allowed_audiences must be unique")

        allowed_client_ids = self.allowed_client_ids
        if allowed_client_ids is not None:
            if not isinstance(allowed_client_ids, tuple) or not allowed_client_ids:
                raise OidcConfigurationError("allowed_client_ids must be a non-empty tuple or None")
            if len(allowed_client_ids) > 256:
                raise OidcConfigurationError("allowed_client_ids contains too many values")
            for item in allowed_client_ids:
                _single_line("allowed client_id", item, maximum=128)
                if re.fullmatch(r"[a-z][a-z0-9_-]{0,127}", item) is None:
                    raise OidcConfigurationError("allowed_client_ids contains an invalid identifier")
            if len(set(allowed_client_ids)) != len(allowed_client_ids):
                raise OidcConfigurationError("allowed_client_ids must be unique")

        if not isinstance(self.allowed_algorithms, tuple) or self.allowed_algorithms != ("RS256",):
            raise OidcConfigurationError("allowed_algorithms must be exactly ('RS256',)")

        discovery_url = self.discovery_url
        if discovery_url is None:
            discovery_url = f"{issuer}/.well-known/openid-configuration"
        discovery_url = _validate_url("discovery_url", discovery_url)
        if not _same_origin(issuer, discovery_url):
            raise OidcConfigurationError("discovery_url must be same-origin with issuer")

        jwks_url = self.jwks_url
        if jwks_url is not None:
            jwks_url = _validate_url("jwks_url", jwks_url)
            if not _same_origin(issuer, jwks_url):
                raise OidcConfigurationError("jwks_url must be same-origin with issuer")

        object.__setattr__(self, "issuer", issuer)
        object.__setattr__(self, "allowed_audiences", audiences)
        object.__setattr__(self, "allowed_client_ids", allowed_client_ids)
        object.__setattr__(self, "discovery_url", discovery_url)
        object.__setattr__(self, "jwks_url", jwks_url)

        _bounded_float("timeout_seconds", self.timeout_seconds, minimum=0.5, maximum=30.0)
        _bounded_int("cache_ttl_seconds", self.cache_ttl_seconds, minimum=1, maximum=3600)
        _bounded_int(
            "refresh_cooldown_seconds",
            self.refresh_cooldown_seconds,
            minimum=1,
            maximum=60,
        )
        _bounded_int(
            "max_unknown_kid_refreshes",
            self.max_unknown_kid_refreshes,
            minimum=1,
            maximum=5,
        )
        _bounded_int(
            "refresh_window_seconds",
            self.refresh_window_seconds,
            minimum=1,
            maximum=3600,
        )
        _bounded_int("max_clock_skew_seconds", self.max_clock_skew_seconds, minimum=0, maximum=120)
        _bounded_int("max_token_bytes", self.max_token_bytes, minimum=256, maximum=65_536)
        _bounded_int("max_jwks_bytes", self.max_jwks_bytes, minimum=1024, maximum=4_194_304)
        _bounded_int("max_keys", self.max_keys, minimum=1, maximum=512)

    def redacted(self) -> dict[str, object]:
        return {
            "issuer": self.issuer,
            "discovery_url": self.discovery_url,
            "jwks_url": self.jwks_url,
            "allowed_audiences": list(self.allowed_audiences),
            "allowed_client_ids": None if self.allowed_client_ids is None else list(self.allowed_client_ids),
            "allowed_algorithms": list(self.allowed_algorithms),
            "timeout_seconds": self.timeout_seconds,
            "cache_ttl_seconds": self.cache_ttl_seconds,
            "refresh_cooldown_seconds": self.refresh_cooldown_seconds,
            "max_unknown_kid_refreshes": self.max_unknown_kid_refreshes,
            "refresh_window_seconds": self.refresh_window_seconds,
            "max_clock_skew_seconds": self.max_clock_skew_seconds,
        }


def _env_value(values: Mapping[str, str], name: str, default: str | None = None) -> str | None:
    value = values.get(name, default)
    if value is None:
        return None
    return _single_line(name, value, maximum=4096)


def _env_int(values: Mapping[str, str], name: str, default: int) -> int:
    raw = values.get(name)
    if raw is None:
        return default
    if not re.fullmatch(r"[0-9]+", raw):
        raise OidcConfigurationError(f"{name} must be a base-10 integer")
    try:
        return int(raw)
    except ValueError:
        raise OidcConfigurationError(f"{name} must be a bounded base-10 integer") from None


def _env_float(values: Mapping[str, str], name: str, default: float) -> float:
    raw = values.get(name)
    if raw is None:
        return default
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", raw):
        raise OidcConfigurationError(f"{name} must be a base-10 number")
    try:
        return float(raw)
    except (ValueError, OverflowError):
        raise OidcConfigurationError(f"{name} must be a bounded base-10 number") from None


def load_oidc_config(env: Mapping[str, str] | None = None) -> OidcConfig:
    values = os.environ if env is None else env
    issuer = _env_value(values, "FOUNDATION_OIDC_ISSUER")
    audiences_raw = _env_value(values, "FOUNDATION_OIDC_ALLOWED_AUDIENCES")
    if issuer is None or audiences_raw is None:
        raise OidcConfigurationError(
            "FOUNDATION_OIDC_ISSUER and FOUNDATION_OIDC_ALLOWED_AUDIENCES are required"
        )
    audiences = tuple(item.strip() for item in audiences_raw.split(","))
    if any(not item for item in audiences):
        raise OidcConfigurationError("FOUNDATION_OIDC_ALLOWED_AUDIENCES contains an empty value")
    clients_raw = _env_value(values, "FOUNDATION_OIDC_ALLOWED_CLIENT_IDS")
    allowed_client_ids = None
    if clients_raw is not None:
        allowed_client_ids = tuple(item.strip() for item in clients_raw.split(","))
    return OidcConfig(
        issuer=issuer,
        allowed_audiences=audiences,
        allowed_client_ids=allowed_client_ids,
        discovery_url=_env_value(values, "FOUNDATION_OIDC_DISCOVERY_URL"),
        jwks_url=_env_value(values, "FOUNDATION_OIDC_JWKS_URL"),
        timeout_seconds=_env_float(values, "FOUNDATION_OIDC_TIMEOUT_SECONDS", 5.0),
        cache_ttl_seconds=_env_int(values, "FOUNDATION_OIDC_CACHE_TTL_SECONDS", 300),
        refresh_cooldown_seconds=_env_int(values, "FOUNDATION_OIDC_REFRESH_COOLDOWN_SECONDS", 5),
        max_unknown_kid_refreshes=_env_int(
            values, "FOUNDATION_OIDC_MAX_UNKNOWN_KID_REFRESHES", 3
        ),
        refresh_window_seconds=_env_int(values, "FOUNDATION_OIDC_REFRESH_WINDOW_SECONDS", 60),
        max_clock_skew_seconds=_env_int(values, "FOUNDATION_OIDC_MAX_CLOCK_SKEW_SECONDS", 30),
        max_token_bytes=_env_int(values, "FOUNDATION_OIDC_MAX_TOKEN_BYTES", 16_384),
        max_jwks_bytes=_env_int(values, "FOUNDATION_OIDC_MAX_JWKS_BYTES", 1_048_576),
        max_keys=_env_int(values, "FOUNDATION_OIDC_MAX_KEYS", 128),
    )
