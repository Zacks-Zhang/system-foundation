"""Strict environment configuration for the Foundation API process.

Configuration errors are raised as :class:`ApiConfigurationError` with safe
messages; secret values and pin material are never included in errors or repr.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from foundation_core.config import ConfigError, CoreConfig, load_config
from foundation_core.identity.config import OidcConfig, OidcConfigurationError, load_oidc_config
from foundation_core.trust import TrustError, load_protected_pin_file


API_PROFILES = frozenset({"isolated-test", "production"})
TENANT_ID = re.compile(r"^[a-z][a-z0-9-]{0,55}$", re.ASCII)
CANONICAL_ID = re.compile(r"^[a-z][a-z0-9_-]{0,127}$", re.ASCII)
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:%-]{0,252}$", re.ASCII)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_PLACEHOLDER = re.compile(r"(?i)(?:change[_-]?me|replace[_-]?me|placeholder|^<.*>$)")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_PIN_FIELDS = frozenset(
    {
        "trust_domain",
        "root_id",
        "min_root_revision",
        "root_digest",
        "public_key_jwk",
        "public_key_thumbprint",
    }
)


class ApiConfigurationError(ValueError):
    """API configuration is missing, unsafe, or internally inconsistent."""


@dataclass(frozen=True)
class ApiConfig:
    profile: str
    bind_host: str
    bind_port: int
    tenant_id: str
    api_audience: str
    admin_client_ids: tuple[str, ...]
    trust_domain: str
    root_pin_file: Path
    root_pin: Mapping[str, Any] = field(repr=False, compare=False)
    min_trust_revision: int
    request_timeout_ms: int
    oidc: OidcConfig = field(repr=False)
    db: CoreConfig = field(repr=False)

    def redacted(self) -> dict[str, object]:
        return {
            "profile": self.profile,
            "bind_host": self.bind_host,
            "bind_port": self.bind_port,
            "tenant_id": self.tenant_id,
            "api_audience": self.api_audience,
            "admin_client_ids": list(self.admin_client_ids),
            "trust_domain": self.trust_domain,
            "root_pin_file": str(self.root_pin_file),
            "min_trust_revision": self.min_trust_revision,
            "request_timeout_ms": self.request_timeout_ms,
            "oidc": self.oidc.redacted(),
            "db": self.db.redacted(),
        }


def _single_line(name: str, value: object, *, maximum: int = 2048) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > maximum
        or _CONTROL.search(value)
    ):
        raise ApiConfigurationError(f"{name} must be a bounded single-line value")
    if _PLACEHOLDER.search(value):
        raise ApiConfigurationError(f"{name} contains a placeholder value")
    return value


def _required(env: Mapping[str, str], name: str) -> str:
    value = env.get(name)
    if value is None:
        raise ApiConfigurationError(f"{name} is required")
    return _single_line(name, value)


def _bounded_int(env: Mapping[str, str], name: str, *, default: int, minimum: int, maximum: int) -> int:
    raw = env.get(name)
    if raw is None:
        return default
    if not re.fullmatch(r"[0-9]{1,9}", raw):
        raise ApiConfigurationError(f"{name} must be a base-10 integer")
    value = int(raw)
    if not minimum <= value <= maximum:
        raise ApiConfigurationError(f"{name} must be between {minimum} and {maximum}")
    return value


def _uint64(name: str, raw: str) -> int:
    if re.fullmatch(r"(?:0|[1-9][0-9]{0,19})", raw) is None:
        raise ApiConfigurationError(f"{name} must be a canonical uint64 string")
    value = int(raw)
    if value > 18_446_744_073_709_551_615:
        raise ApiConfigurationError(f"{name} is outside the uint64 range")
    return value


def _load_pin(path_text: str, *, trust_domain: str) -> dict[str, Any]:
    if not path_text.startswith("/") or ".." in Path(path_text).parts or _CONTROL.search(path_text):
        raise ApiConfigurationError("FOUNDATION_API_ROOT_PIN_FILE must be an absolute clean path")
    try:
        pin = load_protected_pin_file(path_text)
    except TrustError:
        raise ApiConfigurationError("root pin file is unavailable, unsafe, or malformed") from None
    if set(pin) != _PIN_FIELDS:
        raise ApiConfigurationError("root pin file must contain exactly the six closed BootstrapTrustPin fields")
    for value in pin.values():
        if isinstance(value, str) and _PLACEHOLDER.search(value):
            raise ApiConfigurationError("root pin file contains a placeholder value")
    if pin.get("trust_domain") != trust_domain:
        raise ApiConfigurationError("root pin trust_domain differs from FOUNDATION_API_TRUST_DOMAIN")
    min_revision = pin.get("min_root_revision")
    if not isinstance(min_revision, str) or re.fullmatch(r"(?:0|[1-9][0-9]{0,19})", min_revision) is None:
        raise ApiConfigurationError("root pin min_root_revision is not a canonical uint64 string")
    return pin


def _check_profile_urls(profile: str, oidc: OidcConfig) -> None:
    urls = [oidc.issuer, oidc.discovery_url]
    if oidc.jwks_url is not None:
        urls.append(oidc.jwks_url)
    for url in urls:
        if url is None:
            continue
        scheme, _, rest = url.partition("://")
        host = rest.split("/", 1)[0].split(":", 1)[0].lower().strip("[]")
        if profile == "production":
            if scheme.lower() != "https":
                raise ApiConfigurationError("production profile requires HTTPS OIDC URLs")
            if host in _LOOPBACK_HOSTS:
                raise ApiConfigurationError("production profile rejects loopback OIDC URLs")
        elif scheme.lower() == "http" and host not in _LOOPBACK_HOSTS:
            raise ApiConfigurationError("isolated-test profile only allows loopback HTTP OIDC URLs")


def _load_db(env: Mapping[str, str]) -> CoreConfig:
    values = dict(env)
    values.setdefault("FOUNDATION_MIGRATIONS_DIR", str(Path.cwd() / "core" / "migrations"))
    try:
        db = load_config(values)
    except ConfigError as error:
        raise ApiConfigurationError(str(error)) from None
    if db.db_user != "foundation_core_app":
        raise ApiConfigurationError("FOUNDATION_DB_USER must be foundation_core_app for the Foundation API")
    return db


def load_api_config(env: Mapping[str, str] | None = None) -> ApiConfig:
    values = os.environ if env is None else env
    profile = _required(values, "FOUNDATION_API_PROFILE")
    if profile not in API_PROFILES:
        raise ApiConfigurationError("FOUNDATION_API_PROFILE must be isolated-test or production")

    bind_host = _single_line("FOUNDATION_API_BIND_HOST", values.get("FOUNDATION_API_BIND_HOST", "127.0.0.1"))
    if _HOST.fullmatch(bind_host) is None:
        raise ApiConfigurationError("FOUNDATION_API_BIND_HOST is not a valid host")
    if profile == "isolated-test" and bind_host not in _LOOPBACK_HOSTS:
        raise ApiConfigurationError("FOUNDATION_API_BIND_HOST must be loopback in isolated-test")
    bind_port = _bounded_int(values, "FOUNDATION_API_PORT", default=8080, minimum=1, maximum=65535)

    tenant_id = _required(values, "FOUNDATION_API_TENANT_ID")
    if TENANT_ID.fullmatch(tenant_id) is None:
        raise ApiConfigurationError("FOUNDATION_API_TENANT_ID must be a canonical tenant id")

    try:
        oidc = load_oidc_config(values)
    except OidcConfigurationError as error:
        raise ApiConfigurationError(str(error)) from None
    _check_profile_urls(profile, oidc)

    api_audience = _required(values, "FOUNDATION_API_API_AUDIENCE")
    if any(char.isspace() for char in api_audience) or len(api_audience) > 512:
        raise ApiConfigurationError("FOUNDATION_API_API_AUDIENCE must be a single audience value")
    if api_audience not in oidc.allowed_audiences:
        raise ApiConfigurationError("FOUNDATION_API_API_AUDIENCE must be in FOUNDATION_OIDC_ALLOWED_AUDIENCES")

    admin_raw = values.get("FOUNDATION_API_ADMIN_CLIENT_IDS")
    if admin_raw is None or admin_raw.strip() == "":
        raise ApiConfigurationError("FOUNDATION_API_ADMIN_CLIENT_IDS is required and must be non-empty")
    admin_client_ids = tuple(item.strip() for item in admin_raw.split(","))
    if len(admin_client_ids) > 256 or any(not item for item in admin_client_ids):
        raise ApiConfigurationError("FOUNDATION_API_ADMIN_CLIENT_IDS contains an empty or excessive value")
    if any(CANONICAL_ID.fullmatch(item) is None for item in admin_client_ids):
        raise ApiConfigurationError("FOUNDATION_API_ADMIN_CLIENT_IDS contains an invalid identifier")
    if len(set(admin_client_ids)) != len(admin_client_ids):
        raise ApiConfigurationError("FOUNDATION_API_ADMIN_CLIENT_IDS must be unique")

    trust_domain = _required(values, "FOUNDATION_API_TRUST_DOMAIN")
    if CANONICAL_ID.fullmatch(trust_domain) is None:
        raise ApiConfigurationError("FOUNDATION_API_TRUST_DOMAIN must be a canonical id")
    root_pin_file = Path(_required(values, "FOUNDATION_API_ROOT_PIN_FILE"))
    root_pin = _load_pin(str(root_pin_file), trust_domain=trust_domain)
    min_trust_revision = _uint64(
        "FOUNDATION_API_MIN_TRUST_REVISION", _required(values, "FOUNDATION_API_MIN_TRUST_REVISION")
    )
    request_timeout_ms = _bounded_int(
        values, "FOUNDATION_API_REQUEST_TIMEOUT_MS", default=5000, minimum=100, maximum=30000
    )

    return ApiConfig(
        profile=profile,
        bind_host=bind_host,
        bind_port=bind_port,
        tenant_id=tenant_id,
        api_audience=api_audience,
        admin_client_ids=admin_client_ids,
        trust_domain=trust_domain,
        root_pin_file=root_pin_file,
        root_pin=root_pin,
        min_trust_revision=min_trust_revision,
        request_timeout_ms=request_timeout_ms,
        oidc=oidc,
        db=_load_db(values),
    )


__all__ = ["API_PROFILES", "ApiConfig", "ApiConfigurationError", "load_api_config"]
