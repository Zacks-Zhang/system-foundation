from __future__ import annotations

import math
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Literal, cast
from urllib.parse import SplitResult, urlsplit

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import parse_json

from foundation_core.config import ConfigError, CoreConfig, load_config
from foundation_core.identity_saga.models import (
    CONTROL,
    ENTITY_ID,
    PLACEHOLDER,
    REALM,
    TENANT_ID,
    SagaError,
    _require_audience,
    _require_identifier,
    _require_issuer,
    _require_text,
)


SagaProfile = Literal["isolated-local", "production"]
SAGA_PROFILES = frozenset({"isolated-local", "production"})
SCOPE_CONFIG_ENV = "FOUNDATION_SAGA_SCOPE_CONFIG_FILE"
PROFILE_ENV = "FOUNDATION_SAGA_PROFILE"
SCOPE_CONFIG_SCHEMA = "foundation-core.saga-scope-config.v1"
_MAX_SCOPE_FILE_BYTES = 1_048_576
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _config_error(message: str) -> SagaError:
    return SagaError("configuration_error", message)


@dataclass(frozen=True)
class TenantScopeConfig:
    tenant_id: str
    issuer: str
    realm: str
    admin_base_url: str
    admin_realm: str
    admin_client_id: str
    admin_client_secret: str = field(repr=False)
    admin_client_secret_file: Path = field(repr=False)
    operator_caller_id: str
    evidence_observer: str
    lease_ttl_seconds: int = 30
    max_attempts: int = 3
    retry_base_seconds: int = 1
    retry_max_seconds: int = 60
    deadline_seconds: int = 3600
    admin_timeout_seconds: float = 5.0
    admin_max_response_bytes: int = 1_048_576
    token_cache_ttl_seconds: int = 240
    max_client_pages: int = 20
    max_clients: int = 500

    def __post_init__(self) -> None:
        try:
            _require_identifier(self.tenant_id, "tenant_id", tenant=True)
            issuer = _require_issuer(self.issuer)
            if not isinstance(self.realm, str) or REALM.fullmatch(self.realm) is None:
                raise SagaError("configuration_error", "realm is invalid")
            base_url = _validated_admin_base_url(self.admin_base_url)
            if not isinstance(self.admin_realm, str) or REALM.fullmatch(self.admin_realm) is None:
                raise _config_error("admin_realm is invalid")
            if not isinstance(self.admin_client_id, str) or ENTITY_ID.fullmatch(self.admin_client_id) is None:
                raise _config_error("admin_client_id is invalid")
            _require_identifier(self.operator_caller_id, "operator_caller_id")
            _require_text(self.evidence_observer, "evidence_observer", maximum=256)
        except SagaError as error:
            if error.code == "configuration_error":
                raise
            raise _config_error(str(error)) from None
        if issuer != f"{base_url}/realms/{self.realm}":
            raise _config_error("issuer must equal admin_base_url plus /realms/{realm}")
        _bounded_int("lease_ttl_seconds", self.lease_ttl_seconds, minimum=1, maximum=600)
        _bounded_int("max_attempts", self.max_attempts, minimum=1, maximum=20)
        base = _bounded_int("retry_base_seconds", self.retry_base_seconds, minimum=0, maximum=300)
        maximum = _bounded_int("retry_max_seconds", self.retry_max_seconds, minimum=0, maximum=3600)
        if maximum < base:
            raise _config_error("retry_max_seconds must not be lower than retry_base_seconds")
        _bounded_int("deadline_seconds", self.deadline_seconds, minimum=1, maximum=86_400)
        _bounded_float("admin_timeout_seconds", self.admin_timeout_seconds, minimum=0.5, maximum=30.0)
        _bounded_int("admin_max_response_bytes", self.admin_max_response_bytes, minimum=1024, maximum=16_777_216)
        _bounded_int("token_cache_ttl_seconds", self.token_cache_ttl_seconds, minimum=1, maximum=3600)
        _bounded_int("max_client_pages", self.max_client_pages, minimum=1, maximum=100)
        _bounded_int("max_clients", self.max_clients, minimum=1, maximum=10_000)
        if not isinstance(self.admin_client_secret, str) or not self.admin_client_secret:
            raise _config_error("admin client secret is missing")
        if isinstance(self.admin_client_secret_file, str) or not isinstance(self.admin_client_secret_file, Path):
            raise _config_error("admin_client_secret_file is invalid")

    @property
    def scope_key(self) -> str:
        return f"scope:{self.tenant_id}:{self.realm}"

    def redacted(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "issuer": self.issuer,
            "realm": self.realm,
            "admin_base_url": self.admin_base_url,
            "admin_realm": self.admin_realm,
            "admin_client_id": self.admin_client_id,
            "admin_client_secret": "[REDACTED]",
            "admin_client_secret_file": "[REDACTED]",
            "operator_caller_id": self.operator_caller_id,
            "evidence_observer": self.evidence_observer,
            "lease_ttl_seconds": self.lease_ttl_seconds,
            "max_attempts": self.max_attempts,
            "retry_base_seconds": self.retry_base_seconds,
            "retry_max_seconds": self.retry_max_seconds,
            "deadline_seconds": self.deadline_seconds,
            "admin_timeout_seconds": self.admin_timeout_seconds,
            "admin_max_response_bytes": self.admin_max_response_bytes,
            "token_cache_ttl_seconds": self.token_cache_ttl_seconds,
            "max_client_pages": self.max_client_pages,
            "max_clients": self.max_clients,
        }


@dataclass(frozen=True)
class SagaConfig:
    profile: SagaProfile
    db: CoreConfig
    scopes: tuple[TenantScopeConfig, ...]

    def __post_init__(self) -> None:
        if self.profile not in SAGA_PROFILES:
            raise _config_error("unsupported Foundation saga profile")
        if self.db.db_user != "foundation_core_app":
            raise _config_error("saga operations require FOUNDATION_DB_USER=foundation_core_app")
        if not self.scopes:
            raise _config_error("at least one tenant scope is required")

    @property
    def db_user(self) -> str:
        return self.db.db_user

    def scope_for(self, tenant_id: str) -> TenantScopeConfig | None:
        for scope in self.scopes:
            if scope.tenant_id == tenant_id:
                return scope
        return None

    def redacted(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "db": self.db.redacted(),
            "scopes": [scope.redacted() for scope in self.scopes],
        }


def _bounded_int(name: str, value: object, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise _config_error(f"{name} must be an integer between {minimum} and {maximum}")
    return value


def _bounded_float(name: str, value: object, *, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _config_error(f"{name} must be numeric")
    parsed = float(value)
    if not math.isfinite(parsed) or not minimum <= parsed <= maximum:
        raise _config_error(f"{name} must be between {minimum} and {maximum}")
    return parsed


def _validated_admin_base_url(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise _config_error("admin_base_url is invalid")
    if value != value.strip() or any(char.isspace() for char in value) or "\\" in value or CONTROL.search(value):
        raise _config_error("admin_base_url is invalid")
    if PLACEHOLDER.search(value):
        raise _config_error("admin_base_url is invalid")
    try:
        parts: SplitResult = urlsplit(value)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        parts.port
        username = parts.username
        password = parts.password
    except (ValueError, UnicodeError):
        raise _config_error("admin_base_url is invalid") from None
    if scheme not in {"http", "https"} or not host:
        raise _config_error("admin_base_url must use http(s) and include a host")
    if scheme == "http" and host not in _LOOPBACK_HOSTS:
        raise _config_error("admin_base_url requires HTTPS outside loopback")
    if username is not None or password is not None:
        raise _config_error("admin_base_url must not contain userinfo")
    if parts.query or parts.fragment or value.endswith("?") or value.endswith("#"):
        raise _config_error("admin_base_url must not contain a query or fragment")
    if parts.path != "" or value.endswith("/"):
        raise _config_error("admin_base_url must not contain a path")
    return value


def _read_protected_secret_file(path_text: object, label: str) -> tuple[Path, str]:
    if not isinstance(path_text, str) or not path_text or len(path_text) > 4096:
        raise _config_error(f"{label} is invalid")
    if CONTROL.search(path_text) or PLACEHOLDER.search(path_text):
        raise _config_error(f"{label} is invalid")
    if not os.path.isabs(path_text):
        raise _config_error(f"{label} must be an absolute path")
    path = Path(path_text)
    try:
        metadata = path.lstat()
    except OSError:
        raise _config_error(f"{label} is not readable") from None
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise _config_error(f"{label} must be a regular non-symlink file")
    if metadata.st_mode & 0o077:
        raise _config_error(f"{label} permissions must deny group and other access")
    if metadata.st_size <= 0 or metadata.st_size > 4096:
        raise _config_error(f"{label} size is outside the allowed range")
    try:
        raw = path.read_bytes()
    except OSError:
        raise _config_error(f"{label} is not readable") from None
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    if not raw or any(byte in raw for byte in (0, 10, 13)):
        raise _config_error(f"{label} must contain one non-empty line")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _config_error(f"{label} must contain UTF-8 text") from None
    if CONTROL.search(text) or PLACEHOLDER.search(text):
        raise _config_error(f"{label} contains an invalid value")
    return path.resolve(), text


def _read_scope_document(path_value: str) -> dict[str, Any]:
    if not path_value or CONTROL.search(path_value) or PLACEHOLDER.search(path_value):
        raise _config_error("scope configuration path is invalid")
    path = Path(path_value)
    if not path.is_absolute():
        raise _config_error("scope configuration path must be absolute")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise _config_error("scope configuration file is unavailable or is a symbolic link") from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise _config_error("scope configuration must be a regular file")
        if metadata.st_size <= 0 or metadata.st_size > _MAX_SCOPE_FILE_BYTES:
            raise _config_error("scope configuration size is outside the allowed range")
        raw = os.read(descriptor, _MAX_SCOPE_FILE_BYTES + 1)
    except OSError:
        raise _config_error("scope configuration file cannot be read") from None
    finally:
        os.close(descriptor)
    if not raw or len(raw) > _MAX_SCOPE_FILE_BYTES:
        raise _config_error("scope configuration size is outside the allowed range")
    try:
        document = parse_json(raw)
    except ContractError:
        raise _config_error("scope configuration must use strict UTF-8 JSON grammar") from None
    if not isinstance(document, dict):
        raise _config_error("scope configuration must contain one object")
    return document


_SCOPE_KEYS = frozenset(
    {
        "tenant_id",
        "issuer",
        "realm",
        "admin_base_url",
        "admin_realm",
        "admin_client_id",
        "admin_client_secret_file",
        "operator_caller_id",
        "evidence_observer",
        "lease_ttl_seconds",
        "max_attempts",
        "retry_base_seconds",
        "retry_max_seconds",
        "deadline_seconds",
        "admin_timeout_seconds",
        "admin_max_response_bytes",
        "token_cache_ttl_seconds",
        "max_client_pages",
        "max_clients",
    }
)
_SCOPE_REQUIRED = frozenset(
    {
        "tenant_id",
        "issuer",
        "realm",
        "admin_base_url",
        "admin_realm",
        "admin_client_id",
        "admin_client_secret_file",
        "operator_caller_id",
        "evidence_observer",
    }
)
_SCOPE_DEFAULTS = {
    "lease_ttl_seconds": 30,
    "max_attempts": 3,
    "retry_base_seconds": 1,
    "retry_max_seconds": 60,
    "deadline_seconds": 3600,
    "admin_timeout_seconds": 5.0,
    "admin_max_response_bytes": 1_048_576,
    "token_cache_ttl_seconds": 240,
    "max_client_pages": 20,
    "max_clients": 500,
}


def _scope_from_mapping(item: object) -> TenantScopeConfig:
    if not isinstance(item, dict) or not set(item).issubset(_SCOPE_KEYS):
        raise _config_error("tenant scope contains unknown or invalid fields")
    if not _SCOPE_REQUIRED.issubset(item):
        raise _config_error("tenant scope is missing required fields")
    values = dict(_SCOPE_DEFAULTS)
    values.update(item)
    secret_path, secret = _read_protected_secret_file(
        values.pop("admin_client_secret_file"),
        "admin_client_secret_file",
    )
    try:
        return TenantScopeConfig(
            tenant_id=values.pop("tenant_id"),
            issuer=values.pop("issuer"),
            realm=values.pop("realm"),
            admin_base_url=values.pop("admin_base_url"),
            admin_realm=values.pop("admin_realm"),
            admin_client_id=values.pop("admin_client_id"),
            operator_caller_id=values.pop("operator_caller_id"),
            evidence_observer=values.pop("evidence_observer"),
            admin_client_secret_file=secret_path,
            admin_client_secret=secret,
            **values,
        )
    except TypeError:
        raise _config_error("tenant scope contains invalid fields") from None
    except SagaError as error:
        if error.code == "configuration_error":
            raise
        raise _config_error(str(error)) from None


def load_profile(env: Mapping[str, str] | None = None) -> SagaProfile:
    values = os.environ if env is None else env
    profile = values.get(PROFILE_ENV)
    if profile not in SAGA_PROFILES:
        raise _config_error(f"{PROFILE_ENV} must be explicitly set to isolated-local or production")
    return cast(SagaProfile, profile)


def _load_db_config(values: Mapping[str, str]) -> CoreConfig:
    if "FOUNDATION_DB_PASSWORD" in values:
        raise _config_error("plaintext FOUNDATION_DB_PASSWORD is forbidden")
    try:
        db = load_config(values)
    except ConfigError as error:
        raise _config_error(str(error)) from None
    if db.db_user != "foundation_core_app":
        raise _config_error("saga operations require FOUNDATION_DB_USER=foundation_core_app")
    return db


def load_saga_config(env: Mapping[str, str] | None = None) -> SagaConfig:
    values = os.environ if env is None else env
    profile = load_profile(values)
    db = _load_db_config(values)
    scope_path = values.get(SCOPE_CONFIG_ENV)
    if not scope_path:
        raise _config_error(f"{SCOPE_CONFIG_ENV} is required")
    document = _read_scope_document(scope_path)
    if set(document) != {"schema", "scopes"} or document.get("schema") != SCOPE_CONFIG_SCHEMA:
        raise _config_error("scope configuration schema is invalid")
    entries = document.get("scopes")
    if not isinstance(entries, list) or not entries or len(entries) > 64:
        raise _config_error("scope configuration must contain between 1 and 64 scopes")
    scopes = tuple(_scope_from_mapping(entry) for entry in entries)
    tenants: set[str] = set()
    issuers: set[str] = set()
    admins: set[tuple[str, str, str]] = set()
    for scope in scopes:
        if scope.tenant_id in tenants:
            raise _config_error("duplicate tenant scope configuration")
        if scope.issuer in issuers:
            raise _config_error("duplicate issuer scope configuration")
        admin_key = (scope.admin_base_url, scope.admin_realm, scope.admin_client_id)
        if admin_key in admins:
            raise _config_error("tenant scopes must not share an admin client")
        tenants.add(scope.tenant_id)
        issuers.add(scope.issuer)
        admins.add(admin_key)
    return SagaConfig(profile=profile, db=db, scopes=scopes)
