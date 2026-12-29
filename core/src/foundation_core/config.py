from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping


_REQUIRED_ENV = (
    "FOUNDATION_DB_HOST",
    "FOUNDATION_DB_PORT",
    "FOUNDATION_DB_NAME",
    "FOUNDATION_DB_USER",
    "FOUNDATION_DB_PASSWORD_FILE",
    "FOUNDATION_DB_SSLMODE",
    "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS",
    "FOUNDATION_DB_STATEMENT_TIMEOUT_MS",
    "FOUNDATION_MIGRATIONS_DIR",
)
_PLACEHOLDER = re.compile(r"(?i)(?:change[_-]?me|replace[_-]?me|placeholder|^<.*>$)")
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:%-]{0,252}$")
_IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_SSL_MODES = frozenset({"disable", "allow", "prefer", "require", "verify-ca", "verify-full"})
_DB_USERS = frozenset({"foundation_migrator", "foundation_core_app"})


class ConfigError(ValueError):
    """Configuration is missing or unsafe; messages never include secret values."""


@dataclass(frozen=True)
class CoreConfig:
    db_host: str
    db_port: int
    db_name: str
    db_user: str
    db_password: str = field(repr=False)
    db_password_file: Path = field(repr=False)
    db_sslmode: str
    connect_timeout_seconds: int
    statement_timeout_ms: int
    migrations_dir: Path

    def redacted(self) -> dict[str, object]:
        return {
            "db_host": self.db_host,
            "db_port": self.db_port,
            "db_name": self.db_name,
            "db_user": self.db_user,
            "db_password": "[REDACTED]",
            "db_sslmode": self.db_sslmode,
            "connect_timeout_seconds": self.connect_timeout_seconds,
            "statement_timeout_ms": self.statement_timeout_ms,
            "migrations_dir": str(self.migrations_dir),
        }


def _validated_text(name: str, value: str) -> str:
    if not value or value != value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ConfigError(f"{name} must be a non-empty single-line value")
    if _PLACEHOLDER.search(value):
        raise ConfigError(f"{name} contains a placeholder")
    return value


def _required(env: Mapping[str, str], name: str) -> str:
    value = env.get(name)
    if value is None:
        raise ConfigError(f"{name} is required")
    return _validated_text(name, value)


def _bounded_int(name: str, raw: str, *, minimum: int, maximum: int) -> int:
    if not re.fullmatch(r"[0-9]+", raw):
        raise ConfigError(f"{name} must be a base-10 integer")
    value = int(raw)
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}")
    return value


def _read_password_file(path: Path) -> str:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise ConfigError("password file is not readable") from error
    if not stat.S_ISREG(metadata.st_mode):
        raise ConfigError("password file must be a regular file")
    if metadata.st_mode & 0o077:
        raise ConfigError("password file permissions must deny group and other access")
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise ConfigError("password file is not readable") from error
    if not raw or len(raw) > 4096:
        raise ConfigError("password file must contain between 1 and 4096 bytes")
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    if not raw or any(byte in raw for byte in (0, 10, 13)):
        raise ConfigError("password file must contain one non-empty line")
    try:
        password = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ConfigError("password file must contain UTF-8 text") from error
    if _PLACEHOLDER.search(password):
        raise ConfigError("password file contains a placeholder")
    return password


def load_config(env: Mapping[str, str] | None = None) -> CoreConfig:
    values = os.environ if env is None else env
    if "FOUNDATION_DB_PASSWORD" in values:
        raise ConfigError("FOUNDATION_DB_PASSWORD is forbidden; use FOUNDATION_DB_PASSWORD_FILE")
    missing = [name for name in _REQUIRED_ENV if name not in values]
    if missing:
        raise ConfigError(f"missing required configuration: {', '.join(missing)}")

    host = _required(values, "FOUNDATION_DB_HOST")
    if not _HOST.fullmatch(host):
        raise ConfigError("FOUNDATION_DB_HOST is not a valid network host")
    db_name = _required(values, "FOUNDATION_DB_NAME")
    db_user = _required(values, "FOUNDATION_DB_USER")
    for name, value in (("FOUNDATION_DB_NAME", db_name), ("FOUNDATION_DB_USER", db_user)):
        if not _IDENTIFIER.fullmatch(value):
            raise ConfigError(f"{name} is not a valid PostgreSQL identifier")
    if db_user not in _DB_USERS:
        raise ConfigError("FOUNDATION_DB_USER must be foundation_migrator or foundation_core_app")
    sslmode = _required(values, "FOUNDATION_DB_SSLMODE")
    if sslmode not in _SSL_MODES:
        raise ConfigError("FOUNDATION_DB_SSLMODE is not in the explicit libpq allowlist")
    password_file = Path(os.path.abspath(os.path.expanduser(_required(values, "FOUNDATION_DB_PASSWORD_FILE"))))
    migrations_dir = Path(_required(values, "FOUNDATION_MIGRATIONS_DIR")).expanduser().resolve()
    return CoreConfig(
        db_host=host,
        db_port=_bounded_int(_required(values, "FOUNDATION_DB_PORT"), values["FOUNDATION_DB_PORT"], minimum=1, maximum=65535),
        db_name=db_name,
        db_user=db_user,
        db_password=_read_password_file(password_file),
        db_password_file=password_file,
        db_sslmode=sslmode,
        connect_timeout_seconds=_bounded_int(
            "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS",
            values["FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS"],
            minimum=1,
            maximum=300,
        ),
        statement_timeout_ms=_bounded_int(
            "FOUNDATION_DB_STATEMENT_TIMEOUT_MS",
            values["FOUNDATION_DB_STATEMENT_TIMEOUT_MS"],
            minimum=1,
            maximum=600_000,
        ),
        migrations_dir=migrations_dir,
    )
