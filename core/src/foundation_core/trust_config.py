from __future__ import annotations

import os
from dataclasses import dataclass, replace
from typing import Literal, Mapping, cast

from foundation_core.config import ConfigError, CoreConfig, load_config
from foundation_core.trust import TrustError


TrustProfile = Literal["isolated-local", "production"]
TRUST_PROFILES = frozenset({"isolated-local", "production"})
TRUST_DB_USERS = frozenset({"foundation_core_app", "foundation_trust_publisher"})
READER_PASSWORD_FILE_ENV = "FOUNDATION_TRUST_READER_PASSWORD_FILE"


def load_profile(env: Mapping[str, str] | None = None) -> TrustProfile:
    values = os.environ if env is None else env
    profile = values.get("FOUNDATION_TRUST_PROFILE")
    if profile not in TRUST_PROFILES:
        raise TrustError(
            "configuration_error",
            "FOUNDATION_TRUST_PROFILE must be explicitly set to isolated-local or production",
        )
    return cast(TrustProfile, profile)


@dataclass(frozen=True)
class TrustConfig:
    db: CoreConfig
    profile: TrustProfile

    def __post_init__(self) -> None:
        if self.profile not in TRUST_PROFILES:
            raise TrustError("configuration_error", "unsupported Foundation trust profile")
        if self.db.db_user not in TRUST_DB_USERS:
            raise TrustError(
                "configuration_error",
                "trust database user must be foundation_core_app or foundation_trust_publisher",
            )

    @property
    def db_user(self) -> str:
        return self.db.db_user

    def redacted(self) -> dict[str, object]:
        return {"profile": self.profile, **self.db.redacted()}


def _core_from_env(values: Mapping[str, str], *, user: str, password_file_env: str = "FOUNDATION_DB_PASSWORD_FILE") -> CoreConfig:
    substituted = dict(values)
    substituted["FOUNDATION_DB_USER"] = "foundation_core_app"
    substituted["FOUNDATION_DB_PASSWORD_FILE"] = substituted.get(password_file_env, "")
    try:
        parsed = load_config(substituted)
    except ConfigError as error:
        raise TrustError("configuration_error", str(error)) from None
    return parsed if user == "foundation_core_app" else replace(parsed, db_user=user)


def load_trust_config(env: Mapping[str, str] | None = None) -> TrustConfig:
    values = os.environ if env is None else env
    profile = load_profile(values)
    user = values.get("FOUNDATION_DB_USER")
    if user not in TRUST_DB_USERS:
        raise TrustError(
            "configuration_error",
            "FOUNDATION_DB_USER must be foundation_core_app or foundation_trust_publisher for trust operations",
        )
    if "FOUNDATION_DB_PASSWORD" in values:
        raise TrustError("configuration_error", "plaintext FOUNDATION_DB_PASSWORD is forbidden")
    return TrustConfig(db=_core_from_env(values, user=user), profile=profile)


def load_reader_config(env: Mapping[str, str] | None = None) -> TrustConfig:
    values = os.environ if env is None else env
    profile = load_profile(values)
    if "FOUNDATION_TRUST_READER_PASSWORD" in values:
        raise TrustError("configuration_error", "plaintext reader passwords are forbidden")
    if not values.get(READER_PASSWORD_FILE_ENV):
        raise TrustError(
            "configuration_error",
            f"{READER_PASSWORD_FILE_ENV} is required for app-role trust readback",
        )
    db = _core_from_env(
        values,
        user="foundation_core_app",
        password_file_env=READER_PASSWORD_FILE_ENV,
    )
    return TrustConfig(db=db, profile=profile)
