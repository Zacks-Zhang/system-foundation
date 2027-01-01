from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Mapping, cast

from foundation_core.config import ConfigError, CoreConfig, load_config
from foundation_core.policy.errors import PolicyError
from foundation_core.policy.models import (
    COMPILER_VERSION,
    ID,
    CompilerIdentity,
    parse_revision,
)


PolicyProfile = Literal["isolated-local", "production"]
POLICY_PROFILES = frozenset({"isolated-local", "production"})
POLICY_DB_USERS = frozenset({"foundation_core_app"})
UINT64 = re.compile(r"^(?:0|[1-9][0-9]{0,19})$", re.ASCII)
DEFAULT_MAX_BUNDLE_BYTES = 16_777_216
DEFAULT_MAX_WINDOW_MS = 2_592_000_000
DEFAULT_MAX_STALE_MS = 300_000
DEFAULT_MAX_RULES = 4096
DEFAULT_MAX_EFFECTIVE_ACTIONS = 4096
MIN_BUNDLE_BYTES = 2048
MAX_BUNDLE_BYTES = 16_777_216
MIN_WINDOW_MS = 60_000
MAX_WINDOW_MS = 31_536_000_000
MAX_STALE_BOUND = 300_000
MAX_RULES_BOUND = 4096
MAX_EFFECTIVE_ACTIONS_BOUND = 4096


def _configuration(message: str) -> PolicyError:
    return PolicyError("configuration_error", message)


@dataclass(frozen=True)
class PolicyLimits:
    max_bundle_bytes: int = DEFAULT_MAX_BUNDLE_BYTES
    max_window_ms: int = DEFAULT_MAX_WINDOW_MS
    max_stale_ms: int = DEFAULT_MAX_STALE_MS
    max_rules: int = DEFAULT_MAX_RULES
    max_effective_actions: int = DEFAULT_MAX_EFFECTIVE_ACTIONS

    def __post_init__(self) -> None:
        bounds = (
            ("max_bundle_bytes", MIN_BUNDLE_BYTES, MAX_BUNDLE_BYTES),
            ("max_window_ms", MIN_WINDOW_MS, MAX_WINDOW_MS),
            ("max_stale_ms", 0, MAX_STALE_BOUND),
            ("max_rules", 0, MAX_RULES_BOUND),
            ("max_effective_actions", 0, MAX_EFFECTIVE_ACTIONS_BOUND),
        )
        for name, minimum, maximum in bounds:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                raise _configuration(f"policy limit {name} must be between {minimum} and {maximum}")

    def as_dict(self) -> dict[str, int]:
        return {
            "max_bundle_bytes": self.max_bundle_bytes,
            "max_window_ms": self.max_window_ms,
            "max_stale_ms": self.max_stale_ms,
            "max_rules": self.max_rules,
            "max_effective_actions": self.max_effective_actions,
        }


def _validated_kid(name: str, value: str) -> str:
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise _configuration(f"{name} must be a canonical Foundation id")
    return value


def load_profile(env: Mapping[str, str] | None = None) -> PolicyProfile:
    values = os.environ if env is None else env
    profile = values.get("FOUNDATION_POLICY_PROFILE")
    if profile not in POLICY_PROFILES:
        raise _configuration(
            "FOUNDATION_POLICY_PROFILE must be explicitly set to isolated-local or production"
        )
    return cast(PolicyProfile, profile)


@dataclass(frozen=True)
class PolicyConfig:
    db: CoreConfig
    profile: PolicyProfile
    trust_domain: str
    compiler: CompilerIdentity
    content_signer_key_file: Path | None = field(repr=False, default=None)
    content_signer_kid: str | None = None
    attestation_signer_key_file: Path | None = field(repr=False, default=None)
    attestation_signer_kid: str | None = None
    limits: PolicyLimits = field(default_factory=PolicyLimits)

    def __post_init__(self) -> None:
        if self.profile not in POLICY_PROFILES:
            raise _configuration("unsupported Foundation policy profile")
        if self.db.db_user not in POLICY_DB_USERS:
            raise _configuration("policy operations require FOUNDATION_DB_USER=foundation_core_app")
        if not isinstance(self.trust_domain, str) or not ID.fullmatch(self.trust_domain):
            raise _configuration("policy trust_domain must be a canonical Foundation id")
        if not isinstance(self.compiler, CompilerIdentity):
            raise _configuration("policy compiler identity is invalid")
        if not isinstance(self.limits, PolicyLimits):
            raise _configuration("policy limits are invalid")
        if (self.content_signer_key_file is None) != (self.content_signer_kid is None):
            raise _configuration("content signer key file and kid must be configured together")
        if (self.attestation_signer_key_file is None) != (self.attestation_signer_kid is None):
            raise _configuration("attestation signer key file and kid must be configured together")
        if self.content_signer_kid is not None:
            _validated_kid("FOUNDATION_POLICY_CONTENT_SIGNER_KID", self.content_signer_kid)
        if self.attestation_signer_kid is not None:
            _validated_kid("FOUNDATION_POLICY_ATTESTATION_SIGNER_KID", self.attestation_signer_kid)
        configured = self.content_signer_key_file is not None or self.attestation_signer_key_file is not None
        if self.profile == "production" and configured:
            raise _configuration(
                "production policy signing is fail-closed: no KMS/HSM adapter is implemented"
            )
        if self.profile == "isolated-local" and (
            self.content_signer_key_file is None or self.attestation_signer_key_file is None
        ):
            raise _configuration(
                "isolated-local policy configuration requires content and attestation signer key files and kids"
            )

    @property
    def db_user(self) -> str:
        return self.db.db_user

    def redacted(self) -> dict[str, object]:
        return {
            "profile": self.profile,
            "trust_domain": self.trust_domain,
            "compiler": {
                "owner": self.compiler.owner,
                "version": self.compiler.version,
                "revision": str(self.compiler.revision),
            },
            "content_signer_kid": self.content_signer_kid,
            "attestation_signer_kid": self.attestation_signer_kid,
            "limits": self.limits.as_dict(),
            "db": self.db.redacted(),
        }


def _optional_signer(
    values: Mapping[str, str], *, file_env: str, kid_env: str
) -> tuple[Path | None, str | None]:
    raw_file = values.get(file_env)
    raw_kid = values.get(kid_env)
    if raw_file is None and raw_kid is None:
        return None, None
    if raw_file is None or raw_kid is None:
        raise _configuration(f"{file_env} and {kid_env} must be configured together")
    if not raw_file or raw_file != raw_file.strip():
        raise _configuration(f"{file_env} must be a non-empty path")
    return Path(os.path.abspath(os.path.expanduser(raw_file))), _validated_kid(kid_env, raw_kid)


def _bounded_env(
    values: Mapping[str, str], name: str, *, default: int, minimum: int, maximum: int
) -> int:
    raw = values.get(name)
    if raw is None:
        return default
    if not UINT64.fullmatch(raw):
        raise _configuration(f"{name} must be a base-10 integer")
    value = int(raw)
    if not minimum <= value <= maximum:
        raise _configuration(f"{name} must be between {minimum} and {maximum}")
    return value


def load_policy_config(env: Mapping[str, str] | None = None) -> PolicyConfig:
    values = os.environ if env is None else env
    profile = load_profile(values)
    user = values.get("FOUNDATION_DB_USER")
    if user not in POLICY_DB_USERS:
        raise _configuration("FOUNDATION_DB_USER must be foundation_core_app for policy operations")
    if "FOUNDATION_DB_PASSWORD" in values:
        raise _configuration("plaintext FOUNDATION_DB_PASSWORD is forbidden")
    try:
        db = load_config(values)
    except ConfigError as error:
        raise _configuration(str(error)) from None
    trust_domain = values.get("FOUNDATION_POLICY_TRUST_DOMAIN")
    if trust_domain is None or not ID.fullmatch(trust_domain):
        raise _configuration("FOUNDATION_POLICY_TRUST_DOMAIN must be a canonical Foundation id")
    owner = values.get("FOUNDATION_POLICY_COMPILER_OWNER")
    if owner is None or not ID.fullmatch(owner):
        raise _configuration("FOUNDATION_POLICY_COMPILER_OWNER must be a canonical Foundation id")
    version = values.get("FOUNDATION_POLICY_COMPILER_VERSION")
    if version != COMPILER_VERSION:
        raise _configuration(f"FOUNDATION_POLICY_COMPILER_VERSION must be {COMPILER_VERSION}")
    revision_raw = values.get("FOUNDATION_POLICY_COMPILER_REVISION")
    if revision_raw is None:
        raise _configuration("FOUNDATION_POLICY_COMPILER_REVISION is required")
    try:
        revision = parse_revision(revision_raw, "FOUNDATION_POLICY_COMPILER_REVISION", minimum=1)
    except PolicyError as error:
        raise _configuration(str(error)) from None
    content_file, content_kid = _optional_signer(
        values,
        file_env="FOUNDATION_POLICY_CONTENT_SIGNER_KEY_FILE",
        kid_env="FOUNDATION_POLICY_CONTENT_SIGNER_KID",
    )
    attestation_file, attestation_kid = _optional_signer(
        values,
        file_env="FOUNDATION_POLICY_ATTESTATION_SIGNER_KEY_FILE",
        kid_env="FOUNDATION_POLICY_ATTESTATION_SIGNER_KID",
    )
    limits = PolicyLimits(
        max_bundle_bytes=_bounded_env(
            values,
            "FOUNDATION_POLICY_MAX_BUNDLE_BYTES",
            default=DEFAULT_MAX_BUNDLE_BYTES,
            minimum=MIN_BUNDLE_BYTES,
            maximum=MAX_BUNDLE_BYTES,
        ),
        max_window_ms=_bounded_env(
            values,
            "FOUNDATION_POLICY_MAX_WINDOW_MS",
            default=DEFAULT_MAX_WINDOW_MS,
            minimum=MIN_WINDOW_MS,
            maximum=MAX_WINDOW_MS,
        ),
        max_stale_ms=_bounded_env(
            values,
            "FOUNDATION_POLICY_MAX_STALE_MS",
            default=DEFAULT_MAX_STALE_MS,
            minimum=0,
            maximum=MAX_STALE_BOUND,
        ),
        max_rules=_bounded_env(
            values,
            "FOUNDATION_POLICY_MAX_RULES",
            default=DEFAULT_MAX_RULES,
            minimum=0,
            maximum=MAX_RULES_BOUND,
        ),
        max_effective_actions=_bounded_env(
            values,
            "FOUNDATION_POLICY_MAX_EFFECTIVE_ACTIONS",
            default=DEFAULT_MAX_EFFECTIVE_ACTIONS,
            minimum=0,
            maximum=MAX_EFFECTIVE_ACTIONS_BOUND,
        ),
    )
    return PolicyConfig(
        db=db,
        profile=profile,
        trust_domain=trust_domain,
        compiler=CompilerIdentity(owner=owner, version=version, revision=revision),
        content_signer_key_file=content_file,
        content_signer_kid=content_kid,
        attestation_signer_key_file=attestation_file,
        attestation_signer_kid=attestation_kid,
        limits=limits,
    )
