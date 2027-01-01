from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

import pytest

from foundation_contract.snapshot import POLICY_BUNDLE_TYP, TRUST_BUNDLE_TYP
from foundation_core.config import CoreConfig
from foundation_core.policy.config import (
    PolicyConfig,
    PolicyLimits,
    load_policy_config,
    load_profile,
)
from foundation_core.policy.errors import PolicyError
from foundation_core.policy.models import CompilerIdentity
from foundation_core.policy.service import PolicyService
from foundation_core.policy.signing import (
    FilePolicyAttestationSigner,
    FilePolicyContentSigner,
)

from trust_support import make_key


def _base_env(tmp_path: Path) -> tuple[dict[str, str], Path, Path]:
    content_key = make_key(tmp_path, "config-content")
    attestation_key = make_key(tmp_path, "config-attestation")
    password_file = tmp_path / "db-password"
    password_file.write_text("database-password-value\n", encoding="utf-8")
    password_file.chmod(0o600)
    env = {
        "FOUNDATION_DB_HOST": "127.0.0.1",
        "FOUNDATION_DB_PORT": "5432",
        "FOUNDATION_DB_NAME": "foundation_core",
        "FOUNDATION_DB_USER": "foundation_core_app",
        "FOUNDATION_DB_PASSWORD_FILE": str(password_file),
        "FOUNDATION_DB_SSLMODE": "disable",
        "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "10",
        "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": "60000",
        "FOUNDATION_MIGRATIONS_DIR": str(tmp_path),
        "FOUNDATION_POLICY_PROFILE": "isolated-local",
        "FOUNDATION_POLICY_TRUST_DOMAIN": "foundation-policy",
        "FOUNDATION_POLICY_COMPILER_OWNER": "foundation",
        "FOUNDATION_POLICY_COMPILER_VERSION": "rbac-to-policy.v1",
        "FOUNDATION_POLICY_COMPILER_REVISION": "1",
        "FOUNDATION_POLICY_CONTENT_SIGNER_KEY_FILE": str(content_key.path),
        "FOUNDATION_POLICY_CONTENT_SIGNER_KID": "policy-content-1",
        "FOUNDATION_POLICY_ATTESTATION_SIGNER_KEY_FILE": str(attestation_key.path),
        "FOUNDATION_POLICY_ATTESTATION_SIGNER_KID": "policy-attestation-1",
    }
    return env, content_key.path, attestation_key.path


def test_load_profile_requires_explicit_profile() -> None:
    with pytest.raises(PolicyError) as error:
        load_profile({})
    assert error.value.code == "configuration_error"
    with pytest.raises(PolicyError):
        load_profile({"FOUNDATION_POLICY_PROFILE": "staging"})
    assert load_profile({"FOUNDATION_POLICY_PROFILE": "isolated-local"}) == "isolated-local"
    assert load_profile({"FOUNDATION_POLICY_PROFILE": "production"}) == "production"


def test_load_policy_config_isolated_local_defaults_and_redaction(tmp_path: Path) -> None:
    env, content_path, attestation_path = _base_env(tmp_path)
    config = load_policy_config(env)
    assert config.profile == "isolated-local"
    assert config.db_user == "foundation_core_app"
    assert config.trust_domain == "foundation-policy"
    assert config.compiler == CompilerIdentity("foundation", "rbac-to-policy.v1", 1)
    assert config.content_signer_key_file == content_path
    assert config.attestation_signer_key_file == attestation_path
    assert config.limits == PolicyLimits()
    redacted = config.redacted()
    encoded = json.dumps(redacted, sort_keys=True)
    assert "database-password-value" not in encoded
    assert redacted["db"]["db_password"] == "[REDACTED]"
    assert redacted["content_signer_kid"] == "policy-content-1"
    assert redacted["attestation_signer_kid"] == "policy-attestation-1"
    assert redacted["limits"] == {
        "max_bundle_bytes": 16_777_216,
        "max_window_ms": 2_592_000_000,
        "max_stale_ms": 300_000,
        "max_rules": 4096,
        "max_effective_actions": 4096,
    }


def test_load_policy_config_production_is_signing_fail_closed(tmp_path: Path) -> None:
    env, _, _ = _base_env(tmp_path)
    production = dict(env)
    production["FOUNDATION_POLICY_PROFILE"] = "production"
    for name in (
        "FOUNDATION_POLICY_CONTENT_SIGNER_KEY_FILE",
        "FOUNDATION_POLICY_CONTENT_SIGNER_KID",
        "FOUNDATION_POLICY_ATTESTATION_SIGNER_KEY_FILE",
        "FOUNDATION_POLICY_ATTESTATION_SIGNER_KID",
    ):
        production.pop(name)
    config = load_policy_config(production)
    assert config.profile == "production"
    service = PolicyService(config)
    with pytest.raises(PolicyError) as error:
        service.compile({})
    assert error.value.code == "configuration_error"
    with pytest.raises(PolicyError) as error:
        service.publish({})
    assert error.value.code == "configuration_error"

    with_files = dict(production)
    with_files["FOUNDATION_POLICY_CONTENT_SIGNER_KEY_FILE"] = env["FOUNDATION_POLICY_CONTENT_SIGNER_KEY_FILE"]
    with_files["FOUNDATION_POLICY_CONTENT_SIGNER_KID"] = env["FOUNDATION_POLICY_CONTENT_SIGNER_KID"]
    with pytest.raises(PolicyError) as error:
        load_policy_config(with_files)
    assert error.value.code == "configuration_error"


def test_load_policy_config_bounded_limits_override(tmp_path: Path) -> None:
    env, _, _ = _base_env(tmp_path)
    env.update(
        {
            "FOUNDATION_POLICY_MAX_BUNDLE_BYTES": "4096",
            "FOUNDATION_POLICY_MAX_WINDOW_MS": "60000",
            "FOUNDATION_POLICY_MAX_STALE_MS": "1000",
            "FOUNDATION_POLICY_MAX_RULES": "8",
            "FOUNDATION_POLICY_MAX_EFFECTIVE_ACTIONS": "4",
        }
    )
    config = load_policy_config(env)
    assert config.limits == PolicyLimits(
        max_bundle_bytes=4096,
        max_window_ms=60_000,
        max_stale_ms=1000,
        max_rules=8,
        max_effective_actions=4,
    )


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("FOUNDATION_POLICY_PROFILE", ""),
        ("FOUNDATION_POLICY_PROFILE", "development"),
        ("FOUNDATION_DB_USER", "foundation_migrator"),
        ("FOUNDATION_DB_USER", "foundation_trust_publisher"),
        ("FOUNDATION_DB_PASSWORD", "plaintext"),
        ("FOUNDATION_POLICY_TRUST_DOMAIN", "Bad Domain"),
        ("FOUNDATION_POLICY_COMPILER_OWNER", "Bad Owner"),
        ("FOUNDATION_POLICY_COMPILER_VERSION", "rbac-to-policy.v2"),
        ("FOUNDATION_POLICY_COMPILER_REVISION", "0"),
        ("FOUNDATION_POLICY_COMPILER_REVISION", "-1"),
        ("FOUNDATION_POLICY_COMPILER_REVISION", "18446744073709551616"),
        ("FOUNDATION_POLICY_COMPILER_REVISION", "abc"),
        ("FOUNDATION_POLICY_CONTENT_SIGNER_KID", "Bad Kid"),
        ("FOUNDATION_POLICY_MAX_BUNDLE_BYTES", "1024"),
        ("FOUNDATION_POLICY_MAX_WINDOW_MS", "59999"),
        ("FOUNDATION_POLICY_MAX_STALE_MS", "300001"),
        ("FOUNDATION_POLICY_MAX_RULES", "4097"),
        ("FOUNDATION_POLICY_MAX_EFFECTIVE_ACTIONS", "4097"),
        ("FOUNDATION_POLICY_MAX_RULES", "abc"),
    ],
)
def test_load_policy_config_rejects_invalid_values(tmp_path: Path, name: str, value: str) -> None:
    env, _, _ = _base_env(tmp_path)
    env[name] = value
    with pytest.raises(PolicyError) as error:
        load_policy_config(env)
    assert error.value.code == "configuration_error"


@pytest.mark.parametrize(
    "removed",
    [
        "FOUNDATION_POLICY_PROFILE",
        "FOUNDATION_POLICY_TRUST_DOMAIN",
        "FOUNDATION_POLICY_COMPILER_OWNER",
        "FOUNDATION_POLICY_COMPILER_VERSION",
        "FOUNDATION_POLICY_COMPILER_REVISION",
        "FOUNDATION_POLICY_CONTENT_SIGNER_KEY_FILE",
        "FOUNDATION_POLICY_CONTENT_SIGNER_KID",
        "FOUNDATION_POLICY_ATTESTATION_SIGNER_KEY_FILE",
        "FOUNDATION_POLICY_ATTESTATION_SIGNER_KID",
        "FOUNDATION_DB_PASSWORD_FILE",
    ],
)
def test_load_policy_config_requires_isolated_local_fields(tmp_path: Path, removed: str) -> None:
    env, _, _ = _base_env(tmp_path)
    env.pop(removed)
    with pytest.raises(PolicyError) as error:
        load_policy_config(env)
    assert error.value.code == "configuration_error"


def test_policy_config_dataclass_validates_bounds_and_signer_pairs(tmp_path: Path) -> None:
    env, content_path, attestation_path = _base_env(tmp_path)
    base = load_policy_config(env)
    for kwargs in (
        {"max_bundle_bytes": 2047},
        {"max_window_ms": 59_999},
        {"max_stale_ms": 300_001},
        {"max_rules": 4097},
        {"max_effective_actions": -1},
    ):
        with pytest.raises(PolicyError) as error:
            PolicyLimits(**kwargs)
        assert error.value.code == "configuration_error"
    with pytest.raises(PolicyError):
        PolicyConfig(
            db=base.db,
            profile="isolated-local",
            trust_domain="foundation-policy",
            compiler=base.compiler,
            content_signer_key_file=content_path,
            content_signer_kid=None,
            attestation_signer_key_file=attestation_path,
            attestation_signer_kid="policy-attestation-1",
        )
    with pytest.raises(PolicyError):
        PolicyConfig(
            db=base.db,
            profile="isolated-local",
            trust_domain="foundation-policy",
            compiler=base.compiler,
        )
    with pytest.raises(PolicyError):
        CompilerIdentity("foundation", "rbac-to-policy.v2", 1)
    with pytest.raises(PolicyError):
        CompilerIdentity("bad owner", "rbac-to-policy.v1", 1)
    with pytest.raises(PolicyError):
        CompilerIdentity("foundation", "rbac-to-policy.v1", 0)


def test_file_policy_signers_enforce_key_file_and_header_rules(tmp_path: Path) -> None:
    material = make_key(tmp_path, "signer-key")
    signer = FilePolicyContentSigner(material.path, kid="policy-content-1", profile="isolated-local")
    assert signer.kid == "policy-content-1"
    assert dict(signer.public_jwk) == material.public_jwk
    assert "policy-content-1" in repr(signer) and str(material.path) not in repr(signer)

    with pytest.raises(PolicyError) as error:
        FilePolicyContentSigner(material.path, kid="policy-content-1", profile="production")
    assert error.value.code == "configuration_error"

    readable = tmp_path / "readable.pem"
    readable.write_bytes(material.path.read_bytes())
    readable.chmod(0o644)
    with pytest.raises(PolicyError) as error:
        FilePolicyContentSigner(readable, kid="policy-content-1", profile="isolated-local")
    assert error.value.code == "configuration_error"

    link = tmp_path / "link.pem"
    os.symlink(material.path, link)
    with pytest.raises(PolicyError) as error:
        FilePolicyContentSigner(link, kid="policy-content-1", profile="isolated-local")
    assert error.value.code == "configuration_error"

    with pytest.raises(PolicyError) as error:
        FilePolicyContentSigner(tmp_path, kid="policy-content-1", profile="isolated-local")
    assert error.value.code == "configuration_error"

    garbage = tmp_path / "garbage.pem"
    garbage.write_bytes(b"not a key")
    garbage.chmod(0o600)
    with pytest.raises(PolicyError) as error:
        FilePolicyContentSigner(garbage, kid="policy-content-1", profile="isolated-local")
    assert error.value.code == "configuration_error"

    with pytest.raises(PolicyError) as error:
        FilePolicyContentSigner(material.path, kid="Bad Kid", profile="isolated-local")
    assert error.value.code == "configuration_error"

    base_header = {
        "alg": "EdDSA",
        "kid": "policy-content-1",
        "typ": POLICY_BUNDLE_TYP,
        "contract_version": "1.0",
        "digest_domain": "omni.foundation.policy-bundle.v1",
    }
    signature = signer.sign_compact(protected=base_header, payload=b"payload")
    assert signature.count(".") == 2
    for header in (
        {**base_header, "typ": "omni-policy-head+jws", "digest_domain": "omni.foundation.policy-head.v1"},
        {**base_header, "typ": TRUST_BUNDLE_TYP, "digest_domain": "omni.foundation.trust-bundle.v1"},
        {**base_header, "kid": "policy-content-2"},
        {**base_header, "alg": "none"},
        {**base_header, "contract_version": "2.0"},
        {**base_header, "jku": "https://example.test/jwks"},
        {key: value for key, value in base_header.items() if key != "digest_domain"},
    ):
        with pytest.raises(PolicyError):
            signer.sign_compact(protected=header, payload=b"payload")
    with pytest.raises(PolicyError) as error:
        signer.sign_compact(protected=base_header, payload="not-bytes")  # type: ignore[arg-type]
    assert error.value.code == "integrity_error"

    attestation = FilePolicyAttestationSigner(
        material.path, kid="policy-attestation-1", profile="isolated-local"
    )
    head_header = {
        "alg": "EdDSA",
        "kid": "policy-attestation-1",
        "typ": "omni-policy-head+jws",
        "contract_version": "1.0",
        "digest_domain": "omni.foundation.policy-head.v1",
    }
    assert attestation.sign_compact(protected=head_header, payload=b"head").count(".") == 2
    with pytest.raises(PolicyError):
        attestation.sign_compact(protected={**head_header, "kid": "policy-content-1"}, payload=b"head")
    with pytest.raises(PolicyError):
        attestation.sign_compact(
            protected={**head_header, "typ": POLICY_BUNDLE_TYP, "digest_domain": "omni.foundation.policy-bundle.v1"},
            payload=b"head",
        )
