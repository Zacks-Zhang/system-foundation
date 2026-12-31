from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from conftest import ISSUER, base_env, protected_file, valid_pin
from foundation_api.config import ApiConfigurationError, load_api_config


def test_valid_isolated_test_config_is_loaded(env: dict[str, str]) -> None:
    config = load_api_config(env)
    assert config.profile == "isolated-test"
    assert config.tenant_id == "tenant-t15-test"
    assert config.api_audience == "https://foundation-api.foundation.test"
    assert config.admin_client_ids == ("admin-client", "admin-client-2")
    assert config.min_trust_revision == 1
    assert config.request_timeout_ms == 5000
    assert config.db.db_user == "foundation_core_app"
    redacted = json.dumps(config.redacted(), sort_keys=True)
    assert "correct-horse-battery-staple" not in redacted
    assert "public_key_jwk" not in redacted
    assert config.redacted()["db"]["db_password"] == "[REDACTED]"


def test_missing_or_invalid_profile_is_rejected(env: dict[str, str]) -> None:
    missing = dict(env)
    del missing["FOUNDATION_API_PROFILE"]
    with pytest.raises(ApiConfigurationError):
        load_api_config(missing)
    invalid = dict(env, FOUNDATION_API_PROFILE="production-ish")
    with pytest.raises(ApiConfigurationError):
        load_api_config(invalid)


def test_production_rejects_loopback_http_oidc_urls(env: dict[str, str]) -> None:
    production = dict(
        env,
        FOUNDATION_API_PROFILE="production",
        FOUNDATION_API_BIND_HOST="0.0.0.0",
    )
    with pytest.raises(ApiConfigurationError, match="HTTPS"):
        load_api_config(production)
    loopback_https = dict(
        production,
        FOUNDATION_OIDC_ISSUER="https://127.0.0.1/realms/foundation-t15",
        FOUNDATION_OIDC_JWKS_URL=None,
    )
    with pytest.raises(ApiConfigurationError, match="loopback"):
        load_api_config(loopback_https)


def test_isolated_test_rejects_non_loopback_http_oidc(env: dict[str, str]) -> None:
    # OidcConfig itself already rejects non-loopback HTTP issuers.
    invalid = dict(env, FOUNDATION_OIDC_ISSUER="http://id.example.test/realms/x")
    invalid.pop("FOUNDATION_OIDC_JWKS_URL")
    with pytest.raises(ApiConfigurationError):
        load_api_config(invalid)


def test_isolated_test_rejects_non_loopback_bind_host(env: dict[str, str]) -> None:
    with pytest.raises(ApiConfigurationError, match="loopback"):
        load_api_config(dict(env, FOUNDATION_API_BIND_HOST="0.0.0.0"))


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("FOUNDATION_API_ADMIN_CLIENT_IDS", ""),
        ("FOUNDATION_API_ADMIN_CLIENT_IDS", "Admin-Client"),
        ("FOUNDATION_API_ADMIN_CLIENT_IDS", "admin-client,admin-client"),
        ("FOUNDATION_API_ADMIN_CLIENT_IDS", "admin-client,"),
        ("FOUNDATION_API_TENANT_ID", "Tenant_Upper"),
        ("FOUNDATION_API_TRUST_DOMAIN", "Trust Domain"),
        ("FOUNDATION_API_MIN_TRUST_REVISION", "01"),
        ("FOUNDATION_API_MIN_TRUST_REVISION", "not-a-number"),
        ("FOUNDATION_API_REQUEST_TIMEOUT_MS", "10"),
        ("FOUNDATION_API_REQUEST_TIMEOUT_MS", "60000"),
        ("FOUNDATION_API_PORT", "70000"),
        ("FOUNDATION_API_API_AUDIENCE", "https://other.example.test"),
    ],
)
def test_invalid_api_configuration_is_rejected(env: dict[str, str], name: str, value: str) -> None:
    with pytest.raises(ApiConfigurationError):
        load_api_config(dict(env, **{name: value}))


def test_missing_admin_allowlist_is_rejected(env: dict[str, str]) -> None:
    missing = dict(env)
    del missing["FOUNDATION_API_ADMIN_CLIENT_IDS"]
    with pytest.raises(ApiConfigurationError, match="ADMIN_CLIENT_IDS"):
        load_api_config(missing)


def test_audience_must_be_allowed_by_oidc_config(env: dict[str, str]) -> None:
    with pytest.raises(ApiConfigurationError, match="ALLOWED_AUDIENCES"):
        load_api_config(dict(env, FOUNDATION_API_API_AUDIENCE="https://audience.example.test"))


def test_database_user_and_plaintext_password_are_rejected(env: dict[str, str]) -> None:
    with pytest.raises(ApiConfigurationError, match="foundation_core_app"):
        load_api_config(dict(env, FOUNDATION_DB_USER="foundation_migrator"))
    with pytest.raises(ApiConfigurationError, match="PASSWORD"):
        load_api_config(dict(env, FOUNDATION_DB_PASSWORD="plaintext"))


def test_pin_file_permissions_symlink_and_fields_are_validated(tmp_path: Path) -> None:
    env = base_env(tmp_path)
    pin_path = Path(env["FOUNDATION_API_ROOT_PIN_FILE"])

    os.chmod(pin_path, 0o644)
    with pytest.raises(ApiConfigurationError):
        load_api_config(env)
    os.chmod(pin_path, 0o600)

    link = tmp_path / "pin-link.json"
    link.symlink_to(pin_path)
    with pytest.raises(ApiConfigurationError):
        load_api_config(dict(env, FOUNDATION_API_ROOT_PIN_FILE=str(link)))

    digest_only = {"trust_domain": "trust-t15", "root_id": "root-example"}
    pinned_file = tmp_path / "digest-only.json"
    protected_file(pinned_file, json.dumps(digest_only))
    with pytest.raises(ApiConfigurationError, match="six"):
        load_api_config(dict(env, FOUNDATION_API_ROOT_PIN_FILE=str(pinned_file)))

    mismatch = dict(valid_pin(trust_domain="other-trust"))
    mismatch_file = tmp_path / "mismatch.json"
    protected_file(mismatch_file, json.dumps(mismatch))
    with pytest.raises(ApiConfigurationError, match="trust_domain"):
        load_api_config(dict(env, FOUNDATION_API_ROOT_PIN_FILE=str(mismatch_file)))

    placeholder = dict(valid_pin(), root_id="placeholder")
    placeholder_file = tmp_path / "placeholder.json"
    protected_file(placeholder_file, json.dumps(placeholder))
    with pytest.raises(ApiConfigurationError, match="placeholder"):
        load_api_config(dict(env, FOUNDATION_API_ROOT_PIN_FILE=str(placeholder_file)))

    missing_file = tmp_path / "missing.json"
    with pytest.raises(ApiConfigurationError):
        load_api_config(dict(env, FOUNDATION_API_ROOT_PIN_FILE=str(missing_file)))


def test_production_https_oidc_config_is_accepted(env: dict[str, str]) -> None:
    issuer = "https://id.foundation.example/realms/foundation-t15"
    production = dict(
        env,
        FOUNDATION_API_PROFILE="production",
        FOUNDATION_API_BIND_HOST="0.0.0.0",
        FOUNDATION_OIDC_ISSUER=issuer,
        FOUNDATION_OIDC_JWKS_URL=f"{issuer}/protocol/openid-connect/certs",
    )
    config = load_api_config(production)
    assert config.profile == "production"
    assert config.oidc.issuer == issuer
