from __future__ import annotations

from pathlib import Path

import pytest

from foundation_core.trust import TrustError
from foundation_core.trust_config import load_reader_config, load_trust_config


def _secret(path: Path, value: str, mode: int = 0o600) -> Path:
    path.write_text(value, encoding="utf-8")
    path.chmod(mode)
    return path


def _env(tmp_path: Path, password: Path, *, user: str = "foundation_core_app", profile: str = "isolated-local") -> dict[str, str]:
    return {
        "FOUNDATION_DB_HOST": "127.0.0.1",
        "FOUNDATION_DB_PORT": "5432",
        "FOUNDATION_DB_NAME": "foundation_core",
        "FOUNDATION_DB_USER": user,
        "FOUNDATION_DB_PASSWORD_FILE": str(password),
        "FOUNDATION_DB_SSLMODE": "disable",
        "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "10",
        "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": "60000",
        "FOUNDATION_MIGRATIONS_DIR": str(tmp_path / "migrations"),
        "FOUNDATION_TRUST_PROFILE": profile,
    }


@pytest.mark.parametrize("profile", [None, "", "local", "prod"])
def test_profile_must_be_explicit_and_known(tmp_path: Path, profile: str | None) -> None:
    password = _secret(tmp_path / "db.pw", "never-print-this-secret")
    env = _env(tmp_path, password)
    if profile is None:
        env.pop("FOUNDATION_TRUST_PROFILE")
    else:
        env["FOUNDATION_TRUST_PROFILE"] = profile
    with pytest.raises(TrustError) as error:
        load_trust_config(env)
    assert error.value.code == "configuration_error"
    assert "never-print-this-secret" not in str(error.value)


@pytest.mark.parametrize("user", ["foundation_core_app", "foundation_trust_publisher"])
def test_trust_roles_load_without_exposing_passwords(tmp_path: Path, user: str) -> None:
    password = _secret(tmp_path / "db.pw", "secret-value-that-must-not-leak")
    config = load_trust_config(_env(tmp_path, password, user=user))
    assert config.db_user == user
    assert config.profile == "isolated-local"
    assert config.db.db_password == "secret-value-that-must-not-leak"
    assert "secret-value-that-must-not-leak" not in repr(config)
    assert config.redacted()["db_password"] == "[REDACTED]"


def test_migrator_and_plaintext_password_are_rejected(tmp_path: Path) -> None:
    password = _secret(tmp_path / "db.pw", "secret-value")
    with pytest.raises(TrustError) as migrator_error:
        load_trust_config(_env(tmp_path, password, user="foundation_migrator"))
    assert migrator_error.value.code == "configuration_error"
    env = _env(tmp_path, password)
    env["FOUNDATION_DB_PASSWORD"] = "plaintext"
    with pytest.raises(TrustError) as plaintext_error:
        load_trust_config(env)
    assert plaintext_error.value.code == "configuration_error"


def test_reader_requires_a_separate_protected_app_password_file(tmp_path: Path) -> None:
    publisher = _secret(tmp_path / "publisher.pw", "publisher-secret")
    reader = _secret(tmp_path / "reader.pw", "reader-secret")
    env = _env(tmp_path, publisher, user="foundation_trust_publisher")
    with pytest.raises(TrustError) as missing:
        load_reader_config(env)
    assert missing.value.code == "configuration_error"
    env["FOUNDATION_TRUST_READER_PASSWORD_FILE"] = str(reader)
    config = load_reader_config(env)
    assert config.db_user == "foundation_core_app"
    assert config.db.db_password_file == reader.resolve()
    assert config.db.db_password == "reader-secret"
    reader.chmod(0o640)
    with pytest.raises(TrustError) as unsafe:
        load_reader_config(env)
    assert unsafe.value.code == "configuration_error"
    assert "reader-secret" not in str(unsafe.value)
