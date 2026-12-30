from __future__ import annotations

import os
from pathlib import Path

import pytest

from foundation_core.config import ConfigError, load_config


def _environment(tmp_path: Path) -> tuple[dict[str, str], Path]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    password = tmp_path / "database.pw"
    password.write_text("runtime-secret-value\n", encoding="utf-8")
    password.chmod(0o600)
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    return (
        {
            "FOUNDATION_DB_HOST": "127.0.0.1",
            "FOUNDATION_DB_PORT": "55432",
            "FOUNDATION_DB_NAME": "foundation_core",
            "FOUNDATION_DB_USER": "foundation_core_app",
            "FOUNDATION_DB_PASSWORD_FILE": str(password),
            "FOUNDATION_DB_SSLMODE": "disable",
            "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "10",
            "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": "60000",
            "FOUNDATION_MIGRATIONS_DIR": str(migrations),
        },
        password,
    )


def test_load_config_redacts_password(tmp_path: Path) -> None:
    env, _ = _environment(tmp_path)
    config = load_config(env)
    assert config.db_host == "127.0.0.1"
    assert config.db_port == 55432
    assert config.db_password == "runtime-secret-value"
    assert "runtime-secret-value" not in repr(config)
    assert config.redacted()["db_password"] == "[REDACTED]"
    assert "runtime-secret-value" not in str(config.redacted())


@pytest.mark.parametrize(
    "missing",
    [
        "FOUNDATION_DB_HOST",
        "FOUNDATION_DB_PORT",
        "FOUNDATION_DB_NAME",
        "FOUNDATION_DB_USER",
        "FOUNDATION_DB_PASSWORD_FILE",
        "FOUNDATION_DB_SSLMODE",
        "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS",
        "FOUNDATION_DB_STATEMENT_TIMEOUT_MS",
        "FOUNDATION_MIGRATIONS_DIR",
    ],
)
def test_missing_configuration_is_rejected(tmp_path: Path, missing: str) -> None:
    env, _ = _environment(tmp_path)
    del env[missing]
    with pytest.raises(ConfigError, match=missing):
        load_config(env)


@pytest.mark.parametrize("variable", ["FOUNDATION_DB_HOST", "FOUNDATION_DB_NAME", "FOUNDATION_DB_USER", "FOUNDATION_MIGRATIONS_DIR"])
def test_placeholders_are_rejected(tmp_path: Path, variable: str) -> None:
    env, _ = _environment(tmp_path)
    env[variable] = "CHANGE_ME_VALUE"
    with pytest.raises(ConfigError, match="placeholder"):
        load_config(env)


def test_plaintext_password_environment_is_rejected(tmp_path: Path) -> None:
    env, _ = _environment(tmp_path)
    env["FOUNDATION_DB_PASSWORD"] = "must-not-be-used"
    with pytest.raises(ConfigError, match="PASSWORD_FILE"):
        load_config(env)


@pytest.mark.parametrize("db_user", ["foundation_bootstrap", "postgres", "runtime_admin"])
def test_database_user_allowlist_is_enforced(tmp_path: Path, db_user: str) -> None:
    env, _ = _environment(tmp_path)
    env["FOUNDATION_DB_USER"] = db_user
    with pytest.raises(ConfigError) as error:
        load_config(env)
    assert str(error.value) == "FOUNDATION_DB_USER must be foundation_migrator or foundation_core_app"


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("FOUNDATION_DB_PORT", "0"),
        ("FOUNDATION_DB_PORT", "70000"),
        ("FOUNDATION_DB_PORT", "abc"),
        ("FOUNDATION_DB_SSLMODE", "preferred"),
        ("FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS", "0"),
        ("FOUNDATION_DB_STATEMENT_TIMEOUT_MS", "-1"),
        ("FOUNDATION_DB_HOST", "localhost;password=oops"),
        ("FOUNDATION_DB_NAME", "Bad-Name"),
    ],
)
def test_invalid_connection_parameters_are_rejected(tmp_path: Path, variable: str, value: str) -> None:
    env, _ = _environment(tmp_path)
    env[variable] = value
    with pytest.raises(ConfigError):
        load_config(env)


def test_password_file_permissions_are_enforced(tmp_path: Path) -> None:
    env, password = _environment(tmp_path)
    password.chmod(0o644)
    with pytest.raises(ConfigError, match="permissions") as error:
        load_config(env)
    assert "runtime-secret-value" not in str(error.value)


def test_password_file_symlink_and_read_failure_are_rejected(tmp_path: Path) -> None:
    env, password = _environment(tmp_path)
    link = tmp_path / "linked.pw"
    link.symlink_to(password)
    env["FOUNDATION_DB_PASSWORD_FILE"] = str(link)
    with pytest.raises(ConfigError, match="regular file"):
        load_config(env)

    env, _ = _environment(tmp_path / "missing")
    env["FOUNDATION_DB_PASSWORD_FILE"] = str(tmp_path / "does-not-exist.pw")
    with pytest.raises(ConfigError, match="not readable"):
        load_config(env)


def test_password_file_content_marker_is_rejected(tmp_path: Path) -> None:
    env, password = _environment(tmp_path / "runtime-config")
    password.write_text("CHANGE_ME_PASSWORD\n", encoding="utf-8")
    assert "placeholder" not in str(password).lower()
    with pytest.raises(ConfigError) as error:
        load_config(env)
    assert str(error.value) == "password file contains a placeholder"


def test_password_file_path_marker_is_rejected(tmp_path: Path) -> None:
    env, password = _environment(tmp_path / "marker-path")
    placeholder_path = tmp_path / "placeholder" / "database.pw"
    placeholder_path.parent.mkdir()
    placeholder_path.write_bytes(password.read_bytes())
    placeholder_path.chmod(0o600)
    env["FOUNDATION_DB_PASSWORD_FILE"] = str(placeholder_path)
    with pytest.raises(ConfigError) as error:
        load_config(env)
    assert str(error.value) == "FOUNDATION_DB_PASSWORD_FILE contains a placeholder"


def test_password_is_not_leaked_by_environment_values(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env, _ = _environment(tmp_path)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    config = load_config()
    assert "runtime-secret-value" not in repr(config)
    assert os.environ["FOUNDATION_DB_PASSWORD_FILE"] == str(env["FOUNDATION_DB_PASSWORD_FILE"])
