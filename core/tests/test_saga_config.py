from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Mapping

import pytest

from foundation_core.identity_saga.config import (
    SCOPE_CONFIG_SCHEMA,
    load_saga_config,
)
from foundation_core.identity_saga.models import SagaError


ISSUER = "https://keycloak.foundation.test/realms/foundation"


def _write(path: Path, content: str, mode: int = 0o600) -> Path:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)
    return path


def _scope(**overrides: object) -> dict[str, Any]:
    scope: dict[str, Any] = {
        "tenant_id": "acme",
        "issuer": ISSUER,
        "realm": "foundation",
        "admin_base_url": "https://keycloak.foundation.test",
        "admin_realm": "foundation",
        "admin_client_id": "foundation-saga-admin",
        "admin_client_secret_file": "",
        "operator_caller_id": "operator",
        "evidence_observer": "foundation-saga",
    }
    scope.update(overrides)
    return scope


def _fixture(tmp_path: Path, scopes: list[dict[str, Any]] | None = None, *, scope_extra: dict[str, Any] | None = None):
    secret_path = _write(tmp_path / "admin.secret", "admin-secret-value")
    db_password_path = _write(tmp_path / "db.password", "db-password-value")
    entries = scopes if scopes is not None else [_scope()]
    for entry in entries:
        if not entry.get("admin_client_secret_file"):
            entry["admin_client_secret_file"] = str(secret_path)
    document: dict[str, Any] = {"schema": SCOPE_CONFIG_SCHEMA, "scopes": entries}
    if scope_extra:
        document.update(scope_extra)
    scope_path = _write(tmp_path / "scopes.json", json.dumps(document))
    env = {
        "FOUNDATION_SAGA_PROFILE": "isolated-local",
        "FOUNDATION_SAGA_SCOPE_CONFIG_FILE": str(scope_path),
        "FOUNDATION_DB_HOST": "127.0.0.1",
        "FOUNDATION_DB_PORT": "5432",
        "FOUNDATION_DB_NAME": "foundation_core",
        "FOUNDATION_DB_USER": "foundation_core_app",
        "FOUNDATION_DB_PASSWORD_FILE": str(db_password_path),
        "FOUNDATION_DB_SSLMODE": "disable",
        "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "10",
        "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": "60000",
        "FOUNDATION_MIGRATIONS_DIR": str(tmp_path / "migrations"),
    }
    return {
        "env": env,
        "secret_path": secret_path,
        "scope_path": scope_path,
        "db_password_path": db_password_path,
        "document": document,
        "scopes": entries,
        "tmp_path": tmp_path,
    }


def _load(fixture: Mapping[str, Any], mutate: Callable[[dict[str, Any], dict[str, Any], Path], None] | None = None):
    env = dict(fixture["env"])
    document = json.loads(json.dumps(fixture["document"]))
    original_scope_path = env["FOUNDATION_SAGA_SCOPE_CONFIG_FILE"]
    if mutate is not None:
        mutate(env, document, fixture["tmp_path"])
    scope_path = _write(fixture["tmp_path"] / "scopes-mutated.json", json.dumps(document))
    if env.get("FOUNDATION_SAGA_SCOPE_CONFIG_FILE") == original_scope_path:
        env["FOUNDATION_SAGA_SCOPE_CONFIG_FILE"] = str(scope_path)
    return load_saga_config(env)


def test_load_config_defaults_redaction_and_scope_lookup(tmp_path: Path) -> None:
    fixture = _fixture(tmp_path)
    config = load_saga_config(fixture["env"])
    assert config.profile == "isolated-local"
    assert config.db_user == "foundation_core_app"
    assert len(config.scopes) == 1
    scope = config.scopes[0]
    assert scope.tenant_id == "acme"
    assert scope.issuer == ISSUER
    assert scope.admin_client_secret == "admin-secret-value"
    assert scope.admin_client_secret_file == fixture["secret_path"].resolve()
    assert scope.lease_ttl_seconds == 30
    assert scope.max_attempts == 3
    assert scope.retry_base_seconds == 1
    assert scope.retry_max_seconds == 60
    assert scope.deadline_seconds == 3600
    assert scope.admin_timeout_seconds == 5.0
    assert scope.admin_max_response_bytes == 1_048_576
    assert scope.token_cache_ttl_seconds == 240
    assert scope.max_client_pages == 20
    assert scope.max_clients == 500
    assert scope.scope_key == "scope:acme:foundation"
    assert config.scope_for("acme") is scope
    assert config.scope_for("ghost") is None
    redacted = json.dumps(config.redacted(), sort_keys=True)
    assert "admin-secret-value" not in redacted
    assert "db-password-value" not in redacted
    assert str(fixture["secret_path"]) not in redacted
    assert "[REDACTED]" in redacted
    assert scope.redacted() == scope.redacted()
    assert "admin-secret-value" not in repr(config)
    assert "db-password-value" not in repr(config)


def test_load_config_accepts_explicit_limits_and_loopback_http(tmp_path: Path) -> None:
    fixture = _fixture(
        tmp_path,
        scopes=[
            _scope(
                issuer="http://127.0.0.1:8080/realms/foundation",
                admin_base_url="http://127.0.0.1:8080",
                lease_ttl_seconds=5,
                max_attempts=2,
                retry_base_seconds=0,
                retry_max_seconds=1,
                deadline_seconds=60,
                admin_timeout_seconds=1.5,
                admin_max_response_bytes=4096,
                token_cache_ttl_seconds=30,
                max_client_pages=2,
                max_clients=10,
            )
        ],
    )
    config = load_saga_config(fixture["env"])
    scope = config.scopes[0]
    assert scope.issuer == "http://127.0.0.1:8080/realms/foundation"
    assert scope.lease_ttl_seconds == 5
    assert scope.max_attempts == 2
    assert scope.max_client_pages == 2


def test_load_config_accepts_multiple_isolated_scopes(tmp_path: Path) -> None:
    fixture = _fixture(
        tmp_path,
        scopes=[
            _scope(tenant_id="acme", issuer=ISSUER, admin_client_id="foundation-saga-admin-a"),
            _scope(
                tenant_id="globex",
                issuer="https://keycloak.foundation.test/realms/globex",
                realm="globex",
                admin_client_id="foundation-saga-admin-b",
            ),
        ],
    )
    config = load_saga_config(fixture["env"])
    assert [scope.tenant_id for scope in config.scopes] == ["acme", "globex"]
    assert config.scope_for("globex").realm == "globex"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda env, doc, tmp: env.pop("FOUNDATION_SAGA_PROFILE"),
        lambda env, doc, tmp: env.update({"FOUNDATION_SAGA_PROFILE": "production-ish"}),
        lambda env, doc, tmp: env.pop("FOUNDATION_SAGA_SCOPE_CONFIG_FILE"),
        lambda env, doc, tmp: env.update({"FOUNDATION_SAGA_SCOPE_CONFIG_FILE": "/missing/scopes.json"}),
        lambda env, doc, tmp: env.update({"FOUNDATION_SAGA_SCOPE_CONFIG_FILE": "relative/scopes.json"}),
        lambda env, doc, tmp: env.update({"FOUNDATION_DB_PASSWORD": "plaintext"}),
        lambda env, doc, tmp: env.update({"FOUNDATION_DB_USER": "foundation_migrator"}),
        lambda env, doc, tmp: env.update({"FOUNDATION_DB_USER": "foundation_trust_publisher"}),
        lambda env, doc, tmp: env.pop("FOUNDATION_DB_HOST"),
        lambda env, doc, tmp: env.update({"FOUNDATION_DB_PORT": "abc"}),
        lambda env, doc, tmp: env.update({"FOUNDATION_DB_SSLMODE": "allow-me"}),
        lambda env, doc, tmp: doc.update({"schema": "wrong"}),
        lambda env, doc, tmp: doc.update({"extra": True}),
        lambda env, doc, tmp: doc.update({"scopes": []}),
        lambda env, doc, tmp: doc["scopes"][0].update({"unknown": 1}),
        lambda env, doc, tmp: doc["scopes"][0].pop("tenant_id"),
        lambda env, doc, tmp: doc["scopes"].append(dict(doc["scopes"][0], admin_client_id="other")),
        lambda env, doc, tmp: doc["scopes"].append(
            dict(doc["scopes"][0], tenant_id="globex", admin_client_id="other")
        ),
        lambda env, doc, tmp: doc["scopes"].append(
            {
                **dict(doc["scopes"][0]),
                "tenant_id": "globex",
                "issuer": "https://keycloak.foundation.test/realms/globex",
                "realm": "globex",
            }
        ),
        lambda env, doc, tmp: doc["scopes"][0].update({"admin_base_url": "http://keycloak.foundation.test"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"admin_base_url": "https://user:pass@keycloak.foundation.test"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"admin_base_url": "https://keycloak.foundation.test?x=1"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"admin_base_url": "https://keycloak.foundation.test/base"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"admin_base_url": "https://keycloak.foundation.test/"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"issuer": "https://keycloak.foundation.test/realms/other"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"issuer": "https://keycloak.foundation.test/realms/foundation/"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"issuer": "https://keycloak.foundation.test/realms/foundation?x=1"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"realm": "Bad Realm"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"admin_realm": "Bad Realm"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"admin_client_id": "Bad Client"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"operator_caller_id": "Bad Caller"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"evidence_observer": ""}),
        lambda env, doc, tmp: doc["scopes"][0].update({"evidence_observer": "change_me"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"tenant_id": "Bad"}),
        lambda env, doc, tmp: doc["scopes"][0].update({"lease_ttl_seconds": 0}),
        lambda env, doc, tmp: doc["scopes"][0].update({"lease_ttl_seconds": 601}),
        lambda env, doc, tmp: doc["scopes"][0].update({"lease_ttl_seconds": True}),
        lambda env, doc, tmp: doc["scopes"][0].update({"max_attempts": 0}),
        lambda env, doc, tmp: doc["scopes"][0].update({"max_attempts": 21}),
        lambda env, doc, tmp: doc["scopes"][0].update({"retry_base_seconds": 10, "retry_max_seconds": 5}),
        lambda env, doc, tmp: doc["scopes"][0].update({"retry_base_seconds": -1}),
        lambda env, doc, tmp: doc["scopes"][0].update({"deadline_seconds": 0}),
        lambda env, doc, tmp: doc["scopes"][0].update({"deadline_seconds": 86_401}),
        lambda env, doc, tmp: doc["scopes"][0].update({"admin_timeout_seconds": 0.1}),
        lambda env, doc, tmp: doc["scopes"][0].update({"admin_timeout_seconds": 31}),
        lambda env, doc, tmp: doc["scopes"][0].update({"admin_timeout_seconds": float("inf")}),
        lambda env, doc, tmp: doc["scopes"][0].update({"admin_max_response_bytes": 100}),
        lambda env, doc, tmp: doc["scopes"][0].update({"token_cache_ttl_seconds": 0}),
        lambda env, doc, tmp: doc["scopes"][0].update({"max_client_pages": 0}),
        lambda env, doc, tmp: doc["scopes"][0].update({"max_clients": 0}),
        lambda env, doc, tmp: doc["scopes"][0].update({"admin_client_secret_file": str(tmp / "missing.secret")}),
    ],
)
def test_load_config_rejects_invalid_configuration(
    tmp_path: Path,
    mutate: Callable[[dict[str, Any], dict[str, Any], Path], None],
) -> None:
    fixture = _fixture(tmp_path)
    with pytest.raises(SagaError) as error:
        _load(fixture, mutate)
    assert error.value.code == "configuration_error"


def test_load_config_rejects_unsafe_secret_files_and_symlinks(tmp_path: Path) -> None:
    fixture = _fixture(tmp_path)
    secret = fixture["secret_path"]

    os.chmod(secret, 0o644)
    with pytest.raises(SagaError) as error:
        load_saga_config(fixture["env"])
    assert error.value.code == "configuration_error"
    os.chmod(secret, 0o600)

    secret.write_text("change_me", encoding="utf-8")
    with pytest.raises(SagaError) as error:
        load_saga_config(fixture["env"])
    assert error.value.code == "configuration_error"
    secret.write_text("", encoding="utf-8")
    with pytest.raises(SagaError) as error:
        load_saga_config(fixture["env"])
    assert error.value.code == "configuration_error"
    secret.write_text("admin-secret-value", encoding="utf-8")

    real_secret = tmp_path / "real.secret"
    _write(real_secret, "admin-secret-value")
    link = tmp_path / "link.secret"
    link.symlink_to(real_secret)
    env = dict(fixture["env"])
    document = json.loads(json.dumps(fixture["document"]))
    document["scopes"][0]["admin_client_secret_file"] = str(link)
    scope_path = _write(fixture["scope_path"], json.dumps(document))
    env["FOUNDATION_SAGA_SCOPE_CONFIG_FILE"] = str(scope_path)
    with pytest.raises(SagaError) as error:
        load_saga_config(env)
    assert error.value.code == "configuration_error"

    scope_link = tmp_path / "scopes-link.json"
    scope_link.symlink_to(fixture["scope_path"])
    env["FOUNDATION_SAGA_SCOPE_CONFIG_FILE"] = str(scope_link)
    with pytest.raises(SagaError) as error:
        load_saga_config(env)
    assert error.value.code == "configuration_error"


def test_load_config_rejects_malformed_or_oversized_scope_file(tmp_path: Path) -> None:
    fixture = _fixture(tmp_path)
    env = dict(fixture["env"])

    fixture["scope_path"].write_text('{"schema": "a", "schema": "b"}', encoding="utf-8")
    with pytest.raises(SagaError) as error:
        load_saga_config(env)
    assert error.value.code == "configuration_error"

    fixture["scope_path"].write_text("not json", encoding="utf-8")
    with pytest.raises(SagaError) as error:
        load_saga_config(env)
    assert error.value.code == "configuration_error"

    fixture["scope_path"].write_text("{" + " " * 1_048_600 + "}", encoding="utf-8")
    with pytest.raises(SagaError) as error:
        load_saga_config(env)
    assert error.value.code == "configuration_error"
