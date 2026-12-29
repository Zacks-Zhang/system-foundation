from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

import psycopg
import pytest
from psycopg import sql

from foundation_core import db
from foundation_core.config import CoreConfig


REPO_ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS_DIR = REPO_ROOT / "core" / "migrations"


class TestHarnessError(RuntimeError):
    pass


def _env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise TestHarnessError(f"{name} is required; run through core/scripts/ci.sh")
    return value


def _secret_file(name: str) -> tuple[Path, str]:
    path = Path(_env(name))
    try:
        value = path.read_text(encoding="utf-8").rstrip("\n")
    except OSError as error:
        raise TestHarnessError(f"cannot read {name}") from error
    if not value:
        raise TestHarnessError(f"{name} is empty")
    return path, value


@dataclass(frozen=True)
class DatabaseHarness:
    admin_host: str
    admin_port: int
    admin_user: str
    admin_password: str = field(repr=False)
    migrator_password: str = field(repr=False)
    app_password: str = field(repr=False)
    keycloak_password: str = field(repr=False)
    keycloak_http_port: int
    keycloak_management_port: int
    core_db_name: str
    keycloak_db_name: str
    db_name: str
    migrations_dir: Path
    migrator: CoreConfig
    app: CoreConfig

    def admin_connection(self, dbname: str = "postgres", *, autocommit: bool = True) -> psycopg.Connection:
        return psycopg.connect(
            host=self.admin_host,
            port=self.admin_port,
            dbname=dbname,
            user=self.admin_user,
            password=self.admin_password,
            sslmode="disable",
            connect_timeout=10,
            autocommit=autocommit,
        )

    def connect_migrator(self) -> psycopg.Connection:
        return db.connect(self.migrator, application_name="foundation-core-tests-migrator")

    def connect_app(self) -> psycopg.Connection:
        return db.connect(self.app, application_name="foundation-core-tests-app")


@pytest.fixture
def real_database() -> Iterator[DatabaseHarness]:
    host = _env("FOUNDATION_TEST_BOOTSTRAP_HOST")
    port = int(_env("FOUNDATION_TEST_BOOTSTRAP_PORT"))
    user = _env("FOUNDATION_TEST_BOOTSTRAP_USER")
    bootstrap_file, bootstrap_password = _secret_file("FOUNDATION_TEST_BOOTSTRAP_PASSWORD_FILE")
    migrator_file, migrator_password = _secret_file("FOUNDATION_TEST_CORE_MIGRATOR_PASSWORD_FILE")
    app_file, app_password = _secret_file("FOUNDATION_TEST_CORE_APP_PASSWORD_FILE")
    keycloak_file, keycloak_password = _secret_file("FOUNDATION_TEST_KEYCLOAK_PASSWORD_FILE")
    core_db_name = _env("FOUNDATION_TEST_CORE_DB_NAME")
    keycloak_db_name = _env("FOUNDATION_TEST_KEYCLOAK_DB_NAME")
    migrations_dir = Path(_env("FOUNDATION_TEST_MIGRATIONS_DIR")).resolve()
    db_name = f"foundation_core_test_{secrets.token_hex(6)}"

    admin = psycopg.connect(
        host=host,
        port=port,
        dbname="postgres",
        user=user,
        password=bootstrap_password,
        sslmode="disable",
        connect_timeout=10,
        autocommit=True,
    )
    try:
        admin.execute(
            sql.SQL("CREATE DATABASE {} OWNER foundation_migrator TEMPLATE template0 ENCODING 'UTF8'").format(
                sql.Identifier(db_name)
            )
        )
    finally:
        admin.close()

    common = dict(
        db_host=host,
        db_port=port,
        db_name=db_name,
        db_sslmode="disable",
        connect_timeout_seconds=10,
        statement_timeout_ms=60_000,
        migrations_dir=migrations_dir,
    )
    migrator = CoreConfig(
        db_user="foundation_migrator",
        db_password=migrator_password,
        db_password_file=migrator_file,
        **common,
    )
    app = CoreConfig(
        db_user="foundation_core_app",
        db_password=app_password,
        db_password_file=app_file,
        **common,
    )
    assert bootstrap_file != migrator_file
    assert keycloak_file != app_file
    harness = DatabaseHarness(
        admin_host=host,
        admin_port=port,
        admin_user=user,
        admin_password=bootstrap_password,
        migrator_password=migrator_password,
        app_password=app_password,
        keycloak_password=keycloak_password,
        keycloak_http_port=int(_env("FOUNDATION_TEST_KEYCLOAK_HTTP_PORT")),
        keycloak_management_port=int(_env("FOUNDATION_TEST_KEYCLOAK_MANAGEMENT_PORT")),
        core_db_name=core_db_name,
        keycloak_db_name=keycloak_db_name,
        db_name=db_name,
        migrations_dir=migrations_dir,
        migrator=migrator,
        app=app,
    )
    try:
        yield harness
    finally:
        admin = harness.admin_connection()
        try:
            admin.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
                (db_name,),
            )
            admin.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(db_name)))
        finally:
            admin.close()
