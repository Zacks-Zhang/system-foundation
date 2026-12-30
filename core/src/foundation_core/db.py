from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import psycopg

from foundation_core.config import CoreConfig


MIGRATION_LOCK_CLASS = 0x46434F52
MIGRATION_LOCK_ID = 1


@dataclass(frozen=True)
class DatabaseProbe:
    database: str
    user: str
    server_version: str
    transaction_read_only: bool


def connect(config: CoreConfig, *, application_name: str = "foundation-core") -> psycopg.Connection[Any]:
    options = f"-c statement_timeout={config.statement_timeout_ms}"
    return psycopg.connect(
        host=config.db_host,
        port=config.db_port,
        dbname=config.db_name,
        user=config.db_user,
        password=config.db_password,
        sslmode=config.db_sslmode,
        connect_timeout=config.connect_timeout_seconds,
        application_name=application_name,
        options=options,
        autocommit=False,
    )


def acquire_migration_lock(connection: psycopg.Connection[Any]) -> None:
    connection.execute(
        "SELECT pg_advisory_xact_lock(%s, %s)",
        (MIGRATION_LOCK_CLASS, MIGRATION_LOCK_ID),
    )


def probe_database(connection: psycopg.Connection[Any]) -> DatabaseProbe:
    row = connection.execute(
        """
        SELECT current_database(), current_user, current_setting('server_version'),
               current_setting('transaction_read_only') = 'on'
        """
    ).fetchone()
    connection.execute("SELECT 1").fetchone()
    if row is None:
        raise RuntimeError("database probe returned no row")
    return DatabaseProbe(
        database=str(row[0]),
        user=str(row[1]),
        server_version=str(row[2]),
        transaction_read_only=bool(row[3]),
    )
