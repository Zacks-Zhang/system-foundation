"""PostgreSQL connection and tenant transaction helpers for the Foundation API."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import psycopg

from foundation_core.config import CoreConfig
from foundation_core.db import connect


@contextmanager
def db_connection(
    config: CoreConfig,
    *,
    application_name: str = "foundation-api",
    read_only: bool = False,
) -> Iterator[psycopg.Connection[Any]]:
    connection = connect(config, application_name=application_name)
    try:
        yield connection
    finally:
        connection.close()


@contextmanager
def tenant_transaction(
    connection: psycopg.Connection[Any],
    tenant_id: str,
    *,
    read_only: bool = False,
) -> Iterator[psycopg.Connection[Any]]:
    """Open one tenant-scoped transaction with ``foundation.tenant_id`` set locally."""

    with connection.transaction():
        if read_only:
            connection.execute("SET TRANSACTION READ ONLY")
        connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (tenant_id,))
        yield connection


def ping(config: CoreConfig) -> None:
    with db_connection(config, application_name="foundation-api-health") as connection:
        with connection.transaction():
            connection.execute("SELECT 1").fetchone()


__all__ = ["db_connection", "ping", "tenant_transaction"]
