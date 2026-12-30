from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterator, Mapping, Sequence

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from foundation_core.config import CoreConfig
from foundation_core.db import connect
from foundation_core.identity.models import (
    CommandContext,
    EntityKind,
    IdempotencyConflictError,
    IdentityNotFoundError,
    IdentityStateError,
)


@dataclass(frozen=True)
class HeadRow:
    identity_revision: int
    identity_epoch: int


_TABLES = {
    EntityKind.TENANT: ("tenants", "tenant_id"),
    EntityKind.ORG_UNIT: ("org_units", "org_unit_id"),
    EntityKind.USER_PRINCIPAL: ("user_principals", "user_id"),
    EntityKind.EXTERNAL_IDENTITY_MAPPING: ("external_identity_mappings", "mapping_id"),
    EntityKind.MEMBERSHIP: ("memberships", "membership_id"),
    EntityKind.CALLER: ("callers", "caller_id"),
    EntityKind.CLIENT_MAPPING: ("client_mappings", "mapping_id"),
}


def _set_tenant(connection: psycopg.Connection[Any], tenant_id: str) -> None:
    connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (tenant_id,))
    row = connection.execute("SELECT foundation_identity.current_tenant_id()").fetchone()
    if row is None or row[0] != tenant_id:
        raise IdentityNotFoundError("tenant_scope_mismatch", "tenant scope was not applied")


class IdentityRepository:
    def __init__(self, config: CoreConfig) -> None:
        if config.db_user != "foundation_core_app":
            raise IdentityStateError(
                "unsafe_database_role",
                "identity runtime requires foundation_core_app",
            )
        self._config = config

    @contextmanager
    def write_transaction(self, tenant_id: str) -> Iterator[psycopg.Connection[Any]]:
        with connect(self._config, application_name="foundation-identity-write") as connection:
            with connection.transaction():
                connection.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                _set_tenant(connection, tenant_id)
                connection.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0::bigint))",
                    ("foundation_identity:" + tenant_id,),
                )
                yield connection

    @contextmanager
    def read_snapshot(self, tenant_id: str) -> Iterator[psycopg.Connection[Any]]:
        with connect(self._config, application_name="foundation-identity-resolve") as connection:
            with connection.transaction():
                connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                _set_tenant(connection, tenant_id)
                yield connection

    @staticmethod
    def _one(connection: psycopg.Connection[Any], query: sql.Composable, params: Any = None) -> dict[str, Any] | None:
        with connection.cursor(row_factory=dict_row) as cursor:
            cursor.execute(query, params)
            row = cursor.fetchone()
        return dict(row) if row is not None else None

    @staticmethod
    def _all(connection: psycopg.Connection[Any], query: sql.Composable, params: Any = None) -> list[dict[str, Any]]:
        with connection.cursor(row_factory=dict_row) as cursor:
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]

    def lock_head(self, connection: psycopg.Connection[Any], tenant_id: str) -> HeadRow | None:
        row = self._one(
            connection,
            sql.SQL(
                "SELECT identity_revision, identity_epoch "
                "FROM foundation_identity.identity_heads WHERE tenant_id = %s FOR UPDATE"
            ),
            (tenant_id,),
        )
        if row is None:
            return None
        return HeadRow(int(row["identity_revision"]), int(row["identity_epoch"]))

    def get_head(self, connection: psycopg.Connection[Any], tenant_id: str) -> HeadRow | None:
        row = self._one(
            connection,
            sql.SQL(
                "SELECT identity_revision, identity_epoch "
                "FROM foundation_identity.identity_heads WHERE tenant_id = %s"
            ),
            (tenant_id,),
        )
        if row is None:
            return None
        return HeadRow(int(row["identity_revision"]), int(row["identity_epoch"]))

    def insert_head(self, connection: psycopg.Connection[Any], tenant_id: str, revision: int, epoch: int) -> None:
        connection.execute(
            """
            INSERT INTO foundation_identity.identity_heads
              (tenant_id, identity_revision, identity_epoch)
            VALUES (%s, %s, %s)
            """,
            (tenant_id, revision, epoch),
        )

    def update_head(self, connection: psycopg.Connection[Any], tenant_id: str, revision: int, epoch: int) -> None:
        connection.execute(
            """
            UPDATE foundation_identity.identity_heads
               SET identity_revision = %s,
                   identity_epoch = %s,
                   updated_at = clock_timestamp()
             WHERE tenant_id = %s
            """,
            (revision, epoch, tenant_id),
        )

    def get_receipt(
        self,
        connection: psycopg.Connection[Any],
        context: CommandContext,
        request_digest: str,
    ) -> dict[str, Any] | None:
        row = self._one(
            connection,
            sql.SQL(
                """
                SELECT request_digest, result_body
                  FROM foundation_identity.command_receipts
                 WHERE tenant_id = %s AND caller_id = %s
                   AND operation_id = %s AND idempotency_key = %s
                """
            ),
            (context.tenant_id, context.caller_id, context.operation_id, context.idempotency_key),
        )
        if row is not None and row["request_digest"] != request_digest:
            raise IdempotencyConflictError(
                "idempotency_conflict",
                "idempotency key was already used with a different request digest",
            )
        return row

    def insert_receipt(
        self,
        connection: psycopg.Connection[Any],
        context: CommandContext,
        request_digest: str,
        result_body: Mapping[str, Any],
    ) -> None:
        connection.execute(
            """
            INSERT INTO foundation_identity.command_receipts
              (tenant_id, caller_id, operation_id, idempotency_key, request_digest, result_body)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                context.tenant_id,
                context.caller_id,
                context.operation_id,
                context.idempotency_key,
                request_digest,
                Jsonb(dict(result_body)),
            ),
        )

    def get_current(
        self,
        connection: psycopg.Connection[Any],
        tenant_id: str,
        kind: EntityKind,
        entity_id: str,
    ) -> dict[str, Any] | None:
        table, id_column = _TABLES[kind]
        query = sql.SQL("SELECT * FROM foundation_identity.{} WHERE tenant_id = %s AND {} = %s").format(
            sql.Identifier(table), sql.Identifier(id_column)
        )
        return self._one(connection, query, (tenant_id, entity_id))

    def get_org_unit(self, connection: psycopg.Connection[Any], tenant_id: str, org_unit_id: str) -> dict[str, Any] | None:
        return self.get_current(connection, tenant_id, EntityKind.ORG_UNIT, org_unit_id)

    def get_user(self, connection: psycopg.Connection[Any], tenant_id: str, user_id: str) -> dict[str, Any] | None:
        return self.get_current(connection, tenant_id, EntityKind.USER_PRINCIPAL, user_id)

    def get_caller(self, connection: psycopg.Connection[Any], tenant_id: str, caller_id: str) -> dict[str, Any] | None:
        return self.get_current(connection, tenant_id, EntityKind.CALLER, caller_id)

    def get_external_mapping_by_subject(
        self,
        connection: psycopg.Connection[Any],
        tenant_id: str,
        issuer: str,
        subject: str,
    ) -> dict[str, Any] | None:
        return self._one(
            connection,
            sql.SQL(
                """
                SELECT * FROM foundation_identity.external_identity_mappings
                 WHERE tenant_id = %s AND issuer = %s AND subject = %s
                """
            ),
            (tenant_id, issuer, subject),
        )

    def get_client_mapping_by_client(
        self,
        connection: psycopg.Connection[Any],
        tenant_id: str,
        client_id: str,
    ) -> dict[str, Any] | None:
        return self._one(
            connection,
            sql.SQL(
                """
                SELECT * FROM foundation_identity.client_mappings
                 WHERE tenant_id = %s AND client_id = %s
                """
            ),
            (tenant_id, client_id),
        )

    def list_memberships_for_user(
        self,
        connection: psycopg.Connection[Any],
        tenant_id: str,
        user_id: str,
    ) -> list[dict[str, Any]]:
        memberships = self._all(
            connection,
            sql.SQL(
                """
                SELECT * FROM foundation_identity.memberships
                 WHERE tenant_id = %s AND user_id = %s
                 ORDER BY membership_id
                """
            ),
            (tenant_id, user_id),
        )
        for membership in memberships:
            rows = self._all(
                connection,
                sql.SQL(
                    """
                    SELECT org_unit_id FROM foundation_identity.membership_org_units
                     WHERE tenant_id = %s AND membership_id = %s
                     ORDER BY org_unit_id
                    """
                ),
                (tenant_id, membership["membership_id"]),
            )
            membership["org_unit_ids"] = [str(row["org_unit_id"]) for row in rows]
        return memberships

    def write_current(
        self,
        connection: psycopg.Connection[Any],
        tenant_id: str,
        kind: EntityKind,
        entity_id: str,
        values: Mapping[str, Any],
        *,
        create: bool,
    ) -> None:
        table, id_column = _TABLES[kind]
        columns = list(values)
        if create:
            statement = sql.SQL("INSERT INTO foundation_identity.{} ({}) VALUES ({})").format(
                sql.Identifier(table),
                sql.SQL(", ").join(sql.Identifier(column) for column in columns),
                sql.SQL(", ").join(sql.Placeholder() for _ in columns),
            )
            params = [values[column] for column in columns]
        else:
            update_columns = [column for column in columns if column not in {"tenant_id", id_column}]
            if not update_columns:
                raise ValueError("update has no mutable columns")
            statement = sql.SQL("UPDATE foundation_identity.{} SET {} WHERE tenant_id = %s AND {} = %s").format(
                sql.Identifier(table),
                sql.SQL(", ").join(
                    sql.SQL("{} = %s").format(sql.Identifier(column)) for column in update_columns
                ),
                sql.Identifier(id_column),
            )
            params = [values[column] for column in update_columns] + [tenant_id, entity_id]
        connection.execute(statement, params)

    def replace_membership_org_units(
        self,
        connection: psycopg.Connection[Any],
        tenant_id: str,
        membership_id: str,
        org_unit_ids: Sequence[str],
        *,
        create: bool,
    ) -> None:
        if create:
            for org_unit_id in org_unit_ids:
                connection.execute(
                    """
                    INSERT INTO foundation_identity.membership_org_units
                      (tenant_id, membership_id, org_unit_id)
                    VALUES (%s, %s, %s)
                    """,
                    (tenant_id, membership_id, org_unit_id),
                )
            return
        existing = self._all(
            connection,
            sql.SQL(
                """
                SELECT org_unit_id FROM foundation_identity.membership_org_units
                 WHERE tenant_id = %s AND membership_id = %s ORDER BY org_unit_id
                """
            ),
            (tenant_id, membership_id),
        )
        current = [str(row["org_unit_id"]) for row in existing]
        requested = list(org_unit_ids)
        if current == requested:
            return
        raise IdentityStateError(
            "membership_org_units_immutable",
            "membership org unit bindings are immutable; use revisioned state windows",
        )

    def insert_history(
        self,
        connection: psycopg.Connection[Any],
        context: CommandContext,
        kind: EntityKind,
        entity_id: str,
        revision: int,
        state: str,
        canonical_bytes: bytes,
    ) -> None:
        connection.execute(
            """
            INSERT INTO foundation_identity.identity_record_history
              (tenant_id, entity_kind, entity_id, revision, state, canonical_bytes,
               receipt_caller_id, receipt_operation_id, receipt_idempotency_key)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                context.tenant_id,
                kind.value,
                entity_id,
                revision,
                state,
                canonical_bytes,
                context.caller_id,
                context.operation_id,
                context.idempotency_key,
            ),
        )

    def insert_outbox(
        self,
        connection: psycopg.Connection[Any],
        tenant_id: str,
        event_id: str,
        kind: EntityKind,
        entity_id: str,
        revision: int,
        event_type: str,
        payload_digest: str,
        canonical_payload: bytes,
    ) -> None:
        connection.execute(
            """
            INSERT INTO foundation_identity.identity_outbox
              (tenant_id, event_id, aggregate_kind, aggregate_id, aggregate_revision,
               event_type, payload_digest, canonical_payload)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                tenant_id,
                event_id,
                kind.value,
                entity_id,
                revision,
                event_type,
                payload_digest,
                canonical_payload,
            ),
        )
