from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import psycopg
import pytest

from foundation_contract.jsonio import canonicalize
from foundation_core import migrations
from foundation_core.identity.models import (
    CommandContext,
    IdentityState,
    TrustedTenantScope,
)
from identity_support import ISSUER, NOW, seed_identity, service_for


REPO_ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS_DIR = REPO_ROOT / "core" / "migrations"


def test_0003_adds_rls_immutable_evidence_tables_and_minimal_app_acl(real_database: Any) -> None:
    fixture = seed_identity(real_database)
    connection = real_database.admin_connection(real_database.db_name)
    try:
        rows = connection.execute(
            """
            SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
            FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname='foundation_identity'
              AND c.relname IN ('command_receipts','identity_record_history','identity_outbox')
            ORDER BY c.relname
            """
        ).fetchall()
        assert rows == [
            ("command_receipts", True, True),
            ("identity_outbox", True, True),
            ("identity_record_history", True, True),
        ]
        for table in ("command_receipts", "identity_record_history", "identity_outbox"):
            assert connection.execute(
                "SELECT has_table_privilege('foundation_core_app', %s, 'SELECT')",
                (f"foundation_identity.{table}",),
            ).fetchone() == (True,)
            assert connection.execute(
                "SELECT has_table_privilege('foundation_core_app', %s, 'INSERT')",
                (f"foundation_identity.{table}",),
            ).fetchone() == (True,)
            assert connection.execute(
                "SELECT has_table_privilege('foundation_core_app', %s, 'UPDATE')",
                (f"foundation_identity.{table}",),
            ).fetchone() == (False,)
            assert connection.execute(
                "SELECT has_table_privilege('foundation_core_app', %s, 'DELETE')",
                (f"foundation_identity.{table}",),
            ).fetchone() == (False,)
        assert connection.execute(
            "SELECT has_table_privilege('foundation_core_app', "
            "'foundation_identity.membership_org_units', 'DELETE')"
        ).fetchone() == (False,)
    finally:
        connection.close()

    for table, statement in (
        (
            "command_receipts",
            "UPDATE foundation_identity.command_receipts SET result_body='{}' WHERE tenant_id=%s",
        ),
        (
            "identity_record_history",
            "DELETE FROM foundation_identity.identity_record_history WHERE tenant_id=%s",
        ),
        (
            "identity_outbox",
            "UPDATE foundation_identity.identity_outbox SET event_type='FORGED' WHERE tenant_id=%s",
        ),
    ):
        migrator = real_database.connect_migrator()
        try:
            with migrator.transaction():
                migrator.execute("SELECT set_config('foundation.tenant_id', %s, true)", (fixture.tenant_id,))
                with pytest.raises(psycopg.Error) as error:
                    migrator.execute(statement, (fixture.tenant_id,))
                assert error.value.sqlstate == "55000", table
        finally:
            migrator.close()


def test_0003_tenant_rls_hides_receipts_history_and_outbox(real_database: Any) -> None:
    first = seed_identity(real_database, tenant_id="acme")
    service = service_for(real_database)
    second_tenant = "globex"
    service.put_tenant(CommandContext(second_tenant, "operator", "put_tenant", "globex-create", NOW))

    connection = real_database.connect_app()
    try:
        for tenant in (first.tenant_id, second_tenant):
            with connection.transaction():
                connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (tenant,))
                for table in ("command_receipts", "identity_record_history", "identity_outbox"):
                    rows = connection.execute(
                        f"SELECT DISTINCT tenant_id FROM foundation_identity.{table}"
                    ).fetchall()
                    assert rows == [(tenant,)]
        with connection.transaction():
            connection.execute("SELECT set_config('foundation.tenant_id', '', true)")
            for table in ("command_receipts", "identity_record_history", "identity_outbox"):
                assert connection.execute(
                    f"SELECT count(*) FROM foundation_identity.{table}"
                ).fetchone() == (0,)
    finally:
        connection.close()


def test_0003_upgrades_0002_database_without_touching_existing_identity_rows(
    real_database: Any, tmp_path: Path
) -> None:
    directory = tmp_path / "migrations"
    directory.mkdir()
    shutil.copy2(MIGRATIONS_DIR / "0001_identity_trust_foundation.sql", directory)
    shutil.copy2(MIGRATIONS_DIR / "0002_trust_bundle_publisher.sql", directory)
    legacy = migrations.migrate(real_database.migrator, directory)
    assert legacy.applied_versions == [1, 2]

    migrator = real_database.connect_migrator()
    try:
        with migrator.transaction():
            migrator.execute("SELECT set_config('foundation.tenant_id', 'acme', true)")
            record = canonicalize({"tenant_id": "acme", "state": "ACTIVE", "revision": 1})
            migrator.execute(
                "INSERT INTO foundation_identity.tenants (tenant_id,state,revision,canonical_bytes) "
                "VALUES ('acme','ACTIVE',1,%s)",
                (record,),
            )
    finally:
        migrator.close()

    shutil.copy2(MIGRATIONS_DIR / "0003_identity_mapping_api.sql", directory)
    upgraded = migrations.migrate(real_database.migrator, directory)
    assert upgraded.applied_versions == [3]
    assert upgraded.head == "0003_identity_mapping_api.sql"

    app = real_database.connect_app()
    try:
        with app.transaction():
            app.execute("SELECT set_config('foundation.tenant_id', 'acme', true)")
            assert app.execute(
                "SELECT tenant_id, state, revision::text FROM foundation_identity.tenants"
            ).fetchall() == [("acme", "ACTIVE", "1")]
            for table in ("command_receipts", "identity_record_history", "identity_outbox"):
                assert app.execute(
                    f"SELECT count(*) FROM foundation_identity.{table}"
                ).fetchone() == (0,)
    finally:
        app.close()
