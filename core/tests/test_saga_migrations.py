from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

import psycopg
import pytest

from foundation_core import migrations
from foundation_core.identity_saga.models import disable_config
from saga_support import align_database_acl, seed_foundation_identity


REPO_ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS_DIR = REPO_ROOT / "core" / "migrations"
ISSUER = "https://keycloak.foundation.test/realms/foundation"
FIXED_MIGRATION_HASHES = {
    "0001_identity_trust_foundation.sql": "51d2fbf7d68668886bec7805b47f69d0b2b2ce823970235ca9f19b9092c82636",
    "0002_trust_bundle_publisher.sql": "4ff7c4fe6532669c26ebbe10f789e2e80bade08ab29585d94e25ee83e9273039",
    "0003_identity_mapping_api.sql": "c8cb2f7fed82ce8dcff63efe7974893db003d0d2aec3916871398da694ddbb08",
}
SAGA_TABLES = (
    "work_leases",
    "client_sagas",
    "client_saga_history",
    "reconciliation_runs",
    "reconciliation_findings",
)
NEW_FUNCTIONS = (
    "enforce_work_lease_update",
    "forbid_work_lease_delete",
    "enforce_client_saga_invariants",
    "forbid_client_saga_delete",
)


def _app_transaction(real_database: Any, tenant_id: str):
    app = real_database.connect_app()
    app.autocommit = True
    app.execute("SELECT set_config('foundation.tenant_id', %s, false)", (tenant_id,))
    app.autocommit = False
    return app


def _insert_saga(
    real_database: Any,
    *,
    tenant_id: str = "acme",
    saga_id: str = "saga_" + "a" * 32,
    kind: str = "CREATE",
    mapping_id: str | None = "mapping-a",
    client_id: str = "client-a",
    state: str = "PENDING",
    stage: str = "REQUESTED",
    revision: int = 1,
    idempotency_key: str = "key-1",
) -> None:
    desired_bytes, desired_digest = disable_config(ISSUER, "foundation", client_id)
    app = _app_transaction(real_database, tenant_id)
    try:
        with app.transaction():
            app.execute(
                """
                INSERT INTO foundation_identity.client_sagas
                  (tenant_id, saga_id, saga_kind, idempotency_key, request_digest,
                   mapping_id, client_id, caller_id, issuer, realm,
                   desired_config_bytes, desired_config_digest,
                   not_before, valid_until, secret_output_path,
                   state, stage, revision, deadline_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'foundation', %s, %s,
                        %s, %s, %s, %s, %s, %s, clock_timestamp() + interval '1 hour')
                """,
                (
                    tenant_id,
                    saga_id,
                    kind,
                    idempotency_key,
                    "sha256:" + "b" * 64,
                    mapping_id,
                    client_id,
                    "operator" if kind != "DISABLE" else None,
                    ISSUER,
                    desired_bytes,
                    desired_digest,
                    "2026-12-31T00:00:00.000Z" if kind != "DISABLE" else None,
                    "2026-12-31T23:00:00.000Z" if kind != "DISABLE" else None,
                    "/run/secrets/client-a.secret" if kind != "DISABLE" else None,
                    state,
                    stage,
                    revision,
                ),
            )
    finally:
        app.close()


def _insert_lease(
    real_database: Any,
    *,
    tenant_id: str = "acme",
    work_kind: str = "CLIENT_SAGA",
    work_id: str = "work-1",
    owner: str = "worker-a",
    fencing: int = 1,
) -> None:
    app = _app_transaction(real_database, tenant_id)
    try:
        with app.transaction():
            app.execute(
                """
                INSERT INTO foundation_identity.work_leases
                  (tenant_id, work_kind, work_id, owner, fencing, expires_at)
                VALUES (%s, %s, %s, %s, %s, clock_timestamp() + interval '30 seconds')
                """,
                (tenant_id, work_kind, work_id, owner, fencing),
            )
    finally:
        app.close()


def _expect_sqlstate(real_database: Any, tenant_id: str, sql: str, params: tuple[Any, ...], sqlstate: str) -> None:
    app = real_database.connect_app()
    try:
        with pytest.raises(psycopg.Error) as error:
            with app.transaction():
                app.execute("SELECT set_config('foundation.tenant_id', %s, true)", (tenant_id,))
                app.execute(sql, params)
        assert error.value.sqlstate == sqlstate
    finally:
        app.close()


def _expect_owner_sqlstate(
    real_database: Any,
    tenant_id: str,
    sql: str,
    params: tuple[Any, ...],
    sqlstate: str,
) -> None:
    owner = real_database.connect_migrator()
    try:
        with pytest.raises(psycopg.Error) as error:
            with owner.transaction():
                owner.execute("SELECT set_config('foundation.tenant_id', %s, true)", (tenant_id,))
                owner.execute(sql, params)
        assert error.value.sqlstate == sqlstate
    finally:
        owner.close()


def test_0004_tables_rls_acl_functions_and_triggers(real_database: Any) -> None:
    result = migrations.migrate(real_database.migrator, real_database.migrations_dir)
    assert result.applied_versions == [1, 2, 3, 4, 5, 6]
    assert result.head == "0006_policy_compiler.sql"
    align_database_acl(real_database)
    admin = real_database.admin_connection(real_database.db_name)
    try:
        rows = admin.execute(
            """
            SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'foundation_identity' AND c.relname = ANY(%s)
            ORDER BY c.relname
            """,
            (list(SAGA_TABLES),),
        ).fetchall()
        assert rows == sorted((name, True, True) for name in SAGA_TABLES)
        privileges = {
            "work_leases": {"SELECT", "INSERT", "UPDATE"},
            "client_sagas": {"SELECT", "INSERT", "UPDATE"},
            "client_saga_history": {"SELECT", "INSERT"},
            "reconciliation_runs": {"SELECT", "INSERT"},
            "reconciliation_findings": {"SELECT", "INSERT"},
        }
        for table, allowed in privileges.items():
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"):
                app_allowed = admin.execute(
                    "SELECT has_table_privilege('foundation_core_app', %s, %s)",
                    (f"foundation_identity.{table}", privilege),
                ).fetchone()[0]
                assert bool(app_allowed) is (privilege in allowed), (table, privilege)
                publisher_allowed = admin.execute(
                    "SELECT has_table_privilege('foundation_trust_publisher', %s, %s)",
                    (f"foundation_identity.{table}", privilege),
                ).fetchone()[0]
                assert bool(publisher_allowed) is False, (table, privilege)
        public_grants = admin.execute(
            """
            SELECT count(*)
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r'::"char", c.relowner))) AS a
            WHERE n.nspname = 'foundation_identity' AND c.relname = ANY(%s) AND a.grantee = 0
            """,
            (list(SAGA_TABLES),),
        ).fetchone()[0]
        assert public_grants == 0
        for function in NEW_FUNCTIONS:
            assert admin.execute(
                "SELECT has_function_privilege('foundation_core_app', %s, 'EXECUTE')",
                (f"foundation_identity.{function}()",),
            ).fetchone() == (True,)
            assert admin.execute(
                "SELECT has_function_privilege('foundation_trust_publisher', %s, 'EXECUTE')",
                (f"foundation_identity.{function}()",),
            ).fetchone() == (False,)
        public_function_grants = admin.execute(
            """
            SELECT count(*)
            FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f'::"char", p.proowner))) AS a
            WHERE n.nspname = 'foundation_identity'
              AND p.proname = ANY(%s)
              AND a.grantee = 0
            """,
            (list(NEW_FUNCTIONS),),
        ).fetchone()[0]
        assert public_function_grants == 0
        triggers = {
            row[0]
            for row in admin.execute(
                """
                SELECT t.tgname
                FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'foundation_identity' AND NOT t.tgisinternal
                """
            ).fetchall()
        }
        assert {
            "work_leases_update_guard",
            "work_leases_delete_guard",
            "client_sagas_update_guard",
            "client_sagas_delete_guard",
            "client_saga_history_immutable",
            "reconciliation_runs_immutable",
            "reconciliation_findings_immutable",
        }.issubset(triggers)
    finally:
        admin.close()
    assert migrations.health(real_database.app, real_database.migrations_dir).status == "ok"
    assert migrations.health(real_database.migrator, real_database.migrations_dir).status == "ok"


def test_migrations_are_contiguous_and_0001_0003_hashes_unchanged() -> None:
    files = migrations.discover_migrations(MIGRATIONS_DIR)
    assert [item.filename for item in files] == [
        "0001_identity_trust_foundation.sql",
        "0002_trust_bundle_publisher.sql",
        "0003_identity_mapping_api.sql",
        "0004_client_mapping_saga.sql",
        "0005_portal_session.sql",
        "0006_policy_compiler.sql",
    ]
    for name, expected in FIXED_MIGRATION_HASHES.items():
        raw = (MIGRATIONS_DIR / name).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == expected
    sql = (MIGRATIONS_DIR / "0004_client_mapping_saga.sql").read_text(encoding="utf-8")
    migrations.validate_migration_sql(sql, "0004_client_mapping_saga.sql")
    upper = sql.upper()
    assert "DROP TABLE" not in upper
    assert "TRUNCATE" not in upper
    assert "GRANT" in upper and "FOUNDATION_TRUST_PUBLISHER" not in upper


def test_0003_to_0004_upgrade_preserves_rows_and_old_binary_fails_closed(
    real_database: Any,
    tmp_path: Path,
) -> None:
    legacy_dir = tmp_path / "migrations"
    legacy_dir.mkdir()
    old_binary_dir = tmp_path / "old-binary-migrations"
    old_binary_dir.mkdir()
    for name in (
        "0001_identity_trust_foundation.sql",
        "0002_trust_bundle_publisher.sql",
        "0003_identity_mapping_api.sql",
    ):
        shutil.copy2(MIGRATIONS_DIR / name, legacy_dir)
        shutil.copy2(MIGRATIONS_DIR / name, old_binary_dir)
    legacy = migrations.migrate(real_database.migrator, legacy_dir)
    assert legacy.applied_versions == [1, 2, 3]
    assert legacy.head == "0003_identity_mapping_api.sql"
    align_database_acl(real_database)
    seed_foundation_identity(real_database, tenant_id="acme", issuer=ISSUER)
    app = _app_transaction(real_database, "acme")
    try:
        with app.transaction():
            app.execute(
                """
                INSERT INTO foundation_identity.client_mappings
                  (tenant_id, mapping_id, client_id, caller_id, state, revision,
                   not_before, valid_until, canonical_bytes)
                VALUES ('acme', 'mapping-a', 'client-a', 'operator', 'DISABLED', 1,
                        clock_timestamp() - interval '1 hour', clock_timestamp() + interval '1 hour',
                        %s)
                """,
                (b'{"mapping_id":"mapping-a"}',),
            )
    finally:
        app.close()
    shutil.copy2(MIGRATIONS_DIR / "0004_client_mapping_saga.sql", legacy_dir)
    upgraded = migrations.migrate(real_database.migrator, legacy_dir)
    assert upgraded.applied_versions == [4]
    assert upgraded.head == "0004_client_mapping_saga.sql"
    admin = real_database.admin_connection(real_database.db_name)
    try:
        assert admin.execute(
            "SELECT mapping_id, client_id, state FROM foundation_identity.client_mappings WHERE tenant_id='acme'"
        ).fetchall() == [("mapping-a", "client-a", "DISABLED")]
        for table in SAGA_TABLES:
            assert admin.execute(f"SELECT count(*) FROM foundation_identity.{table}").fetchone() == (0,)
    finally:
        admin.close()
    with pytest.raises(migrations.MigrationError) as health_error:
        migrations.health(real_database.app, real_database.migrations_dir)
    assert health_error.value.code == "migration_pending"
    with pytest.raises(migrations.MigrationError) as health_error:
        migrations.health(real_database.app, old_binary_dir)
    assert health_error.value.code == "unknown_head"
    with pytest.raises(migrations.MigrationError) as migrate_error:
        migrations.migrate(real_database.migrator, old_binary_dir)
    assert migrate_error.value.code == "unknown_head"


def test_lease_fencing_trigger_guards_and_append_only_evidence(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, real_database.migrations_dir)
    seed_foundation_identity(real_database, tenant_id="acme", issuer=ISSUER)
    _insert_lease(real_database)
    app = _app_transaction(real_database, "acme")
    try:
        with app.transaction():
            app.execute(
                "UPDATE foundation_identity.work_leases "
                "SET expires_at = clock_timestamp() + interval '60 seconds' "
                "WHERE tenant_id='acme' AND work_kind='CLIENT_SAGA' AND work_id='work-1'"
            )
        with app.transaction():
            app.execute(
                "UPDATE foundation_identity.work_leases "
                "SET owner='worker-b', fencing=2, expires_at=clock_timestamp() + interval '60 seconds' "
                "WHERE tenant_id='acme' AND work_kind='CLIENT_SAGA' AND work_id='work-1'"
            )
    finally:
        app.close()
    _expect_sqlstate(
        real_database,
        "acme",
        "UPDATE foundation_identity.work_leases SET owner='worker-c' "
        "WHERE tenant_id='acme' AND work_kind='CLIENT_SAGA' AND work_id='work-1'",
        (),
        "23514",
    )
    _expect_sqlstate(
        real_database,
        "acme",
        "UPDATE foundation_identity.work_leases SET fencing=1 "
        "WHERE tenant_id='acme' AND work_kind='CLIENT_SAGA' AND work_id='work-1'",
        (),
        "23514",
    )
    _expect_sqlstate(
        real_database,
        "acme",
        "UPDATE foundation_identity.work_leases SET fencing=4 "
        "WHERE tenant_id='acme' AND work_kind='CLIENT_SAGA' AND work_id='work-1'",
        (),
        "23514",
    )
    _expect_sqlstate(
        real_database,
        "acme",
        "UPDATE foundation_identity.work_leases SET work_id='work-2' "
        "WHERE tenant_id='acme' AND work_kind='CLIENT_SAGA' AND work_id='work-1'",
        (),
        "55000",
    )
    _expect_owner_sqlstate(
        real_database,
        "acme",
        "DELETE FROM foundation_identity.work_leases WHERE work_id='work-1'",
        (),
        "55000",
    )
    _insert_saga(real_database)
    app = _app_transaction(real_database, "acme")
    try:
        with app.transaction():
            app.execute(
                "UPDATE foundation_identity.client_sagas SET state='RUNNING', stage='CLIENT_APPLIED', revision=2 "
                "WHERE tenant_id='acme' AND saga_id=%s",
                ("saga_" + "a" * 32,),
            )
    finally:
        app.close()
    _expect_sqlstate(
        real_database,
        "acme",
        "UPDATE foundation_identity.client_sagas SET revision=4 "
        "WHERE tenant_id='acme' AND saga_id=%s",
        ("saga_" + "a" * 32,),
        "23514",
    )
    _expect_sqlstate(
        real_database,
        "acme",
        "UPDATE foundation_identity.client_sagas SET client_id='client-b', revision=3 "
        "WHERE tenant_id='acme' AND saga_id=%s",
        ("saga_" + "a" * 32,),
        "55000",
    )
    _expect_owner_sqlstate(
        real_database,
        "acme",
        "DELETE FROM foundation_identity.client_sagas WHERE tenant_id='acme' AND saga_id=%s",
        ("saga_" + "a" * 32,),
        "55000",
    )
    app = _app_transaction(real_database, "acme")
    try:
        with app.transaction():
            app.execute(
                "UPDATE foundation_identity.client_sagas SET state='COMPLETED', stage='ACTIVATED', revision=3 "
                "WHERE tenant_id='acme' AND saga_id=%s",
                ("saga_" + "a" * 32,),
            )
    finally:
        app.close()
    _expect_sqlstate(
        real_database,
        "acme",
        "UPDATE foundation_identity.client_sagas SET attempts=1, revision=4 "
        "WHERE tenant_id='acme' AND saga_id=%s",
        ("saga_" + "a" * 32,),
        "55000",
    )
    _insert_saga(
        real_database,
        saga_id="saga_" + "d" * 32,
        client_id="client-d",
        idempotency_key="key-d",
        state="ABORTED",
        stage="CLIENT_DISABLED",
    )
    _expect_sqlstate(
        real_database,
        "acme",
        "UPDATE foundation_identity.client_sagas SET attempts=1, revision=2 "
        "WHERE tenant_id='acme' AND saga_id=%s",
        ("saga_" + "d" * 32,),
        "55000",
    )
    app = _app_transaction(real_database, "acme")
    try:
        with app.transaction():
            app.execute(
                """
                INSERT INTO foundation_identity.client_saga_history
                  (tenant_id, saga_id, revision, state, stage, fencing, canonical_bytes)
                VALUES ('acme', %s, 1, 'PENDING', 'REQUESTED', 0, %s)
                """,
                ("saga_" + "a" * 32, b"{}"),
            )
    finally:
        app.close()
    _expect_owner_sqlstate(
        real_database,
        "acme",
        "UPDATE foundation_identity.client_saga_history SET fencing=1 WHERE tenant_id='acme'",
        (),
        "55000",
    )
    _expect_owner_sqlstate(
        real_database,
        "acme",
        "DELETE FROM foundation_identity.client_saga_history WHERE tenant_id='acme'",
        (),
        "55000",
    )
    app = _app_transaction(real_database, "acme")
    try:
        with app.transaction():
            app.execute(
                """
                INSERT INTO foundation_identity.reconciliation_runs
                  (tenant_id, run_id, issuer, realm, state, scanned_mappings, scanned_clients,
                   skipped_unmanaged, finding_count, new_finding_count, last_error_code,
                   started_at, finished_at, canonical_bytes)
                VALUES ('acme', %s, %s, 'foundation', 'COMPLETED', 1, 1, 0, 0, 0, NULL,
                        clock_timestamp(), clock_timestamp(), %s)
                """,
                ("run_" + "c" * 32, ISSUER, b"{}"),
            )
            app.execute(
                """
                INSERT INTO foundation_identity.reconciliation_findings
                  (tenant_id, finding_id, run_id, kind, client_id, mapping_id,
                   mapping_revision, observed_config_digest, observed_enabled, canonical_bytes)
                VALUES ('acme', %s, %s, 'MAPPING_ACTIVE_CLIENT_MISSING', 'client-a', 'mapping-a',
                        2, NULL, false, %s)
                """,
                ("find_" + "e" * 64, "run_" + "c" * 32, b"{}"),
            )
    finally:
        app.close()
    _expect_owner_sqlstate(
        real_database,
        "acme",
        "UPDATE foundation_identity.reconciliation_runs SET finding_count=1 WHERE tenant_id='acme'",
        (),
        "55000",
    )
    _expect_owner_sqlstate(
        real_database,
        "acme",
        "DELETE FROM foundation_identity.reconciliation_runs WHERE tenant_id='acme'",
        (),
        "55000",
    )
    _expect_owner_sqlstate(
        real_database,
        "acme",
        "UPDATE foundation_identity.reconciliation_findings SET observed_enabled=true WHERE tenant_id='acme'",
        (),
        "55000",
    )
    _expect_owner_sqlstate(
        real_database,
        "acme",
        "DELETE FROM foundation_identity.reconciliation_findings WHERE tenant_id='acme'",
        (),
        "55000",
    )


def test_saga_state_checks_unique_active_indexes_and_rls(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, real_database.migrations_dir)
    seed_foundation_identity(real_database, tenant_id="acme", issuer=ISSUER)
    seed_foundation_identity(real_database, tenant_id="globex", issuer=ISSUER)
    _insert_saga(real_database)
    desired_bytes, desired_digest = disable_config(ISSUER, "foundation", "client-b")
    app = _app_transaction(real_database, "acme")
    try:
        with pytest.raises(psycopg.Error) as error:
            with app.transaction():
                app.execute("SELECT set_config('foundation.tenant_id', 'acme', true)")
                app.execute(
                    """
                    INSERT INTO foundation_identity.client_sagas
                      (tenant_id, saga_id, saga_kind, idempotency_key, request_digest,
                       mapping_id, client_id, caller_id, issuer, realm,
                       desired_config_bytes, desired_config_digest,
                       not_before, valid_until, secret_output_path, state, stage, revision, deadline_at)
                    VALUES ('acme', %s, 'CREATE', 'key-2', %s, 'mapping-b', 'client-b', 'operator', %s,
                            'foundation', %s, %s, '2026-12-31T00:00:00.000Z', '2026-12-31T23:00:00.000Z',
                            '/run/secrets/client-b.secret', 'RUNNING', 'ACTIVATED', 1, clock_timestamp())
                    """,
                    ("saga_" + "f" * 32, "sha256:" + "b" * 64, ISSUER, desired_bytes, desired_digest),
                )
        assert error.value.sqlstate == "23514"
    finally:
        app.close()
    app = _app_transaction(real_database, "acme")
    try:
        with pytest.raises(psycopg.Error) as error:
            with app.transaction():
                app.execute("SELECT set_config('foundation.tenant_id', 'acme', true)")
                app.execute(
                    """
                    INSERT INTO foundation_identity.client_sagas
                      (tenant_id, saga_id, saga_kind, idempotency_key, request_digest,
                       mapping_id, client_id, caller_id, issuer, realm,
                       desired_config_bytes, desired_config_digest,
                       not_before, valid_until, secret_output_path, state, stage, revision, deadline_at)
                    VALUES ('acme', %s, 'CREATE', 'key-3', %s, 'mapping-a', 'client-c', 'operator', %s,
                            'foundation', %s, %s, '2026-12-31T00:00:00.000Z', '2026-12-31T23:00:00.000Z',
                            '/run/secrets/client-c.secret', 'RUNNING', 'CLIENT_APPLIED', 1, clock_timestamp())
                    """,
                    ("saga_" + "1" * 32, "sha256:" + "b" * 64, ISSUER, desired_bytes, desired_digest),
                )
        assert error.value.sqlstate == "23505"
    finally:
        app.close()
    app = _app_transaction(real_database, "globex")
    try:
        with app.transaction():
            assert app.execute("SELECT count(*) FROM foundation_identity.client_sagas").fetchone() == (0,)
            assert app.execute("SELECT count(*) FROM foundation_identity.work_leases").fetchone() == (0,)
    finally:
        app.close()
    _expect_sqlstate(
        real_database,
        "globex",
        """
        INSERT INTO foundation_identity.work_leases
          (tenant_id, work_kind, work_id, owner, fencing, expires_at)
        VALUES ('acme', 'CLIENT_SAGA', 'work-x', 'worker-a', 1, clock_timestamp())
        """,
        (),
        "42501",
    )


def test_health_rejects_new_table_function_and_role_acl_drift(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, real_database.migrations_dir)
    align_database_acl(real_database)
    assert migrations.health(real_database.app, real_database.migrations_dir).status == "ok"
    mutations = (
        (
            "GRANT DELETE ON foundation_identity.client_sagas TO foundation_core_app",
            "REVOKE DELETE ON foundation_identity.client_sagas FROM foundation_core_app",
        ),
        (
            "REVOKE UPDATE ON foundation_identity.work_leases FROM foundation_core_app",
            "GRANT UPDATE ON foundation_identity.work_leases TO foundation_core_app",
        ),
        (
            "GRANT SELECT ON foundation_identity.reconciliation_findings TO foundation_trust_publisher",
            "REVOKE SELECT ON foundation_identity.reconciliation_findings FROM foundation_trust_publisher",
        ),
        (
            "GRANT EXECUTE ON FUNCTION foundation_identity.enforce_work_lease_update() TO PUBLIC",
            "REVOKE EXECUTE ON FUNCTION foundation_identity.enforce_work_lease_update() FROM PUBLIC",
        ),
    )
    admin = real_database.admin_connection(real_database.db_name)
    try:
        for mutation, restore in mutations:
            try:
                admin.execute(mutation)
                with pytest.raises(migrations.MigrationError) as error:
                    migrations.health(real_database.app, real_database.migrations_dir)
                assert error.value.code == "role_privilege_mismatch"
            finally:
                admin.execute(restore)
        assert migrations.health(real_database.app, real_database.migrations_dir).status == "ok"
    finally:
        admin.close()
