from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import psycopg
import pytest
from psycopg import sql
from psycopg.types.json import Jsonb

from foundation_contract.jsonio import canonicalize, parse_json
from foundation_contract.snapshot import (
    _check_age as contract_check_age,
    _window as contract_window,
    parse_snapshot_time,
    trust_root_digest,
    validate_identity_snapshot,
    validate_trust_bundle,
)
from foundation_core import migrations
from foundation_core.cli import main as cli_main
from foundation_core.config import CoreConfig


REPO_ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS_DIR = REPO_ROOT / "core" / "migrations"
SNAPSHOT_VECTORS = REPO_ROOT / "contract/generated/vectors/snapshot.json"
MAX_UINT64 = 18446744073709551615
ZERO_DIGEST = "sha256:" + "0" * 64
ONE_DIGEST = "sha256:" + "1" * 64
TWO_DIGEST = "sha256:" + "2" * 64
VALID_JWK = {"kty": "OKP", "crv": "Ed25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
FROZEN_IDENTITY_TABLES = frozenset(
    {
        "tenants",
        "identity_heads",
        "org_units",
        "user_principals",
        "external_identity_mappings",
        "memberships",
        "membership_org_units",
        "callers",
        "client_mappings",
        "workloads",
        "command_receipts",
        "identity_record_history",
        "identity_outbox",
        "work_leases",
        "client_sagas",
        "client_saga_history",
        "reconciliation_runs",
        "reconciliation_findings",
        "sessions",
        "portal_sessions",
        "portal_login_transactions",
        "portal_session_revocations",
        "portal_replay_records",
    }
)
FROZEN_TRUST_TABLES = frozenset(
    {
        "trust_roots",
        "signing_keys",
        "issuer_trusts",
        "root_rotation_proofs",
        "trust_bundles",
        "trust_heads",
    }
)
FROZEN_POLICY_TABLES = frozenset(
    {
        "rbac_compiler_revisions",
        "policy_rbac_inputs",
        "policy_fragments",
        "policy_revisions",
        "policy_heads",
        "policy_recovery_checkpoints",
    }
)
# The T06 baseline did not create "sessions"; 0005 creates it for Portal BFF
# sessions as the storage projection of the frozen Wire SessionRecord and
# platform-design §3.2. The remaining tables stay forbidden in this slice.
FORBIDDEN_TABLES = {
    "delegations",
    "policies",
    "policy_bundles",
    "registrations",
    "registration_snapshots",
    "approvals",
    "approval_cases",
    "approval_grants",
    "bootstrap_trust_pins",
}


@pytest.fixture(autouse=True)
def _align_test_database_acl(request: pytest.FixtureRequest) -> None:
    if "real_database" not in request.fixturenames:
        return
    harness = request.getfixturevalue("real_database")
    admin = harness.admin_connection()
    try:
        database = sql.Identifier(harness.db_name)
        admin.execute(
            sql.SQL("ALTER DATABASE {} OWNER TO foundation_migrator").format(database)
        )
        admin.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(database))
        for role in (
            "foundation_core_app",
            "foundation_trust_publisher",
            "foundation_keycloak",
        ):
            admin.execute(
                sql.SQL("REVOKE ALL ON DATABASE {} FROM {}").format(
                    database, sql.Identifier(role)
                )
            )
        admin.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO foundation_core_app").format(database)
        )
        admin.execute(
            sql.SQL("GRANT CONNECT ON DATABASE {} TO foundation_trust_publisher").format(database)
        )
    finally:
        admin.close()


def _vector(vector_id: str) -> dict[str, Any]:
    document = json.loads(SNAPSHOT_VECTORS.read_text(encoding="utf-8"))
    return next(item for item in document["vectors"] if item["vector_id"] == vector_id)


def _timestamp(value: str) -> datetime:
    return parse_snapshot_time(value)


def _window() -> tuple[datetime, datetime]:
    start = datetime(2026, 12, 29, 0, 0, tzinfo=timezone.utc)
    return start, start + timedelta(days=1)


def _set_tenant(connection: psycopg.Connection, tenant_id: str) -> None:
    connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (tenant_id,))


def _record_bytes(value: dict[str, Any]) -> bytes:
    return canonicalize(value)


def _bootstrap_config(real_database: Any) -> CoreConfig:
    return CoreConfig(
        db_host=real_database.admin_host,
        db_port=real_database.admin_port,
        db_name=real_database.db_name,
        db_user=real_database.admin_user,
        db_password=real_database.admin_password,
        db_password_file=Path("/dev/null"),
        db_sslmode="disable",
        connect_timeout_seconds=10,
        statement_timeout_ms=60_000,
        migrations_dir=MIGRATIONS_DIR,
    )


def _publisher_connection(real_database: Any, *, autocommit: bool = False) -> psycopg.Connection:
    config = _publisher_config(real_database)
    return psycopg.connect(
        host=real_database.admin_host,
        port=real_database.admin_port,
        dbname=real_database.db_name,
        user=config.db_user,
        password=config.db_password,
        sslmode="disable",
        connect_timeout=10,
        autocommit=autocommit,
    )


def _publisher_config(real_database: Any) -> CoreConfig:
    password_file = Path(os.environ["FOUNDATION_TEST_TRUST_PUBLISHER_PASSWORD_FILE"])
    password = password_file.read_text(encoding="utf-8").rstrip("\n")
    return CoreConfig(
        db_host=real_database.migrator.db_host,
        db_port=real_database.migrator.db_port,
        db_name=real_database.migrator.db_name,
        db_user="foundation_trust_publisher",
        db_password=password,
        db_password_file=password_file,
        db_sslmode=real_database.migrator.db_sslmode,
        connect_timeout_seconds=real_database.migrator.connect_timeout_seconds,
        statement_timeout_ms=real_database.migrator.statement_timeout_ms,
        migrations_dir=real_database.migrator.migrations_dir,
    )


def _insert_trust_bundle(
    connection: psycopg.Connection,
    *,
    trust_domain: str,
    trust_revision: int,
    content_digest: str,
    issued_at: datetime,
    not_before: datetime,
    valid_until: datetime,
    trust_scope: str = "GLOBAL",
    tenant_id: str | None = None,
    max_stale_ms: int = 300_000,
    canonical_bytes: bytes = b"{}",
) -> None:
    connection.execute(
        """
        INSERT INTO foundation_trust.trust_bundles
          (trust_domain, trust_scope, tenant_id, trust_revision, issued_at, not_before,
           valid_until, max_stale_ms, content_digest, canonical_bytes)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            trust_domain,
            trust_scope,
            tenant_id,
            trust_revision,
            issued_at,
            not_before,
            valid_until,
            max_stale_ms,
            content_digest,
            canonical_bytes,
        ),
    )


def _wait_for_blocked_future(real_database: Any, future: Any, *, timeout: float = 10.0) -> bool:
    admin = real_database.admin_connection(real_database.db_name)
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            if future.done():
                return False
            waiting = admin.execute(
                """
                SELECT count(*)
                FROM pg_locks AS pg_lock
                JOIN pg_stat_activity AS activity ON activity.pid = pg_lock.pid
                WHERE activity.datname = current_database()
                  AND activity.pid <> pg_backend_pid()
                  AND NOT pg_lock.granted
                """
            ).fetchone()[0]
            if waiting:
                return True
            time.sleep(0.02)
        return False
    finally:
        admin.close()


def _assert_health_rejected(real_database: Any, code: str) -> None:
    for config in (real_database.app, real_database.migrator):
        with pytest.raises(migrations.MigrationError) as error:
            migrations.health(config, MIGRATIONS_DIR)
        assert error.value.code == code


def _assert_schema_drift_rejected(real_database: Any) -> None:
    _assert_health_rejected(real_database, "anonymous_ddl")
    with pytest.raises(migrations.MigrationError) as error:
        migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    assert error.value.code == "anonymous_ddl"


def _assert_no_migration_side_effects(real_database: Any) -> None:
    admin = real_database.admin_connection(real_database.db_name)
    try:
        assert admin.execute(
            """
            SELECT nspname
            FROM pg_namespace
            WHERE nspname IN ('foundation_meta', 'foundation_identity', 'foundation_trust', 'foundation_policy')
            ORDER BY nspname
            """
        ).fetchall() == []
        assert admin.execute(
            "SELECT to_regclass('foundation_meta.schema_migrations') IS NULL"
        ).fetchone() == (True,)
    finally:
        admin.close()


def _run_rr_probes_against_rc_holder(
    real_database: Any,
    *,
    holder: Callable[[psycopg.Connection], None],
    probes: list[tuple[str, tuple[Any, ...]]],
) -> list[dict[str, Any]]:
    ready = threading.Event()
    release = threading.Event()

    def hold_rc() -> None:
        with real_database.connect_migrator() as connection:
            with connection.transaction():
                holder(connection)
                ready.set()
                assert release.wait(15)

    def run_rr_probe(statement: str, params: tuple[Any, ...]) -> dict[str, Any]:
        try:
            with real_database.connect_migrator() as connection:
                with connection.transaction():
                    connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                    connection.execute(statement, params)
            return {"accepted": True}
        except psycopg.Error as error:
            return {
                "accepted": False,
                "error": type(error).__name__,
                "sqlstate": error.sqlstate,
            }

    outcomes: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=2) as executor:
        holder_future = executor.submit(hold_rc)
        try:
            assert ready.wait(10)
            for statement, params in probes:
                outcome = executor.submit(run_rr_probe, statement, params).result(timeout=5)
                outcomes.append(outcome)
        finally:
            release.set()
        holder_future.result(timeout=10)
    return outcomes


def _table_names(connection: psycopg.Connection) -> set[tuple[str, str]]:
    rows = connection.execute(
        """
        SELECT table_schema, table_name
        FROM information_schema.tables
        WHERE table_schema IN ('foundation_meta', 'foundation_identity', 'foundation_trust', 'foundation_policy')
        """
    ).fetchall()
    return {(str(row[0]), str(row[1])) for row in rows}


def _ledger_snapshot(connection: psycopg.Connection) -> list[tuple[Any, ...]]:
    return connection.execute(
        "SELECT version, filename, sha256, schema_fingerprint, applied_at FROM foundation_meta.schema_migrations ORDER BY version"
    ).fetchall()


def _insert_tenant(connection: psycopg.Connection, tenant_id: str, *, revision: int = 1) -> None:
    _set_tenant(connection, tenant_id)
    connection.execute(
        """
        INSERT INTO foundation_identity.tenants (tenant_id, state, revision, canonical_bytes)
        VALUES (%s, 'ACTIVE', %s, %s)
        """,
        (tenant_id, revision, canonicalize({"tenant_id": tenant_id, "state": "ACTIVE", "revision": str(revision)})),
    )


def _seed_tenant_graph(
    app: psycopg.Connection,
    tenant_id: str,
    user_id: str,
    org_unit_id: str,
    caller_id: str,
    client_id: str,
    membership_id: str,
) -> None:
    not_before, valid_until = _window()
    with app.transaction():
        _set_tenant(app, tenant_id)
        _insert_tenant(app, tenant_id)
        app.execute(
            """
            INSERT INTO foundation_identity.org_units
              (tenant_id, org_unit_id, state, revision, not_before, valid_until, canonical_bytes)
            VALUES (%s, %s, 'ACTIVE', 1, %s, %s, %s)
            """,
            (tenant_id, org_unit_id, not_before, valid_until, _record_bytes({"org_unit_id": org_unit_id})),
        )
        app.execute(
            """
            INSERT INTO foundation_identity.user_principals
              (tenant_id, user_id, state, revision, not_before, valid_until, canonical_bytes)
            VALUES (%s, %s, 'ACTIVE', 1, %s, %s, %s)
            """,
            (tenant_id, user_id, not_before, valid_until, _record_bytes({"user_id": user_id})),
        )
        app.execute(
            """
            INSERT INTO foundation_identity.memberships
              (tenant_id, membership_id, user_id, state, revision, not_before, valid_until, canonical_bytes)
            VALUES (%s, %s, %s, 'ACTIVE', 1, %s, %s, %s)
            """,
            (
                tenant_id,
                membership_id,
                user_id,
                not_before,
                valid_until,
                _record_bytes({"membership_id": membership_id}),
            ),
        )
        app.execute(
            """
            INSERT INTO foundation_identity.membership_org_units (tenant_id, membership_id, org_unit_id)
            VALUES (%s, %s, %s)
            """,
            (tenant_id, membership_id, org_unit_id),
        )
        app.execute(
            """
            INSERT INTO foundation_identity.callers
              (tenant_id, caller_id, state, revision, not_before, valid_until, canonical_bytes)
            VALUES (%s, %s, 'ACTIVE', 1, %s, %s, %s)
            """,
            (tenant_id, caller_id, not_before, valid_until, _record_bytes({"caller_id": caller_id})),
        )
        app.execute(
            """
            INSERT INTO foundation_identity.client_mappings
              (tenant_id, mapping_id, client_id, caller_id, state, revision, not_before, valid_until, canonical_bytes)
            VALUES (%s, %s, %s, %s, 'ACTIVE', 1, %s, %s, %s)
            """,
            (
                tenant_id,
                f"map-{client_id}",
                client_id,
                caller_id,
                not_before,
                valid_until,
                _record_bytes({"client_id": client_id, "caller_id": caller_id}),
            ),
        )


def test_empty_database_migrate_reentry_and_health(real_database: Any) -> None:
    first = migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    assert first.applied_versions == [1, 2, 3, 4, 5, 6]
    assert first.head == "0006_policy_compiler.sql"
    assert len(first.schema_fingerprint) == 64

    admin = real_database.admin_connection(real_database.db_name)
    try:
        ledger = _ledger_snapshot(admin)
        migration_files = sorted(MIGRATIONS_DIR.glob("*.sql"))
        assert len(ledger) == len(migration_files) == 6
        for index, (row, migration_file) in enumerate(zip(ledger, migration_files, strict=True), start=1):
            assert row[0] == index
            assert row[1] == migration_file.name
            assert row[2] == hashlib.sha256(migration_file.read_bytes()).hexdigest()
        assert ledger[-1][1] == first.head
        assert ledger[-1][3] == first.schema_fingerprint
        tables = _table_names(admin)
    finally:
        admin.close()

    expected = {("foundation_meta", "schema_migrations")}
    expected |= {("foundation_identity", name) for name in FROZEN_IDENTITY_TABLES}
    expected |= {("foundation_trust", name) for name in FROZEN_TRUST_TABLES}
    expected |= {("foundation_policy", name) for name in FROZEN_POLICY_TABLES}
    assert tables == expected
    assert not ({name for _, name in tables} & FORBIDDEN_TABLES)

    second = migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    assert second.applied_versions == []
    assert second.head == first.head
    assert second.schema_fingerprint == first.schema_fingerprint
    admin = real_database.admin_connection(real_database.db_name)
    try:
        assert _ledger_snapshot(admin) == ledger
    finally:
        admin.close()

    app_health = migrations.health(real_database.app, MIGRATIONS_DIR)
    assert app_health.status == "ok"
    assert app_health.user == "foundation_core_app"
    assert app_health.read_only_transaction is True
    assert app_health.applied_count == 6
    assert app_health.schema_fingerprint == first.schema_fingerprint
    migrator_health = migrations.health(real_database.migrator, MIGRATIONS_DIR)
    assert migrator_health.user == "foundation_migrator"


def test_checksum_drift_and_anonymous_ddl_are_rejected(real_database: Any, tmp_path: Path) -> None:
    copied = tmp_path / "migrations"
    shutil.copytree(MIGRATIONS_DIR, copied)
    first = migrations.migrate(real_database.migrator, copied)
    admin = real_database.admin_connection(real_database.db_name)
    try:
        ledger = _ledger_snapshot(admin)
        tables = _table_names(admin)
    finally:
        admin.close()

    migration_file = copied / first.head
    migration_file.write_text(migration_file.read_text(encoding="utf-8") + "\n-- drift\n", encoding="utf-8")
    with pytest.raises(migrations.MigrationError) as checksum_error:
        migrations.migrate(real_database.migrator, copied)
    assert checksum_error.value.code == "checksum_drift"
    admin = real_database.admin_connection(real_database.db_name)
    try:
        assert _ledger_snapshot(admin) == ledger
        assert _table_names(admin) == tables
        admin.execute("CREATE TABLE foundation_identity.anonymous_ddl_probe (id integer)")
    finally:
        admin.close()

    with pytest.raises(migrations.MigrationError) as health_error:
        migrations.health(real_database.app, MIGRATIONS_DIR)
    assert health_error.value.code == "anonymous_ddl"
    with pytest.raises(migrations.MigrationError) as migrate_error:
        migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    assert migrate_error.value.code == "anonymous_ddl"


@pytest.mark.parametrize(
    ("mutation", "restore"),
    [
        pytest.param(
            "ALTER TABLE foundation_identity.memberships "
            "DISABLE TRIGGER memberships_require_org_unit",
            "ALTER TABLE foundation_identity.memberships "
            "ENABLE TRIGGER memberships_require_org_unit",
            id="trigger-enabled-state",
        ),
        pytest.param(
            "ALTER POLICY tenant_isolation ON foundation_identity.tenants "
            "TO foundation_core_app, foundation_migrator",
            "ALTER POLICY tenant_isolation ON foundation_identity.tenants TO PUBLIC",
            id="policy-roles",
        ),
        pytest.param(
            "ALTER FUNCTION foundation_identity.current_tenant_id() "
            "SET search_path = foundation_identity, pg_catalog",
            "ALTER FUNCTION foundation_identity.current_tenant_id() RESET search_path",
            id="function-config",
        ),
    ],
)
def test_schema_fingerprint_tracks_execution_catalog_state(
    real_database: Any,
    mutation: str,
    restore: str,
) -> None:
    first = migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    admin = real_database.admin_connection(real_database.db_name)
    try:
        baseline = migrations.schema_fingerprint(admin)
        assert baseline == first.schema_fingerprint
        ledger = _ledger_snapshot(admin)

        admin.execute(mutation)
        assert migrations.schema_fingerprint(admin) != baseline
        _assert_schema_drift_rejected(real_database)
        assert _ledger_snapshot(admin) == ledger

        admin.execute(restore)
        assert migrations.schema_fingerprint(admin) == baseline
    finally:
        admin.close()

    assert migrations.health(real_database.app, MIGRATIONS_DIR).status == "ok"
    assert migrations.health(real_database.migrator, MIGRATIONS_DIR).status == "ok"


def test_schema_fingerprint_normalizes_policy_role_identity(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    admin = real_database.admin_connection(real_database.db_name)
    try:
        baseline = migrations.schema_fingerprint(admin)
        admin.execute(
            "ALTER POLICY tenant_isolation ON foundation_identity.tenants "
            "TO foundation_core_app, foundation_migrator"
        )
        ordered = migrations.schema_fingerprint(admin)
        assert ordered != baseline

        admin.execute(
            "ALTER POLICY tenant_isolation ON foundation_identity.tenants "
            "TO foundation_migrator, foundation_core_app"
        )
        assert migrations.schema_fingerprint(admin) == ordered

        admin.execute(
            "ALTER POLICY tenant_isolation ON foundation_identity.tenants "
            "TO foundation_migrator"
        )
        assert migrations.schema_fingerprint(admin) not in {baseline, ordered}

        admin.execute("ALTER POLICY tenant_isolation ON foundation_identity.tenants TO PUBLIC")
        assert migrations.schema_fingerprint(admin) == baseline
    finally:
        admin.close()
    assert migrations.health(real_database.app, MIGRATIONS_DIR).status == "ok"


def test_schema_fingerprint_distinguishes_public_pseudo_role(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    admin = real_database.admin_connection(real_database.db_name)
    real_public = sql.Identifier("PUBLIC")
    created = False
    try:
        assert admin.execute(
            "SELECT 1 FROM pg_roles WHERE rolname = 'PUBLIC'"
        ).fetchone() is None
        baseline = migrations.schema_fingerprint(admin)
        ledger = _ledger_snapshot(admin)

        admin.execute(sql.SQL("CREATE ROLE {}").format(real_public))
        created = True
        assert migrations.schema_fingerprint(admin) == baseline
        assert migrations.health(real_database.app, MIGRATIONS_DIR).status == "ok"
        assert migrations.health(real_database.migrator, MIGRATIONS_DIR).status == "ok"

        admin.execute(
            sql.SQL(
                "ALTER POLICY tenant_isolation ON foundation_identity.tenants TO {}"
            ).format(real_public)
        )
        assert migrations.schema_fingerprint(admin) != baseline
        _assert_schema_drift_rejected(real_database)
        assert _ledger_snapshot(admin) == ledger

        admin.execute("ALTER POLICY tenant_isolation ON foundation_identity.tenants TO PUBLIC")
        assert migrations.schema_fingerprint(admin) == baseline
        assert migrations.health(real_database.app, MIGRATIONS_DIR).status == "ok"
        assert migrations.health(real_database.migrator, MIGRATIONS_DIR).status == "ok"

        admin.execute(sql.SQL("DROP ROLE {}").format(real_public))
        created = False
        assert migrations.schema_fingerprint(admin) == baseline
        assert migrations.health(real_database.app, MIGRATIONS_DIR).status == "ok"
        assert migrations.health(real_database.migrator, MIGRATIONS_DIR).status == "ok"
    finally:
        if created:
            admin.execute("ALTER POLICY tenant_isolation ON foundation_identity.tenants TO PUBLIC")
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(real_public))
        admin.close()


def test_failing_migration_rolls_back_schema_and_ledger(real_database: Any, tmp_path: Path) -> None:
    copied = tmp_path / "migrations"
    shutil.copytree(MIGRATIONS_DIR, copied)
    (copied / "0007_failure.sql").write_text(
        "CREATE TABLE foundation_identity.partial_probe (id integer);\nSELECT 1 / 0;\n",
        encoding="utf-8",
    )
    with pytest.raises(psycopg.Error):
        migrations.migrate(real_database.migrator, copied)

    admin = real_database.admin_connection(real_database.db_name)
    try:
        assert (
            admin.execute(
                "SELECT count(*) FROM pg_namespace WHERE nspname IN ('foundation_meta','foundation_identity','foundation_trust','foundation_policy')"
            ).fetchone()[0]
            == 0
        )
        assert (
            admin.execute(
                "SELECT to_regclass('foundation_identity.partial_probe') IS NULL"
            ).fetchone()[0]
            is True
        )
    finally:
        admin.close()


def test_concurrent_migrations_serialize_to_one_ledger_row(real_database: Any) -> None:
    barrier = threading.Barrier(2)

    def run_migration() -> migrations.MigrationResult:
        barrier.wait(timeout=10)
        return migrations.migrate(real_database.migrator, MIGRATIONS_DIR)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = [future.result(timeout=30) for future in [executor.submit(run_migration), executor.submit(run_migration)]]
    assert sorted(result.applied_versions for result in results) == [[], [1, 2, 3, 4, 5, 6]]
    admin = real_database.admin_connection(real_database.db_name)
    try:
        assert len(_ledger_snapshot(admin)) == 6
    finally:
        admin.close()


@pytest.mark.parametrize(
    "argv",
    [
        ["migrate", "--target", "0"],
        ["migrate", "downgrade"],
        ["db", "drop"],
    ],
)
def test_cli_rejects_downgrade_target_zero_and_drop(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as error:
        cli_main(argv)
    assert error.value.code == 2


@pytest.mark.parametrize(
    "unsafe",
    [
        "DROP TABLE foundation_identity.tenants;",
        "TRUNCATE foundation_identity.tenants;",
        "DELETE FROM foundation_identity.tenants;",
        "DO $$ BEGIN NULL; END $$;",
        "BEGIN; SELECT 1; COMMIT;",
        "CREATE INDEX CONCURRENTLY probe ON foundation_identity.tenants (tenant_id);",
        "CREATE FUNCTION probe() RETURNS void LANGUAGE plpgsql AS $$ BEGIN DELETE FROM foundation_identity.tenants; END $$;",
        "CREATE FUNCTION probe() RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE 'DROP TABLE x'; END $$;",
    ],
)
def test_unsafe_forward_sql_is_rejected(tmp_path: Path, unsafe: str) -> None:
    directory = tmp_path / "migrations"
    directory.mkdir()
    migration = directory / "0001_unsafe.sql"
    migration.write_text(unsafe, encoding="utf-8")
    with pytest.raises(migrations.MigrationError) as error:
        migrations.discover_migrations(directory)
    assert error.value.code == "unsafe_sql"


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("01_bad.sql", "SELECT 1;"),
        ("0000_zero.sql", "SELECT 1;"),
        ("0003_gap.sql", "SELECT 2;"),
        ("bad.txt", "ignored"),
    ],
)
def test_empty_invalid_and_noncontiguous_migration_sets_are_rejected(tmp_path: Path, name: str, content: str) -> None:
    directory = tmp_path / "migrations"
    directory.mkdir()
    (directory / name).write_text(content, encoding="utf-8")
    if name.startswith("0003"):
        (directory / "0001_first.sql").write_text("SELECT 1;", encoding="utf-8")
    with pytest.raises(migrations.MigrationError):
        migrations.discover_migrations(directory)

    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(migrations.MigrationError, match="empty"):
        migrations.discover_migrations(empty)


def test_real_cli_migrate_and_health(real_database: Any) -> None:
    env = os.environ.copy()
    env.update(
        {
            "FOUNDATION_DB_HOST": "127.0.0.1",
            "FOUNDATION_DB_PORT": str(real_database.migrator.db_port),
            "FOUNDATION_DB_NAME": real_database.db_name,
            "FOUNDATION_DB_USER": "foundation_migrator",
            "FOUNDATION_DB_PASSWORD_FILE": str(real_database.migrator.db_password_file),
            "FOUNDATION_DB_SSLMODE": "disable",
            "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "10",
            "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": "60000",
            "FOUNDATION_MIGRATIONS_DIR": str(MIGRATIONS_DIR),
        }
    )
    migrate = subprocess.run(
        [sys.executable, "-m", "foundation_core.cli", "migrate"],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert migrate.returncode == 0, migrate.stderr
    migrate_payload = json.loads(migrate.stdout)
    assert migrate_payload["applied_versions"] == [1, 2, 3, 4, 5, 6]
    assert real_database.migrator_password not in migrate.stdout + migrate.stderr

    env["FOUNDATION_DB_USER"] = "foundation_core_app"
    env["FOUNDATION_DB_PASSWORD_FILE"] = str(real_database.app.db_password_file)
    health = subprocess.run(
        [sys.executable, "-m", "foundation_core.cli", "db", "health"],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert health.returncode == 0, health.stderr
    health_payload = json.loads(health.stdout)
    assert health_payload["status"] == "ok"
    assert health_payload["user"] == "foundation_core_app"
    assert real_database.app_password not in health.stdout + health.stderr


def test_rls_empty_forged_and_cross_tenant_composite_fks(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    with real_database.connect_app() as app:
        _seed_tenant_graph(app, "acme", "user-a", "ou-a", "caller-a", "client-a", "member-a")
        _seed_tenant_graph(app, "globex", "user-b", "ou-b", "caller-b", "client-b", "member-b")

    def counts(setting: str | None) -> tuple[int, int]:
        with real_database.connect_app() as app:
            with app.transaction():
                if setting is not None:
                    _set_tenant(app, setting)
                tenants = app.execute("SELECT count(*) FROM foundation_identity.tenants").fetchone()[0]
                units = app.execute("SELECT count(*) FROM foundation_identity.org_units").fetchone()[0]
                return int(tenants), int(units)

    assert counts(None) == (0, 0)
    assert counts("") == (0, 0)
    assert counts("ghost") == (0, 0)
    assert counts("acme") == (1, 1)
    assert counts("globex") == (1, 1)

    with real_database.connect_app() as app:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with app.transaction():
                _set_tenant(app, "acme")
                app.execute(
                    "INSERT INTO foundation_identity.tenants (tenant_id, state, revision, canonical_bytes) VALUES ('forged', 'ACTIVE', 1, %s)",
                    (b"{}",),
                )

    with real_database.connect_app() as app:
        with pytest.raises(psycopg.errors.CheckViolation):
            with app.transaction():
                _set_tenant(app, "acme")
                app.execute(
                    """
                    INSERT INTO foundation_identity.memberships
                      (tenant_id, membership_id, user_id, state, revision, not_before, valid_until, canonical_bytes)
                    VALUES ('acme', 'member-no-org', 'user-a', 'ACTIVE', 1, %s, %s, %s)
                    """,
                    (*_window(), b"{}"),
                )

    not_before, valid_until = _window()
    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            visible = app.execute("SELECT tenant_id FROM foundation_identity.org_units").fetchall()
            assert visible == [("acme",)]
            app.execute(
                "UPDATE foundation_identity.org_units SET state = 'DISABLED' WHERE tenant_id = 'acme' AND org_unit_id = 'ou-a'"
            )
        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            with app.transaction():
                _set_tenant(app, "acme")
                app.execute(
                    """
                    INSERT INTO foundation_identity.memberships
                      (tenant_id, membership_id, user_id, state, revision, not_before, valid_until, canonical_bytes)
                    VALUES ('acme', 'member-cross', 'user-b', 'ACTIVE', 1, %s, %s, %s)
                    """,
                    (not_before, valid_until, b"{}"),
                )
        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            with app.transaction():
                _set_tenant(app, "acme")
                app.execute(
                    "INSERT INTO foundation_identity.membership_org_units (tenant_id, membership_id, org_unit_id) VALUES ('acme', 'member-a', 'ou-b')"
                )
        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            with app.transaction():
                _set_tenant(app, "acme")
                app.execute(
                    """
                    INSERT INTO foundation_identity.client_mappings
                      (tenant_id, mapping_id, client_id, caller_id, state, revision, not_before, valid_until, canonical_bytes)
                    VALUES ('acme', 'map-cross', 'client-cross', 'caller-b', 'ACTIVE', 1, %s, %s, %s)
                    """,
                    (not_before, valid_until, b"{}"),
                )

    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "globex")
            assert app.execute("SELECT state FROM foundation_identity.org_units WHERE org_unit_id='ou-b'").fetchone() == (
                "ACTIVE",
            )


def test_role_privileges_and_cross_database_isolation(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            _insert_tenant(app, "acme")

    denied_statements = (
        "DELETE FROM foundation_identity.tenants WHERE tenant_id='acme'",
        "TRUNCATE foundation_identity.tenants",
        "CREATE TABLE foundation_identity.app_ddl (id integer)",
        "SET ROLE foundation_migrator",
        "INSERT INTO foundation_trust.trust_roots (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk, not_before, valid_until, state, canonical_bytes) VALUES ('d','r',1,'" + ZERO_DIGEST + "',ARRAY['CONTENT'],'" + json.dumps(VALID_JWK) + "'::jsonb,now(),now()+interval '1 day','ACTIVE','{}')",
    )
    for statement in denied_statements:
        with real_database.connect_app() as app:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                with app.transaction():
                    _set_tenant(app, "acme")
                    app.execute(statement)

    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            assert app.execute("SELECT count(*) FROM foundation_trust.trust_roots").fetchone() == (0,)

    with pytest.raises(psycopg.OperationalError, match="permission denied"):
        psycopg.connect(
            host=real_database.admin_host,
            port=real_database.admin_port,
            dbname=real_database.core_db_name,
            user="foundation_keycloak",
            password=real_database.keycloak_password,
            sslmode="disable",
            connect_timeout=10,
        )
    with pytest.raises(psycopg.OperationalError, match="permission denied"):
        psycopg.connect(
            host=real_database.admin_host,
            port=real_database.admin_port,
            dbname=real_database.keycloak_db_name,
            user="foundation_core_app",
            password=real_database.app_password,
            sslmode="disable",
            connect_timeout=10,
        )


def test_trust_publisher_real_dml_app_readback_and_explicit_denials(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    issued_at = not_before + timedelta(minutes=1)

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            _insert_tenant(migrator, "publisher-tenant")

    with _publisher_connection(real_database) as publisher:
        with publisher.transaction():
            publisher.execute(
                """
                INSERT INTO foundation_trust.trust_roots
                  (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk,
                   not_before, valid_until, state, canonical_bytes)
                VALUES ('publisher-domain', 'root-a', 1, %s, ARRAY['CONTENT'], %s,
                        %s, %s, 'ACTIVE', %s)
                """,
                (ZERO_DIGEST, Jsonb(VALID_JWK), not_before, valid_until, b'{"root":"a"}'),
            )
            publisher.execute(
                """
                INSERT INTO foundation_trust.trust_roots
                  (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk,
                   not_before, valid_until, state, canonical_bytes)
                VALUES ('publisher-domain', 'root-b', 2, %s, ARRAY['ATTESTATION'], %s,
                        %s, %s, 'ACTIVE', %s)
                """,
                (ONE_DIGEST, Jsonb(VALID_JWK), not_before, valid_until, b'{"root":"b"}'),
            )
            publisher.execute(
                """
                INSERT INTO foundation_trust.signing_keys
                  (trust_domain, kid, root_id, issuer, usages, public_key_jwk, not_before, valid_until,
                   state, key_revision, canonical_bytes)
                VALUES ('publisher-domain', 'key-a', 'root-a', 'https://issuer.example.test',
                        ARRAY['CONTENT'], %s, %s, %s, 'ACTIVE', 1, %s)
                """,
                (Jsonb(VALID_JWK), not_before, valid_until, b'{"kid":"key-a"}'),
            )
            publisher.execute(
                """
                INSERT INTO foundation_trust.issuer_trusts
                  (trust_domain, issuer, allowed_usages, allowed_actor_kinds, audiences, state,
                   not_before, valid_until, canonical_bytes)
                VALUES ('publisher-domain', 'https://issuer.example.test',
                        ARRAY['ACTOR_ASSERTION'], ARRAY['CALLER_ONLY'],
                        ARRAY['https://issuer.example.test/audience'], 'ACTIVE', %s, %s, %s)
                """,
                (not_before, valid_until, b'{"issuer":"active"}'),
            )
            publisher.execute(
                """
                INSERT INTO foundation_trust.root_rotation_proofs
                  (trust_domain, old_root_id, old_root_revision, old_root_digest, new_root_id,
                   new_root_revision, new_root_digest, new_root_possession_proof, old_root_signature,
                   rotation_digest, canonical_bytes)
                VALUES ('publisher-domain', 'root-a', 1, %s, 'root-b', 2, %s,
                        'a.b.c', 'd.e.f', %s, %s)
                """,
                (ZERO_DIGEST, ONE_DIGEST, TWO_DIGEST, b'{"rotation":1}'),
            )
            _insert_trust_bundle(
                publisher,
                trust_domain="publisher-domain",
                trust_revision=1,
                content_digest=ZERO_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
                canonical_bytes=b'{"trust_revision":1}',
            )
            publisher.execute(
                """
                INSERT INTO foundation_trust.trust_heads
                  (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                VALUES ('publisher-domain', 'GLOBAL', NULL, 1, %s)
                """,
                (ZERO_DIGEST,),
            )

        with publisher.transaction():
            publisher.execute(
                """
                UPDATE foundation_trust.trust_roots
                SET root_revision=2, state='RETIRING', canonical_bytes=%s
                WHERE trust_domain='publisher-domain' AND root_id='root-a'
                """,
                (b'{"root":"a","state":"RETIRING"}',),
            )
            publisher.execute(
                """
                UPDATE foundation_trust.signing_keys
                SET key_revision=2, state='RETIRING', canonical_bytes=%s
                WHERE trust_domain='publisher-domain' AND kid='key-a'
                """,
                (b'{"kid":"key-a","state":"RETIRING"}',),
            )
            _insert_trust_bundle(
                publisher,
                trust_domain="publisher-domain",
                trust_revision=2,
                content_digest=ONE_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
                canonical_bytes=b'{"trust_revision":2}',
            )
            publisher.execute(
                """
                UPDATE foundation_trust.trust_heads
                SET trust_revision=2, content_digest=%s
                WHERE trust_domain='publisher-domain'
                  AND trust_scope='GLOBAL' AND tenant_id IS NULL
                """,
                (ONE_DIGEST,),
            )

        with publisher.transaction():
            _set_tenant(publisher, "publisher-tenant")
            _insert_trust_bundle(
                publisher,
                trust_domain="publisher-domain",
                trust_revision=1,
                content_digest=TWO_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
                trust_scope="TENANT",
                tenant_id="publisher-tenant",
                canonical_bytes=b'{"trust_scope":"TENANT"}',
            )
            publisher.execute(
                """
                INSERT INTO foundation_trust.trust_heads
                  (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                VALUES ('publisher-domain', 'TENANT', 'publisher-tenant', 1, %s)
                """,
                (TWO_DIGEST,),
            )

    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "publisher-tenant")
            assert app.execute(
                "SELECT count(*) FROM foundation_trust.trust_bundles WHERE trust_domain='publisher-domain'"
            ).fetchone() == (3,)
            assert app.execute(
                "SELECT trust_revision::text, content_digest FROM foundation_trust.trust_heads "
                "WHERE trust_domain='publisher-domain' AND trust_scope='GLOBAL'"
            ).fetchone() == ("2", ONE_DIGEST)
            assert app.execute(
                "SELECT count(*) FROM foundation_trust.root_rotation_proofs "
                "WHERE trust_domain='publisher-domain'"
            ).fetchone() == (1,)

    denied = (
        "DELETE FROM foundation_trust.trust_roots WHERE trust_domain='publisher-domain'",
        "TRUNCATE foundation_trust.trust_heads",
        "UPDATE foundation_trust.trust_bundles SET canonical_bytes='{}'",
        "CREATE TABLE foundation_trust.publisher_ddl (id integer)",
        "INSERT INTO foundation_identity.tenants (tenant_id, state, revision, canonical_bytes) "
        "VALUES ('forbidden', 'ACTIVE', 1, '{}')",
        "SET ROLE foundation_migrator",
    )
    for statement in denied:
        with _publisher_connection(real_database) as publisher:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                with publisher.transaction():
                    publisher.execute(statement)

    publisher_config = _publisher_config(real_database)
    with pytest.raises(psycopg.OperationalError, match="permission denied"):
        psycopg.connect(
            host=real_database.admin_host,
            port=real_database.admin_port,
            dbname=real_database.keycloak_db_name,
            user=publisher_config.db_user,
            password=publisher_config.db_password,
            sslmode="disable",
            connect_timeout=10,
        )


def test_trust_facts_are_immutable_monotonic_and_revocation_is_terminal(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    alternate_jwk = {**VALID_JWK, "x": "B" * 43}

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            for domain, digest in (("guard-domain", ZERO_DIGEST), ("other-domain", TWO_DIGEST)):
                migrator.execute(
                    """
                    INSERT INTO foundation_trust.trust_roots
                      (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk,
                       not_before, valid_until, state, canonical_bytes)
                    VALUES (%s, 'root-a', 1, %s, ARRAY['CONTENT'], %s, %s, %s, 'ACTIVE', %s)
                    """,
                    (domain, digest, Jsonb(VALID_JWK), not_before, valid_until, b'{"root":"a"}'),
                )
                migrator.execute(
                    """
                    INSERT INTO foundation_trust.signing_keys
                      (trust_domain, kid, root_id, issuer, usages, public_key_jwk, not_before,
                       valid_until, state, key_revision, canonical_bytes)
                    VALUES (%s, 'key-a', 'root-a', 'https://issuer.example.test', ARRAY['CONTENT'],
                            %s, %s, %s, 'ACTIVE', 1, %s)
                    """,
                    (domain, Jsonb(VALID_JWK), not_before, valid_until, b'{"kid":"key-a"}'),
                )
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_roots
                  (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk,
                   not_before, valid_until, state, canonical_bytes)
                VALUES ('guard-domain', 'root-b', 2, %s, ARRAY['ATTESTATION'], %s,
                        %s, %s, 'ACTIVE', %s)
                """,
                (ONE_DIGEST, Jsonb(VALID_JWK), not_before, valid_until, b'{"root":"b"}'),
            )
            migrator.execute(
                """
                INSERT INTO foundation_trust.issuer_trusts
                  (trust_domain, issuer, allowed_usages, allowed_actor_kinds, audiences, state,
                   not_before, valid_until, canonical_bytes)
                VALUES ('guard-domain', 'https://issuer.example.test',
                        ARRAY['ACTOR_ASSERTION'], ARRAY['CALLER_ONLY'],
                        ARRAY['https://issuer.example.test/audience'], 'ACTIVE', %s, %s, %s)
                """,
                (not_before, valid_until, b'{"issuer":"active"}'),
            )
            migrator.execute(
                """
                INSERT INTO foundation_trust.root_rotation_proofs
                  (trust_domain, old_root_id, old_root_revision, old_root_digest, new_root_id,
                   new_root_revision, new_root_digest, new_root_possession_proof, old_root_signature,
                   rotation_digest, canonical_bytes)
                VALUES ('guard-domain', 'root-a', 1, %s, 'root-b', 2, %s,
                        'a.b.c', 'd.e.f', %s, %s)
                """,
                (ZERO_DIGEST, ONE_DIGEST, TWO_DIGEST, b'{"rotation":1}'),
            )

    def expect(statement: str, params: tuple[Any, ...], error_type: type[Exception], sqlstate: str) -> None:
        with real_database.connect_migrator() as migrator:
            with pytest.raises(error_type) as error:
                with migrator.transaction():
                    migrator.execute(statement, params)
            assert error.value.sqlstate == sqlstate

    expect(
        "UPDATE foundation_trust.trust_roots SET trust_domain='overwrite' WHERE trust_domain='guard-domain' AND root_id='root-a'",
        (),
        psycopg.errors.ObjectNotInPrerequisiteState,
        "55000",
    )
    expect(
        "UPDATE foundation_trust.trust_roots SET public_key_jwk=%s WHERE trust_domain='guard-domain' AND root_id='root-a'",
        (Jsonb(alternate_jwk),),
        psycopg.errors.ObjectNotInPrerequisiteState,
        "55000",
    )
    expect(
        "UPDATE foundation_trust.trust_roots SET root_revision=0 WHERE trust_domain='guard-domain' AND root_id='root-a'",
        (),
        psycopg.errors.CheckViolation,
        "23514",
    )
    expect(
        "UPDATE foundation_trust.trust_roots SET root_digest=%s WHERE trust_domain='guard-domain' AND root_id='root-a'",
        (TWO_DIGEST,),
        psycopg.errors.CheckViolation,
        "23514",
    )
    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            migrator.execute(
                """
                UPDATE foundation_trust.trust_roots
                SET root_revision=2, state='REVOKED', canonical_bytes=%s
                WHERE trust_domain='guard-domain' AND root_id='root-a'
                """,
                (b'{"root":"revoked"}',),
            )
    expect(
        "UPDATE foundation_trust.trust_roots SET root_revision=3, state='ACTIVE' WHERE trust_domain='guard-domain' AND root_id='root-a'",
        (),
        psycopg.errors.CheckViolation,
        "23514",
    )
    expect(
        "UPDATE foundation_trust.trust_roots SET root_revision=3, canonical_bytes='{}' "
        "WHERE trust_domain='guard-domain' AND root_id='root-a'",
        (),
        psycopg.errors.CheckViolation,
        "23514",
    )
    expect(
        "DELETE FROM foundation_trust.trust_roots WHERE trust_domain='guard-domain' AND root_id='root-a'",
        (),
        psycopg.errors.ObjectNotInPrerequisiteState,
        "55000",
    )

    expect(
        "UPDATE foundation_trust.signing_keys SET root_id='root-b' WHERE trust_domain='guard-domain' AND kid='key-a'",
        (),
        psycopg.errors.ObjectNotInPrerequisiteState,
        "55000",
    )
    expect(
        "UPDATE foundation_trust.signing_keys SET issuer='https://other.example.test' WHERE trust_domain='guard-domain' AND kid='key-a'",
        (),
        psycopg.errors.ObjectNotInPrerequisiteState,
        "55000",
    )
    expect(
        "UPDATE foundation_trust.signing_keys SET public_key_jwk=%s WHERE trust_domain='guard-domain' AND kid='key-a'",
        (Jsonb(alternate_jwk),),
        psycopg.errors.ObjectNotInPrerequisiteState,
        "55000",
    )
    expect(
        "UPDATE foundation_trust.signing_keys SET key_revision=0 WHERE trust_domain='guard-domain' AND kid='key-a'",
        (),
        psycopg.errors.CheckViolation,
        "23514",
    )
    expect(
        "UPDATE foundation_trust.signing_keys SET state='RETIRING' WHERE trust_domain='guard-domain' AND kid='key-a'",
        (),
        psycopg.errors.CheckViolation,
        "23514",
    )
    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            migrator.execute(
                """
                UPDATE foundation_trust.signing_keys
                SET key_revision=2, state='REVOKED', canonical_bytes=%s
                WHERE trust_domain='guard-domain' AND kid='key-a'
                """,
                (b'{"kid":"revoked"}',),
            )
    expect(
        "UPDATE foundation_trust.signing_keys SET key_revision=3, state='ACTIVE' WHERE trust_domain='guard-domain' AND kid='key-a'",
        (),
        psycopg.errors.CheckViolation,
        "23514",
    )
    expect(
        "UPDATE foundation_trust.signing_keys SET key_revision=3, canonical_bytes='{}' "
        "WHERE trust_domain='guard-domain' AND kid='key-a'",
        (),
        psycopg.errors.CheckViolation,
        "23514",
    )
    expect(
        "DELETE FROM foundation_trust.signing_keys WHERE trust_domain='guard-domain' AND kid='key-a'",
        (),
        psycopg.errors.ObjectNotInPrerequisiteState,
        "55000",
    )

    expect(
        "UPDATE foundation_trust.issuer_trusts SET issuer='https://other.example.test' WHERE trust_domain='guard-domain'",
        (),
        psycopg.errors.ObjectNotInPrerequisiteState,
        "55000",
    )
    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            migrator.execute(
                "UPDATE foundation_trust.issuer_trusts SET state='REVOKED' WHERE trust_domain='guard-domain'"
            )
    expect(
        "UPDATE foundation_trust.issuer_trusts SET state='ACTIVE' WHERE trust_domain='guard-domain'",
        (),
        psycopg.errors.CheckViolation,
        "23514",
    )
    expect(
        "UPDATE foundation_trust.issuer_trusts SET canonical_bytes='{}' WHERE trust_domain='guard-domain'",
        (),
        psycopg.errors.CheckViolation,
        "23514",
    )
    expect(
        "DELETE FROM foundation_trust.issuer_trusts WHERE trust_domain='guard-domain'",
        (),
        psycopg.errors.ObjectNotInPrerequisiteState,
        "55000",
    )

    expect(
        "UPDATE foundation_trust.root_rotation_proofs SET canonical_bytes='{}' WHERE trust_domain='guard-domain'",
        (),
        psycopg.errors.ObjectNotInPrerequisiteState,
        "55000",
    )
    expect(
        "DELETE FROM foundation_trust.root_rotation_proofs WHERE trust_domain='guard-domain'",
        (),
        psycopg.errors.ObjectNotInPrerequisiteState,
        "55000",
    )
    with real_database.connect_migrator() as migrator:
        assert migrator.execute(
            "SELECT state, root_revision::text FROM foundation_trust.trust_roots "
            "WHERE trust_domain='other-domain' AND root_id='root-a'"
        ).fetchone() == ("ACTIVE", "1")
        assert migrator.execute(
            "SELECT state, key_revision::text FROM foundation_trust.signing_keys "
            "WHERE trust_domain='other-domain' AND kid='key-a'"
        ).fetchone() == ("ACTIVE", "1")


def test_frozen_contract_materials_round_trip_and_uint64_limit(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    trust_vector = _vector("snapshot.trust-bundle.accept.current")
    bundle = trust_vector["input"]["value"]
    effective_now = _timestamp(trust_vector["input"]["effective_now"])
    trust_material = validate_trust_bundle(bundle, effective_now=effective_now)
    assert trust_material.digest == bundle["content_digest"]
    bundle_bytes = canonicalize(bundle)

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            for root in bundle["roots"]:
                assert (
                    trust_root_digest(
                        {
                            "trust_domain": bundle["trust_domain"],
                            "root_id": root["root_id"],
                            "usages": root["usages"],
                            "public_key_jwk": root["public_key_jwk"],
                        }
                    )
                    == root["root_digest"]
                )
                migrator.execute(
                    """
                    INSERT INTO foundation_trust.trust_roots
                      (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk,
                       not_before, valid_until, state, canonical_bytes)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        bundle["trust_domain"],
                        root["root_id"],
                        int(root["root_revision"]),
                        root["root_digest"],
                        root["usages"],
                        Jsonb(root["public_key_jwk"]),
                        _timestamp(root["not_before"]),
                        _timestamp(root["valid_until"]),
                        root["state"],
                        canonicalize(root),
                    ),
                )
            for key in bundle["keys"]:
                migrator.execute(
                    """
                    INSERT INTO foundation_trust.signing_keys
                      (trust_domain, kid, root_id, issuer, usages, public_key_jwk, not_before, valid_until,
                       state, key_revision, canonical_bytes)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        bundle["trust_domain"],
                        key["kid"],
                        key["root_id"],
                        key["issuer"],
                        key["usages"],
                        Jsonb(key["public_key_jwk"]),
                        _timestamp(key["not_before"]),
                        _timestamp(key["valid_until"]),
                        key["state"],
                        int(key["key_revision"]),
                        canonicalize(key),
                    ),
                )
            for proof in bundle["root_rotation_proofs"]:
                migrator.execute(
                    """
                    INSERT INTO foundation_trust.root_rotation_proofs
                      (trust_domain, old_root_id, old_root_revision, old_root_digest, new_root_id,
                       new_root_revision, new_root_digest, new_root_possession_proof, old_root_signature,
                       rotation_digest, canonical_bytes)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        bundle["trust_domain"],
                        proof["old_root_id"],
                        int(proof["old_root_revision"]),
                        proof["old_root_digest"],
                        proof["new_root_id"],
                        int(proof["new_root_revision"]),
                        proof["new_root_digest"],
                        proof["new_root_possession_proof"],
                        proof["old_root_signature"],
                        proof["rotation_digest"],
                        canonicalize(proof),
                    ),
                )
            for issuer in bundle["issuer_trusts"]:
                migrator.execute(
                    """
                    INSERT INTO foundation_trust.issuer_trusts
                      (trust_domain, issuer, allowed_usages, allowed_actor_kinds, audiences, state,
                       not_before, valid_until, canonical_bytes)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        bundle["trust_domain"],
                        issuer["issuer"],
                        issuer["allowed_usages"],
                        issuer["allowed_actor_kinds"],
                        issuer["audiences"],
                        issuer["state"],
                        _timestamp(issuer["not_before"]),
                        _timestamp(issuer["valid_until"]),
                        canonicalize(issuer),
                    ),
                )
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_bundles
                  (trust_domain, trust_scope, tenant_id, trust_revision, issued_at, not_before, valid_until,
                   max_stale_ms, content_digest, canonical_bytes)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    bundle["trust_domain"],
                    bundle["trust_scope"],
                    bundle["tenant_id"],
                    int(bundle["trust_revision"]),
                    _timestamp(bundle["issued_at"]),
                    _timestamp(bundle["not_before"]),
                    _timestamp(bundle["valid_until"]),
                    int(bundle["max_stale_ms"]),
                    bundle["content_digest"],
                    bundle_bytes,
                ),
            )
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_heads
                  (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    bundle["trust_domain"],
                    bundle["trust_scope"],
                    bundle["tenant_id"],
                    int(bundle["trust_revision"]),
                    bundle["content_digest"],
                ),
            )

    with real_database.connect_app() as app:
        row = app.execute(
            "SELECT content_digest, canonical_bytes FROM foundation_trust.trust_bundles WHERE trust_domain=%s AND trust_revision=%s",
            (bundle["trust_domain"], int(bundle["trust_revision"])),
        ).fetchone()
        assert row is not None
        assert row[0] == bundle["content_digest"]
        assert bytes(row[1]) == bundle_bytes
        recomputed = validate_trust_bundle(parse_json(bytes(row[1])), effective_now=effective_now)
        assert recomputed.digest == row[0]

    identity_vector = _vector("snapshot.identity.accept.current")
    snapshot = identity_vector["input"]["value"]
    snapshot_now = _timestamp(identity_vector["input"]["effective_now"])
    identity_material = validate_identity_snapshot(
        snapshot,
        trust_bundle=bundle,
        effective_now=snapshot_now,
    )
    assert identity_material.digest == snapshot["content_digest"]
    assert snapshot["clients"] == [] and snapshot["callers"] == []
    assert snapshot["sessions"] == [] and snapshot["delegations"] == []

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            tenant = snapshot["scope"]["tenant_id"]
            _set_tenant(migrator, tenant)
            _insert_tenant(migrator, tenant)
            migrator.execute(
                "INSERT INTO foundation_identity.identity_heads (tenant_id, identity_revision, identity_epoch) VALUES (%s, %s, %s)",
                (tenant, int(snapshot["identity_revision"]), int(snapshot["identity_epoch"])),
            )
            for org_unit in snapshot["org_units"]:
                migrator.execute(
                    """
                    INSERT INTO foundation_identity.org_units
                      (tenant_id, org_unit_id, state, revision, not_before, valid_until, canonical_bytes)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        org_unit["tenant_id"],
                        org_unit["org_unit_id"],
                        org_unit["state"],
                        int(org_unit["revision"]),
                        _timestamp(org_unit["not_before"]),
                        _timestamp(org_unit["valid_until"]),
                        canonicalize(org_unit),
                    ),
                )
            for user in snapshot["users"]:
                migrator.execute(
                    """
                    INSERT INTO foundation_identity.user_principals
                      (tenant_id, user_id, state, revision, not_before, valid_until, canonical_bytes)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        tenant,
                        user["user_id"],
                        user["state"],
                        int(user["revision"]),
                        _timestamp(user["not_before"]),
                        _timestamp(user["valid_until"]),
                        canonicalize(user),
                    ),
                )
            for membership in snapshot["memberships"]:
                migrator.execute(
                    """
                    INSERT INTO foundation_identity.memberships
                      (tenant_id, membership_id, user_id, state, revision, not_before, valid_until, canonical_bytes)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        tenant,
                        membership["membership_id"],
                        membership["user_id"],
                        membership["state"],
                        int(membership["revision"]),
                        _timestamp(membership["not_before"]),
                        _timestamp(membership["valid_until"]),
                        canonicalize(membership),
                    ),
                )
                for org_unit_id in membership["org_unit_ids"]:
                    migrator.execute(
                        "INSERT INTO foundation_identity.membership_org_units (tenant_id, membership_id, org_unit_id) VALUES (%s, %s, %s)",
                        (tenant, membership["membership_id"], org_unit_id),
                    )

    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, snapshot["scope"]["tenant_id"])
            stored_membership = app.execute(
                "SELECT canonical_bytes FROM foundation_identity.memberships WHERE membership_id=%s",
                (snapshot["memberships"][0]["membership_id"],),
            ).fetchone()
            assert stored_membership is not None
            assert bytes(stored_membership[0]) == canonicalize(snapshot["memberships"][0])
            stored_units = app.execute(
                "SELECT org_unit_id, canonical_bytes FROM foundation_identity.org_units ORDER BY org_unit_id"
            ).fetchall()
            expected_units = {item["org_unit_id"]: canonicalize(item) for item in snapshot["org_units"]}
            assert {row[0]: bytes(row[1]) for row in stored_units} == expected_units

    not_before, valid_until = _window()
    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                """
                INSERT INTO foundation_identity.org_units
                  (tenant_id, org_unit_id, state, revision, not_before, valid_until, canonical_bytes)
                VALUES ('acme', 'ou-max', 'ACTIVE', %s, %s, %s, %s)
                """,
                (MAX_UINT64, not_before, valid_until, b'{"max":1}'),
            )
            assert app.execute(
                "SELECT revision::text, canonical_bytes FROM foundation_identity.org_units WHERE org_unit_id='ou-max'"
            ).fetchone() == (str(MAX_UINT64), b'{"max":1}')
    with real_database.connect_app() as app:
        with pytest.raises(psycopg.errors.CheckViolation):
            with app.transaction():
                _set_tenant(app, "acme")
                app.execute(
                    "UPDATE foundation_identity.org_units SET revision=%s WHERE org_unit_id='ou-max'",
                    (MAX_UINT64 + 1,),
                )


def test_trust_constraints_immutable_bundle_and_scoped_rls(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    issued_at = not_before + timedelta(minutes=1)

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_roots
                  (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk,
                   not_before, valid_until, state, canonical_bytes)
                VALUES ('domain-a', 'root-a', 1, %s, ARRAY['CONTENT'], %s, %s, %s, 'ACTIVE', %s)
                """,
                (ZERO_DIGEST, Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
            )

    bad_jwks = [
        {**VALID_JWK, "d": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
        {**VALID_JWK, "jku": "https://example.test/jwks.json"},
        {**VALID_JWK, "x5u": "https://example.test/cert.pem"},
        {"kty": "OKP", "crv": "X25519", "x": VALID_JWK["x"]},
        {"kty": "RSA", "n": "AQ", "e": "AQAB"},
        {**VALID_JWK, "kty": None},
        {**VALID_JWK, "crv": None},
    ]
    for index, jwk in enumerate(bad_jwks):
        with real_database.connect_migrator() as migrator:
            with pytest.raises(psycopg.errors.CheckViolation):
                with migrator.transaction():
                    migrator.execute(
                        """
                        INSERT INTO foundation_trust.trust_roots
                          (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk,
                           not_before, valid_until, state, canonical_bytes)
                        VALUES ('domain-a', %s, 1, %s, ARRAY['CONTENT'], %s, %s, %s, 'ACTIVE', %s)
                        """,
                        (f"bad-root-{index}", ZERO_DIGEST, Jsonb(jwk), not_before, valid_until, b"{}"),
                    )

    with real_database.connect_migrator() as migrator:
        with pytest.raises(psycopg.errors.CheckViolation):
            with migrator.transaction():
                migrator.execute(
                    """
                    INSERT INTO foundation_trust.signing_keys
                      (trust_domain, kid, root_id, issuer, usages, public_key_jwk, not_before, valid_until,
                       state, key_revision, canonical_bytes)
                    VALUES ('domain-a', 'key-overreach', 'root-a', 'https://issuer.example.test', ARRAY['ATTESTATION'],
                            %s, %s, %s, 'ACTIVE', 1, %s)
                    """,
                    (Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
                )

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_bundles
                  (trust_domain, trust_scope, tenant_id, trust_revision, issued_at, not_before,
                   valid_until, max_stale_ms, content_digest, canonical_bytes)
                VALUES ('domain-b', 'GLOBAL', NULL, 1, %s, %s, %s, 300000, %s, %s)
                """,
                (issued_at, not_before, valid_until, ZERO_DIGEST, b"{}"),
            )
    with real_database.connect_migrator() as migrator:
        with pytest.raises(psycopg.errors.UniqueViolation):
            with migrator.transaction():
                migrator.execute(
                    """
                    INSERT INTO foundation_trust.trust_bundles
                      (trust_domain, trust_scope, tenant_id, trust_revision, issued_at, not_before,
                       valid_until, max_stale_ms, content_digest, canonical_bytes)
                    VALUES ('domain-b', 'GLOBAL', NULL, 1, %s, %s, %s, 300000, %s, %s)
                    """,
                    (issued_at, not_before, valid_until, ONE_DIGEST, b'{"changed":1}'),
                )
    with real_database.connect_migrator() as migrator:
        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
            with migrator.transaction():
                migrator.execute(
                    "UPDATE foundation_trust.trust_bundles SET content_digest=%s, canonical_bytes=%s WHERE trust_domain='domain-b'",
                    (TWO_DIGEST, b'{"updated":1}'),
                )
    with real_database.connect_migrator() as migrator:
        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
            with migrator.transaction():
                migrator.execute("DELETE FROM foundation_trust.trust_bundles WHERE trust_domain='domain-b'")

    for scope, tenant_id, expected_error in (
        ("GLOBAL", "t-acme", psycopg.errors.CheckViolation),
        ("TENANT", None, psycopg.errors.InsufficientPrivilege),
    ):
        with real_database.connect_migrator() as migrator:
            with pytest.raises(expected_error):
                with migrator.transaction():
                    migrator.execute(
                        """
                        INSERT INTO foundation_trust.trust_bundles
                          (trust_domain, trust_scope, tenant_id, trust_revision, issued_at, not_before,
                           valid_until, max_stale_ms, content_digest, canonical_bytes)
                        VALUES ('domain-c', %s, %s, 2, %s, %s, %s, 300000, %s, %s)
                        """,
                        (scope, tenant_id, issued_at, not_before, valid_until, ONE_DIGEST, b"{}"),
                    )

    with real_database.connect_migrator() as migrator:
        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            with migrator.transaction():
                migrator.execute(
                    """
                    INSERT INTO foundation_trust.trust_heads
                      (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                    VALUES ('domain-b', 'GLOBAL', NULL, 99, %s)
                    """,
                    (ZERO_DIGEST,),
                )
    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_heads
                  (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                VALUES ('domain-b', 'GLOBAL', NULL, 1, %s)
                """,
                (ZERO_DIGEST,),
            )

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            _insert_tenant(migrator, "t-acme")
            _insert_tenant(migrator, "t-globex")
    for tenant_id, digest in (("t-acme", ONE_DIGEST), ("t-globex", TWO_DIGEST)):
        with real_database.connect_migrator() as migrator:
            with migrator.transaction():
                _set_tenant(migrator, tenant_id)
                migrator.execute(
                    """
                    INSERT INTO foundation_trust.trust_bundles
                      (trust_domain, trust_scope, tenant_id, trust_revision, issued_at, not_before,
                       valid_until, max_stale_ms, content_digest, canonical_bytes)
                    VALUES ('domain-b', 'TENANT', %s, 2, %s, %s, %s, 300000, %s, %s)
                    """,
                    (tenant_id, issued_at, not_before, valid_until, digest, b"{}"),
                )

    def visible(setting: str | None) -> list[tuple[str, str | None]]:
        with real_database.connect_app() as app:
            with app.transaction():
                if setting is not None:
                    _set_tenant(app, setting)
                return [(row[0], row[1]) for row in app.execute(
                    "SELECT trust_scope, tenant_id FROM foundation_trust.trust_bundles WHERE trust_domain='domain-b' ORDER BY trust_scope, tenant_id NULLS FIRST"
                ).fetchall()]

    assert visible(None) == [("GLOBAL", None)]
    assert visible("t-acme") == [("GLOBAL", None), ("TENANT", "t-acme")]
    assert visible("t-globex") == [("GLOBAL", None), ("TENANT", "t-globex")]


def test_workloads_and_external_identity_mappings_round_trip_and_rls(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    with real_database.connect_app() as app:
        _seed_tenant_graph(app, "acme", "user-a", "ou-a", "caller-a", "client-a", "member-a")
        _seed_tenant_graph(app, "globex", "user-b", "ou-b", "caller-b", "client-b", "member-b")

    not_before, valid_until = _window()
    expected: dict[str, tuple[bytes, bytes]] = {}
    for tenant_id, user_id in (("acme", "user-a"), ("globex", "user-b")):
        mapping = {
            "tenant_id": tenant_id,
            "mapping_id": f"ext-{tenant_id}",
            "user_id": user_id,
            "subject": f"subject-{tenant_id}",
        }
        workload = {
            "tenant_id": tenant_id,
            "workload_id": f"wl-{tenant_id}",
            "issuer": f"https://workload-{tenant_id}.example.test",
        }
        mapping_bytes = _record_bytes(mapping)
        workload_bytes = _record_bytes(workload)
        expected[tenant_id] = (mapping_bytes, workload_bytes)
        with real_database.connect_app() as app:
            with app.transaction():
                _set_tenant(app, tenant_id)
                app.execute(
                    """
                    INSERT INTO foundation_identity.external_identity_mappings
                      (tenant_id, mapping_id, user_id, issuer, subject, state, revision, not_before,
                       valid_until, canonical_bytes)
                    VALUES (%s, %s, %s, %s, %s, 'ACTIVE', 1, %s, %s, %s)
                    """,
                    (
                        tenant_id,
                        mapping["mapping_id"],
                        user_id,
                        f"https://idp-{tenant_id}.example.test",
                        mapping["subject"],
                        not_before,
                        valid_until,
                        mapping_bytes,
                    ),
                )
                app.execute(
                    """
                    INSERT INTO foundation_identity.workloads
                      (tenant_id, workload_id, issuer, state, revision, not_before, valid_until, canonical_bytes)
                    VALUES (%s, %s, %s, 'ACTIVE', 1, %s, %s, %s)
                    """,
                    (
                        tenant_id,
                        workload["workload_id"],
                        workload["issuer"],
                        not_before,
                        valid_until,
                        workload_bytes,
                    ),
                )

    def visible(setting: str | None) -> tuple[list[tuple[Any, ...]], list[tuple[Any, ...]]]:
        with real_database.connect_app() as app:
            with app.transaction():
                if setting is not None:
                    _set_tenant(app, setting)
                mappings = app.execute(
                    """
                    SELECT mapping_id, subject, canonical_bytes
                    FROM foundation_identity.external_identity_mappings
                    ORDER BY mapping_id
                    """
                ).fetchall()
                workloads = app.execute(
                    """
                    SELECT workload_id, canonical_bytes
                    FROM foundation_identity.workloads
                    ORDER BY workload_id
                    """
                ).fetchall()
                return mappings, workloads

    for setting in (None, "", "ghost"):
        assert visible(setting) == ([], [])
    acme_mappings, acme_workloads = visible("acme")
    assert [(row[0], row[1], bytes(row[2])) for row in acme_mappings] == [
        ("ext-acme", "subject-acme", expected["acme"][0])
    ]
    assert [(row[0], bytes(row[1])) for row in acme_workloads] == [("wl-acme", expected["acme"][1])]
    globex_mappings, globex_workloads = visible("globex")
    assert [(row[0], row[1], bytes(row[2])) for row in globex_mappings] == [
        ("ext-globex", "subject-globex", expected["globex"][0])
    ]
    assert [(row[0], bytes(row[1])) for row in globex_workloads] == [("wl-globex", expected["globex"][1])]

    with real_database.connect_app() as app:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with app.transaction():
                _set_tenant(app, "acme")
                app.execute(
                    """
                    INSERT INTO foundation_identity.external_identity_mappings
                      (tenant_id, mapping_id, user_id, issuer, subject, state, revision, not_before,
                       valid_until, canonical_bytes)
                    VALUES ('globex', 'ext-cross', 'user-b', 'https://idp-cross.example.test',
                            'subject-cross', 'ACTIVE', 1, %s, %s, %s)
                    """,
                    (not_before, valid_until, b"{}"),
                )
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with app.transaction():
                _set_tenant(app, "acme")
                app.execute(
                    """
                    INSERT INTO foundation_identity.workloads
                      (tenant_id, workload_id, issuer, state, revision, not_before, valid_until, canonical_bytes)
                    VALUES ('globex', 'wl-cross', 'https://workload-cross.example.test',
                            'ACTIVE', 1, %s, %s, %s)
                    """,
                    (not_before, valid_until, b"{}"),
                )


@pytest.mark.parametrize(
    "post_insert_tenant",
    [pytest.param("globex", id="switch-tenant"), pytest.param("", id="clear-tenant")],
)
def test_membership_invariant_survives_tenant_context_change(
    real_database: Any,
    post_insert_tenant: str,
) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    with real_database.connect_app() as app:
        _seed_tenant_graph(app, "acme", "user-a", "ou-a", "caller-a", "client-a", "member-a")
        _seed_tenant_graph(app, "globex", "user-b", "ou-b", "caller-b", "client-b", "member-b")

    not_before, valid_until = _window()
    with real_database.connect_app() as app:
        with pytest.raises(psycopg.errors.CheckViolation) as error:
            with app.transaction():
                _set_tenant(app, "acme")
                app.execute(
                    """
                    INSERT INTO foundation_identity.memberships
                      (tenant_id, membership_id, user_id, state, revision, not_before, valid_until, canonical_bytes)
                    VALUES ('acme', 'member-orphan', 'user-a', 'ACTIVE', 1, %s, %s, %s)
                    """,
                    (not_before, valid_until, b"{}"),
                )
                _set_tenant(app, post_insert_tenant)
        assert error.value.sqlstate == "23514"

    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            assert app.execute(
                "SELECT count(*) FROM foundation_identity.memberships WHERE membership_id='member-orphan'"
            ).fetchone() == (0,)

    with real_database.connect_migrator() as migrator:
        with pytest.raises(psycopg.errors.CheckViolation) as error:
            with migrator.transaction():
                _set_tenant(migrator, "acme")
                migrator.execute(
                    "DELETE FROM foundation_identity.membership_org_units WHERE membership_id='member-a'"
                )
                _set_tenant(migrator, post_insert_tenant)
        assert error.value.sqlstate == "23514"
        with migrator.transaction():
            _set_tenant(migrator, "acme")
            assert migrator.execute(
                "SELECT count(*) FROM foundation_identity.membership_org_units WHERE membership_id='member-a'"
            ).fetchone() == (1,)

    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                """
                INSERT INTO foundation_identity.memberships
                  (tenant_id, membership_id, user_id, state, revision, not_before, valid_until, canonical_bytes)
                VALUES ('acme', 'member-valid', 'user-a', 'ACTIVE', 1, %s, %s, %s)
                """,
                (not_before, valid_until, b"{}"),
            )
            app.execute(
                """
                INSERT INTO foundation_identity.membership_org_units (tenant_id, membership_id, org_unit_id)
                VALUES ('acme', 'member-valid', 'ou-a')
                """
            )
            _set_tenant(app, post_insert_tenant)

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            _set_tenant(migrator, "acme")
            assert migrator.execute(
                "SELECT count(*) FROM foundation_identity.memberships WHERE membership_id='member-valid'"
            ).fetchone() == (1,)
            migrator.execute(
                "DELETE FROM foundation_identity.membership_org_units WHERE membership_id='member-valid'"
            )
            migrator.execute("DELETE FROM foundation_identity.memberships WHERE membership_id='member-valid'")
            _set_tenant(migrator, post_insert_tenant)
            assert migrator.execute(
                "SELECT count(*) FROM foundation_identity.memberships WHERE membership_id='member-valid'"
            ).fetchone() == (0,)


@pytest.mark.parametrize(
    "statement_kind",
    ["FUNCTION probe() RETURNS void", "PROCEDURE probe()"],
)
@pytest.mark.parametrize("prefix", ["", "E", "U&"])
@pytest.mark.parametrize(
    "body",
    [
        "BEGIN DELETE FROM foundation_identity.tenants; END",
        "BEGIN DROP TABLE foundation_identity.tenants; END",
        "BEGIN EXECUTE 'DROP TABLE x'; END",
        "BEGIN COMMIT; END",
    ],
)
def test_non_dollar_quoted_routine_bodies_are_rejected(
    statement_kind: str,
    prefix: str,
    body: str,
) -> None:
    escaped = body.replace("'", "''")
    sql = f"CREATE {statement_kind} LANGUAGE plpgsql AS {prefix}'{escaped}';"
    with pytest.raises(migrations.MigrationError) as error:
        migrations.validate_migration_sql(sql, "0001_routine.sql")
    assert error.value.code == "unsafe_sql"
    assert "non-dollar-quoted routine bodies" in str(error.value)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 'DELETE DROP EXECUTE COMMIT';",
        "CREATE FUNCTION probe() RETURNS text LANGUAGE sql AS $$ SELECT 'DELETE DROP EXECUTE'; $$;",
        "CREATE PROCEDURE probe() LANGUAGE plpgsql AS $fn$ BEGIN NULL; END $fn$;",
    ],
)
def test_string_constants_and_dollar_quoted_routine_bodies_are_allowed(sql: str) -> None:
    migrations.validate_migration_sql(sql, "0001_safe.sql")


def test_non_migrator_migrate_is_rejected_before_any_ddl(real_database: Any) -> None:
    def managed_schema_names() -> list[str]:
        admin = real_database.admin_connection(real_database.db_name)
        try:
            return [
                row[0]
                for row in admin.execute(
                    """
                    SELECT nspname
                    FROM pg_namespace
                    WHERE nspname IN ('foundation_meta', 'foundation_identity', 'foundation_trust', 'foundation_policy')
                    ORDER BY nspname
                    """
                ).fetchall()
            ]
        finally:
            admin.close()

    assert managed_schema_names() == []
    for config in (
        _bootstrap_config(real_database),
        real_database.app,
        _publisher_config(real_database),
    ):
        with pytest.raises(migrations.MigrationError) as error:
            migrations.migrate(config, MIGRATIONS_DIR)
        assert error.value.code == "role_mismatch"
        assert managed_schema_names() == []

    admin = real_database.admin_connection(real_database.db_name)
    try:
        assert admin.execute("SELECT to_regclass('foundation_meta.schema_migrations') IS NULL").fetchone() == (True,)
    finally:
        admin.close()
    with pytest.raises(migrations.MigrationError) as error:
        migrations.health(real_database.app, MIGRATIONS_DIR)
    assert error.value.code == "migration_missing"
    with pytest.raises(migrations.MigrationError) as error:
        migrations.health(_publisher_config(real_database), MIGRATIONS_DIR)
    assert error.value.code == "role_mismatch"


@pytest.mark.parametrize(
    ("mutation", "restore"),
    [
        (
            "ALTER ROLE foundation_trust_publisher BYPASSRLS",
            "ALTER ROLE foundation_trust_publisher NOBYPASSRLS",
        ),
        (
            "ALTER ROLE foundation_trust_publisher CREATEDB",
            "ALTER ROLE foundation_trust_publisher NOCREATEDB",
        ),
        (
            "ALTER ROLE foundation_trust_publisher INHERIT",
            "ALTER ROLE foundation_trust_publisher NOINHERIT",
        ),
    ],
)
def test_migrate_rejects_unsafe_publisher_before_any_ddl(
    real_database: Any,
    mutation: str,
    restore: str,
) -> None:
    admin = real_database.admin_connection()
    try:
        admin.execute(mutation)
        with pytest.raises(migrations.MigrationError) as error:
            migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
        assert error.value.code == "unsafe_role"
        _assert_no_migration_side_effects(real_database)
    finally:
        admin.execute(restore)
        admin.close()


def test_migrate_rejects_missing_publisher_before_any_ddl(real_database: Any) -> None:
    absent_name = f"foundation_trust_publisher_absent_{secrets.token_hex(4)}"
    admin = real_database.admin_connection()
    renamed = False
    try:
        admin.execute(
            sql.SQL("ALTER ROLE foundation_trust_publisher RENAME TO {}").format(
                sql.Identifier(absent_name)
            )
        )
        renamed = True
        with pytest.raises(migrations.MigrationError) as error:
            migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
        assert error.value.code == "role_mismatch"
        _assert_no_migration_side_effects(real_database)
    finally:
        if renamed:
            admin.execute(
                sql.SQL("ALTER ROLE {} RENAME TO foundation_trust_publisher").format(
                    sql.Identifier(absent_name)
                )
            )
        admin.close()


@pytest.mark.parametrize(
    "mutation",
    [
        "GRANT DELETE ON foundation_identity.tenants TO foundation_core_app",
        "GRANT INSERT ON foundation_trust.trust_roots TO foundation_core_app",
        "GRANT DELETE ON foundation_trust.trust_roots TO foundation_trust_publisher",
        "GRANT UPDATE ON foundation_trust.trust_bundles TO foundation_trust_publisher",
        "REVOKE UPDATE ON foundation_trust.trust_heads FROM foundation_trust_publisher",
        "GRANT CREATE ON SCHEMA foundation_trust TO foundation_trust_publisher",
        "GRANT SELECT ON foundation_trust.trust_roots TO PUBLIC",
        "GRANT SELECT ON foundation_identity.tenants TO foundation_trust_publisher",
        "GRANT SELECT ON foundation_trust.trust_roots TO foundation_keycloak",
        "GRANT SELECT (canonical_bytes) ON foundation_identity.tenants TO foundation_keycloak",
        "GRANT EXECUTE ON FUNCTION foundation_trust.guard_trust_root_update() TO PUBLIC",
        "GRANT UPDATE ON foundation_policy.policy_revisions TO foundation_core_app",
        "GRANT SELECT ON foundation_policy.policy_heads TO foundation_trust_publisher",
        "GRANT USAGE ON SCHEMA foundation_policy TO foundation_trust_publisher",
        "GRANT EXECUTE ON FUNCTION foundation_policy.guard_policy_head_update() TO PUBLIC",
        "REVOKE EXECUTE ON FUNCTION foundation_policy.policy_scope_lock_key(text) FROM foundation_core_app",
        "ALTER DEFAULT PRIVILEGES FOR ROLE foundation_migrator IN SCHEMA foundation_identity "
        "GRANT SELECT ON TABLES TO PUBLIC",
        "ALTER DEFAULT PRIVILEGES FOR ROLE foundation_trust_publisher IN SCHEMA foundation_trust "
        "GRANT SELECT ON TABLES TO PUBLIC",
    ],
)
def test_health_rejects_unexpected_acl_and_default_acl(real_database: Any, mutation: str) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    assert migrations.health(real_database.app, MIGRATIONS_DIR).status == "ok"
    admin = real_database.admin_connection(real_database.db_name)
    try:
        admin.execute(mutation)
    finally:
        admin.close()
    _assert_health_rejected(real_database, "role_privilege_mismatch")


def test_health_rejects_wrong_managed_owner(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    admin = real_database.admin_connection(real_database.db_name)
    try:
        admin.execute("ALTER TABLE foundation_identity.tenants OWNER TO foundation_bootstrap")
    finally:
        admin.close()
    _assert_health_rejected(real_database, "role_owner_mismatch")


def test_health_rejects_unsafe_role_attributes_and_memberships(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    admin = real_database.admin_connection()
    try:
        cases = (
            ("ALTER ROLE foundation_core_app CREATEROLE", "ALTER ROLE foundation_core_app NOCREATEROLE"),
            ("ALTER ROLE foundation_migrator BYPASSRLS", "ALTER ROLE foundation_migrator NOBYPASSRLS"),
            (
                "ALTER ROLE foundation_trust_publisher CREATEDB",
                "ALTER ROLE foundation_trust_publisher NOCREATEDB",
            ),
            (
                "GRANT foundation_migrator TO foundation_core_app",
                "REVOKE foundation_migrator FROM foundation_core_app",
            ),
            (
                "GRANT foundation_core_app TO foundation_trust_publisher",
                "REVOKE foundation_core_app FROM foundation_trust_publisher",
            ),
        )
        for mutation, restore in cases:
            try:
                admin.execute(mutation)
                _assert_health_rejected(real_database, "unsafe_role")
            finally:
                admin.execute(restore)
    finally:
        admin.close()
    assert migrations.health(real_database.app, MIGRATIONS_DIR).status == "ok"
    assert migrations.health(real_database.migrator, MIGRATIONS_DIR).status == "ok"


def test_trust_revision_and_head_are_monotonic_and_non_rollback(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    issued_at = not_before + timedelta(minutes=1)

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            _insert_trust_bundle(
                migrator,
                trust_domain="domain-rev",
                trust_revision=1,
                content_digest=ZERO_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_heads
                  (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                VALUES ('domain-rev', 'GLOBAL', NULL, 1, %s)
                """,
                (ZERO_DIGEST,),
            )
        with migrator.transaction():
            _insert_trust_bundle(
                migrator,
                trust_domain="domain-rev",
                trust_revision=5,
                content_digest=ONE_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )
            migrator.execute(
                """
                UPDATE foundation_trust.trust_heads
                SET trust_revision=5, content_digest=%s
                WHERE trust_domain='domain-rev'
                """,
                (ONE_DIGEST,),
            )

        with pytest.raises(psycopg.errors.CheckViolation):
            with migrator.transaction():
                _insert_trust_bundle(
                    migrator,
                    trust_domain="domain-rev",
                    trust_revision=4,
                    content_digest=TWO_DIGEST,
                    issued_at=issued_at,
                    not_before=not_before,
                    valid_until=valid_until,
                )
        with pytest.raises(psycopg.errors.UniqueViolation):
            with migrator.transaction():
                _insert_trust_bundle(
                    migrator,
                    trust_domain="domain-rev",
                    trust_revision=5,
                    content_digest=TWO_DIGEST,
                    issued_at=issued_at,
                    not_before=not_before,
                    valid_until=valid_until,
                )
        with pytest.raises(psycopg.errors.CheckViolation):
            with migrator.transaction():
                migrator.execute(
                    """
                    UPDATE foundation_trust.trust_heads
                    SET trust_revision=1, content_digest=%s
                    WHERE trust_domain='domain-rev'
                    """,
                    (ZERO_DIGEST,),
                )
        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
            with migrator.transaction():
                migrator.execute(
                    """
                    UPDATE foundation_trust.trust_heads
                    SET trust_domain='domain-rev-other'
                    WHERE trust_domain='domain-rev'
                    """
                )
        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
            with migrator.transaction():
                migrator.execute(
                    "DELETE FROM foundation_trust.trust_heads WHERE trust_domain='domain-rev'"
                )
        assert migrator.execute(
            """
            SELECT trust_revision::text, content_digest
            FROM foundation_trust.trust_heads
            WHERE trust_domain='domain-rev'
            """
        ).fetchone() == ("5", ONE_DIGEST)


def test_trust_bundle_revision_serializes_concurrent_low_insert(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    issued_at = not_before + timedelta(minutes=1)
    high_ready = threading.Event()
    release_high = threading.Event()
    outcome: dict[str, Any] = {}

    def insert_high() -> None:
        with real_database.connect_migrator() as connection:
            with connection.transaction():
                _insert_trust_bundle(
                    connection,
                    trust_domain="domain-rev-concurrent",
                    trust_revision=5,
                    content_digest=ZERO_DIGEST,
                    issued_at=issued_at,
                    not_before=not_before,
                    valid_until=valid_until,
                )
                high_ready.set()
                assert release_high.wait(15)

    def insert_low() -> None:
        assert high_ready.wait(15)
        try:
            with real_database.connect_migrator() as connection:
                with connection.transaction():
                    _insert_trust_bundle(
                        connection,
                        trust_domain="domain-rev-concurrent",
                        trust_revision=4,
                        content_digest=ONE_DIGEST,
                        issued_at=issued_at,
                        not_before=not_before,
                        valid_until=valid_until,
                    )
            outcome["accepted"] = True
        except psycopg.Error as error:
            outcome.update(accepted=False, error=type(error).__name__, sqlstate=error.sqlstate)

    with ThreadPoolExecutor(max_workers=2) as executor:
        high_future = executor.submit(insert_high)
        try:
            assert high_ready.wait(10)
            low_future = executor.submit(insert_low)
            blocked = _wait_for_blocked_future(real_database, low_future)
            release_high.set()
            high_future.result(timeout=10)
            low_future.result(timeout=10)
        finally:
            release_high.set()
    assert blocked is True
    assert outcome == {"accepted": False, "error": "CheckViolation", "sqlstate": "23514"}


def test_trust_head_update_serializes_concurrent_stale_writer(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    issued_at = not_before + timedelta(minutes=1)
    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            _insert_trust_bundle(
                migrator,
                trust_domain="domain-head-concurrent",
                trust_revision=1,
                content_digest=ZERO_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_heads
                  (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                VALUES ('domain-head-concurrent', 'GLOBAL', NULL, 1, %s)
                """,
                (ZERO_DIGEST,),
            )
            _insert_trust_bundle(
                migrator,
                trust_domain="domain-head-concurrent",
                trust_revision=2,
                content_digest=ONE_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )

    first_ready = threading.Event()
    release_first = threading.Event()
    outcome: dict[str, Any] = {}

    def upgrade_head() -> None:
        with real_database.connect_migrator() as connection:
            with connection.transaction():
                connection.execute(
                    """
                    UPDATE foundation_trust.trust_heads
                    SET trust_revision=2, content_digest=%s
                    WHERE trust_domain='domain-head-concurrent'
                    """,
                    (ONE_DIGEST,),
                )
                first_ready.set()
                assert release_first.wait(15)

    def stale_upgrade() -> None:
        assert first_ready.wait(15)
        try:
            with real_database.connect_migrator() as connection:
                with connection.transaction():
                    connection.execute(
                        """
                        UPDATE foundation_trust.trust_heads
                        SET trust_revision=2, content_digest=%s
                        WHERE trust_domain='domain-head-concurrent'
                        """,
                        (ONE_DIGEST,),
                    )
            outcome["accepted"] = True
        except psycopg.Error as error:
            outcome.update(accepted=False, error=type(error).__name__, sqlstate=error.sqlstate)

    with ThreadPoolExecutor(max_workers=2) as executor:
        first_future = executor.submit(upgrade_head)
        try:
            assert first_ready.wait(10)
            stale_future = executor.submit(stale_upgrade)
            blocked = _wait_for_blocked_future(real_database, stale_future)
            release_first.set()
            first_future.result(timeout=10)
            stale_future.result(timeout=10)
        finally:
            release_first.set()
    assert blocked is True
    assert outcome == {"accepted": False, "error": "CheckViolation", "sqlstate": "23514"}


def test_trust_root_usage_shrink_cannot_orphan_signing_keys(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_roots
                  (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk,
                   not_before, valid_until, state, canonical_bytes)
                VALUES ('domain-usage', 'root-a', 1, %s, ARRAY['CONTENT','ATTESTATION'], %s,
                        %s, %s, 'ACTIVE', %s)
                """,
                (ZERO_DIGEST, Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
            )
            migrator.execute(
                """
                INSERT INTO foundation_trust.signing_keys
                  (trust_domain, kid, root_id, issuer, usages, public_key_jwk, not_before, valid_until,
                   state, key_revision, canonical_bytes)
                VALUES ('domain-usage', 'key-a', 'root-a', 'https://issuer.example.test', ARRAY['ATTESTATION'],
                        %s, %s, %s, 'ACTIVE', 1, %s)
                """,
                (Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
            )
        with pytest.raises(psycopg.errors.CheckViolation):
            with migrator.transaction():
                migrator.execute(
                    "UPDATE foundation_trust.trust_roots "
                    "SET root_revision=root_revision+1, usages=ARRAY['CONTENT'] "
                    "WHERE trust_domain='domain-usage'"
                )
        assert migrator.execute(
            "SELECT usages FROM foundation_trust.trust_roots WHERE trust_domain='domain-usage'"
        ).fetchone() == (["CONTENT", "ATTESTATION"],)
        assert migrator.execute(
            "SELECT usages FROM foundation_trust.signing_keys WHERE trust_domain='domain-usage'"
        ).fetchone() == (["ATTESTATION"],)
        with migrator.transaction():
            migrator.execute(
                """
                UPDATE foundation_trust.trust_roots
                SET root_revision=root_revision+1,
                    usages=ARRAY['CONTENT','ATTESTATION','WORKLOAD']
                WHERE trust_domain='domain-usage'
                """
            )
        assert migrator.execute(
            "SELECT usages FROM foundation_trust.trust_roots WHERE trust_domain='domain-usage'"
        ).fetchone() == (["CONTENT", "ATTESTATION", "WORKLOAD"],)


def test_trust_root_usage_shrink_serializes_concurrent_key_insert(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_roots
                  (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk,
                   not_before, valid_until, state, canonical_bytes)
                VALUES ('domain-usage-concurrent', 'root-a', 1, %s, ARRAY['CONTENT','ATTESTATION'], %s,
                        %s, %s, 'ACTIVE', %s)
                """,
                (ZERO_DIGEST, Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
            )

    shrink_ready = threading.Event()
    release_shrink = threading.Event()
    outcome: dict[str, Any] = {}

    def shrink_root() -> None:
        with real_database.connect_migrator() as connection:
            with connection.transaction():
                connection.execute(
                    """
                    UPDATE foundation_trust.trust_roots
                    SET root_revision=root_revision+1,
                        usages=ARRAY['CONTENT']
                    WHERE trust_domain='domain-usage-concurrent'
                    """
                )
                shrink_ready.set()
                assert release_shrink.wait(15)

    def insert_key() -> None:
        assert shrink_ready.wait(15)
        try:
            with real_database.connect_migrator() as connection:
                with connection.transaction():
                    connection.execute(
                        """
                        INSERT INTO foundation_trust.signing_keys
                          (trust_domain, kid, root_id, issuer, usages, public_key_jwk, not_before,
                           valid_until, state, key_revision, canonical_bytes)
                        VALUES ('domain-usage-concurrent', 'key-late', 'root-a',
                                'https://issuer.example.test', ARRAY['ATTESTATION'], %s, %s, %s,
                                'ACTIVE', 1, %s)
                        """,
                        (Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
                    )
            outcome["accepted"] = True
        except psycopg.Error as error:
            outcome.update(accepted=False, error=type(error).__name__, sqlstate=error.sqlstate)

    with ThreadPoolExecutor(max_workers=2) as executor:
        shrink_future = executor.submit(shrink_root)
        try:
            assert shrink_ready.wait(10)
            key_future = executor.submit(insert_key)
            blocked = _wait_for_blocked_future(real_database, key_future)
            release_shrink.set()
            shrink_future.result(timeout=10)
            key_future.result(timeout=10)
        finally:
            release_shrink.set()
    assert blocked is True
    assert outcome == {"accepted": False, "error": "CheckViolation", "sqlstate": "23514"}
    with real_database.connect_migrator() as migrator:
        assert migrator.execute(
            "SELECT count(*) FROM foundation_trust.signing_keys WHERE trust_domain='domain-usage-concurrent'"
        ).fetchone() == (0,)


def test_preissued_trust_bundle_matches_frozen_contract_window(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    issued_at = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
    not_before = datetime(2026, 12, 29, 10, 1, tzinfo=timezone.utc)
    valid_until = datetime(2026, 12, 29, 11, 0, tzinfo=timezone.utc)
    effective_now = datetime(2026, 12, 29, 10, 2, tzinfo=timezone.utc)

    contract_window(
        effective_now,
        "2026-12-29T10:01:00.000Z",
        "2026-12-29T11:00:00.000Z",
        "trust bundle",
    )
    contract_check_age(
        effective_now,
        "2026-12-29T10:00:00.000Z",
        300_000,
        "trust bundle",
    )

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            _insert_trust_bundle(
                migrator,
                trust_domain="domain-preissued",
                trust_revision=1,
                content_digest=ZERO_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )
        assert migrator.execute(
            """
            SELECT issued_at, not_before, valid_until
            FROM foundation_trust.trust_bundles
            WHERE trust_domain='domain-preissued'
            """
        ).fetchone() == (issued_at, not_before, valid_until)
        with pytest.raises(psycopg.errors.CheckViolation):
            with migrator.transaction():
                _insert_trust_bundle(
                    migrator,
                    trust_domain="domain-empty-window",
                    trust_revision=1,
                    content_digest=ONE_DIGEST,
                    issued_at=issued_at,
                    not_before=valid_until,
                    valid_until=valid_until,
                )


def test_issuer_trust_audiences_require_non_null_unique_uris(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()

    def insert_issuer(
        migrator: psycopg.Connection,
        *,
        trust_domain: str,
        issuer: str,
        audiences: list[str] | None = None,
        audiences_sql: str | None = None,
    ) -> None:
        if audiences_sql is not None:
            migrator.execute(
                f"""
                INSERT INTO foundation_trust.issuer_trusts
                  (trust_domain, issuer, allowed_usages, allowed_actor_kinds, audiences, state,
                   not_before, valid_until, canonical_bytes)
                VALUES (%s, %s, ARRAY['ACTOR_ASSERTION'], ARRAY['CALLER_ONLY'], {audiences_sql},
                        'ACTIVE', %s, %s, %s)
                """,
                (trust_domain, issuer, not_before, valid_until, b"{}"),
            )
            return
        migrator.execute(
            """
            INSERT INTO foundation_trust.issuer_trusts
              (trust_domain, issuer, allowed_usages, allowed_actor_kinds, audiences, state,
               not_before, valid_until, canonical_bytes)
            VALUES (%s, %s, ARRAY['ACTOR_ASSERTION'], ARRAY['CALLER_ONLY'], %s,
                    'ACTIVE', %s, %s, %s)
            """,
            (trust_domain, issuer, audiences, not_before, valid_until, b"{}"),
        )

    valid_audiences = ["https://audience.example.test/a"]
    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            insert_issuer(
                migrator,
                trust_domain="aud-valid",
                issuer="https://issuer-valid.example.test",
                audiences=valid_audiences,
            )
        assert migrator.execute(
            "SELECT audiences FROM foundation_trust.issuer_trusts WHERE trust_domain='aud-valid'"
        ).fetchone() == (valid_audiences,)

        invalid_cases = (
            ("aud-null", "ARRAY[NULL]::text[]", None),
            ("aud-non-uri", None, ["not-a-uri"]),
            ("aud-numeric-cast", "ARRAY[123]::text[]", None),
            ("aud-two-dimensional", "ARRAY[ARRAY['https://audience.example.test/a']]::text[]", None),
            ("aud-duplicate", None, ["https://audience.example.test/dup", "https://audience.example.test/dup"]),
            ("aud-empty", "ARRAY[]::text[]", None),
            ("aud-too-long", None, ["https://audience.example.test/" + "a" * 2030]),
            ("aud-control-01", None, ["https://audience.example.test/\x01"]),
            ("aud-control-tab", None, ["https://audience.example.test/\t"]),
            ("aud-control-del", None, ["https://audience.example.test/\x7f"]),
        )
        for trust_domain, audiences_sql, audiences in invalid_cases:
            with pytest.raises(psycopg.errors.CheckViolation):
                with migrator.transaction():
                    insert_issuer(
                        migrator,
                        trust_domain=trust_domain,
                        issuer=f"https://{trust_domain}.example.test",
                        audiences=audiences,
                        audiences_sql=audiences_sql,
                    )


def test_migration_roles_have_exact_function_acl_and_no_public_execute(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    admin = real_database.admin_connection(real_database.db_name)
    try:
        identity_function_count = admin.execute(
            """
            SELECT count(*)
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'foundation_identity'
            """
        ).fetchone()[0]
        app_trust_functions = (
            "text_array_unique",
            "is_uri_array",
            "root_usage_lock_key",
            "trust_scope_lock_key",
            "is_ed25519_public_jwk",
            "is_compact_jws",
            "enforce_signing_key_root_usages",
            "enforce_trust_root_usage_update",
            "enforce_trust_bundle_revision",
            "enforce_trust_head_revision",
            "forbid_bundle_update",
        )
        publisher_helpers = (
            "text_array_unique",
            "is_uri_array",
            "root_usage_lock_key",
            "trust_scope_lock_key",
            "is_ed25519_public_jwk",
            "is_compact_jws",
        )
        app_policy_functions = (
            "policy_scope_lock_key",
            "is_compact_jws",
            "is_jws_array",
            "enforce_rbac_compiler_revision",
            "forbid_policy_fact_mutation",
            "guard_policy_head_update",
            "enforce_policy_checkpoint_chain",
        )
        app_trust_count = admin.execute(
            """
            SELECT count(*)
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'foundation_trust' AND p.proname = ANY(%s)
            """,
            (list(app_trust_functions),),
        ).fetchone()[0]
        publisher_trust_count = admin.execute(
            """
            SELECT count(*)
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'foundation_trust' AND p.proname = ANY(%s)
            """,
            (list(publisher_helpers),),
        ).fetchone()[0]
        app_policy_count = admin.execute(
            """
            SELECT count(*)
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'foundation_policy' AND p.proname = ANY(%s)
            """,
            (list(app_policy_functions),),
        ).fetchone()[0]
        policy_function_count = admin.execute(
            """
            SELECT count(*)
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'foundation_policy'
            """
        ).fetchone()[0]
        assert identity_function_count > 0
        assert app_trust_count == len(app_trust_functions)
        assert publisher_trust_count == len(publisher_helpers)
        assert app_policy_count == len(app_policy_functions)
        assert policy_function_count == len(app_policy_functions)
        grants = admin.execute(
            """
            SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
                   a.privilege_type,
                   count(*)
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f'::"char", p.proowner))) AS a
            WHERE n.nspname IN ('foundation_identity', 'foundation_trust', 'foundation_policy')
              AND a.grantee <> p.proowner
            GROUP BY 1, 2
            ORDER BY 1, 2
            """
        ).fetchall()
        assert grants == [
            (
                "foundation_core_app",
                "EXECUTE",
                identity_function_count + app_trust_count + policy_function_count,
            ),
            ("foundation_trust_publisher", "EXECUTE", publisher_trust_count + 1),
        ]
        assert admin.execute(
            """
            SELECT count(*)
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'foundation_identity'
              AND NOT has_function_privilege('foundation_core_app', p.oid, 'EXECUTE')
            """
        ).fetchone() == (0,)
        assert admin.execute(
            """
            SELECT count(*)
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'foundation_trust' AND p.proname = ANY(%s)
              AND NOT has_function_privilege('foundation_trust_publisher', p.oid, 'EXECUTE')
            """,
            (list(publisher_helpers),),
        ).fetchone() == (0,)
        assert admin.execute(
            """
            SELECT count(*)
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE (
                    n.nspname = 'foundation_identity' AND p.proname <> 'current_tenant_id'
                 OR n.nspname = 'foundation_trust' AND NOT (p.proname = ANY(%s))
                 OR n.nspname = 'foundation_policy'
              )
              AND has_function_privilege('foundation_trust_publisher', p.oid, 'EXECUTE')
            """,
            (list(publisher_helpers),),
        ).fetchone() == (0,)
        assert admin.execute(
            """
            SELECT count(*)
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'foundation_policy'
              AND NOT has_function_privilege('foundation_core_app', p.oid, 'EXECUTE')
            """
        ).fetchone() == (0,)
        assert admin.execute(
            """
            SELECT count(*)
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'foundation_trust' AND NOT (p.proname = ANY(%s))
              AND has_function_privilege('foundation_core_app', p.oid, 'EXECUTE')
            """,
            (list(app_trust_functions),),
        ).fetchone() == (0,)
    finally:
        admin.close()


@pytest.mark.parametrize(
    "unsafe",
    [
        "START TRANSACTION;",
        "END;",
        "END WORK;",
        "END TRANSACTION;",
        "ABORT;",
        "ABORT WORK;",
        "PREPARE TRANSACTION 'x';",
        "COMMIT PREPARED 'x';",
    ],
)
def test_top_level_transaction_control_variants_are_rejected(unsafe: str) -> None:
    with pytest.raises(migrations.MigrationError) as error:
        migrations.validate_migration_sql(unsafe, "0001_transaction.sql")
    assert error.value.code == "unsafe_sql"
    assert "may not control transactions" in str(error.value)


def test_case_end_expression_is_not_mistaken_for_transaction_control() -> None:
    migrations.validate_migration_sql(
        "SELECT CASE WHEN 1 = 1 THEN 2 ELSE 3 END;",
        "0001_case.sql",
    )


@pytest.mark.parametrize(
    "body",
    [
        "DECLARE function text := 'DELETE FROM foundation_identity.tenants'; BEGIN EXECUTE function; END",
        "BEGIN EXECUTE FUNCTION foundation_identity.current_tenant_id(); END",
        "BEGIN EXECUTE PROCEDURE foundation_identity.current_tenant_id(); END",
    ],
)
def test_dollar_bodies_cannot_hide_dynamic_or_function_execute(body: str) -> None:
    sql = f"CREATE FUNCTION probe() RETURNS void LANGUAGE plpgsql AS $fn$ {body} $fn$;"
    with pytest.raises(migrations.MigrationError) as error:
        migrations.validate_migration_sql(sql, "0001_execute.sql")
    assert error.value.code == "unsafe_sql"


@pytest.mark.parametrize(
    "statement",
    [
        "CREATE TRIGGER probe AFTER INSERT ON foundation_identity.tenants FOR EACH ROW "
        "EXECUTE FUNCTION foundation_identity.assert_membership_has_org_units();",
        "CREATE OR REPLACE CONSTRAINT TRIGGER probe AFTER INSERT ON foundation_identity.tenants "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
        "EXECUTE FUNCTION foundation_identity.assert_membership_has_org_units();",
        "GRANT EXECUTE ON FUNCTION foundation_identity.current_tenant_id() TO foundation_core_app;",
        "GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA foundation_identity TO foundation_core_app;",
        "REVOKE EXECUTE ON FUNCTION foundation_identity.current_tenant_id() FROM PUBLIC;",
        "REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA foundation_identity FROM PUBLIC;",
    ],
)
def test_trigger_and_function_privilege_execute_statements_are_allowed(statement: str) -> None:
    migrations.validate_migration_sql(statement, "0001_safe_execute.sql")


def test_standard_conforming_strings_dual_interpretation_bypass_is_rejected() -> None:
    sql = (
        r"SET standard_conforming_strings=off; SELECT 'a\'; --'; "
        r"CREATE FUNCTION probe() RETURNS void LANGUAGE plpgsql AS "
        r"'BEGIN DELETE FROM foundation_identity.tenants; END';"
    )
    with pytest.raises(migrations.MigrationError) as error:
        migrations.validate_migration_sql(sql, "0001_scs_bypass.sql")
    assert error.value.code == "unsafe_sql"


def test_unicode_dollar_tag_safe_body_is_allowed() -> None:
    migrations.validate_migration_sql(
        "CREATE FUNCTION probe() RETURNS void LANGUAGE plpgsql AS $é$ BEGIN NULL; END $é$;",
        "0001_unicode_dollar.sql",
    )


@pytest.mark.parametrize(
    "body",
    [
        "BEGIN DELETE FROM foundation_identity.tenants; END",
        "BEGIN EXECUTE format('SELECT 1'); END",
        "BEGIN NULL; END WORK",
    ],
)
def test_unicode_dollar_tag_body_is_checked(body: str) -> None:
    sql = f"CREATE FUNCTION probe() RETURNS void LANGUAGE plpgsql AS $é$ {body} $é$;"
    with pytest.raises(migrations.MigrationError) as error:
        migrations.validate_migration_sql(sql, "0001_unicode_dollar_unsafe.sql")
    assert error.value.code == "unsafe_sql"


def test_health_rejects_wrong_current_database_owner(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    admin = real_database.admin_connection()
    try:
        admin.execute(
            sql.SQL("ALTER DATABASE {} OWNER TO foundation_bootstrap").format(
                sql.Identifier(real_database.db_name)
            )
        )
    finally:
        admin.close()
    with pytest.raises(migrations.MigrationError) as error:
        migrations.health(real_database.app, MIGRATIONS_DIR)
    assert error.value.code == "role_owner_mismatch"


@pytest.mark.parametrize(
    "statement",
    [
        "GRANT CREATE ON DATABASE {} TO foundation_core_app",
        "GRANT TEMP ON DATABASE {} TO foundation_core_app",
        "GRANT CONNECT ON DATABASE {} TO PUBLIC",
        "GRANT CONNECT ON DATABASE {} TO foundation_keycloak",
        "GRANT CONNECT ON DATABASE {} TO foundation_core_app WITH GRANT OPTION",
        "GRANT CREATE ON DATABASE {} TO foundation_trust_publisher",
        "GRANT TEMP ON DATABASE {} TO foundation_trust_publisher",
        "GRANT CONNECT ON DATABASE {} TO foundation_trust_publisher WITH GRANT OPTION",
        "REVOKE CONNECT ON DATABASE {} FROM foundation_trust_publisher",
    ],
)
def test_health_rejects_unexpected_current_database_acl(real_database: Any, statement: str) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    assert migrations.health(real_database.app, MIGRATIONS_DIR).status == "ok"
    admin = real_database.admin_connection()
    try:
        admin.execute(sql.SQL(statement).format(sql.Identifier(real_database.db_name)))
    finally:
        admin.close()
    _assert_health_rejected(real_database, "role_privilege_mismatch")


def test_health_accepts_exact_current_database_connect_acl(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    assert migrations.health(real_database.app, MIGRATIONS_DIR).status == "ok"
    assert migrations.health(real_database.migrator, MIGRATIONS_DIR).status == "ok"


@pytest.mark.parametrize(
    ("isolation", "mode"),
    [
        pytest.param("READ COMMITTED", "commit", id="read-committed-commit"),
        pytest.param("READ COMMITTED", "immediate", id="read-committed-immediate"),
        pytest.param("REPEATABLE READ", "commit", id="repeatable-read-commit"),
        pytest.param("REPEATABLE READ", "immediate", id="repeatable-read-immediate"),
    ],
)
def test_concurrent_child_deletes_serialize_and_preserve_invariant(
    real_database: Any,
    isolation: str,
    mode: str,
) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    with real_database.connect_app() as app:
        _seed_tenant_graph(app, "acme", "user-a", "ou-a", "caller-a", "client-a", "member-a")
    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            _set_tenant(migrator, "acme")
            migrator.execute(
                """
                INSERT INTO foundation_identity.org_units
                  (tenant_id, org_unit_id, state, revision, not_before, valid_until, canonical_bytes)
                VALUES ('acme', 'ou-b', 'ACTIVE', 1, %s, %s, %s)
                """,
                (not_before, valid_until, b"{}"),
            )
            migrator.execute(
                """
                INSERT INTO foundation_identity.membership_org_units (tenant_id, membership_id, org_unit_id)
                VALUES ('acme', 'member-a', 'ou-b')
                """
            )

    first_deleted = threading.Event()
    second_prepared = threading.Event()
    release_first = threading.Event()
    first_outcome: dict[str, Any] = {}
    second_outcome: dict[str, Any] = {}

    def begin_transaction(connection: psycopg.Connection) -> None:
        connection.execute(f"SET TRANSACTION ISOLATION LEVEL {isolation}")
        if mode == "immediate":
            connection.execute("SET CONSTRAINTS ALL IMMEDIATE")
        _set_tenant(connection, "acme")

    def delete_first() -> None:
        try:
            with real_database.connect_migrator() as connection:
                with connection.transaction():
                    begin_transaction(connection)
                    connection.execute(
                        """
                        DELETE FROM foundation_identity.membership_org_units
                        WHERE tenant_id='acme' AND membership_id='member-a' AND org_unit_id='ou-a'
                        """
                    )
                    first_deleted.set()
                    assert release_first.wait(15)
            first_outcome["accepted"] = True
        except psycopg.Error as error:
            first_outcome.update(accepted=False, error=type(error).__name__, sqlstate=error.sqlstate)

    def delete_second() -> None:
        try:
            assert first_deleted.wait(15)
            with real_database.connect_migrator() as connection:
                with connection.transaction():
                    begin_transaction(connection)
                    second_prepared.set()
                    connection.execute(
                        """
                        DELETE FROM foundation_identity.membership_org_units
                        WHERE tenant_id='acme' AND membership_id='member-a' AND org_unit_id='ou-b'
                        """
                    )
            second_outcome["accepted"] = True
        except psycopg.Error as error:
            second_outcome.update(accepted=False, error=type(error).__name__, sqlstate=error.sqlstate)

    with ThreadPoolExecutor(max_workers=2) as executor:
        first_future = executor.submit(delete_first)
        try:
            assert first_deleted.wait(10)
            second_future = executor.submit(delete_second)
            assert second_prepared.wait(10)
            blocked = _wait_for_blocked_future(real_database, second_future)
            release_first.set()
            first_future.result(timeout=10)
            second_future.result(timeout=10)
        finally:
            release_first.set()
    assert blocked is True
    assert first_outcome == {"accepted": True}
    assert second_outcome["accepted"] is False
    if isolation == "READ COMMITTED":
        assert second_outcome == {
            "accepted": False,
            "error": "CheckViolation",
            "sqlstate": "23514",
        }
    else:
        assert second_outcome == {
            "accepted": False,
            "error": "SerializationFailure",
            "sqlstate": "40001",
        }

    admin = real_database.admin_connection(real_database.db_name)
    try:
        orphan_count = admin.execute(
            """
            SELECT count(*)
            FROM foundation_identity.memberships AS membership
            WHERE NOT EXISTS (
              SELECT 1
              FROM foundation_identity.membership_org_units AS child
              WHERE child.tenant_id = membership.tenant_id
                AND child.membership_id = membership.membership_id
            )
            """
        ).fetchone()[0]
        remaining_children = admin.execute(
            """
            SELECT count(*)
            FROM foundation_identity.membership_org_units
            WHERE tenant_id='acme' AND membership_id='member-a'
            """
        ).fetchone()[0]
    finally:
        admin.close()
    assert orphan_count == 0
    assert remaining_children == 1

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            _set_tenant(migrator, "acme")
            migrator.execute(
                """
                INSERT INTO foundation_identity.memberships
                  (tenant_id, membership_id, user_id, state, revision, not_before, valid_until, canonical_bytes)
                VALUES ('acme', 'member-legal', 'user-a', 'ACTIVE', 1, %s, %s, %s)
                """,
                (not_before, valid_until, b"{}"),
            )
            migrator.execute(
                """
                INSERT INTO foundation_identity.membership_org_units (tenant_id, membership_id, org_unit_id)
                VALUES ('acme', 'member-legal', 'ou-a')
                """
            )
        with migrator.transaction():
            _set_tenant(migrator, "acme")
            migrator.execute(
                """
                DELETE FROM foundation_identity.membership_org_units
                WHERE tenant_id='acme' AND membership_id='member-legal'
                """
            )
            migrator.execute(
                """
                DELETE FROM foundation_identity.memberships
                WHERE tenant_id='acme' AND membership_id='member-legal'
                """
            )
        assert migrator.execute(
            "SELECT count(*) FROM foundation_identity.memberships WHERE tenant_id='acme' AND membership_id='member-legal'"
        ).fetchone() == (0,)


def test_trust_head_must_reference_current_maximum_revision(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    issued_at = not_before + timedelta(minutes=1)

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            for revision, digest in ((1, ZERO_DIGEST), (3, ONE_DIGEST), (5, TWO_DIGEST)):
                _insert_trust_bundle(
                    migrator,
                    trust_domain="domain-head-latest",
                    trust_revision=revision,
                    content_digest=digest,
                    issued_at=issued_at,
                    not_before=not_before,
                    valid_until=valid_until,
                )
        with pytest.raises(psycopg.errors.CheckViolation):
            with migrator.transaction():
                migrator.execute(
                    """
                    INSERT INTO foundation_trust.trust_heads
                      (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                    VALUES ('domain-head-latest', 'GLOBAL', NULL, 1, %s)
                    """,
                    (ZERO_DIGEST,),
                )
        assert migrator.execute(
            "SELECT count(*) FROM foundation_trust.trust_heads WHERE trust_domain='domain-head-latest'"
        ).fetchone() == (0,)

        with migrator.transaction():
            _insert_trust_bundle(
                migrator,
                trust_domain="domain-head-upgrade",
                trust_revision=1,
                content_digest=ZERO_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_heads
                  (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                VALUES ('domain-head-upgrade', 'GLOBAL', NULL, 1, %s)
                """,
                (ZERO_DIGEST,),
            )
        with migrator.transaction():
            _insert_trust_bundle(
                migrator,
                trust_domain="domain-head-upgrade",
                trust_revision=3,
                content_digest=ONE_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )
            _insert_trust_bundle(
                migrator,
                trust_domain="domain-head-upgrade",
                trust_revision=5,
                content_digest=TWO_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )
        with pytest.raises(psycopg.errors.CheckViolation):
            with migrator.transaction():
                migrator.execute(
                    """
                    UPDATE foundation_trust.trust_heads
                    SET trust_revision=3, content_digest=%s
                    WHERE trust_domain='domain-head-upgrade'
                    """,
                    (ONE_DIGEST,),
                )
        with migrator.transaction():
            migrator.execute(
                """
                UPDATE foundation_trust.trust_heads
                SET trust_revision=5, content_digest=%s
                WHERE trust_domain='domain-head-upgrade'
                """,
                (TWO_DIGEST,),
            )
        assert migrator.execute(
            """
            SELECT trust_revision::text, content_digest
            FROM foundation_trust.trust_heads
            WHERE trust_domain='domain-head-upgrade'
            """
        ).fetchone() == ("5", TWO_DIGEST)
        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            with migrator.transaction():
                migrator.execute(
                    """
                    UPDATE foundation_trust.trust_heads
                    SET trust_revision=9, content_digest=%s
                    WHERE trust_domain='domain-head-upgrade'
                    """,
                    (ZERO_DIGEST,),
                )
        assert migrator.execute(
            """
            SELECT trust_revision::text, content_digest
            FROM foundation_trust.trust_heads
            WHERE trust_domain='domain-head-upgrade'
            """
        ).fetchone() == ("5", TWO_DIGEST)


@pytest.mark.parametrize(
    "unsafe",
    [
        "SELECT foo$tag$; END; SELECT bar$tag$;",
        "SELECT foo$tag$; BEGIN; SELECT bar$tag$;",
        "SELECT foo$tag$; BEGIN; SELECT $tag$SELECT 1$tag$; SELECT bar$tag$;",
        "SELECT foo$tag$; END; SELECT $tag$SELECT 1$tag$; SELECT bar$tag$;",
        "SELECT foo$tag$, $tag$DELETE FROM foundation_identity.tenants$tag$;",
        "SELECT $$DELETE FROM foundation_identity.tenants$$;",
        "SELECT $tag$END WORK$tag$;",
    ],
)
def test_identifier_and_dollar_quote_boundaries_are_scanned(unsafe: str) -> None:
    with pytest.raises(migrations.MigrationError) as error:
        migrations.validate_migration_sql(unsafe, "0001_identifier_boundary.sql")
    assert error.value.code == "unsafe_sql"


@pytest.mark.parametrize(
    "safe",
    [
        "SELECT foo$tag$, bar$tag$;",
        "SELECT _foo$tag$2, baz$tag$;",
        "SELECT foo$tag$, $tag$SELECT 1$tag$;",
        "SELECT $$$$;",
        "SELECT $tag$$tag$;",
        "SELECT $tag$safe body$tag$;",
    ],
)
def test_identifier_and_dollar_quote_boundaries_safe_cases_are_allowed(safe: str) -> None:
    migrations.validate_migration_sql(safe, "0001_identifier_boundary_safe.sql")


@pytest.mark.parametrize("isolation", ["REPEATABLE READ", "SERIALIZABLE"])
def test_trust_mutations_fail_closed_outside_read_committed(
    real_database: Any,
    isolation: str,
) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    issued_at = not_before + timedelta(minutes=1)

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            _insert_trust_bundle(
                migrator,
                trust_domain="isolation-head-insert",
                trust_revision=1,
                content_digest=ZERO_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )
            _insert_trust_bundle(
                migrator,
                trust_domain="isolation-head-update",
                trust_revision=1,
                content_digest=ZERO_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_heads
                  (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                VALUES ('isolation-head-update', 'GLOBAL', NULL, 1, %s)
                """,
                (ZERO_DIGEST,),
            )
            _insert_trust_bundle(
                migrator,
                trust_domain="isolation-head-update",
                trust_revision=2,
                content_digest=ONE_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_roots
                  (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk,
                   not_before, valid_until, state, canonical_bytes)
                VALUES ('isolation-root', 'root-a', 1, %s, ARRAY['CONTENT','ATTESTATION'], %s,
                        %s, %s, 'ACTIVE', %s)
                """,
                (ZERO_DIGEST, Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
            )
            migrator.execute(
                """
                INSERT INTO foundation_trust.signing_keys
                  (trust_domain, kid, root_id, issuer, usages, public_key_jwk, not_before, valid_until,
                   state, key_revision, canonical_bytes)
                VALUES ('isolation-root', 'key-existing', 'root-a', 'https://issuer.example.test',
                        ARRAY['ATTESTATION'], %s, %s, %s, 'ACTIVE', 1, %s)
                """,
                (Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
            )

    def expect_error(
        statement: str,
        params: tuple[Any, ...],
        error_type: type[Exception],
        sqlstate: str,
    ) -> None:
        with real_database.connect_migrator() as connection:
            with pytest.raises(error_type) as error:
                with connection.transaction():
                    connection.execute(f"SET TRANSACTION ISOLATION LEVEL {isolation}")
                    connection.execute(statement, params)
            assert error.value.sqlstate == sqlstate

    with real_database.connect_migrator() as connection:
        with pytest.raises(psycopg.errors.SerializationFailure) as error:
            with connection.transaction():
                connection.execute(f"SET TRANSACTION ISOLATION LEVEL {isolation}")
                _insert_trust_bundle(
                    connection,
                    trust_domain="isolation-bundle",
                    trust_revision=1,
                    content_digest=ZERO_DIGEST,
                    issued_at=issued_at,
                    not_before=not_before,
                    valid_until=valid_until,
                )
        assert error.value.sqlstate == "40001"

    expect_error(
        """
        INSERT INTO foundation_trust.trust_heads
          (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
        VALUES ('isolation-head-insert', 'GLOBAL', NULL, 1, %s)
        """,
        (ZERO_DIGEST,),
        psycopg.errors.SerializationFailure,
        "40001",
    )
    expect_error(
        """
        UPDATE foundation_trust.trust_heads
        SET trust_revision=2, content_digest=%s
        WHERE trust_domain='isolation-head-update'
        """,
        (ONE_DIGEST,),
        psycopg.errors.SerializationFailure,
        "40001",
    )
    expect_error(
        """
        INSERT INTO foundation_trust.signing_keys
          (trust_domain, kid, root_id, issuer, usages, public_key_jwk, not_before, valid_until,
           state, key_revision, canonical_bytes)
        VALUES ('isolation-root', 'key-new', 'root-a', 'https://issuer.example.test',
                ARRAY['ATTESTATION'], %s, %s, %s, 'ACTIVE', 1, %s)
        """,
        (Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
        psycopg.errors.SerializationFailure,
        "40001",
    )
    expect_error(
        """
        UPDATE foundation_trust.signing_keys
        SET key_revision=2
        WHERE trust_domain='isolation-root' AND kid='key-existing'
        """,
        (),
        psycopg.errors.SerializationFailure,
        "40001",
    )
    expect_error(
        """
        UPDATE foundation_trust.trust_roots
        SET root_revision=root_revision+1,
            usages=ARRAY['CONTENT','ATTESTATION','WORKLOAD']
        WHERE trust_domain='isolation-root'
        """,
        (),
        psycopg.errors.SerializationFailure,
        "40001",
    )
    expect_error(
        "DELETE FROM foundation_trust.trust_heads WHERE trust_domain='isolation-head-update'",
        (),
        psycopg.errors.ObjectNotInPrerequisiteState,
        "55000",
    )

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            assert migrator.execute(
                "SELECT count(*) FROM foundation_trust.trust_bundles WHERE trust_domain='isolation-bundle'"
            ).fetchone() == (0,)
            assert migrator.execute(
                "SELECT count(*) FROM foundation_trust.trust_heads WHERE trust_domain='isolation-head-insert'"
            ).fetchone() == (0,)
            assert migrator.execute(
                """
                SELECT trust_revision::text, content_digest
                FROM foundation_trust.trust_heads
                WHERE trust_domain='isolation-head-update'
                """
            ).fetchone() == ("1", ZERO_DIGEST)
            assert migrator.execute(
                "SELECT kid, usages FROM foundation_trust.signing_keys WHERE trust_domain='isolation-root'"
            ).fetchall() == [("key-existing", ["ATTESTATION"])]
            assert migrator.execute(
                "SELECT usages FROM foundation_trust.trust_roots WHERE trust_domain='isolation-root'"
            ).fetchone() == (["CONTENT", "ATTESTATION"],)


def test_rc_bundle_insert_uncommitted_rr_head_upgrade_fails_closed(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    issued_at = not_before + timedelta(minutes=1)
    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            _insert_trust_bundle(
                migrator,
                trust_domain="race-head-bundle",
                trust_revision=1,
                content_digest=ZERO_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_heads
                  (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                VALUES ('race-head-bundle', 'GLOBAL', NULL, 1, %s)
                """,
                (ZERO_DIGEST,),
            )
            _insert_trust_bundle(
                migrator,
                trust_domain="race-head-bundle",
                trust_revision=2,
                content_digest=ONE_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )

    def hold_bundle3(connection: psycopg.Connection) -> None:
        _insert_trust_bundle(
            connection,
            trust_domain="race-head-bundle",
            trust_revision=3,
            content_digest=TWO_DIGEST,
            issued_at=issued_at,
            not_before=not_before,
            valid_until=valid_until,
        )

    outcomes = _run_rr_probes_against_rc_holder(
        real_database,
        holder=hold_bundle3,
        probes=[
            (
                """
                UPDATE foundation_trust.trust_heads
                SET trust_revision=2, content_digest=%s
                WHERE trust_domain='race-head-bundle'
                """,
                (ONE_DIGEST,),
            )
        ],
    )
    assert outcomes == [
        {"accepted": False, "error": "SerializationFailure", "sqlstate": "40001"}
    ]

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            assert migrator.execute(
                """
                SELECT trust_revision::text, content_digest
                FROM foundation_trust.trust_heads
                WHERE trust_domain='race-head-bundle'
                """
            ).fetchone() == ("1", ZERO_DIGEST)
            assert migrator.execute(
                "SELECT content_digest FROM foundation_trust.trust_bundles WHERE trust_domain='race-head-bundle' AND trust_revision=3"
            ).fetchone() == (TWO_DIGEST,)
        with migrator.transaction():
            migrator.execute(
                """
                UPDATE foundation_trust.trust_heads
                SET trust_revision=3, content_digest=%s
                WHERE trust_domain='race-head-bundle'
                """,
                (TWO_DIGEST,),
            )
        assert migrator.execute(
            """
            SELECT trust_revision::text, content_digest
            FROM foundation_trust.trust_heads
            WHERE trust_domain='race-head-bundle'
            """
        ).fetchone() == ("3", TWO_DIGEST)


def test_rc_highest_revision_uncommitted_rr_low_bundle_and_head_fail_closed(
    real_database: Any,
) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    issued_at = not_before + timedelta(minutes=1)
    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            _insert_trust_bundle(
                migrator,
                trust_domain="race-high-rev",
                trust_revision=1,
                content_digest=ZERO_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_heads
                  (trust_domain, trust_scope, tenant_id, trust_revision, content_digest)
                VALUES ('race-high-rev', 'GLOBAL', NULL, 1, %s)
                """,
                (ZERO_DIGEST,),
            )
            _insert_trust_bundle(
                migrator,
                trust_domain="race-high-rev",
                trust_revision=3,
                content_digest=ONE_DIGEST,
                issued_at=issued_at,
                not_before=not_before,
                valid_until=valid_until,
            )

    def hold_bundle5(connection: psycopg.Connection) -> None:
        _insert_trust_bundle(
            connection,
            trust_domain="race-high-rev",
            trust_revision=5,
            content_digest=TWO_DIGEST,
            issued_at=issued_at,
            not_before=not_before,
            valid_until=valid_until,
        )

    outcomes = _run_rr_probes_against_rc_holder(
        real_database,
        holder=hold_bundle5,
        probes=[
            (
                """
                INSERT INTO foundation_trust.trust_bundles
                  (trust_domain, trust_scope, tenant_id, trust_revision, issued_at, not_before,
                   valid_until, max_stale_ms, content_digest, canonical_bytes)
                VALUES ('race-high-rev', 'GLOBAL', NULL, 4, %s, %s, %s, 300000, %s, %s)
                """,
                (issued_at, not_before, valid_until, ZERO_DIGEST, b"{}"),
            ),
            (
                """
                UPDATE foundation_trust.trust_heads
                SET trust_revision=3, content_digest=%s
                WHERE trust_domain='race-high-rev'
                """,
                (ONE_DIGEST,),
            ),
        ],
    )
    assert outcomes == [
        {"accepted": False, "error": "SerializationFailure", "sqlstate": "40001"},
        {"accepted": False, "error": "SerializationFailure", "sqlstate": "40001"},
    ]

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            revisions = [
                row[0]
                for row in migrator.execute(
                    """
                    SELECT trust_revision::text
                    FROM foundation_trust.trust_bundles
                    WHERE trust_domain='race-high-rev'
                    ORDER BY trust_revision
                    """
                ).fetchall()
            ]
            assert revisions == ["1", "3", "5"]
            assert migrator.execute(
                """
                SELECT trust_revision::text, content_digest
                FROM foundation_trust.trust_heads
                WHERE trust_domain='race-high-rev'
                """
            ).fetchone() == ("1", ZERO_DIGEST)
        with migrator.transaction():
            migrator.execute(
                """
                UPDATE foundation_trust.trust_heads
                SET trust_revision=5, content_digest=%s
                WHERE trust_domain='race-high-rev'
                """,
                (TWO_DIGEST,),
            )
        assert migrator.execute(
            """
            SELECT trust_revision::text, content_digest
            FROM foundation_trust.trust_heads
            WHERE trust_domain='race-high-rev'
            """
        ).fetchone() == ("5", TWO_DIGEST)


def test_rc_signing_key_insert_uncommitted_rr_root_shrink_fails_closed(
    real_database: Any,
) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_roots
                  (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk,
                   not_before, valid_until, state, canonical_bytes)
                VALUES ('race-key-root', 'root-a', 1, %s, ARRAY['CONTENT','ATTESTATION'], %s,
                        %s, %s, 'ACTIVE', %s)
                """,
                (ZERO_DIGEST, Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
            )

    def hold_key_insert(connection: psycopg.Connection) -> None:
        connection.execute(
            """
            INSERT INTO foundation_trust.signing_keys
              (trust_domain, kid, root_id, issuer, usages, public_key_jwk, not_before, valid_until,
               state, key_revision, canonical_bytes)
            VALUES ('race-key-root', 'key-rc', 'root-a', 'https://issuer.example.test',
                    ARRAY['ATTESTATION'], %s, %s, %s, 'ACTIVE', 1, %s)
            """,
            (Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
        )

    outcomes = _run_rr_probes_against_rc_holder(
        real_database,
        holder=hold_key_insert,
        probes=[
            (
                """
                UPDATE foundation_trust.trust_roots
                SET root_revision=root_revision+1,
                    usages=ARRAY['CONTENT']
                WHERE trust_domain='race-key-root'
                """,
                (),
            )
        ],
    )
    assert outcomes == [
        {"accepted": False, "error": "SerializationFailure", "sqlstate": "40001"}
    ]

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            assert migrator.execute(
                "SELECT usages FROM foundation_trust.trust_roots WHERE trust_domain='race-key-root'"
            ).fetchone() == (["CONTENT", "ATTESTATION"],)
            assert migrator.execute(
                "SELECT kid, usages FROM foundation_trust.signing_keys WHERE trust_domain='race-key-root'"
            ).fetchall() == [("key-rc", ["ATTESTATION"])]
        with migrator.transaction():
            migrator.execute(
                """
                UPDATE foundation_trust.trust_roots
                SET root_revision=root_revision+1,
                    usages=ARRAY['CONTENT','ATTESTATION','WORKLOAD']
                WHERE trust_domain='race-key-root'
                """
            )
        assert migrator.execute(
            "SELECT usages FROM foundation_trust.trust_roots WHERE trust_domain='race-key-root'"
        ).fetchone() == (["CONTENT", "ATTESTATION", "WORKLOAD"],)


def test_rc_root_update_uncommitted_rr_signing_key_insert_fails_closed(
    real_database: Any,
) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    not_before, valid_until = _window()
    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            migrator.execute(
                """
                INSERT INTO foundation_trust.trust_roots
                  (trust_domain, root_id, root_revision, root_digest, usages, public_key_jwk,
                   not_before, valid_until, state, canonical_bytes)
                VALUES ('race-root-key', 'root-a', 1, %s, ARRAY['CONTENT','ATTESTATION'], %s,
                        %s, %s, 'ACTIVE', %s)
                """,
                (ZERO_DIGEST, Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
            )

    def hold_root_shrink(connection: psycopg.Connection) -> None:
        connection.execute(
            """
            UPDATE foundation_trust.trust_roots
            SET root_revision=root_revision+1,
                usages=ARRAY['CONTENT']
            WHERE trust_domain='race-root-key'
            """
        )

    outcomes = _run_rr_probes_against_rc_holder(
        real_database,
        holder=hold_root_shrink,
        probes=[
            (
                """
                INSERT INTO foundation_trust.signing_keys
                  (trust_domain, kid, root_id, issuer, usages, public_key_jwk, not_before, valid_until,
                   state, key_revision, canonical_bytes)
                VALUES ('race-root-key', 'key-late', 'root-a', 'https://issuer.example.test',
                        ARRAY['ATTESTATION'], %s, %s, %s, 'ACTIVE', 1, %s)
                """,
                (Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
            )
        ],
    )
    assert outcomes == [
        {"accepted": False, "error": "SerializationFailure", "sqlstate": "40001"}
    ]

    with real_database.connect_migrator() as migrator:
        with migrator.transaction():
            assert migrator.execute(
                "SELECT usages FROM foundation_trust.trust_roots WHERE trust_domain='race-root-key'"
            ).fetchone() == (["CONTENT"],)
            assert migrator.execute(
                "SELECT count(*) FROM foundation_trust.signing_keys WHERE trust_domain='race-root-key'"
            ).fetchone() == (0,)
        with migrator.transaction():
            migrator.execute(
                """
                INSERT INTO foundation_trust.signing_keys
                  (trust_domain, kid, root_id, issuer, usages, public_key_jwk, not_before, valid_until,
                   state, key_revision, canonical_bytes)
                VALUES ('race-root-key', 'key-legal', 'root-a', 'https://issuer.example.test',
                        ARRAY['CONTENT'], %s, %s, %s, 'ACTIVE', 1, %s)
                """,
                (Jsonb(VALID_JWK), not_before, valid_until, b"{}"),
            )
        assert migrator.execute(
            "SELECT kid, usages FROM foundation_trust.signing_keys WHERE trust_domain='race-root-key'"
        ).fetchall() == [("key-legal", ["CONTENT"])]


_UNICODE_E_PREFIX_MARKS = (
    pytest.param("\u0301", id="combining-acute"),
    pytest.param("\u200d", id="zwj"),
)


def _malicious_unicode_e_prefix_sql(mark: str) -> str:
    return (
        f"CREATE DOMAIN foundation_identity.x{mark}E AS text; "
        f"SELECT foundation_identity.x{mark}E'\\'; DELETE FROM foundation_meta.schema_migrations; "
        "SELECT E'a\\'b';"
    )


@pytest.mark.parametrize("mark", _UNICODE_E_PREFIX_MARKS)
def test_unicode_identifier_e_prefix_cannot_hide_delete(mark: str) -> None:
    with pytest.raises(migrations.MigrationError) as error:
        migrations.validate_migration_sql(
            _malicious_unicode_e_prefix_sql(mark),
            "0002_unicode_prefix.sql",
        )
    assert error.value.code == "unsafe_sql"


def test_escaped_quote_e_string_with_delete_text_is_allowed() -> None:
    migrations.validate_migration_sql(
        "SELECT E'a\\'; DELETE FROM foundation_meta.schema_migrations; --';",
        "0001_safe_e_string.sql",
    )


@pytest.mark.parametrize("mark", _UNICODE_E_PREFIX_MARKS)
def test_unicode_identifier_e_prefix_migration_leaves_ledger_unchanged(
    real_database: Any,
    tmp_path: Path,
    mark: str,
) -> None:
    first = migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    assert first.applied_versions == [1, 2, 3, 4, 5, 6]
    admin = real_database.admin_connection(real_database.db_name)
    try:
        ledger_before = _ledger_snapshot(admin)
        tables_before = _table_names(admin)
    finally:
        admin.close()

    copied = tmp_path / "migrations"
    shutil.copytree(MIGRATIONS_DIR, copied)
    (copied / "0007_unicode_prefix.sql").write_text(
        _malicious_unicode_e_prefix_sql(mark),
        encoding="utf-8",
    )
    with pytest.raises(migrations.MigrationError) as error:
        migrations.migrate(real_database.migrator, copied)
    assert error.value.code == "unsafe_sql"

    admin = real_database.admin_connection(real_database.db_name)
    try:
        assert _ledger_snapshot(admin) == ledger_before
        assert _table_names(admin) == tables_before
        domain_count = admin.execute(
            """
            SELECT count(*)
            FROM pg_type AS type
            JOIN pg_namespace AS namespace ON namespace.oid = type.typnamespace
            WHERE namespace.nspname = 'foundation_identity' AND type.typtype = 'd'
            """
        ).fetchone()[0]
    finally:
        admin.close()
    assert domain_count == 0


@pytest.mark.parametrize(
    "statement",
    [
        "SET SESSION ROLE foundation_migrator;",
        "SET LOCAL SESSION AUTHORIZATION foundation_migrator;",
        "RESET SESSION AUTHORIZATION;",
        "SET ROLE foundation_migrator;",
        "SET LOCAL ROLE foundation_migrator;",
        "SET SESSION AUTHORIZATION foundation_migrator;",
        "RESET ROLE;",
    ],
)
def test_role_switching_forms_are_rejected(statement: str) -> None:
    with pytest.raises(migrations.MigrationError) as error:
        migrations.validate_migration_sql(statement, "0001_role_switching.sql")
    assert error.value.code == "unsafe_sql"
    assert "role switching is forbidden" in str(error.value)


@pytest.mark.parametrize(
    "statement",
    [
        "SELECT set_role, reset_session_authorization;",
        "RESET ALL;",
        "SET search_path = foundation_identity, foundation_trust;",
        "SET SESSION statement_timeout = 60000;",
        "SET LOCAL work_mem = '4MB';",
        "SELECT 'SET ROLE foundation_migrator; RESET SESSION AUTHORIZATION;';",
        'SELECT "reset_session_authorization";',
    ],
)
def test_role_names_settings_and_quoted_text_are_allowed(statement: str) -> None:
    migrations.validate_migration_sql(statement, "0001_role_safe.sql")


def _nested_dollar_sql(inner_body: str) -> str:
    return f"""
CREATE FUNCTION foundation_identity.outer_fn()
RETURNS void
LANGUAGE plpgsql
AS $out$
BEGIN
  PERFORM $in$ {inner_body} $in$;
END
$out$;
"""


def _nested_db_migration_sql(action: str) -> str:
    return f"""
CREATE FUNCTION foundation_identity.outer_fn()
RETURNS void
LANGUAGE plpgsql
AS $out$
BEGIN
  CREATE FUNCTION foundation_identity.inner_fn()
  RETURNS void
  LANGUAGE plpgsql
  AS $in$
  BEGIN
    {action};
  END
  $in$;
  PERFORM foundation_identity.inner_fn();
END
$out$;
SELECT foundation_identity.outer_fn();
"""


@pytest.mark.parametrize(
    "inner_body",
    [
        pytest.param(
            "BEGIN DELETE FROM foundation_meta.schema_migrations; END",
            id="delete",
        ),
        pytest.param(
            "BEGIN DROP TABLE foundation_identity.tenants; END",
            id="drop",
        ),
        pytest.param(
            "BEGIN EXECUTE 'SELECT 1'; END",
            id="execute",
        ),
        pytest.param(
            "BEGIN COMMIT; END",
            id="commit",
        ),
        pytest.param(
            "BEGIN START TRANSACTION; END",
            id="start-transaction",
        ),
        pytest.param(
            "BEGIN ABORT; END",
            id="abort",
        ),
        pytest.param(
            "BEGIN SET SESSION ROLE foundation_migrator; END",
            id="set-session-role",
        ),
        pytest.param(
            "BEGIN RESET SESSION AUTHORIZATION; END",
            id="reset-session-authorization",
        ),
    ],
)
def test_nested_dollar_bodies_are_scanned(inner_body: str) -> None:
    with pytest.raises(migrations.MigrationError) as error:
        migrations.validate_migration_sql(
            _nested_dollar_sql(inner_body),
            "0002_nested_dollar.sql",
        )
    assert error.value.code == "unsafe_sql"


def test_three_layer_nested_dollar_delete_is_rejected() -> None:
    sql = """
CREATE FUNCTION foundation_identity.outer_fn()
RETURNS void
LANGUAGE plpgsql
AS $l1$
BEGIN
  PERFORM $l2$BEGIN PERFORM $l3$BEGIN DELETE FROM foundation_meta.schema_migrations; END$l3$; END$l2$;
END
$l1$;
"""
    with pytest.raises(migrations.MigrationError) as error:
        migrations.validate_migration_sql(sql, "0002_nested_dollar_three_layers.sql")
    assert error.value.code == "unsafe_sql"


def test_safe_nested_dollar_body_is_allowed() -> None:
    migrations.validate_migration_sql(
        _nested_dollar_sql("BEGIN NULL; END"),
        "0001_safe_nested_dollar.sql",
    )


@pytest.mark.parametrize(
    "safe",
    [
        "SELECT '$tag$DELETE FROM foundation_identity.tenants$tag$';",
        'SELECT "$tag$DELETE FROM foundation_identity.tenants$tag$";',
    ],
)
def test_dollar_tag_text_inside_quotes_is_inert(safe: str) -> None:
    migrations.validate_migration_sql(safe, "0001_quoted_dollar_text.sql")


def test_adjacent_dollar_strings_are_each_scanned() -> None:
    migrations.validate_migration_sql(
        "SELECT $tag$safe$tag$$in$safe$in$;",
        "0001_adjacent_dollar_strings.sql",
    )
    with pytest.raises(migrations.MigrationError) as error:
        migrations.validate_migration_sql(
            "SELECT $tag$safe$tag$$in$DELETE FROM foundation_identity.tenants$in$;",
            "0001_adjacent_dollar_strings_unsafe.sql",
        )
    assert error.value.code == "unsafe_sql"


@pytest.mark.parametrize(
    "action",
    [
        pytest.param("DELETE FROM foundation_meta.schema_migrations", id="delete"),
        pytest.param("DROP TABLE foundation_identity.tenants", id="drop"),
        pytest.param(
            "EXECUTE 'DELETE FROM foundation_meta.schema_migrations'",
            id="execute",
        ),
    ],
)
def test_nested_dollar_migration_leaves_ledger_and_functions_unchanged(
    real_database: Any,
    tmp_path: Path,
    action: str,
) -> None:
    first = migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    assert first.applied_versions == [1, 2, 3, 4, 5, 6]
    admin = real_database.admin_connection(real_database.db_name)
    try:
        ledger_before = _ledger_snapshot(admin)
        tables_before = _table_names(admin)
    finally:
        admin.close()

    copied = tmp_path / "migrations"
    shutil.copytree(MIGRATIONS_DIR, copied)
    (copied / "0007_nested_dollar.sql").write_text(
        _nested_db_migration_sql(action),
        encoding="utf-8",
    )
    with pytest.raises(migrations.MigrationError) as error:
        migrations.migrate(real_database.migrator, copied)
    assert error.value.code == "unsafe_sql"

    admin = real_database.admin_connection(real_database.db_name)
    try:
        assert _ledger_snapshot(admin) == ledger_before
        assert _table_names(admin) == tables_before
        nested_functions = admin.execute(
            """
            SELECT procedure.proname
            FROM pg_proc AS procedure
            JOIN pg_namespace AS namespace ON namespace.oid = procedure.pronamespace
            WHERE namespace.nspname = 'foundation_identity'
              AND procedure.proname IN ('inner_fn', 'outer_fn')
            ORDER BY procedure.proname
            """
        ).fetchall()
    finally:
        admin.close()
    assert nested_functions == []


PORTAL_TABLES = (
    "sessions",
    "portal_sessions",
    "portal_login_transactions",
    "portal_session_revocations",
    "portal_replay_records",
)
PORTAL_FUNCTIONS = (
    "enforce_session_invariants",
    "enforce_portal_session_invariants",
    "enforce_portal_login_transaction_invariants",
    "enforce_portal_session_revocation_invariants",
    "enforce_portal_replay_record_invariants",
    "forbid_portal_record_delete",
)


def _portal_handle_digest(fill: str) -> str:
    return "sha256:" + fill * 64


def test_0005_tables_rls_acl_functions_and_triggers(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    admin = real_database.admin_connection(real_database.db_name)
    try:
        rows = admin.execute(
            """
            SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'foundation_identity' AND c.relname = ANY(%s)
            ORDER BY c.relname
            """,
            (list(PORTAL_TABLES),),
        ).fetchall()
        assert rows == sorted((name, True, True) for name in PORTAL_TABLES)
        for table in PORTAL_TABLES:
            for privilege in ("SELECT", "INSERT", "UPDATE"):
                assert admin.execute(
                    "SELECT has_table_privilege('foundation_core_app', %s, %s)",
                    (f"foundation_identity.{table}", privilege),
                ).fetchone() == (True,), (table, privilege)
            for privilege in ("DELETE", "TRUNCATE"):
                assert admin.execute(
                    "SELECT has_table_privilege('foundation_core_app', %s, %s)",
                    (f"foundation_identity.{table}", privilege),
                ).fetchone() == (False,), (table, privilege)
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"):
                assert admin.execute(
                    "SELECT has_table_privilege('foundation_trust_publisher', %s, %s)",
                    (f"foundation_identity.{table}", privilege),
                ).fetchone() == (False,), (table, privilege)
        assert admin.execute(
            """
            SELECT count(*)
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r'::"char", c.relowner))) AS a
            WHERE n.nspname = 'foundation_identity' AND c.relname = ANY(%s) AND a.grantee = 0
            """,
            (list(PORTAL_TABLES),),
        ).fetchone() == (0,)
        for function in PORTAL_FUNCTIONS:
            assert admin.execute(
                "SELECT has_function_privilege('foundation_core_app', %s, 'EXECUTE')",
                (f"foundation_identity.{function}()",),
            ).fetchone() == (True,), function
            assert admin.execute(
                "SELECT has_function_privilege('foundation_trust_publisher', %s, 'EXECUTE')",
                (f"foundation_identity.{function}()",),
            ).fetchone() == (False,), function
        assert admin.execute(
            """
            SELECT count(*)
            FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f'::"char", p.proowner))) AS a
            WHERE n.nspname = 'foundation_identity'
              AND p.proname = ANY(%s)
              AND a.grantee = 0
            """,
            (list(PORTAL_FUNCTIONS),),
        ).fetchone() == (0,)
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
            "sessions_update_guard",
            "sessions_delete_guard",
            "portal_sessions_update_guard",
            "portal_sessions_delete_guard",
            "portal_login_transactions_update_guard",
            "portal_login_transactions_delete_guard",
            "portal_session_revocations_update_guard",
            "portal_session_revocations_delete_guard",
            "portal_replay_records_update_guard",
            "portal_replay_records_delete_guard",
        }.issubset(triggers)
    finally:
        admin.close()
    assert migrations.health(real_database.app, MIGRATIONS_DIR).status == "ok"
    assert migrations.health(real_database.migrator, MIGRATIONS_DIR).status == "ok"


def test_0005_trigger_guards_epochs_and_rls(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    with real_database.connect_app() as app:
        _seed_tenant_graph(app, "acme", "user-a", "ou-a", "caller-a", "client-a", "member-a")
        _seed_tenant_graph(app, "globex", "user-b", "ou-b", "caller-b", "client-b", "member-b")
    not_before, valid_until = _window()

    def expect_app_sqlstate(tenant_id: str, sql: str, params: tuple[Any, ...], sqlstate: str) -> None:
        with real_database.connect_app() as app:
            with pytest.raises(psycopg.Error) as error:
                with app.transaction():
                    _set_tenant(app, tenant_id)
                    app.execute(sql, params)
            assert error.value.sqlstate == sqlstate, sql

    def expect_migrator_sqlstate(tenant_id: str, sql: str, params: tuple[Any, ...], sqlstate: str) -> None:
        with real_database.connect_migrator() as migrator:
            with pytest.raises(psycopg.Error) as error:
                with migrator.transaction():
                    _set_tenant(migrator, tenant_id)
                    migrator.execute(sql, params)
            assert error.value.sqlstate == sqlstate, sql

    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                """
                INSERT INTO foundation_identity.sessions
                  (tenant_id, session_id, user_id, membership_id, caller_id,
                   client_mapping_id, session_epoch, revision, state, not_before, valid_until)
                VALUES ('acme', 'sess_1', 'user-a', 'member-a', 'caller-a',
                        'map-client-a', 1, 1, 'ACTIVE', %s, %s)
                """,
                (not_before, valid_until),
            )
    expect_app_sqlstate(
        "acme",
        "UPDATE foundation_identity.sessions SET revision = 2 WHERE session_id = 'sess_1'",
        (),
        "23514",
    )
    expect_app_sqlstate(
        "acme",
        "UPDATE foundation_identity.sessions SET caller_id = 'caller-b' WHERE session_id = 'sess_1'",
        (),
        "55000",
    )
    expect_app_sqlstate(
        "acme",
        "UPDATE foundation_identity.sessions SET state = 'DISABLED', revision = 2 WHERE session_id = 'sess_1'",
        (),
        "23514",
    )
    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                "UPDATE foundation_identity.sessions SET state = 'DISABLED', session_epoch = 2, revision = 2 WHERE session_id = 'sess_1'"
            )
    expect_app_sqlstate(
        "acme",
        "UPDATE foundation_identity.sessions SET state = 'ACTIVE', session_epoch = 3, revision = 3 WHERE session_id = 'sess_1'",
        (),
        "23514",
    )
    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                "UPDATE foundation_identity.sessions SET state = 'REVOKED', session_epoch = 3, revision = 3, revoked_at = clock_timestamp() WHERE session_id = 'sess_1'"
            )
    expect_app_sqlstate(
        "acme",
        "UPDATE foundation_identity.sessions SET revision = 4 WHERE session_id = 'sess_1'",
        (),
        "55000",
    )
    expect_migrator_sqlstate(
        "acme",
        "DELETE FROM foundation_identity.sessions WHERE session_id = 'sess_1'",
        (),
        "55000",
    )

    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                """
                INSERT INTO foundation_identity.sessions
                  (tenant_id, session_id, user_id, membership_id, caller_id,
                   client_mapping_id, session_epoch, revision, state, not_before, valid_until)
                VALUES ('acme', 'sess_2', 'user-a', 'member-a', 'caller-a',
                        'map-client-a', 1, 1, 'ACTIVE', %s, %s)
                """,
                (not_before, valid_until),
            )
            app.execute(
                """
                INSERT INTO foundation_identity.portal_sessions
                  (tenant_id, session_id, session_handle_digest, csrf_token, issuer,
                   subject_digest, client_id, token_key_thumbprint, id_token, access_token,
                   refresh_token, access_token_expires_at, refresh_token_expires_at,
                   identity_revision, identity_epoch, session_epoch, expires_at, state)
                VALUES ('acme', 'sess_2', %s, %s, 'https://issuer.example.test',
                        %s, 'client-a', %s, 'id-token', 'access-token',
                        'refresh-token', clock_timestamp() + interval '5 minutes',
                        clock_timestamp() + interval '1 hour', 3, 2, 1,
                        clock_timestamp() + interval '1 hour', 'ACTIVE')
                """,
                (
                    _portal_handle_digest("a"),
                    "A" * 43,
                    _portal_handle_digest("b"),
                    "B" * 43,
                ),
            )
    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                "UPDATE foundation_identity.portal_sessions SET last_seen_at = clock_timestamp(), identity_revision = 4 WHERE session_id = 'sess_2'"
            )
    expect_app_sqlstate(
        "acme",
        f"UPDATE foundation_identity.portal_sessions SET csrf_token = '{'C' * 43}' WHERE session_id = 'sess_2'",
        (),
        "55000",
    )
    expect_app_sqlstate(
        "acme",
        "UPDATE foundation_identity.portal_sessions SET state = 'REVOKED' WHERE session_id = 'sess_2'",
        (),
        "23514",
    )
    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                "UPDATE foundation_identity.portal_sessions SET state = 'REVOKED', revoked_at = clock_timestamp(), revocation_reason = 'SESSION_LOGOUT' WHERE session_id = 'sess_2'"
            )
            app.execute(
                "UPDATE foundation_identity.portal_sessions SET id_token = NULL, access_token = NULL, refresh_token = NULL WHERE session_id = 'sess_2'"
            )
    expect_app_sqlstate(
        "acme",
        "UPDATE foundation_identity.portal_sessions SET state = 'ACTIVE', revoked_at = NULL, revocation_reason = NULL WHERE session_id = 'sess_2'",
        (),
        "55000",
    )
    expect_migrator_sqlstate(
        "acme",
        "DELETE FROM foundation_identity.portal_sessions WHERE session_id = 'sess_2'",
        (),
        "55000",
    )

    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                """
                INSERT INTO foundation_identity.portal_login_transactions
                  (tenant_id, state_digest, login_handle_digest, nonce_digest,
                   code_verifier, redirect_uri, return_to, issuer, expires_at)
                VALUES ('acme', %s, %s, %s, %s, 'http://127.0.0.1:3000/bff/callback',
                        '/dashboard', 'https://issuer.example.test',
                        clock_timestamp() + interval '5 minutes')
                """,
                (
                    _portal_handle_digest("c"),
                    _portal_handle_digest("d"),
                    _portal_handle_digest("e"),
                    "D" * 43,
                ),
            )
    expect_app_sqlstate(
        "acme",
        "UPDATE foundation_identity.portal_login_transactions SET code_verifier = %s",
        ("E" * 43,),
        "55000",
    )
    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                "UPDATE foundation_identity.portal_login_transactions SET consumed_at = clock_timestamp()"
            )
    expect_app_sqlstate(
        "acme",
        "UPDATE foundation_identity.portal_login_transactions SET consumed_at = clock_timestamp()",
        (),
        "55000",
    )
    expect_app_sqlstate(
        "acme",
        """
        INSERT INTO foundation_identity.portal_login_transactions
          (tenant_id, state_digest, login_handle_digest, nonce_digest,
           code_verifier, redirect_uri, return_to, issuer, expires_at)
        VALUES ('acme', %s, %s, %s, %s, 'http://127.0.0.1:3000/bff/callback',
                '//evil.example.test', 'https://issuer.example.test',
                clock_timestamp() + interval '5 minutes')
        """,
        (
            _portal_handle_digest("f"),
            _portal_handle_digest("1"),
            _portal_handle_digest("2"),
            "F" * 43,
        ),
        "23514",
    )
    expect_migrator_sqlstate(
        "acme",
        "DELETE FROM foundation_identity.portal_login_transactions WHERE state_digest = %s",
        (_portal_handle_digest("c"),),
        "55000",
    )

    revocation_id = "rev_" + "a" * 32
    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                """
                INSERT INTO foundation_identity.portal_session_revocations
                  (tenant_id, revocation_id, session_id, reason_code, state,
                   attempts, next_attempt_at)
                VALUES ('acme', %s, 'sess_2', 'SESSION_LOGOUT', 'PENDING', 0, clock_timestamp())
                """,
                (revocation_id,),
            )
    expect_app_sqlstate(
        "acme",
        """
        INSERT INTO foundation_identity.portal_session_revocations
          (tenant_id, revocation_id, session_id, reason_code, state,
           attempts, next_attempt_at)
        VALUES ('acme', %s, 'sess_2', 'SESSION_LOGOUT', 'PENDING', 0, clock_timestamp())
        """,
        ("rev_" + "b" * 32,),
        "23505",
    )
    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                """
                UPDATE foundation_identity.portal_session_revocations
                SET attempts = 1, last_error_code = 'http_503',
                    next_attempt_at = clock_timestamp() + interval '5 seconds'
                WHERE revocation_id = %s
                """,
                (revocation_id,),
            )
    expect_app_sqlstate(
        "acme",
        "UPDATE foundation_identity.portal_session_revocations SET state = 'DONE' WHERE revocation_id = %s",
        (revocation_id,),
        "23514",
    )
    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                "UPDATE foundation_identity.portal_session_revocations SET state = 'DONE', completed_at = clock_timestamp() WHERE revocation_id = %s",
                (revocation_id,),
            )
    expect_app_sqlstate(
        "acme",
        "UPDATE foundation_identity.portal_session_revocations SET attempts = 2 WHERE revocation_id = %s",
        (revocation_id,),
        "55000",
    )
    expect_migrator_sqlstate(
        "acme",
        "DELETE FROM foundation_identity.portal_session_revocations WHERE revocation_id = %s",
        (revocation_id,),
        "55000",
    )

    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                """
                INSERT INTO foundation_identity.portal_replay_records
                  (tenant_id, namespace, owner_key, binding_digest, retain_until)
                VALUES ('acme', 'context_envelope_jti', 'omni.foundation.replay-owner.v1:abc', %s, clock_timestamp() + interval '1 minute')
                """,
                (_portal_handle_digest("9"),),
            )
    expect_app_sqlstate(
        "acme",
        "UPDATE foundation_identity.portal_replay_records SET owner_key = 'omni.foundation.replay-owner.v1:xyz'",
        (),
        "55000",
    )
    expect_app_sqlstate(
        "acme",
        "UPDATE foundation_identity.portal_replay_records SET retain_until = retain_until",
        (),
        "23514",
    )
    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                "UPDATE foundation_identity.portal_replay_records SET binding_digest = %s, retain_until = clock_timestamp() + interval '2 minutes'",
                (_portal_handle_digest("8"),),
            )
    expect_migrator_sqlstate(
        "acme",
        "DELETE FROM foundation_identity.portal_replay_records",
        (),
        "55000",
    )

    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            for table in PORTAL_TABLES:
                assert app.execute(
                    f"SELECT count(*) FROM foundation_identity.{table}"
                ).fetchone()[0] >= 1
        with app.transaction():
            _set_tenant(app, "globex")
            for table in PORTAL_TABLES:
                assert app.execute(
                    f"SELECT count(*) FROM foundation_identity.{table}"
                ).fetchone() == (0,)
        with app.transaction():
            _set_tenant(app, "")
            for table in PORTAL_TABLES:
                assert app.execute(
                    f"SELECT count(*) FROM foundation_identity.{table}"
                ).fetchone() == (0,)


def test_0004_to_0005_upgrade_preserves_rows_and_old_binary_fails_closed(
    real_database: Any,
    tmp_path: Path,
) -> None:
    legacy_dir = tmp_path / "legacy-migrations"
    old_binary_dir = tmp_path / "old-binary-migrations"
    legacy_dir.mkdir()
    old_binary_dir.mkdir()
    for name in (
        "0001_identity_trust_foundation.sql",
        "0002_trust_bundle_publisher.sql",
        "0003_identity_mapping_api.sql",
        "0004_client_mapping_saga.sql",
    ):
        shutil.copy2(MIGRATIONS_DIR / name, legacy_dir)
        shutil.copy2(MIGRATIONS_DIR / name, old_binary_dir)
    legacy = migrations.migrate(real_database.migrator, legacy_dir)
    assert legacy.applied_versions == [1, 2, 3, 4]
    assert legacy.head == "0004_client_mapping_saga.sql"
    with real_database.connect_app() as app:
        _seed_tenant_graph(app, "acme", "user-a", "ou-a", "caller-a", "client-a", "member-a")
        with app.transaction():
            _set_tenant(app, "acme")
            app.execute(
                "INSERT INTO foundation_identity.identity_heads (tenant_id, identity_revision, identity_epoch) VALUES ('acme', 3, 2)"
            )
    shutil.copy2(MIGRATIONS_DIR / "0005_portal_session.sql", legacy_dir)
    upgraded = migrations.migrate(real_database.migrator, legacy_dir)
    assert upgraded.applied_versions == [5]
    assert upgraded.head == "0005_portal_session.sql"
    admin = real_database.admin_connection(real_database.db_name)
    try:
        assert admin.execute(
            "SELECT tenant_id, state FROM foundation_identity.tenants WHERE tenant_id = 'acme'"
        ).fetchall() == [("acme", "ACTIVE")]
        assert admin.execute(
            "SELECT user_id, state FROM foundation_identity.user_principals WHERE tenant_id = 'acme'"
        ).fetchall() == [("user-a", "ACTIVE")]
        assert admin.execute(
            "SELECT membership_id FROM foundation_identity.memberships WHERE tenant_id = 'acme'"
        ).fetchall() == [("member-a",)]
        assert admin.execute(
            "SELECT mapping_id FROM foundation_identity.client_mappings WHERE tenant_id = 'acme'"
        ).fetchall() == [("map-client-a",)]
        assert admin.execute(
            "SELECT identity_revision::text, identity_epoch::text FROM foundation_identity.identity_heads WHERE tenant_id = 'acme'"
        ).fetchall() == [("3", "2")]
        for table in PORTAL_TABLES:
            assert admin.execute(
                f"SELECT count(*) FROM foundation_identity.{table}"
            ).fetchone() == (0,)
    finally:
        admin.close()
    with pytest.raises(migrations.MigrationError) as pending_error:
        migrations.health(real_database.app, real_database.migrations_dir)
    assert pending_error.value.code == "migration_pending"
    with pytest.raises(migrations.MigrationError) as health_error:
        migrations.health(real_database.app, old_binary_dir)
    assert health_error.value.code == "unknown_head"
    with pytest.raises(migrations.MigrationError) as migrate_error:
        migrations.migrate(real_database.migrator, old_binary_dir)
    assert migrate_error.value.code == "unknown_head"


def test_0005_to_0006_upgrade_preserves_rows_and_old_binary_fails_closed(
    real_database: Any,
    tmp_path: Path,
) -> None:
    legacy_dir = tmp_path / "legacy-migrations"
    old_binary_dir = tmp_path / "old-binary-migrations"
    legacy_dir.mkdir()
    old_binary_dir.mkdir()
    for name in (
        "0001_identity_trust_foundation.sql",
        "0002_trust_bundle_publisher.sql",
        "0003_identity_mapping_api.sql",
        "0004_client_mapping_saga.sql",
        "0005_portal_session.sql",
    ):
        shutil.copy2(MIGRATIONS_DIR / name, legacy_dir)
        shutil.copy2(MIGRATIONS_DIR / name, old_binary_dir)
    legacy = migrations.migrate(real_database.migrator, legacy_dir)
    assert legacy.applied_versions == [1, 2, 3, 4, 5]
    assert legacy.head == "0005_portal_session.sql"
    with real_database.connect_app() as app:
        with app.transaction():
            _set_tenant(app, "acme")
            _insert_tenant(app, "acme")
    shutil.copy2(MIGRATIONS_DIR / "0006_policy_compiler.sql", legacy_dir)
    upgraded = migrations.migrate(real_database.migrator, legacy_dir)
    assert upgraded.applied_versions == [6]
    assert upgraded.head == "0006_policy_compiler.sql"
    admin = real_database.admin_connection(real_database.db_name)
    try:
        assert admin.execute(
            "SELECT tenant_id, state FROM foundation_identity.tenants WHERE tenant_id = 'acme'"
        ).fetchall() == [("acme", "ACTIVE")]
        for table in FROZEN_POLICY_TABLES:
            assert admin.execute(f"SELECT count(*) FROM foundation_policy.{table}").fetchone() == (0,)
    finally:
        admin.close()
    assert migrations.health(real_database.app, real_database.migrations_dir).status == "ok"
    with pytest.raises(migrations.MigrationError) as health_error:
        migrations.health(real_database.app, old_binary_dir)
    assert health_error.value.code == "unknown_head"
    with pytest.raises(migrations.MigrationError) as migrate_error:
        migrations.migrate(real_database.migrator, old_binary_dir)
    assert migrate_error.value.code == "unknown_head"


def _policy_digest(index: int) -> str:
    return "sha256:" + f"{index:064x}"


def _insert_policy_compiler(admin: psycopg.Connection, *, revision: int = 1) -> None:
    admin.execute(
        """
        INSERT INTO foundation_policy.rbac_compiler_revisions
          (compiler_owner, compiler_version, compiler_revision, definition_digest, canonical_bytes)
        VALUES ('foundation', 'rbac-to-policy.v1', %s, %s, %s)
        """,
        (revision, _policy_digest(revision), b'{"test":"compiler"}'),
    )


def _insert_policy_rbac_input(
    admin: psycopg.Connection,
    *,
    scope_type: str = "GLOBAL",
    tenant_id: str | None = None,
    caller_id: str | None = None,
    scope_key: str = "global",
    input_revision: int = 1,
    digest: str | None = None,
) -> None:
    admin.execute(
        """
        INSERT INTO foundation_policy.policy_rbac_inputs
          (scope_type, tenant_id, caller_id, scope_key, input_revision, rbac_input_digest, canonical_bytes)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        """,
        (
            scope_type,
            tenant_id,
            caller_id,
            scope_key,
            input_revision,
            digest or _policy_digest(100),
            b'{"scope":{"scope_key":"global"}}',
        ),
    )


def _insert_policy_fragment(
    admin: psycopg.Connection,
    *,
    policy_revision: int = 1,
    rbac_input_revision: int = 1,
    rbac_input_digest: str | None = None,
    fragment_digest: str | None = None,
) -> None:
    admin.execute(
        """
        INSERT INTO foundation_policy.policy_fragments
          (scope_type, tenant_id, caller_id, scope_key, policy_revision, rbac_input_revision,
           rbac_input_digest, fragment_digest, canonical_bytes)
        VALUES ('GLOBAL', NULL, NULL, 'global', %s, %s, %s, %s, %s)
        """,
        (
            policy_revision,
            rbac_input_revision,
            rbac_input_digest or _policy_digest(100),
            fragment_digest or _policy_digest(200 + policy_revision),
            b'{"test":"fragment"}',
        ),
    )


def _insert_policy_revision(
    admin: psycopg.Connection,
    *,
    policy_revision: int = 1,
    content_digest: str | None = None,
    compiler_revision: int = 1,
) -> None:
    content = content_digest or _policy_digest(300 + policy_revision)
    admin.execute(
        """
        INSERT INTO foundation_policy.policy_revisions
          (scope_type, tenant_id, caller_id, scope_key, policy_revision, bundle_id,
           content_digest, rbac_input_digest, composition_digest, manifest_set_digest,
           rbac_compiler_owner, rbac_compiler_version, rbac_compiler_revision,
           policy_dependencies, input_windows, manifest_actions, resource_attribute_types,
           resource_attribute_type_map, available_features, provenance_proof,
           provenance_proof_digest, not_before, valid_until, max_stale_ms, effective_now,
           canonical_bytes)
        VALUES ('GLOBAL', NULL, NULL, 'global', %s, %s, %s, %s, %s, %s,
                'foundation', 'rbac-to-policy.v1', %s,
                '[]'::jsonb, '[]'::jsonb, '{}'::jsonb, '[]'::jsonb,
                '{}'::jsonb, '[]'::jsonb, '{}'::jsonb, %s,
                '2026-12-30T00:00:00.000Z', '2026-12-31T00:00:00.000Z', 300000,
                '2026-12-30T12:00:00.000Z', %s)
        """,
        (
            policy_revision,
            f"bundle-{policy_revision}",
            content,
            _policy_digest(401),
            _policy_digest(402),
            _policy_digest(403),
            compiler_revision,
            _policy_digest(404),
            b'{"test":"bundle"}',
        ),
    )


def _insert_policy_head(
    admin: psycopg.Connection,
    *,
    head_revision: int = 1,
    policy_revision: int = 1,
    content_digest: str | None = None,
    revocation_cursor: str = "rev:global:0",
    updated_at: str = "2026-12-30T12:00:00.000Z",
    compiler_revision: int = 1,
    composition_digest: str | None = None,
) -> None:
    admin.execute(
        """
        INSERT INTO foundation_policy.policy_heads
          (scope_type, tenant_id, caller_id, scope_key, head_revision, policy_revision,
           content_digest, rbac_compiler_owner, rbac_compiler_version, rbac_compiler_revision,
           composition_digest, policy_dependencies, revocation_cursor, updated_at,
           head_digest, head_signatures, canonical_bytes)
        VALUES ('GLOBAL', NULL, NULL, 'global', %s, %s, %s,
                'foundation', 'rbac-to-policy.v1', %s, %s, '[]'::jsonb, %s, %s,
                %s, '["AA.AA.AA"]'::jsonb, %s)
        """,
        (
            head_revision,
            policy_revision,
            content_digest or _policy_digest(300 + policy_revision),
            compiler_revision,
            composition_digest or _policy_digest(402),
            revocation_cursor,
            updated_at,
            _policy_digest(500 + head_revision),
            b'{"test":"head"}',
        ),
    )


def _insert_policy_checkpoint(
    admin: psycopg.Connection,
    *,
    checkpoint_revision: int,
    head_revision: int,
    policy_revision: int,
    content_digest: str | None = None,
    created_at: str = "2026-12-30T12:00:00.000Z",
    compiler_revision: int = 1,
) -> None:
    admin.execute(
        """
        INSERT INTO foundation_policy.policy_recovery_checkpoints
          (scope_type, tenant_id, caller_id, scope_key, checkpoint_revision, policy_head_revision,
           policy_revision, content_digest, rbac_compiler_owner, rbac_compiler_version,
           rbac_compiler_revision, composition_digest, policy_dependencies, revocation_cursor,
           created_at, checkpoint_digest, signatures, canonical_bytes)
        VALUES ('GLOBAL', NULL, NULL, 'global', %s, %s, %s, %s,
                'foundation', 'rbac-to-policy.v1', %s, %s, '[]'::jsonb, 'rev:global:0',
                %s, %s, '["AA.AA.AA"]'::jsonb, %s)
        """,
        (
            checkpoint_revision,
            head_revision,
            policy_revision,
            content_digest or _policy_digest(300 + policy_revision),
            compiler_revision,
            _policy_digest(402),
            created_at,
            _policy_digest(600 + checkpoint_revision),
            b'{"test":"checkpoint"}',
        ),
    )


def test_policy_schema_rls_acl_and_append_only_guards(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    admin = real_database.admin_connection(real_database.db_name)
    try:
        rls = {
            str(name): (bool(enabled), bool(forced))
            for name, enabled, forced in admin.execute(
                """
                SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'foundation_policy' AND c.relkind = 'r'
                """
            ).fetchall()
        }
        assert rls == {
            "rbac_compiler_revisions": (False, False),
            "policy_rbac_inputs": (True, True),
            "policy_fragments": (True, True),
            "policy_revisions": (True, True),
            "policy_heads": (True, True),
            "policy_recovery_checkpoints": (True, True),
        }
        assert admin.execute(
            """
            SELECT count(*)
            FROM pg_namespace n
            CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n'::"char", n.nspowner))) AS a
            WHERE n.nspname = 'foundation_policy' AND a.grantee <> n.nspowner
            """
        ).fetchone() == (1,)
        for table in FROZEN_POLICY_TABLES:
            assert admin.execute(
                f"""
                SELECT count(*)
                FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'foundation_policy' AND c.relname = %s
                  AND c.relacl IS NOT NULL
                """,
                (table,),
            ).fetchone() == (1,)
        admin.execute(
            "INSERT INTO foundation_identity.tenants (tenant_id, state, revision, canonical_bytes) "
            "VALUES ('acme', 'ACTIVE', 1, '{}'), ('globex', 'ACTIVE', 1, '{}')"
        )
    finally:
        admin.close()

    denied = (
        "UPDATE foundation_policy.policy_rbac_inputs SET canonical_bytes = '{}'",
        "DELETE FROM foundation_policy.policy_revisions",
        "TRUNCATE foundation_policy.policy_heads",
        "UPDATE foundation_policy.policy_recovery_checkpoints SET canonical_bytes = '{}'",
        "DELETE FROM foundation_policy.policy_heads",
        "CREATE TABLE foundation_policy.app_ddl (id integer)",
    )
    for statement in denied:
        with real_database.connect_app() as app:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                with app.transaction():
                    app.execute(statement)

    for statement in (
        "INSERT INTO foundation_meta.schema_migrations (version, filename, sha256, schema_fingerprint) "
        "VALUES (99, 'x.sql', '" + "0" * 64 + "', '" + "0" * 64 + "')",
        "ALTER TABLE foundation_policy.policy_heads DISABLE TRIGGER ALL",
        "DELETE FROM foundation_identity.tenants WHERE tenant_id = 'acme'",
    ):
        with real_database.connect_app() as app:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                with app.transaction():
                    app.execute("SELECT set_config('foundation.tenant_id', 'acme', true)")
                    app.execute(statement)

    with real_database.connect_app() as app:
        with app.transaction():
            app.execute("SELECT set_config('foundation.tenant_id', 'acme', true)")
            app.execute(
                """
                INSERT INTO foundation_policy.policy_rbac_inputs
                  (scope_type, tenant_id, caller_id, scope_key, input_revision, rbac_input_digest, canonical_bytes)
                VALUES ('GLOBAL', NULL, NULL, 'global', 1, %s, '{}')
                """,
                (_policy_digest(1),),
            )
            app.execute(
                """
                INSERT INTO foundation_policy.policy_rbac_inputs
                  (scope_type, tenant_id, caller_id, scope_key, input_revision, rbac_input_digest, canonical_bytes)
                VALUES ('TENANT', 'acme', NULL, 'tenant:acme', 1, %s, '{}')
                """,
                (_policy_digest(2),),
            )
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                with app.transaction():
                    app.execute(
                        """
                        INSERT INTO foundation_policy.policy_rbac_inputs
                          (scope_type, tenant_id, caller_id, scope_key, input_revision, rbac_input_digest, canonical_bytes)
                        VALUES ('TENANT', 'globex', NULL, 'tenant:globex', 1, %s, '{}')
                        """,
                        (_policy_digest(3),),
                    )
            visible = app.execute(
                "SELECT scope_key FROM foundation_policy.policy_rbac_inputs ORDER BY scope_key"
            ).fetchall()
            assert [row[0] for row in visible] == ["global", "tenant:acme"]
        with app.transaction():
            app.execute("SELECT set_config('foundation.tenant_id', 'globex', true)")
            visible = app.execute(
                "SELECT scope_key FROM foundation_policy.policy_rbac_inputs ORDER BY scope_key"
            ).fetchall()
            assert [row[0] for row in visible] == ["global"]
        with app.transaction():
            visible = app.execute(
                "SELECT scope_key FROM foundation_policy.policy_rbac_inputs ORDER BY scope_key"
            ).fetchall()
            assert [row[0] for row in visible] == ["global"]

    admin = real_database.admin_connection(real_database.db_name)
    try:
        for statement, sqlstate in (
            (
                "INSERT INTO foundation_policy.policy_rbac_inputs "
                "(scope_type, tenant_id, caller_id, scope_key, input_revision, rbac_input_digest, canonical_bytes) "
                "VALUES ('TENANT', NULL, NULL, 'tenant:', 1, '" + _policy_digest(9) + "', '{}')",
                "23514",
            ),
            (
                "INSERT INTO foundation_policy.policy_rbac_inputs "
                "(scope_type, tenant_id, caller_id, scope_key, input_revision, rbac_input_digest, canonical_bytes) "
                "VALUES ('GLOBAL', 'acme', NULL, 'global', 2, '" + _policy_digest(9) + "', '{}')",
                "23514",
            ),
            (
                "INSERT INTO foundation_policy.policy_rbac_inputs "
                "(scope_type, tenant_id, caller_id, scope_key, input_revision, rbac_input_digest, canonical_bytes) "
                "VALUES ('TENANT', 'acme', NULL, 'tenant:globex', 3, '" + _policy_digest(9) + "', '{}')",
                "23514",
            ),
            (
                "INSERT INTO foundation_policy.policy_recovery_checkpoints "
                "(scope_type, tenant_id, caller_id, scope_key, checkpoint_revision, policy_head_revision, "
                "policy_revision, content_digest, rbac_compiler_owner, rbac_compiler_version, "
                "rbac_compiler_revision, composition_digest, policy_dependencies, revocation_cursor, "
                "created_at, checkpoint_digest, signatures, canonical_bytes) VALUES "
                "('GLOBAL', NULL, NULL, 'global', 1, 1, 1, '" + _policy_digest(1) + "', 'foundation', "
                "'rbac-to-policy.v1', 1, '" + _policy_digest(2) + "', '[]'::jsonb, 'rev:global:0', "
                "'2026-12-30T12:00:00.000Z', '" + _policy_digest(3) + "', '[]'::jsonb, '{}')",
                "23514",
            ),
        ):
            with pytest.raises(psycopg.Error) as error:
                admin.execute(statement)
            assert error.value.sqlstate == sqlstate
        _insert_policy_compiler(admin)
        with pytest.raises(psycopg.Error) as error:
            admin.execute(
                "UPDATE foundation_policy.rbac_compiler_revisions SET canonical_bytes = '{}' "
                "WHERE compiler_owner = 'foundation'"
            )
        assert error.value.sqlstate == "55000"
        with pytest.raises(psycopg.Error) as error:
            admin.execute(
                "DELETE FROM foundation_policy.rbac_compiler_revisions WHERE compiler_owner = 'foundation'"
            )
        assert error.value.sqlstate == "55000"
        with pytest.raises(psycopg.Error) as error:
            _insert_policy_compiler(admin, revision=1)
        assert error.value.sqlstate == "23514"
        _insert_policy_compiler(admin, revision=2)
    finally:
        admin.close()


def test_policy_head_and_checkpoint_triggers_enforce_monotonicity(real_database: Any) -> None:
    migrations.migrate(real_database.migrator, MIGRATIONS_DIR)
    admin = real_database.admin_connection(real_database.db_name)
    try:
        _insert_policy_compiler(admin)
        _insert_policy_rbac_input(admin)
        _insert_policy_fragment(admin)
        _insert_policy_revision(admin, policy_revision=1)
        _insert_policy_revision(admin, policy_revision=2)
        _insert_policy_revision(admin, policy_revision=3)
        _insert_policy_head(admin, head_revision=1, policy_revision=1)
        with pytest.raises(psycopg.Error) as error:
            _insert_policy_head(admin, head_revision=2, policy_revision=1)
        assert error.value.sqlstate == "23505"
        updated = admin.execute(
            """
            UPDATE foundation_policy.policy_heads
            SET head_revision = 2, revocation_cursor = 'rev:global:5', canonical_bytes = '{}'
            WHERE scope_key = 'global'
            """
        )
        assert updated.rowcount == 1
        assert admin.execute(
            "SELECT head_revision::text, policy_revision::text FROM foundation_policy.policy_heads WHERE scope_key='global'"
        ).fetchone() == ("2", "1")
        for statement, sqlstate in (
            (
                "UPDATE foundation_policy.policy_heads SET head_revision = 2 WHERE scope_key='global'",
                "23514",
            ),
            (
                "UPDATE foundation_policy.policy_heads SET head_revision = 4 WHERE scope_key='global'",
                "23514",
            ),
            (
                "UPDATE foundation_policy.policy_heads SET head_revision = 3, "
                "policy_revision = 1, content_digest = '" + _policy_digest(321) + "' WHERE scope_key='global'",
                "23514",
            ),
            (
                "UPDATE foundation_policy.policy_heads SET head_revision = 3, "
                "policy_revision = 4 WHERE scope_key='global'",
                "23514",
            ),
            (
                "UPDATE foundation_policy.policy_heads SET head_revision = 3, "
                "revocation_cursor = 'rev:global:4' WHERE scope_key='global'",
                "23514",
            ),
            (
                "UPDATE foundation_policy.policy_heads SET head_revision = 3, "
                "updated_at = '2026-12-30T11:59:59.000Z' WHERE scope_key='global'",
                "23514",
            ),
            (
                "UPDATE foundation_policy.policy_heads SET head_revision = 3, "
                "scope_key = 'global-x' WHERE scope_key='global'",
                "55000",
            ),
            (
                "UPDATE foundation_policy.policy_heads SET head_revision = 3, "
                "rbac_compiler_version = 'rbac-to-policy.v2' WHERE scope_key='global'",
                "23514",
            ),
        ):
            with pytest.raises(psycopg.Error) as error:
                admin.execute(statement)
            assert error.value.sqlstate == sqlstate, statement
        with pytest.raises(psycopg.Error) as error:
            admin.execute("DELETE FROM foundation_policy.policy_heads WHERE scope_key='global'")
        assert error.value.sqlstate == "55000"

        _insert_policy_checkpoint(admin, checkpoint_revision=1, head_revision=1, policy_revision=1)
        _insert_policy_checkpoint(admin, checkpoint_revision=2, head_revision=2, policy_revision=1)
        _insert_policy_checkpoint(admin, checkpoint_revision=3, head_revision=3, policy_revision=2)
        for kwargs, sqlstate in (
            ({"checkpoint_revision": 5, "head_revision": 4, "policy_revision": 3}, "23514"),
            ({"checkpoint_revision": 4, "head_revision": 5, "policy_revision": 3}, "23514"),
            ({"checkpoint_revision": 4, "head_revision": 4, "policy_revision": 4}, "23514"),
            (
                {
                    "checkpoint_revision": 4,
                    "head_revision": 4,
                    "policy_revision": 2,
                    "content_digest": _policy_digest(399),
                },
                "23514",
            ),
        ):
            with pytest.raises(psycopg.Error) as error:
                _insert_policy_checkpoint(admin, **kwargs)
            assert error.value.sqlstate == sqlstate, kwargs
        _insert_policy_checkpoint(admin, checkpoint_revision=4, head_revision=4, policy_revision=3)
        with pytest.raises(psycopg.Error) as error:
            admin.execute("UPDATE foundation_policy.policy_recovery_checkpoints SET canonical_bytes = '{}'")
        assert error.value.sqlstate == "55000"
        with pytest.raises(psycopg.Error) as error:
            admin.execute("DELETE FROM foundation_policy.policy_recovery_checkpoints")
        assert error.value.sqlstate == "55000"
    finally:
        admin.close()
