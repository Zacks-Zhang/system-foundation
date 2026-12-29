from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psycopg
import pytest
from psycopg.types.json import Jsonb

from foundation_contract.jsonio import canonicalize, parse_json
from foundation_contract.snapshot import (
    parse_snapshot_time,
    trust_root_digest,
    validate_identity_snapshot,
    validate_trust_bundle,
)
from foundation_core import migrations
from foundation_core.cli import main as cli_main


REPO_ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS_DIR = REPO_ROOT / "core" / "migrations"
SNAPSHOT_VECTORS = REPO_ROOT / "contract/generated/vectors/snapshot.json"
MAX_UINT64 = 18446744073709551615
ZERO_DIGEST = "sha256:" + "0" * 64
ONE_DIGEST = "sha256:" + "1" * 64
TWO_DIGEST = "sha256:" + "2" * 64
VALID_JWK = {"kty": "OKP", "crv": "Ed25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
FORBIDDEN_TABLES = {
    "sessions",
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


def _table_names(connection: psycopg.Connection) -> set[tuple[str, str]]:
    rows = connection.execute(
        """
        SELECT table_schema, table_name
        FROM information_schema.tables
        WHERE table_schema IN ('foundation_meta', 'foundation_identity', 'foundation_trust')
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
    assert first.applied_versions == [1]
    assert first.head == "0001_identity_trust_foundation.sql"
    assert len(first.schema_fingerprint) == 64
    migration_bytes = (MIGRATIONS_DIR / first.head).read_bytes()

    admin = real_database.admin_connection(real_database.db_name)
    try:
        ledger = _ledger_snapshot(admin)
        assert len(ledger) == 1
        assert ledger[0][0] == 1
        assert ledger[0][1] == first.head
        assert ledger[0][2] == hashlib.sha256(migration_bytes).hexdigest()
        assert ledger[0][3] == first.schema_fingerprint
        tables = _table_names(admin)
    finally:
        admin.close()

    expected = {("foundation_meta", "schema_migrations")}
    expected |= {("foundation_identity", name) for name in migrations.EXPECTED_IDENTITY_TABLES}
    expected |= {("foundation_trust", name) for name in migrations.EXPECTED_TRUST_TABLES}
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
    assert app_health.applied_count == 1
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


def test_failing_migration_rolls_back_schema_and_ledger(real_database: Any, tmp_path: Path) -> None:
    copied = tmp_path / "migrations"
    shutil.copytree(MIGRATIONS_DIR, copied)
    (copied / "0002_failure.sql").write_text(
        "CREATE TABLE foundation_identity.partial_probe (id integer);\nSELECT 1 / 0;\n",
        encoding="utf-8",
    )
    with pytest.raises(psycopg.Error):
        migrations.migrate(real_database.migrator, copied)

    admin = real_database.admin_connection(real_database.db_name)
    try:
        assert (
            admin.execute(
                "SELECT count(*) FROM pg_namespace WHERE nspname IN ('foundation_meta','foundation_identity','foundation_trust')"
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
    assert sorted(result.applied_versions for result in results) == [[], [1]]
    admin = real_database.admin_connection(real_database.db_name)
    try:
        assert len(_ledger_snapshot(admin)) == 1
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
    assert migrate_payload["applied_versions"] == [1]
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
