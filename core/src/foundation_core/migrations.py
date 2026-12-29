from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

from foundation_core.config import CoreConfig
from foundation_core.db import acquire_migration_lock, connect, probe_database


MIGRATION_NAME = re.compile(r"^(\d{4})_[a-z][a-z0-9_]*\.sql$")
LEDGER = "foundation_meta.schema_migrations"
APP_ROLE = "foundation_core_app"
MIGRATOR_ROLE = "foundation_migrator"
MANAGED_SCHEMAS = ("foundation_meta", "foundation_identity", "foundation_trust")
IDENTITY_TABLES = (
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
)
TRUST_TABLES = (
    "trust_roots",
    "signing_keys",
    "issuer_trusts",
    "root_rotation_proofs",
    "trust_bundles",
    "trust_heads",
)
EXPECTED_IDENTITY_TABLES = frozenset(IDENTITY_TABLES)
EXPECTED_TRUST_TABLES = frozenset(TRUST_TABLES)


class MigrationError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class MigrationFile:
    version: int
    filename: str
    path: Path
    sha256: str
    sql: str


@dataclass(frozen=True)
class LedgerRow:
    version: int
    filename: str
    sha256: str
    schema_fingerprint: str


@dataclass(frozen=True)
class MigrationResult:
    head: str
    applied_versions: list[int]
    schema_fingerprint: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HealthResult:
    status: str
    database: str
    user: str
    server_version: str
    head: str
    applied_count: int
    schema_fingerprint: str
    read_only_transaction: bool

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _strip_sql_literals_and_comments(sql: str, dollar_bodies: list[str] | None = None) -> str:
    """Remove comments and quoted bodies before checking transaction-unsafe keywords."""
    output: list[str] = []
    index = 0
    length = len(sql)
    while index < length:
        char = sql[index]
        next_char = sql[index + 1] if index + 1 < length else ""
        if char == "-" and next_char == "-":
            index += 2
            while index < length and sql[index] not in "\r\n":
                index += 1
            output.append(" ")
            continue
        if char == "/" and next_char == "*":
            index += 2
            depth = 1
            while index < length and depth:
                if sql.startswith("/*", index):
                    depth += 1
                    index += 2
                elif sql.startswith("*/", index):
                    depth -= 1
                    index += 2
                else:
                    index += 1
            if depth:
                raise MigrationError("invalid_sql", "unterminated block comment in migration")
            output.append(" ")
            continue
        if char in {"'", '"'}:
            quote = char
            index += 1
            while index < length:
                if sql[index] == quote:
                    if index + 1 < length and sql[index + 1] == quote:
                        index += 2
                        continue
                    index += 1
                    break
                index += 1
            else:
                raise MigrationError("invalid_sql", "unterminated quoted SQL token in migration")
            output.append(" ")
            continue
        if char == "$":
            match = re.match(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$", sql[index:])
            if match is not None:
                delimiter = match.group(0)
                body_start = index + len(delimiter)
                end = sql.find(delimiter, body_start)
                if end < 0:
                    raise MigrationError("invalid_sql", "unterminated dollar-quoted SQL body in migration")
                if dollar_bodies is not None:
                    dollar_bodies.append(sql[body_start:end])
                index = end + len(delimiter)
                output.append(" ")
                continue
        output.append(char)
        index += 1
    return "".join(output)


_FORBIDDEN_SQL = (
    (r"\b(?:DROP|TRUNCATE)\b", "destructive SQL is forbidden in forward migrations"),
    (r"\bDO\b|\bEXECUTE\b(?!\s+(?:FUNCTION\b|ON\s+(?:ALL\s+)?FUNCTIONS?\b))", "dynamic or anonymous SQL blocks are forbidden"),
    (r"\b(?:CREATE|DROP)\s+(?:DATABASE|TABLESPACE|SUBSCRIPTION|PUBLICATION)\b", "cluster-global DDL is forbidden"),
    (r"\b(?:ALTER|SET)\s+SYSTEM\b", "ALTER/SET SYSTEM is forbidden"),
    (r"\bVACUUM\b", "VACUUM is forbidden in migration SQL"),
    (r"\bCOPY\b[\s\S]*\bPROGRAM\b", "COPY PROGRAM is forbidden"),
    (r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\b", "concurrent index DDL is forbidden"),
    (r"\bREINDEX\b[\s\S]*\bCONCURRENTLY\b", "concurrent reindex is forbidden"),
    (r"\bREFRESH\s+MATERIALIZED\s+VIEW\s+CONCURRENTLY\b", "concurrent materialized view refresh is forbidden"),
    (r"\bSET\s+(?:LOCAL\s+)?ROLE\b|\bRESET\s+ROLE\b|\bSET\s+SESSION\s+AUTHORIZATION\b", "role switching is forbidden"),
    (r"\bSECURITY\s+DEFINER\b", "SECURITY DEFINER is forbidden in T06 migrations"),
)
_TOP_LEVEL_TRANSACTION_SQL = (
    r"\b(?:BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE\s+SAVEPOINT)\b",
    "migration SQL may not control transactions",
)
_FUNCTION_BODY_TRANSACTION_SQL = (
    r"\b(?:COMMIT|ROLLBACK|SAVEPOINT|RELEASE\s+SAVEPOINT)\b",
    "migration SQL may not control transactions",
)


def validate_migration_sql(sql: str, filename: str) -> None:
    dollar_bodies: list[str] = []
    scrubbed = _strip_sql_literals_and_comments(sql, dollar_bodies).upper()
    for pattern, message in (*_FORBIDDEN_SQL, _TOP_LEVEL_TRANSACTION_SQL):
        if re.search(pattern, scrubbed):
            raise MigrationError("unsafe_sql", f"{filename}: {message}")
    for statement in scrubbed.split(";"):
        if re.search(r"\bDELETE\b", statement) and not re.match(
            r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:CONSTRAINT\s+)?TRIGGER\b",
            statement,
        ):
            raise MigrationError("unsafe_sql", f"{filename}: destructive SQL is forbidden in forward migrations")
    for body in dollar_bodies:
        inner = _strip_sql_literals_and_comments(body).upper()
        for pattern, message in (*_FORBIDDEN_SQL, _FUNCTION_BODY_TRANSACTION_SQL):
            if re.search(pattern, inner):
                raise MigrationError("unsafe_sql", f"{filename}: {message}")
        if re.search(r"\bDELETE\b", inner):
            raise MigrationError("unsafe_sql", f"{filename}: destructive SQL is forbidden in forward migrations")


def discover_migrations(directory: Path) -> list[MigrationFile]:
    if not directory.is_dir():
        raise MigrationError("missing_migrations", "migration directory does not exist")
    entries = sorted(directory.iterdir(), key=lambda item: item.name)
    if not entries:
        raise MigrationError("empty_migrations", "migration directory is empty")
    files: list[MigrationFile] = []
    seen_versions: set[int] = set()
    for path in entries:
        if path.is_symlink() or not path.is_file():
            raise MigrationError("invalid_migration", f"migration entry must be a regular file: {path.name}")
        match = MIGRATION_NAME.fullmatch(path.name)
        if match is None:
            raise MigrationError("invalid_migration", f"invalid migration filename: {path.name}")
        version = int(match.group(1))
        if version == 0 or version in seen_versions:
            raise MigrationError("sequence_conflict", f"invalid or duplicate migration sequence: {path.name}")
        seen_versions.add(version)
        raw = path.read_bytes()
        if b"\x00" in raw:
            raise MigrationError("invalid_sql", f"{path.name}: NUL byte is forbidden")
        try:
            sql = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise MigrationError("invalid_sql", f"{path.name}: migration must be UTF-8") from error
        if not sql.strip():
            raise MigrationError("invalid_sql", f"{path.name}: migration is empty")
        validate_migration_sql(sql, path.name)
        files.append(MigrationFile(version, path.name, path, hashlib.sha256(raw).hexdigest(), sql))
    expected = list(range(1, len(files) + 1))
    versions = [item.version for item in files]
    if versions != expected:
        raise MigrationError("sequence_conflict", f"migrations must be contiguous from 0001: found {versions}")
    return files


def _ledger_exists(connection: Any) -> bool:
    row = connection.execute("SELECT to_regclass(%s) IS NOT NULL", (LEDGER,)).fetchone()
    return bool(row and row[0])


def _ensure_ledger(connection: Any) -> None:
    connection.execute("CREATE SCHEMA IF NOT EXISTS foundation_meta")
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS foundation_meta.schema_migrations (
          version integer PRIMARY KEY CHECK (version > 0),
          filename text NOT NULL UNIQUE CHECK (filename <> ''),
          sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
          schema_fingerprint text NOT NULL CHECK (schema_fingerprint ~ '^[0-9a-f]{64}$'),
          applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
        )
        """
    )


def _ledger_rows(connection: Any) -> list[LedgerRow]:
    rows = connection.execute(
        "SELECT version, filename, sha256, schema_fingerprint FROM foundation_meta.schema_migrations ORDER BY version"
    ).fetchall()
    return [LedgerRow(int(row[0]), str(row[1]), str(row[2]), str(row[3])) for row in rows]


def _verify_prefix(rows: list[LedgerRow], migrations: list[MigrationFile]) -> None:
    if len(rows) > len(migrations):
        raise MigrationError("unknown_head", "ledger contains migrations unknown to this release")
    for index, row in enumerate(rows):
        expected = migrations[index]
        if row.version != expected.version or row.filename != expected.filename:
            raise MigrationError("ledger_mismatch", f"ledger row {row.version} does not match {expected.filename}")
        if row.sha256 != expected.sha256:
            raise MigrationError("checksum_drift", f"applied migration digest changed: {expected.filename}")


def _catalog_rows(connection: Any, query: str, schemas: tuple[str, ...]) -> list[list[Any]]:
    return [[_json_value(value) for value in row] for row in connection.execute(query, (list(schemas),)).fetchall()]


def _json_value(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def schema_fingerprint(connection: Any) -> str:
    schemas = MANAGED_SCHEMAS
    catalog: dict[str, list[list[Any]]] = {
        "schemas": _catalog_rows(
            connection,
            "SELECT nspname FROM pg_namespace WHERE nspname = ANY(%s) ORDER BY nspname",
            schemas,
        ),
        "relations": _catalog_rows(
            connection,
            """
            SELECT n.nspname, c.relname, c.relkind, c.relrowsecurity, c.relforcerowsecurity
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = ANY(%s) AND c.relkind IN ('r','p','v','m','S')
            ORDER BY n.nspname, c.relname
            """,
            schemas,
        ),
        "columns": _catalog_rows(
            connection,
            """
            SELECT n.nspname, c.relname, a.attname, format_type(a.atttypid, a.atttypmod),
                   a.attnotnull, pg_get_expr(d.adbin, d.adrelid)
            FROM pg_attribute a
            JOIN pg_class c ON c.oid = a.attrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
            WHERE n.nspname = ANY(%s) AND c.relkind IN ('r','p','v','m')
              AND a.attnum > 0 AND NOT a.attisdropped
            ORDER BY n.nspname, c.relname, a.attnum
            """,
            schemas,
        ),
        "constraints": _catalog_rows(
            connection,
            """
            SELECT n.nspname, c.relname, con.conname, con.contype, pg_get_constraintdef(con.oid, true)
            FROM pg_constraint con
            JOIN pg_class c ON c.oid = con.conrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = ANY(%s)
            ORDER BY n.nspname, c.relname, con.conname
            """,
            schemas,
        ),
        "indexes": _catalog_rows(
            connection,
            """
            SELECT n.nspname, t.relname, i.relname, pg_get_indexdef(i.oid)
            FROM pg_index x
            JOIN pg_class i ON i.oid = x.indexrelid
            JOIN pg_class t ON t.oid = x.indrelid
            JOIN pg_namespace n ON n.oid = t.relnamespace
            WHERE n.nspname = ANY(%s)
            ORDER BY n.nspname, t.relname, i.relname
            """,
            schemas,
        ),
        "policies": _catalog_rows(
            connection,
            """
            SELECT n.nspname, c.relname, p.polname, p.polpermissive, p.polcmd,
                   pg_get_expr(p.polqual, p.polrelid), pg_get_expr(p.polwithcheck, p.polrelid)
            FROM pg_policy p
            JOIN pg_class c ON c.oid = p.polrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = ANY(%s)
            ORDER BY n.nspname, c.relname, p.polname
            """,
            schemas,
        ),
        "functions": _catalog_rows(
            connection,
            """
            SELECT n.nspname, p.proname, pg_get_function_identity_arguments(p.oid),
                   pg_get_function_result(p.oid), l.lanname, p.prosrc, p.provolatile, p.prosecdef
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            JOIN pg_language l ON l.oid = p.prolang
            WHERE n.nspname = ANY(%s)
            ORDER BY n.nspname, p.proname, pg_get_function_identity_arguments(p.oid)
            """,
            schemas,
        ),
        "triggers": _catalog_rows(
            connection,
            """
            SELECT n.nspname, c.relname, t.tgname, pg_get_triggerdef(t.oid, true)
            FROM pg_trigger t
            JOIN pg_class c ON c.oid = t.tgrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = ANY(%s) AND NOT t.tgisinternal
            ORDER BY n.nspname, c.relname, t.tgname
            """,
            schemas,
        ),
    }
    encoded = json.dumps(catalog, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _verify_schema_state(connection: Any, rows: list[LedgerRow]) -> None:
    if not rows:
        return
    actual = schema_fingerprint(connection)
    if actual != rows[-1].schema_fingerprint:
        raise MigrationError("anonymous_ddl", "schema fingerprint differs from the applied migration head")


def migrate(config: CoreConfig, migrations_dir: Path | None = None) -> MigrationResult:
    directory = config.migrations_dir if migrations_dir is None else migrations_dir
    migrations = discover_migrations(directory)
    with connect(config, application_name="foundation-core-migrate") as connection:
        with connection.transaction():
            acquire_migration_lock(connection)
            if not _ledger_exists(connection):
                _ensure_ledger(connection)
            rows = _ledger_rows(connection)
            _verify_prefix(rows, migrations)
            _verify_schema_state(connection, rows)
            pending = migrations[len(rows) :]
            applied: list[int] = []
            fingerprint = rows[-1].schema_fingerprint if rows else ""
            for migration in pending:
                connection.execute(migration.sql)
                fingerprint = schema_fingerprint(connection)
                connection.execute(
                    """
                    INSERT INTO foundation_meta.schema_migrations (version, filename, sha256, schema_fingerprint)
                    VALUES (%s, %s, %s, %s)
                    """,
                    (migration.version, migration.filename, migration.sha256, fingerprint),
                )
                applied.append(migration.version)
            if not fingerprint:
                fingerprint = schema_fingerprint(connection)
        return MigrationResult(migrations[-1].filename, applied, fingerprint)


def _relation_owners(connection: Any) -> dict[str, set[str]]:
    rows = connection.execute(
        """
        SELECT n.nspname, c.relname, pg_get_userbyid(c.relowner)
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname IN ('foundation_identity','foundation_trust')
          AND c.relkind IN ('r','p')
        """
    ).fetchall()
    owners: dict[str, set[str]] = {}
    for schema, table, owner in rows:
        owners.setdefault(str(schema), set()).add(str(owner))
        if str(schema) == "foundation_identity" and str(table) in EXPECTED_IDENTITY_TABLES:
            continue
        if str(schema) == "foundation_trust" and str(table) in EXPECTED_TRUST_TABLES:
            continue
        raise MigrationError("unknown_schema_object", f"unexpected table: {schema}.{table}")
    return owners


def _verify_roles(connection: Any, configured_user: str) -> None:
    actual_user = str(connection.execute("SELECT current_user").fetchone()[0])
    if actual_user != configured_user:
        raise MigrationError("role_mismatch", "configured database user differs from the connected role")
    role = connection.execute(
        """
        SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolcanlogin, rolreplication, rolbypassrls
        FROM pg_roles WHERE rolname = current_user
        """
    ).fetchone()
    if role is None:
        raise MigrationError("role_mismatch", "connected role is missing from pg_roles")
    _, is_super, can_createdb, can_createrole, can_login, can_replicate, bypass_rls = role
    if is_super or can_createdb or can_createrole or not can_login or can_replicate or bypass_rls:
        raise MigrationError("unsafe_role", "Core database role attributes exceed the T06 baseline")

    if actual_user == APP_ROLE:
        if bool(connection.execute("SELECT pg_has_role(current_user, %s, 'MEMBER')", (MIGRATOR_ROLE,)).fetchone()[0]):
            raise MigrationError("unsafe_role", "Core app role must not inherit the migrator role")
        for schema in MANAGED_SCHEMAS:
            usage, create = connection.execute(
                "SELECT has_schema_privilege(current_user, %s, 'USAGE'), has_schema_privilege(current_user, %s, 'CREATE')",
                (schema, schema),
            ).fetchone()
            if not usage or create:
                raise MigrationError("role_privilege_mismatch", f"unexpected schema privileges for {schema}")
        for table in IDENTITY_TABLES:
            qualified = f"foundation_identity.{table}"
            privileges = connection.execute(
                """
                SELECT has_table_privilege(current_user, %s, 'SELECT'),
                       has_table_privilege(current_user, %s, 'INSERT'),
                       has_table_privilege(current_user, %s, 'UPDATE'),
                       has_table_privilege(current_user, %s, 'DELETE'),
                       has_table_privilege(current_user, %s, 'TRUNCATE')
                """,
                (qualified,) * 5,
            ).fetchone()
            if tuple(bool(value) for value in privileges) != (True, True, True, False, False):
                raise MigrationError("role_privilege_mismatch", f"unexpected app privileges on {qualified}")
        for table in TRUST_TABLES:
            qualified = f"foundation_trust.{table}"
            privileges = connection.execute(
                """
                SELECT has_table_privilege(current_user, %s, 'SELECT'),
                       has_table_privilege(current_user, %s, 'INSERT'),
                       has_table_privilege(current_user, %s, 'UPDATE'),
                       has_table_privilege(current_user, %s, 'DELETE'),
                       has_table_privilege(current_user, %s, 'TRUNCATE')
                """,
                (qualified,) * 5,
            ).fetchone()
            if tuple(bool(value) for value in privileges) != (True, False, False, False, False):
                raise MigrationError("role_privilege_mismatch", f"unexpected app privileges on {qualified}")
        if not connection.execute("SELECT has_table_privilege(current_user, %s, 'SELECT')", (LEDGER,)).fetchone()[0]:
            raise MigrationError("role_privilege_mismatch", "Core app role cannot read the migration ledger")
        return

    if actual_user == MIGRATOR_ROLE:
        owners = _relation_owners(connection)
        for table in EXPECTED_IDENTITY_TABLES:
            if actual_user not in connection.execute(
                "SELECT ARRAY(SELECT DISTINCT pg_get_userbyid(relowner) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='foundation_identity' AND c.relname=%s)",
                (table,),
            ).fetchone()[0]:
                raise MigrationError("role_owner_mismatch", f"migrator does not own foundation_identity.{table}")
        for table in EXPECTED_TRUST_TABLES:
            if actual_user not in connection.execute(
                "SELECT ARRAY(SELECT DISTINCT pg_get_userbyid(relowner) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='foundation_trust' AND c.relname=%s)",
                (table,),
            ).fetchone()[0]:
                raise MigrationError("role_owner_mismatch", f"migrator does not own foundation_trust.{table}")
        if set(owners) != {"foundation_identity", "foundation_trust"}:
            raise MigrationError("role_owner_mismatch", "migrator schema ownership is incomplete")
        return
    raise MigrationError("role_mismatch", "health must run as foundation_migrator or foundation_core_app")


def health(config: CoreConfig, migrations_dir: Path | None = None) -> HealthResult:
    directory = config.migrations_dir if migrations_dir is None else migrations_dir
    migrations = discover_migrations(directory)
    with connect(config, application_name="foundation-core-health") as connection:
        with connection.transaction():
            connection.execute("SET TRANSACTION READ ONLY")
            probe = probe_database(connection)
            if not probe.transaction_read_only:
                raise MigrationError("readonly_required", "health did not enter a read-only transaction")
            if not _ledger_exists(connection):
                raise MigrationError("migration_missing", "migration ledger does not exist")
            rows = _ledger_rows(connection)
            _verify_prefix(rows, migrations)
            if len(rows) != len(migrations):
                raise MigrationError("migration_pending", "database is not at the required migration head")
            _verify_schema_state(connection, rows)
            _verify_roles(connection, config.db_user)
        return HealthResult(
            status="ok",
            database=probe.database,
            user=probe.user,
            server_version=probe.server_version,
            head=rows[-1].filename,
            applied_count=len(rows),
            schema_fingerprint=rows[-1].schema_fingerprint,
            read_only_transaction=probe.transaction_read_only,
        )
