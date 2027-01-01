from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

from foundation_core.config import CoreConfig
from foundation_core.db import acquire_migration_lock, connect, probe_database


MIGRATION_NAME = re.compile(r"^(\d{4})_[a-z][a-z0-9_]*\.sql$")
LEDGER = "foundation_meta.schema_migrations"
APP_ROLE = "foundation_core_app"
MIGRATOR_ROLE = "foundation_migrator"
PUBLISHER_ROLE = "foundation_trust_publisher"
MANAGED_SCHEMAS = ("foundation_meta", "foundation_identity", "foundation_trust", "foundation_policy")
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
)
TRUST_TABLES = (
    "trust_roots",
    "signing_keys",
    "issuer_trusts",
    "root_rotation_proofs",
    "trust_bundles",
    "trust_heads",
)
POLICY_TABLES = (
    "rbac_compiler_revisions",
    "policy_rbac_inputs",
    "policy_fragments",
    "policy_revisions",
    "policy_heads",
    "policy_recovery_checkpoints",
)
EXPECTED_IDENTITY_TABLES = frozenset(IDENTITY_TABLES)
EXPECTED_TRUST_TABLES = frozenset(TRUST_TABLES)
EXPECTED_POLICY_TABLES = frozenset(POLICY_TABLES)
APP_IDENTITY_TABLE_PRIVILEGES = {
    table: frozenset({"SELECT", "INSERT", "UPDATE"})
    for table in IDENTITY_TABLES
}
APP_IDENTITY_TABLE_PRIVILEGES.update(
    {
        "command_receipts": frozenset({"SELECT", "INSERT"}),
        "identity_record_history": frozenset({"SELECT", "INSERT"}),
        "identity_outbox": frozenset({"SELECT", "INSERT"}),
        "client_saga_history": frozenset({"SELECT", "INSERT"}),
        "reconciliation_runs": frozenset({"SELECT", "INSERT"}),
        "reconciliation_findings": frozenset({"SELECT", "INSERT"}),
    }
)
PUBLISHER_TRUST_PRIVILEGES = {
    "trust_roots": frozenset({"SELECT", "INSERT", "UPDATE"}),
    "signing_keys": frozenset({"SELECT", "INSERT", "UPDATE"}),
    "issuer_trusts": frozenset({"SELECT", "INSERT", "UPDATE"}),
    "root_rotation_proofs": frozenset({"SELECT", "INSERT"}),
    "trust_bundles": frozenset({"SELECT", "INSERT"}),
    "trust_heads": frozenset({"SELECT", "INSERT", "UPDATE"}),
}
APP_POLICY_TABLE_PRIVILEGES = {
    table: frozenset({"SELECT", "INSERT"}) for table in POLICY_TABLES
}
APP_POLICY_TABLE_PRIVILEGES["policy_heads"] = frozenset({"SELECT", "INSERT", "UPDATE"})
APP_POLICY_EXECUTE_FUNCTIONS = frozenset(
    {
        "policy_scope_lock_key",
        "is_compact_jws",
        "is_jws_array",
        "enforce_rbac_compiler_revision",
        "forbid_policy_fact_mutation",
        "guard_policy_head_update",
        "enforce_policy_checkpoint_chain",
    }
)
APP_TRUST_EXECUTE_FUNCTIONS = frozenset(
    {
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
    }
)
PUBLISHER_TRUST_EXECUTE_FUNCTIONS = frozenset(
    {
        "text_array_unique",
        "is_uri_array",
        "root_usage_lock_key",
        "trust_scope_lock_key",
        "is_ed25519_public_jwk",
        "is_compact_jws",
    }
)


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


_SQL_STRING_MARKER = "__FOUNDATION_NON_DOLLAR_STRING__"


def _is_escape_string_prefix(sql: str, quote_index: int) -> bool:
    if quote_index < 1 or sql[quote_index - 1] not in "eE":
        return False
    if quote_index == 1:
        return True
    preceding = sql[quote_index - 2]
    return not _is_unquoted_identifier_continue(preceding)


def _is_dollar_tag_start(char: str) -> bool:
    return char == "_" or "A" <= char <= "Z" or "a" <= char <= "z" or ord(char) >= 128


def _is_dollar_tag_continue(char: str) -> bool:
    return _is_dollar_tag_start(char) or "0" <= char <= "9"


def _is_unquoted_identifier_start(char: str) -> bool:
    return _is_dollar_tag_start(char)


def _is_unquoted_identifier_continue(char: str) -> bool:
    return _is_dollar_tag_continue(char) or char == "$"


def _dollar_quote_delimiter(sql: str, index: int) -> str | None:
    if sql[index] != "$" or index + 1 >= len(sql):
        return None
    if sql[index + 1] == "$":
        return "$$"
    if not _is_dollar_tag_start(sql[index + 1]):
        return None
    cursor = index + 2
    while cursor < len(sql) and _is_dollar_tag_continue(sql[cursor]):
        cursor += 1
    if cursor < len(sql) and sql[cursor] == "$":
        return sql[index : cursor + 1]
    return None


def _strip_sql_literals_and_comments(
    sql: str,
    dollar_bodies: list[str] | None = None,
    *,
    string_marker: str | None = None,
    standard_conforming_strings: bool = True,
) -> str:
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
        if char == '"':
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
        if char == "'":
            escape_string = _is_escape_string_prefix(sql, index) or not standard_conforming_strings
            index += 1
            while index < length:
                if escape_string and sql[index] == "\\":
                    index += 2
                    continue
                if sql[index] == "'":
                    if index + 1 < length and sql[index + 1] == "'":
                        index += 2
                        continue
                    index += 1
                    break
                index += 1
            else:
                raise MigrationError("invalid_sql", "unterminated quoted SQL token in migration")
            output.append(f" {string_marker} " if string_marker is not None else " ")
            continue
        if _is_unquoted_identifier_start(char):
            output.append(char)
            index += 1
            while index < length and _is_unquoted_identifier_continue(sql[index]):
                output.append(sql[index])
                index += 1
            continue
        if char == "$":
            delimiter = _dollar_quote_delimiter(sql, index)
            if delimiter is not None:
                body_start = index + len(delimiter)
                end = sql.find(delimiter, body_start)
                if end < 0:
                    raise MigrationError("invalid_sql", "unterminated dollar-quoted SQL body in migration")
                if dollar_bodies is not None:
                    dollar_bodies.append(sql[body_start:end])
                index = end + len(delimiter)
                output.append(" ")
                continue
        if char == "\\":
            raise MigrationError("invalid_sql", "backslash outside quoted SQL token in migration")
        output.append(char)
        index += 1
    return "".join(output)


_FORBIDDEN_SQL = (
    (r"\b(?:DROP|TRUNCATE)\b", "destructive SQL is forbidden in forward migrations"),
    (r"\bDO\b", "dynamic or anonymous SQL blocks are forbidden"),
    (r"\b(?:CREATE|DROP)\s+(?:DATABASE|TABLESPACE|SUBSCRIPTION|PUBLICATION)\b", "cluster-global DDL is forbidden"),
    (r"\b(?:ALTER|SET)\s+SYSTEM\b", "ALTER/SET SYSTEM is forbidden"),
    (r"\bVACUUM\b", "VACUUM is forbidden in migration SQL"),
    (r"\bCOPY\b[\s\S]*\bPROGRAM\b", "COPY PROGRAM is forbidden"),
    (r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\b", "concurrent index DDL is forbidden"),
    (r"\bREINDEX\b[\s\S]*\bCONCURRENTLY\b", "concurrent reindex is forbidden"),
    (r"\bREFRESH\s+MATERIALIZED\s+VIEW\s+CONCURRENTLY\b", "concurrent materialized view refresh is forbidden"),
    (
        r"\bSET\s+(?:(?:LOCAL|SESSION)\s+)?ROLE\b"
        r"|\bSET\s+(?:LOCAL\s+)?SESSION\s+AUTHORIZATION\b"
        r"|\bRESET\s+ROLE\b"
        r"|\bRESET\s+SESSION\s+AUTHORIZATION\b",
        "role switching is forbidden",
    ),
    (r"\bSECURITY\s+DEFINER\b", "SECURITY DEFINER is forbidden in T06 migrations"),
)
_TOP_LEVEL_TRANSACTION_SQL = (
    r"^\s*BEGIN\b",
    r"^\s*START\s+TRANSACTION\b",
    r"^\s*(?:COMMIT|END|ROLLBACK|ABORT)\b",
    r"^\s*SAVEPOINT\b",
    r"^\s*RELEASE(?:\s+SAVEPOINT)?\b",
    r"^\s*PREPARE\s+TRANSACTION\b",
)
_FUNCTION_BODY_TRANSACTION_SQL = (
    r"\b(?:COMMIT|ROLLBACK|SAVEPOINT|RELEASE\s+SAVEPOINT|START\s+TRANSACTION|"
    r"PREPARE\s+TRANSACTION|END\s+(?:WORK|TRANSACTION)|ABORT\s+(?:WORK|TRANSACTION))\b",
    r"(?:^|;|\bBEGIN\b|\bTHEN\b|\bELSE\b|\bLOOP\b)\s*ABORT\s*(?=;|$)",
)


def _reject_unsafe_execute(statement: str, filename: str) -> None:
    command = statement.lstrip()
    trigger = re.match(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:CONSTRAINT\s+)?TRIGGER\b",
        command,
    )
    if trigger is not None:
        tail = command[trigger.end() :]
        allowed = re.search(r"\bEXECUTE\s+(?:FUNCTION|PROCEDURE)\b", tail)
        if allowed is not None:
            tail = tail[: allowed.start()] + " " + tail[allowed.end() :]
        if re.search(r"\bEXECUTE\b", tail):
            raise MigrationError(
                "unsafe_sql",
                f"{filename}: dynamic or anonymous SQL blocks are forbidden",
            )
        return

    privilege = re.match(
        r"(?:GRANT|REVOKE)\s+EXECUTE\s+ON\s+(?:ALL\s+)?FUNCTIONS?\b",
        command,
    )
    if privilege is not None and not re.search(r"\bEXECUTE\b", command[privilege.end() :]):
        return
    if re.search(r"\bEXECUTE\b", command):
        raise MigrationError(
            "unsafe_sql",
            f"{filename}: dynamic or anonymous SQL blocks are forbidden",
        )


def _reject_non_dollar_quoted_routine_bodies(scrubbed_sql: str, filename: str) -> None:
    """Reject CREATE FUNCTION/PROCEDURE bodies carried as ordinary string literals.

    PostgreSQL accepts routine bodies in single-quoted, E'', and U&'' literals.  Those
    contents are code rather than inert string data, so stripping them before scanning
    would let destructive or transaction statements bypass the forward-only gate.
    Dollar-quoted bodies are extracted separately and checked below.
    """
    marker = re.escape(_SQL_STRING_MARKER)
    for statement in scrubbed_sql.split(";"):
        if not re.search(
            r"\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:FUNCTION|PROCEDURE)\b",
            statement,
            flags=re.IGNORECASE,
        ):
            continue
        if re.search(
            rf"\bAS\s+(?:(?:E|U&|N|B|X)\s*)?{marker}\b",
            statement,
            flags=re.IGNORECASE,
        ):
            raise MigrationError(
                "unsafe_sql",
                f"{filename}: non-dollar-quoted routine bodies are forbidden in migrations",
            )


def _validate_dollar_bodies(
    initial_bodies: list[str],
    filename: str,
    *,
    standard_conforming_strings: bool,
) -> None:
    pending = deque(initial_bodies)
    while pending:
        body = pending.popleft()
        child_bodies: list[str] = []
        inner_scrubbed = _strip_sql_literals_and_comments(
            body,
            child_bodies,
            string_marker=_SQL_STRING_MARKER,
            standard_conforming_strings=standard_conforming_strings,
        )
        _reject_non_dollar_quoted_routine_bodies(inner_scrubbed, filename)
        inner = inner_scrubbed.upper()
        for pattern, message in _FORBIDDEN_SQL:
            if re.search(pattern, inner):
                raise MigrationError("unsafe_sql", f"{filename}: {message}")
        if re.search(r"\bEXECUTE\b", inner):
            raise MigrationError(
                "unsafe_sql",
                f"{filename}: dynamic or anonymous SQL blocks are forbidden",
            )
        for pattern in _FUNCTION_BODY_TRANSACTION_SQL:
            if re.search(pattern, inner):
                raise MigrationError(
                    "unsafe_sql",
                    f"{filename}: migration SQL may not control transactions",
                )
        if re.search(r"\bDELETE\b", inner):
            raise MigrationError("unsafe_sql", f"{filename}: destructive SQL is forbidden in forward migrations")
        pending.extend(child_bodies)


def _validate_sql_interpretation(
    sql: str,
    filename: str,
    *,
    standard_conforming_strings: bool,
) -> None:
    dollar_bodies: list[str] = []
    scrubbed = _strip_sql_literals_and_comments(
        sql,
        dollar_bodies,
        string_marker=_SQL_STRING_MARKER,
        standard_conforming_strings=standard_conforming_strings,
    )
    _reject_non_dollar_quoted_routine_bodies(scrubbed, filename)
    scrubbed = scrubbed.upper()
    for pattern, message in _FORBIDDEN_SQL:
        if re.search(pattern, scrubbed):
            raise MigrationError("unsafe_sql", f"{filename}: {message}")
    for statement in scrubbed.split(";"):
        for pattern in _TOP_LEVEL_TRANSACTION_SQL:
            if re.search(pattern, statement):
                raise MigrationError(
                    "unsafe_sql",
                    f"{filename}: migration SQL may not control transactions",
                )
        _reject_unsafe_execute(statement, filename)
        if re.search(r"\bDELETE\b", statement) and not re.match(
            r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:CONSTRAINT\s+)?TRIGGER\b",
            statement,
        ):
            raise MigrationError("unsafe_sql", f"{filename}: destructive SQL is forbidden in forward migrations")
    _validate_dollar_bodies(
        dollar_bodies,
        filename,
        standard_conforming_strings=standard_conforming_strings,
    )


def validate_migration_sql(sql: str, filename: str) -> None:
    # Parsing depends on standard_conforming_strings.  A migration may not rely on
    # changing it, so require both PostgreSQL literal interpretations to be safe.
    for standard_conforming_strings in (True, False):
        _validate_sql_interpretation(
            sql,
            filename,
            standard_conforming_strings=standard_conforming_strings,
        )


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
                   COALESCE(
                     ARRAY(
                       SELECT DISTINCT CASE
                         WHEN role_entry.role_oid = 0 THEN 'P:PUBLIC'
                         ELSE 'R:' || pg_get_userbyid(role_entry.role_oid)
                       END AS role_identity
                       FROM unnest(p.polroles) AS role_entry(role_oid)
                       ORDER BY role_identity
                     ),
                     ARRAY[]::text[]
                   ),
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
                   pg_get_function_result(p.oid), l.lanname, p.prosrc, p.provolatile, p.prosecdef,
                   CASE
                     WHEN p.proconfig IS NULL THEN NULL
                     ELSE ARRAY(
                       SELECT config_entry
                       FROM unnest(p.proconfig) AS config_entry
                       ORDER BY config_entry
                     )
                   END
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
            SELECT n.nspname, c.relname, t.tgname, pg_get_triggerdef(t.oid, true),
                   t.tgenabled::text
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
    if config.db_user != MIGRATOR_ROLE:
        raise MigrationError("role_mismatch", "migrate requires foundation_migrator")
    directory = config.migrations_dir if migrations_dir is None else migrations_dir
    migrations = discover_migrations(directory)
    with connect(config, application_name="foundation-core-migrate") as connection:
        with connection.transaction():
            _verify_migrator_connection(connection, config.db_user)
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


_ROLE_BASELINE = (False, False, False, True, False, False, False)


def _verify_safe_role(connection: Any, role_name: str) -> None:
    row = connection.execute(
        """
        SELECT rolsuper, rolcreatedb, rolcreaterole, rolcanlogin, rolinherit,
               rolreplication, rolbypassrls
        FROM pg_roles WHERE rolname = %s
        """,
        (role_name,),
    ).fetchone()
    if row is None:
        raise MigrationError("role_mismatch", f"required database role is missing: {role_name}")
    if tuple(bool(value) for value in row) != _ROLE_BASELINE:
        raise MigrationError("unsafe_role", f"{role_name} attributes exceed the Core baseline")


def _verify_role_memberships(connection: Any, role_names: tuple[str, ...]) -> None:
    roles = list(role_names)
    rows = connection.execute(
        """
        SELECT member_role.rolname, granted_role.rolname
        FROM pg_auth_members membership
        JOIN pg_roles member_role ON member_role.oid = membership.member
        JOIN pg_roles granted_role ON granted_role.oid = membership.roleid
        WHERE member_role.rolname = ANY(%s) OR granted_role.rolname = ANY(%s)
        """,
        (roles, roles),
    ).fetchall()
    if rows:
        pairs = ", ".join(f"{member}->{granted}" for member, granted in rows)
        raise MigrationError("unsafe_role", f"unexpected database role memberships: {pairs}")


def _verify_migrator_connection(connection: Any, configured_user: str) -> None:
    actual_user = str(connection.execute("SELECT current_user").fetchone()[0])
    if actual_user != configured_user or actual_user != MIGRATOR_ROLE:
        raise MigrationError("role_mismatch", "migrate requires foundation_migrator")
    _verify_safe_role(connection, actual_user)
    _verify_safe_role(connection, PUBLISHER_ROLE)
    _verify_role_memberships(connection, (MIGRATOR_ROLE, PUBLISHER_ROLE))


def _verify_managed_ownership(connection: Any) -> None:
    schemas = {
        str(name): str(owner)
        for name, owner in connection.execute(
            """
            SELECT nspname, pg_get_userbyid(nspowner)
            FROM pg_namespace WHERE nspname = ANY(%s)
            """,
            (list(MANAGED_SCHEMAS),),
        ).fetchall()
    }
    if set(schemas) != set(MANAGED_SCHEMAS) or any(owner != MIGRATOR_ROLE for owner in schemas.values()):
        raise MigrationError("role_owner_mismatch", "managed schemas must be owned by foundation_migrator")

    relations = connection.execute(
        """
        SELECT n.nspname, c.relname, c.relkind, pg_get_userbyid(c.relowner)
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = ANY(%s) AND c.relkind IN ('r','p','v','m','S','i','I')
        """,
        (list(MANAGED_SCHEMAS),),
    ).fetchall()
    expected_tables = {("foundation_meta", "schema_migrations", "r")}
    expected_tables |= {("foundation_identity", name, "r") for name in EXPECTED_IDENTITY_TABLES}
    expected_tables |= {("foundation_trust", name, "r") for name in EXPECTED_TRUST_TABLES}
    expected_tables |= {("foundation_policy", name, "r") for name in EXPECTED_POLICY_TABLES}
    managed_tables: set[tuple[str, str, str]] = set()
    for schema, name, kind, owner in relations:
        schema_name, relation_name, relation_kind = str(schema), str(name), str(kind)
        if str(owner) != MIGRATOR_ROLE:
            raise MigrationError(
                "role_owner_mismatch",
                f"foundation_migrator must own {schema_name}.{relation_name}",
            )
        if relation_kind in {"r", "p", "v", "m", "S"}:
            managed_tables.add((schema_name, relation_name, relation_kind))
    if managed_tables != expected_tables:
        raise MigrationError("role_owner_mismatch", "managed relation ownership or shape differs from the T06 baseline")

    functions = connection.execute(
        """
        SELECT n.nspname, p.proname, pg_get_userbyid(p.proowner)
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = ANY(%s)
        """,
        (list(MANAGED_SCHEMAS),),
    ).fetchall()
    for schema, function, owner in functions:
        if str(owner) != MIGRATOR_ROLE:
            raise MigrationError(
                "role_owner_mismatch",
                f"foundation_migrator must own {schema}.{function}",
            )


def _verify_managed_acl(connection: Any) -> None:
    schemas = list(MANAGED_SCHEMAS)

    schema_objects = {
        int(oid): str(name)
        for oid, name in connection.execute(
            "SELECT oid, nspname FROM pg_namespace WHERE nspname = ANY(%s)",
            (schemas,),
        ).fetchall()
    }
    schema_acl = {oid: set() for oid in schema_objects}
    for oid, grantee, privilege, grantable in connection.execute(
        """
        SELECT n.oid,
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
               a.privilege_type, a.is_grantable
        FROM pg_namespace n
        CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n'::"char", n.nspowner))) AS a
        WHERE n.nspname = ANY(%s) AND a.grantee <> n.nspowner
        """,
        (schemas,),
    ).fetchall():
        schema_acl[int(oid)].add((str(grantee), str(privilege), bool(grantable)))
    expected_schema_acl = {
        "foundation_meta": {(APP_ROLE, "USAGE", False)},
        "foundation_identity": {
            (APP_ROLE, "USAGE", False),
            (PUBLISHER_ROLE, "USAGE", False),
        },
        "foundation_trust": {
            (APP_ROLE, "USAGE", False),
            (PUBLISHER_ROLE, "USAGE", False),
        },
        "foundation_policy": {(APP_ROLE, "USAGE", False)},
    }
    for oid, name in schema_objects.items():
        if schema_acl[oid] != expected_schema_acl[name]:
            raise MigrationError("role_privilege_mismatch", f"unexpected ACL on schema {name}")

    table_objects = {
        int(oid): (str(schema), str(name))
        for oid, schema, name in connection.execute(
            """
            SELECT c.oid, n.nspname, c.relname
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = ANY(%s) AND c.relkind IN ('r','p','v','m')
            """,
            (schemas,),
        ).fetchall()
    }
    table_acl = {oid: set() for oid in table_objects}
    for oid, grantee, privilege, grantable in connection.execute(
        """
        SELECT c.oid,
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
               a.privilege_type, a.is_grantable
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r'::"char", c.relowner))) AS a
        WHERE n.nspname = ANY(%s) AND c.relkind IN ('r','p','v','m') AND a.grantee <> c.relowner
        """,
        (schemas,),
    ).fetchall():
        table_acl[int(oid)].add((str(grantee), str(privilege), bool(grantable)))
    for oid, (schema, table) in table_objects.items():
        app_privileges: set[str]
        if schema == "foundation_identity" and table in EXPECTED_IDENTITY_TABLES:
            app_privileges = set(APP_IDENTITY_TABLE_PRIVILEGES[table])
        elif schema == "foundation_trust" and table in EXPECTED_TRUST_TABLES:
            app_privileges = {"SELECT"}
        elif schema == "foundation_policy" and table in EXPECTED_POLICY_TABLES:
            app_privileges = set(APP_POLICY_TABLE_PRIVILEGES[table])
        elif (schema, table) == ("foundation_meta", "schema_migrations"):
            app_privileges = {"SELECT"}
        else:
            app_privileges = set()
        expected = {(APP_ROLE, privilege, False) for privilege in app_privileges}
        if schema == "foundation_trust" and table in PUBLISHER_TRUST_PRIVILEGES:
            expected |= {
                (PUBLISHER_ROLE, privilege, False)
                for privilege in PUBLISHER_TRUST_PRIVILEGES[table]
            }
        if table_acl[oid] != expected:
            raise MigrationError(
                "role_privilege_mismatch",
                f"unexpected ACL on table {schema}.{table}",
            )

    function_objects = {
        int(oid): (str(schema), str(name))
        for oid, schema, name in connection.execute(
            """
            SELECT p.oid, n.nspname, p.proname
            FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = ANY(%s)
            """,
            (schemas,),
        ).fetchall()
    }
    function_acl = {oid: set() for oid in function_objects}
    for oid, grantee, privilege, grantable in connection.execute(
        """
        SELECT p.oid,
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
               a.privilege_type, a.is_grantable
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f'::"char", p.proowner))) AS a
        WHERE n.nspname = ANY(%s) AND a.grantee <> p.proowner
        """,
        (schemas,),
    ).fetchall():
        function_acl[int(oid)].add((str(grantee), str(privilege), bool(grantable)))
    for oid, (schema, function) in function_objects.items():
        expected: set[tuple[str, str, bool]] = set()
        if schema == "foundation_identity":
            expected.add((APP_ROLE, "EXECUTE", False))
        if schema == "foundation_policy" and function in APP_POLICY_EXECUTE_FUNCTIONS:
            expected.add((APP_ROLE, "EXECUTE", False))
        if schema == "foundation_trust" and function in APP_TRUST_EXECUTE_FUNCTIONS:
            expected.add((APP_ROLE, "EXECUTE", False))
        if schema == "foundation_trust" and function in PUBLISHER_TRUST_EXECUTE_FUNCTIONS:
            expected.add((PUBLISHER_ROLE, "EXECUTE", False))
        if schema == "foundation_identity" and function == "current_tenant_id":
            expected.add((PUBLISHER_ROLE, "EXECUTE", False))
        if function_acl[oid] != expected:
            raise MigrationError(
                "role_privilege_mismatch",
                f"unexpected ACL on function {schema}.{function}",
            )

    column_grants = connection.execute(
        """
        SELECT n.nspname, c.relname, a.attname, pg_get_userbyid(grantee.grantee)
        FROM pg_attribute a
        JOIN pg_class c ON c.oid = a.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL aclexplode(a.attacl) AS grantee
        WHERE n.nspname = ANY(%s) AND c.relkind IN ('r','p')
          AND a.attnum > 0 AND NOT a.attisdropped
          AND a.attacl IS NOT NULL AND grantee.grantee <> c.relowner
        """,
        (schemas,),
    ).fetchall()
    if column_grants:
        schema, table, column, _ = column_grants[0]
        raise MigrationError(
            "role_privilege_mismatch",
            f"unexpected column-level grant on {schema}.{table}.{column}",
        )

    core_roles = [APP_ROLE, MIGRATOR_ROLE, PUBLISHER_ROLE]
    default_acl_count = int(
        connection.execute(
            """
            SELECT count(*)
            FROM pg_default_acl d
            JOIN pg_roles default_owner ON default_owner.oid = d.defaclrole
            LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
            WHERE default_owner.rolname = ANY(%s) OR n.nspname = ANY(%s)
            """,
            (core_roles, schemas),
        ).fetchone()[0]
    )
    if default_acl_count:
        raise MigrationError("role_privilege_mismatch", "unexpected default ACL grants on Core schemas")


def _verify_current_database_acl(connection: Any) -> None:
    row = connection.execute(
        """
        SELECT current_database(), pg_get_userbyid(datdba)
        FROM pg_database WHERE datname = current_database()
        """
    ).fetchone()
    if row is None:
        raise MigrationError("migration_missing", "current database is missing from pg_database")
    database, owner = str(row[0]), str(row[1])
    if owner != MIGRATOR_ROLE:
        raise MigrationError(
            "role_owner_mismatch",
            f"current database {database} must be owned by foundation_migrator",
        )
    actual: set[tuple[str, str, bool]] = set()
    rows = connection.execute(
        """
        SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END,
               a.privilege_type, a.is_grantable
        FROM pg_database d
        CROSS JOIN LATERAL aclexplode(COALESCE(d.datacl, acldefault('d'::"char", d.datdba))) AS a
        WHERE d.datname = current_database() AND a.grantee <> d.datdba
        """
    ).fetchall()
    for grantee, privilege, grantable in rows:
        actual.add((str(grantee), str(privilege), bool(grantable)))
    if actual != {
        (APP_ROLE, "CONNECT", False),
        (PUBLISHER_ROLE, "CONNECT", False),
    }:
        raise MigrationError("role_privilege_mismatch", f"unexpected ACL on database {database}")


def _verify_roles(connection: Any, configured_user: str) -> None:
    actual_user = str(connection.execute("SELECT current_user").fetchone()[0])
    if actual_user != configured_user:
        raise MigrationError("role_mismatch", "configured database user differs from the connected role")
    if actual_user not in {APP_ROLE, MIGRATOR_ROLE}:
        raise MigrationError("role_mismatch", "health must run as foundation_migrator or foundation_core_app")

    for role_name in (APP_ROLE, MIGRATOR_ROLE, PUBLISHER_ROLE):
        _verify_safe_role(connection, role_name)
    _verify_role_memberships(connection, (APP_ROLE, MIGRATOR_ROLE, PUBLISHER_ROLE))
    _verify_managed_ownership(connection)
    _verify_managed_acl(connection)
    _verify_current_database_acl(connection)


def health(config: CoreConfig, migrations_dir: Path | None = None) -> HealthResult:
    if config.db_user not in {APP_ROLE, MIGRATOR_ROLE}:
        raise MigrationError("role_mismatch", "health must run as foundation_migrator or foundation_core_app")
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
