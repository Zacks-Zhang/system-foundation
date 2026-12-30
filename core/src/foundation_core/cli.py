from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

import psycopg

from foundation_core.config import ConfigError, CoreConfig, load_config
from foundation_core.migrations import MigrationError, health, migrate


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="foundation-core",
        description="Internal Foundation Core database migration and health operations.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("migrate", help="apply forward-only SQL migrations")
    database = commands.add_parser("db", help="database operations")
    database_commands = database.add_subparsers(dest="database_command", required=True)
    database_commands.add_parser("health", help="verify connectivity, ledger, schema head, and role baseline")
    return parser


def _emit(payload: dict[str, object], *, error: bool = False) -> None:
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True), file=sys.stderr if error else sys.stdout)


def _sanitize(message: str, config: CoreConfig | None) -> str:
    if config is not None:
        message = message.replace(config.db_password, "[REDACTED]")
    return message


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    config: CoreConfig | None = None
    try:
        config = load_config()
        if args.command == "migrate":
            result = migrate(config)
            _emit({"status": "ok", "operation": "migrate", **result.as_dict()})
            return 0
        if args.command == "db" and args.database_command == "health":
            result = health(config)
            _emit({"operation": "db health", **result.as_dict()})
            return 0
        _emit({"status": "error", "error": "unknown_command", "message": "unsupported command"}, error=True)
        return 2
    except ConfigError as error:
        _emit({"status": "error", "error": "configuration_error", "message": str(error)}, error=True)
        return 2
    except MigrationError as error:
        _emit(
            {"status": "error", "error": error.code, "message": _sanitize(str(error), config)},
            error=True,
        )
        return 1
    except psycopg.Error as error:
        _emit(
            {
                "status": "error",
                "error": "database_error",
                "sqlstate": error.sqlstate,
                "message": _sanitize(str(error).splitlines()[0], config),
            },
            error=True,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
