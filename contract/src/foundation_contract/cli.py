from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .errors import ContractError
from .generator import generate, validate_catalog


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="foundation-contract")
    commands = parser.add_subparsers(dest="command", required=True)
    generate_parser = commands.add_parser("generate")
    generate_parser.add_argument("--source", type=Path, required=True)
    generate_parser.add_argument("--output", type=Path, required=True)
    generate_parser.add_argument("--provenance-output", type=Path, required=True)
    generate_parser.add_argument("--check", action="store_true")
    validate_parser = commands.add_parser("validate")
    validate_parser.add_argument("--catalog", type=Path, required=True)
    validate_parser.add_argument("--source", type=Path, required=True)
    validate_parser.add_argument("--provenance", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        if arguments.command == "generate":
            artifacts = generate(
                arguments.source,
                arguments.output,
                arguments.provenance_output,
                check=arguments.check,
            )
            print(f"Contract generation {'checked' if arguments.check else 'completed'}: {len(artifacts)} artifacts")
        else:
            validate_catalog(arguments.catalog, arguments.source, arguments.provenance)
            print("Contract machine identity, generation profile, catalog, artifacts and provenance: valid")
        return 0
    except (ContractError, OSError, UnicodeError) as error:
        print(f"foundation-contract: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
