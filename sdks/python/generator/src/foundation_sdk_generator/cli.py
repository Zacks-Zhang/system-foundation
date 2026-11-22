from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path
from typing import Sequence

from .generator import GenerationError, generate


def _default_output() -> Path:
    spec = importlib.util.find_spec("foundation_sdk")
    if spec is None or spec.origin is None:
        raise GenerationError("foundation_sdk source package is not installed")
    return Path(spec.origin).resolve().parent / "_generated"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="foundation-sdk-generate")
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    try:
        generate(args.catalog, args.output or _default_output(), check=args.check)
    except GenerationError as error:
        print(f"foundation-sdk-generate: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
