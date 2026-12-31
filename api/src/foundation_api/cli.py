"""``foundation-api`` CLI entry point."""

from __future__ import annotations

from collections.abc import Sequence

from .server import main as _serve_main


def main(argv: Sequence[str] | None = None) -> int:
    return _serve_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
