#!/usr/bin/env python3
"""Run the internal foundation-trust publish command against an isolated stack."""

from __future__ import annotations

import sys

from foundation_core.trust_cli import main


if __name__ == "__main__":
    raise SystemExit(main(["publish", *sys.argv[1:]]))
