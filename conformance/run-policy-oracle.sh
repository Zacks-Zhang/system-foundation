#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
uv run --project "${repo_root}/conformance" --frozen \
  python "${repo_root}/conformance/policy/oracle/runner.py" "$@"
