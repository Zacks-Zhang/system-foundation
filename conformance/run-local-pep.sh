#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}/sdks/typescript"
npm ci --ignore-scripts --no-audit --no-fund
npm run build
cd "${repo_root}"
exec uv run --project "${repo_root}/conformance" --frozen \
  python "${repo_root}/conformance/local_pep/runner.py" "$@"
