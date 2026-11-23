#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONDONTWRITEBYTECODE=1
cd "$HERE/../sdks/typescript"
npm ci --ignore-scripts --no-audit --no-fund
npm run build
cd "$HERE/.."
exec uv run --project "$HERE" --frozen python "$HERE/l0.py" "$@"
