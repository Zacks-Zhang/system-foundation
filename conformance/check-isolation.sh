#!/usr/bin/env bash
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONDONTWRITEBYTECODE=1
# The isolation check owns the current stage's Policy oracle.  It is not a
# parameter pass-through any more: it verifies the stage twice, first in the
# checkout (the oracle of record) and then in the published wheel, sdist and
# npm tarball, so every archive executes the same cases as the checkout.  The
# stage is an explicit argument so an unsupported stage fails closed instead
# of silently checking the wrong case set.
policy_stage="S05-06"
args=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --policy-stage)
      if [ "$#" -lt 2 ]; then
        echo "check-isolation.sh: --policy-stage requires a stage" >&2
        exit 2
      fi
      policy_stage="$2"
      shift 2
      ;;
    *)
      args+=("$1")
      shift
      ;;
  esac
done
case "$policy_stage" in
  S05-02|S05-03|S05-04|S05-05|S05-06) ;;
  *)
    echo "check-isolation.sh: unsupported --policy-stage '$policy_stage'" >&2
    exit 2
    ;;
esac
isolation_status=0
uv run --project "$HERE" --frozen python "$HERE/isolation.py" \
  --policy-stage "$policy_stage" ${args[@]+"${args[@]}"} || isolation_status=$?
if [ "$isolation_status" -ne 0 ]; then
  exit "$isolation_status"
fi
exec bash "$HERE/run-policy-oracle.sh" --stage "$policy_stage"
