#!/usr/bin/env bash
# Real-component joint acceptance CI for the T15 identity slice.
# Starts one task-isolated Compose project with fixed-digest PostgreSQL 17.12
# and Keycloak 26.8.4, runs migrations/health, the real integration test suite
# and the executable example, writes a secret-free component record and always
# removes the Compose project and its temporary directory with zero residuals.
set -Eeuo pipefail

SKIP_SYNC=0
if [[ $# -gt 1 ]]; then
  printf 'usage: %s [--skip-sync]\n' "$0" >&2
  exit 2
fi
if [[ $# -eq 1 ]]; then
  if [[ "$1" != "--skip-sync" ]]; then
    printf 'usage: %s [--skip-sync]\n' "$0" >&2
    exit 2
  fi
  SKIP_SYNC=1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
COMPOSE_FILE="$ROOT/core/deploy/compose.yaml"
RUN_TMP=""
COMPOSE_PROJECT=""
COMPOSE_STARTED=0
FINALIZED=0
cleanup_rc=0

probe_cleanup() {
  local containers volumes networks containers_rc volumes_rc networks_rc rc=0
  containers="$(docker ps -aq --filter "label=com.docker.compose.project=$COMPOSE_PROJECT" 2>/dev/null)"
  containers_rc=$?
  volumes="$(docker volume ls -q --filter "label=com.docker.compose.project=$COMPOSE_PROJECT" 2>/dev/null)"
  volumes_rc=$?
  networks="$(docker network ls -q --filter "label=com.docker.compose.project=$COMPOSE_PROJECT" 2>/dev/null)"
  networks_rc=$?
  if [[ -n "$containers" ]]; then
    printf 'Integration CI cleanup failed: scoped containers remain: %s\n' "$containers" >&2
    rc=1
  fi
  if [[ "$containers_rc" -ne 0 ]]; then
    printf 'Integration CI cleanup failed: container residual probe exited %d\n' "$containers_rc" >&2
    rc=1
  fi
  if [[ -n "$volumes" ]]; then
    printf 'Integration CI cleanup failed: scoped volumes remain: %s\n' "$volumes" >&2
    rc=1
  fi
  if [[ "$volumes_rc" -ne 0 ]]; then
    printf 'Integration CI cleanup failed: volume residual probe exited %d\n' "$volumes_rc" >&2
    rc=1
  fi
  if [[ -n "$networks" ]]; then
    printf 'Integration CI cleanup failed: scoped networks remain: %s\n' "$networks" >&2
    rc=1
  fi
  if [[ "$networks_rc" -ne 0 ]]; then
    printf 'Integration CI cleanup failed: network residual probe exited %d\n' "$networks_rc" >&2
    rc=1
  fi
  return "$rc"
}

cleanup() {
  local original_rc=$?
  trap - EXIT
  trap - INT TERM HUP
  set +e
  if [[ "$FINALIZED" -eq 0 ]]; then
    if [[ "$COMPOSE_STARTED" -eq 1 && -n "$COMPOSE_PROJECT" ]]; then
      if ! docker compose \
        --project-name "$COMPOSE_PROJECT" \
        --file "$COMPOSE_FILE" \
        --profile test \
        down --volumes --remove-orphans >/dev/null; then
        printf 'Integration CI cleanup failed: docker compose down\n' >&2
        cleanup_rc=1
      fi
      if ! probe_cleanup; then
        cleanup_rc=1
      fi
    fi
    if [[ -n "$RUN_TMP" ]]; then
      if ! rm -rf "$RUN_TMP"; then
        printf 'Integration CI cleanup failed: temporary directory remains\n' >&2
        cleanup_rc=1
      fi
    fi
  fi
  if [[ "$cleanup_rc" -ne 0 ]]; then
    exit 1
  fi
  exit "$original_rc"
}

handle_signal() {
  local exit_code="$1"
  trap - INT TERM HUP
  exit "$exit_code"
}

trap cleanup EXIT
trap 'handle_signal 130' INT
trap 'handle_signal 143' TERM
trap 'handle_signal 129' HUP

umask 077
RUN_TMP="$(mktemp -d "${TMPDIR:-/tmp}/foundation-t15-ci.XXXXXX")"
RUN_TMP="$(cd "$RUN_TMP" && pwd -P)"
chmod 700 "$RUN_TMP"
mkdir -p "$RUN_TMP/secrets" "$RUN_TMP/tmp" "$RUN_TMP/uv-cache" "$RUN_TMP/npm-cache" "$RUN_TMP/evidence"
export TMPDIR="$RUN_TMP/tmp"
export UV_CACHE_DIR="$RUN_TMP/uv-cache"
export UV_PYTHON_INSTALL_DIR="$RUN_TMP/uv-python"
export NPM_CONFIG_CACHE="$RUN_TMP/npm-cache"

if [[ "$SKIP_SYNC" -eq 0 ]]; then
  uv sync --project "$ROOT/core" --frozen
  uv sync --project "$ROOT/api" --frozen
  uv sync --project "$ROOT/integration" --frozen
fi

if [[ ! -f "$ROOT/sdks/typescript/dist/index.js" || ! -f "$ROOT/sdks/node/dist/index.js" ]]; then
  printf 'Integration CI failed: locked SDK builds are missing; run the workflow build steps first\n' >&2
  exit 1
fi
if [[ ! -d "$ROOT/portal/bff/node_modules" ]]; then
  printf 'Integration CI failed: portal/bff locked dependencies are missing; run npm ci first\n' >&2
  exit 1
fi
if [[ ! -x "$ROOT/api/.venv/bin/foundation-api" || ! -x "$ROOT/api/.venv/bin/foundation-worker" ]]; then
  printf 'Integration CI failed: api .venv entry points are missing; run uv sync --project api first\n' >&2
  exit 1
fi

COMPOSE_PROJECT="foundation-t15-integration-ci-$(python3 - <<'PY'
import secrets
print(secrets.token_hex(6))
PY
)"

random_secret() {
  python3 - <<'PY'
import secrets
print(secrets.token_urlsafe(32))
PY
}

MIGRATOR_PASSWORD_FILE="$RUN_TMP/secrets/migrator.pw"
APP_PASSWORD_FILE="$RUN_TMP/secrets/app.pw"
TRUST_PUBLISHER_PASSWORD_FILE="$RUN_TMP/secrets/trust-publisher.pw"
KEYCLOAK_PASSWORD_FILE="$RUN_TMP/secrets/keycloak.pw"
BOOTSTRAP_PASSWORD_FILE="$RUN_TMP/secrets/bootstrap.pw"
printf '%s' "$(random_secret)" > "$MIGRATOR_PASSWORD_FILE"
printf '%s' "$(random_secret)" > "$APP_PASSWORD_FILE"
printf '%s' "$(random_secret)" > "$TRUST_PUBLISHER_PASSWORD_FILE"
printf '%s' "$(random_secret)" > "$KEYCLOAK_PASSWORD_FILE"
printf '%s' "$(random_secret)" > "$BOOTSTRAP_PASSWORD_FILE"
chmod 600 "$RUN_TMP/secrets"/*.pw

read -r POSTGRES_PORT KEYCLOAK_HTTP_PORT KEYCLOAK_MANAGEMENT_PORT < <(python3 - <<'PY'
import socket

sockets = []
ports = []
for _ in range(3):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sockets.append(sock)
    ports.append(str(sock.getsockname()[1]))
for sock in sockets:
    sock.close()
print(" ".join(ports))
PY
)

export FOUNDATION_POSTGRES_PORT="$POSTGRES_PORT"
export FOUNDATION_KEYCLOAK_HTTP_PORT="$KEYCLOAK_HTTP_PORT"
export FOUNDATION_KEYCLOAK_MANAGEMENT_PORT="$KEYCLOAK_MANAGEMENT_PORT"
export FOUNDATION_BOOTSTRAP_PASSWORD="$(cat "$BOOTSTRAP_PASSWORD_FILE")"
export FOUNDATION_CORE_MIGRATOR_PASSWORD="$(cat "$MIGRATOR_PASSWORD_FILE")"
export FOUNDATION_CORE_APP_PASSWORD="$(cat "$APP_PASSWORD_FILE")"
export FOUNDATION_CORE_TRUST_PUBLISHER_PASSWORD="$(cat "$TRUST_PUBLISHER_PASSWORD_FILE")"
export FOUNDATION_KEYCLOAK_DB_PASSWORD="$(cat "$KEYCLOAK_PASSWORD_FILE")"
export KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME="temporary-admin-$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
export KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD="$(random_secret)"

COMPOSE=(docker compose --project-name "$COMPOSE_PROJECT" --file "$COMPOSE_FILE" --profile test)
"${COMPOSE[@]}" config --quiet
"${COMPOSE[@]}" config --format json > "$RUN_TMP/evidence/compose-config.json"
python3 - "$RUN_TMP/evidence/compose-config.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    document = json.load(handle)
services = document["services"]
expected = {
    "postgres": "docker.io/library/postgres:17.12@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57",
    "keycloak": "quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165",
}
assert set(services) == set(expected), sorted(services)
for name, image in expected.items():
    service = services[name]
    assert service["image"] == image, name
    assert "test" in service["profiles"]
    assert service["healthcheck"]["test"]
    for mapping in service["ports"]:
        assert mapping["host_ip"] == "127.0.0.1"
assert document["networks"]["core-internal"]["internal"] is True
for edge in ("core-postgres-edge", "core-keycloak-edge"):
    options = document["networks"][edge]["driver_opts"]
    assert options["com.docker.network.bridge.enable_ip_masquerade"] == "false"
    assert options["com.docker.network.bridge.enable_icc"] == "false"
assert "foundation-postgres-data" in document["volumes"]
PY

COMPOSE_STARTED=1
"${COMPOSE[@]}" pull postgres keycloak
"${COMPOSE[@]}" up --detach --wait --wait-timeout 180
"${COMPOSE[@]}" port postgres 5432
"${COMPOSE[@]}" port keycloak 8080
"${COMPOSE[@]}" port keycloak 9000
python3 - "$POSTGRES_PORT" "$KEYCLOAK_HTTP_PORT" "$KEYCLOAK_MANAGEMENT_PORT" <<'PY'
import socket
import sys
import time

ports = [int(value) for value in sys.argv[1:]]
deadline = time.monotonic() + 90
for port in ports:
    while True:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                break
        except OSError:
            if time.monotonic() >= deadline:
                raise SystemExit(f"loopback port did not become ready: {port}")
            time.sleep(0.25)
PY

export FOUNDATION_DB_HOST=127.0.0.1
export FOUNDATION_DB_PORT="$POSTGRES_PORT"
export FOUNDATION_DB_NAME=foundation_core
export FOUNDATION_DB_SSLMODE=disable
export FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS=10
export FOUNDATION_DB_STATEMENT_TIMEOUT_MS=60000
export FOUNDATION_MIGRATIONS_DIR="$ROOT/core/migrations"

MIGRATE_FIRST="$(FOUNDATION_DB_USER=foundation_migrator \
  FOUNDATION_DB_PASSWORD_FILE="$MIGRATOR_PASSWORD_FILE" \
  uv run --project "$ROOT/core" --frozen foundation-core migrate)"
printf '%s\n' "$MIGRATE_FIRST" > "$RUN_TMP/evidence/migrate-first.json"
python3 - "$MIGRATE_FIRST" <<'PY'
import json
import sys

payload = json.loads(sys.argv[1])
assert payload["applied_versions"] == [1, 2, 3, 4, 5, 6], payload
assert payload["head"] == "0006_policy_compiler.sql", payload
assert payload["status"] == "ok", payload
PY
MIGRATE_SECOND="$(FOUNDATION_DB_USER=foundation_migrator \
  FOUNDATION_DB_PASSWORD_FILE="$MIGRATOR_PASSWORD_FILE" \
  uv run --project "$ROOT/core" --frozen foundation-core migrate)"
printf '%s\n' "$MIGRATE_SECOND" > "$RUN_TMP/evidence/migrate-second.json"
python3 - "$MIGRATE_SECOND" <<'PY'
import json
import sys

payload = json.loads(sys.argv[1])
assert payload["applied_versions"] == [], payload
assert payload["head"] == "0006_policy_compiler.sql", payload
PY
HEALTH="$(FOUNDATION_DB_USER=foundation_core_app \
  FOUNDATION_DB_PASSWORD_FILE="$APP_PASSWORD_FILE" \
  uv run --project "$ROOT/core" --frozen foundation-core db health)"
printf '%s\n' "$HEALTH" > "$RUN_TMP/evidence/health.json"
python3 - "$HEALTH" <<'PY'
import json
import sys

payload = json.loads(sys.argv[1])
assert payload["status"] == "ok", payload
assert payload["user"] == "foundation_core_app", payload
assert payload["head"] == "0006_policy_compiler.sql", payload
assert payload["applied_count"] == 6, payload
assert payload["server_version"].startswith("17.12"), payload
PY

export FOUNDATION_TEST_BOOTSTRAP_HOST=127.0.0.1
export FOUNDATION_TEST_BOOTSTRAP_PORT="$POSTGRES_PORT"
export FOUNDATION_TEST_BOOTSTRAP_USER=foundation_bootstrap
export FOUNDATION_TEST_BOOTSTRAP_PASSWORD_FILE="$BOOTSTRAP_PASSWORD_FILE"
export FOUNDATION_TEST_CORE_MIGRATOR_PASSWORD_FILE="$MIGRATOR_PASSWORD_FILE"
export FOUNDATION_TEST_CORE_APP_PASSWORD_FILE="$APP_PASSWORD_FILE"
export FOUNDATION_TEST_TRUST_PUBLISHER_PASSWORD_FILE="$TRUST_PUBLISHER_PASSWORD_FILE"
export FOUNDATION_TEST_KEYCLOAK_PASSWORD_FILE="$KEYCLOAK_PASSWORD_FILE"
export FOUNDATION_TEST_CORE_DB_NAME=foundation_core
export FOUNDATION_TEST_KEYCLOAK_DB_NAME=foundation_keycloak
export FOUNDATION_TEST_MIGRATIONS_DIR="$ROOT/core/migrations"
export FOUNDATION_TEST_KEYCLOAK_HTTP_PORT="$KEYCLOAK_HTTP_PORT"
export FOUNDATION_TEST_KEYCLOAK_MANAGEMENT_PORT="$KEYCLOAK_MANAGEMENT_PORT"
export FOUNDATION_INTEGRATION_COMPOSE_PROJECT="$COMPOSE_PROJECT"
export FOUNDATION_INTEGRATION_COMPOSE_FILE="$COMPOSE_FILE"
export FOUNDATION_INTEGRATION_RUN_TMP="$RUN_TMP"
export FOUNDATION_INTEGRATION_RESULTS_PATH="$RUN_TMP/evidence/results.json"
export FOUNDATION_API_BIN="$ROOT/api/.venv/bin/foundation-api"
export FOUNDATION_WORKER_BIN="$ROOT/api/.venv/bin/foundation-worker"

npm run build --prefix "$ROOT/portal/bff"

(
  cd "$ROOT"
  uv run --project integration --frozen pytest integration/tests -p no:cacheprovider
)

(
  cd "$ROOT"
  uv run --project integration --frozen python integration/examples/joint-identity-slice.py
)

if ! docker compose \
  --project-name "$COMPOSE_PROJECT" \
  --file "$COMPOSE_FILE" \
  --profile test \
  down --volumes --remove-orphans >/dev/null; then
  printf 'Integration CI finalization failed: docker compose down\n' >&2
  exit 1
fi
if ! probe_cleanup; then
  exit 1
fi
COMPOSE_STARTED=0
printf '{"containers":0,"volumes":0,"networks":0}\n' > "$RUN_TMP/evidence/residuals.json"
uv run --project "$ROOT/integration" --frozen python "$ROOT/integration/support/component_record.py" \
  --record-base "$RUN_TMP/evidence/record-base.json" \
  --evidence-dir "$RUN_TMP/evidence" \
  --out "$RUN_TMP/evidence/components.json" \
  | tee "$RUN_TMP/evidence/components-summary.json"
if [[ -n "${FOUNDATION_INTEGRATION_EVIDENCE_DIR:-}" ]]; then
  mkdir -p "$FOUNDATION_INTEGRATION_EVIDENCE_DIR"
  cp "$RUN_TMP/evidence/components.json" "$FOUNDATION_INTEGRATION_EVIDENCE_DIR/"
  cp "$RUN_TMP/evidence/components-summary.json" "$FOUNDATION_INTEGRATION_EVIDENCE_DIR/"
  if [[ -f "$RUN_TMP/evidence/results.json" ]]; then
    cp "$RUN_TMP/evidence/results.json" "$FOUNDATION_INTEGRATION_EVIDENCE_DIR/"
  fi
  if [[ -f "$RUN_TMP/evidence/record-base.json" ]]; then
    cp "$RUN_TMP/evidence/record-base.json" "$FOUNDATION_INTEGRATION_EVIDENCE_DIR/"
  fi
fi
FINALIZED=1
if ! rm -rf "$RUN_TMP"; then
  printf 'Integration CI finalization failed: temporary directory remains\n' >&2
  exit 1
fi
RUN_TMP=""
printf 'Integration CI passed with real PostgreSQL 17.12, Keycloak 26.8.4, dual API/worker/BFF, View API and dual SDK consumers\n'
