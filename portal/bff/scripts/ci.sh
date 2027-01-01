#!/usr/bin/env bash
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
ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
COMPOSE_FILE="$ROOT/core/deploy/compose.yaml"
RUN_TMP=""
COMPOSE_PROJECT=""
COMPOSE_STARTED=0
cleanup_rc=0

cleanup() {
  local original_rc=$?
  trap - EXIT
  trap - INT TERM HUP
  set +e
  if [[ "$COMPOSE_STARTED" -eq 1 && -n "$COMPOSE_PROJECT" ]]; then
    if ! docker compose \
      --project-name "$COMPOSE_PROJECT" \
      --file "$COMPOSE_FILE" \
      --profile test \
      down --volumes --remove-orphans >/dev/null; then
      printf 'Portal CI cleanup failed: docker compose down\n' >&2
      cleanup_rc=1
    fi
    local containers
    local volumes
    local networks
    local containers_rc
    local volumes_rc
    local networks_rc
    containers="$(docker ps -aq --filter "label=com.docker.compose.project=$COMPOSE_PROJECT" 2>/dev/null)"
    containers_rc=$?
    volumes="$(docker volume ls -q --filter "label=com.docker.compose.project=$COMPOSE_PROJECT" 2>/dev/null)"
    volumes_rc=$?
    networks="$(docker network ls -q --filter "label=com.docker.compose.project=$COMPOSE_PROJECT" 2>/dev/null)"
    networks_rc=$?
    if [[ -n "$containers" ]]; then
      printf 'Portal CI cleanup failed: scoped containers remain: %s\n' "$containers" >&2
      cleanup_rc=1
    fi
    if [[ "$containers_rc" -ne 0 ]]; then
      printf 'Portal CI cleanup failed: container residual probe exited %d\n' "$containers_rc" >&2
      cleanup_rc=1
    fi
    if [[ -n "$volumes" ]]; then
      printf 'Portal CI cleanup failed: scoped volumes remain: %s\n' "$volumes" >&2
      cleanup_rc=1
    fi
    if [[ "$volumes_rc" -ne 0 ]]; then
      printf 'Portal CI cleanup failed: volume residual probe exited %d\n' "$volumes_rc" >&2
      cleanup_rc=1
    fi
    if [[ -n "$networks" ]]; then
      printf 'Portal CI cleanup failed: scoped networks remain: %s\n' "$networks" >&2
      cleanup_rc=1
    fi
    if [[ "$networks_rc" -ne 0 ]]; then
      printf 'Portal CI cleanup failed: network residual probe exited %d\n' "$networks_rc" >&2
      cleanup_rc=1
    fi
  fi
  if [[ -n "$RUN_TMP" ]]; then
    if ! rm -rf "$RUN_TMP"; then
      printf 'Portal CI cleanup failed: temporary credentials or cache remain\n' >&2
      cleanup_rc=1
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
RUN_TMP="$(mktemp -d "${TMPDIR:-/tmp}/foundation-portal-ci.XXXXXX")"
chmod 700 "$RUN_TMP"
mkdir -p "$RUN_TMP/secrets" "$RUN_TMP/tmp" "$RUN_TMP/uv-cache" "$RUN_TMP/npm-cache"
export TMPDIR="$RUN_TMP/tmp"
export UV_CACHE_DIR="$RUN_TMP/uv-cache"
export UV_PYTHON_INSTALL_DIR="$RUN_TMP/uv-python"
export NPM_CONFIG_CACHE="$RUN_TMP/npm-cache"

if [[ -x "$ROOT/core/.venv/bin/python" ]] || command -v uv >/dev/null 2>&1; then
  :
else
  printf 'Portal CI failed: uv is required\n' >&2
  exit 1
fi
if [[ ! -f "$ROOT/sdks/typescript/dist/index.js" || ! -f "$ROOT/sdks/node/dist/index.js" ]]; then
  printf 'Portal CI failed: locked SDK builds are missing; run the workflow build steps first\n' >&2
  exit 1
fi
if [[ ! -d "$ROOT/portal/bff/node_modules" ]]; then
  printf 'Portal CI failed: portal/bff locked dependencies are missing; run npm ci first\n' >&2
  exit 1
fi

COMPOSE_PROJECT="foundation-t10-portal-ci-$(python3 - <<'PY'
import secrets
print(secrets.token_hex(6))
PY
)"
if [[ "$SKIP_SYNC" -eq 0 ]]; then
  uv sync --project "$ROOT/core" --frozen
fi
npm run build --prefix "$ROOT/portal/bff"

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
"${COMPOSE[@]}" config --format json | python3 -c '
import json
import sys

document = json.load(sys.stdin)
services = document["services"]
expected = {
    "postgres": "docker.io/library/postgres:17.12@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57",
    "keycloak": "quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165",
}
assert set(services) == set(expected)
for name, image in expected.items():
    service = services[name]
    assert service["image"] == image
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
'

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
deadline = time.monotonic() + 30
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
python3 - "$MIGRATE_FIRST" <<'PY'
import json
import sys

payload = json.loads(sys.argv[1])
assert payload["applied_versions"] == [1, 2, 3, 4, 5, 6], payload
assert payload["head"] == "0006_policy_compiler.sql", payload
PY
MIGRATE_SECOND="$(FOUNDATION_DB_USER=foundation_migrator \
  FOUNDATION_DB_PASSWORD_FILE="$MIGRATOR_PASSWORD_FILE" \
  uv run --project "$ROOT/core" --frozen foundation-core migrate)"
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
python3 - "$HEALTH" <<'PY'
import json
import sys

payload = json.loads(sys.argv[1])
assert payload["status"] == "ok", payload
assert payload["user"] == "foundation_core_app", payload
assert payload["head"] == "0006_policy_compiler.sql", payload
assert payload["applied_count"] == 6, payload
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

(
  cd "$ROOT"
  node --test portal/bff/test/unit/*.test.mjs portal/bff/test/integration/*.test.mjs
)

(
  cd "$ROOT"
  node portal/bff/examples/portal-session-context.mjs
)

printf 'Portal CI passed with real PostgreSQL 17.12, Keycloak 26.8.4, Portal BFF and View API\n'
