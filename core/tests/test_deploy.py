from __future__ import annotations

import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = REPO_ROOT / "core/deploy/compose.yaml"
ENV_EXAMPLE = REPO_ROOT / "core/deploy/.env.example"
INIT_SCRIPT = REPO_ROOT / "core/deploy/postgres-init/01-create-roles-and-databases.sh"
POSTGRES_IMAGE = "docker.io/library/postgres:17.12@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57"
KEYCLOAK_IMAGE = "quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165"
CI_SCRIPT = REPO_ROOT / "core/scripts/ci.sh"
BASH_BIN = Path("/bin/bash")
REAL_DOCKER = shutil.which("docker")


def _free_port() -> str:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return str(sock.getsockname()[1])


def _compose_environment() -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "FOUNDATION_BOOTSTRAP_PASSWORD": secrets.token_urlsafe(24),
            "FOUNDATION_CORE_MIGRATOR_PASSWORD": secrets.token_urlsafe(24),
            "FOUNDATION_CORE_APP_PASSWORD": secrets.token_urlsafe(24),
            "FOUNDATION_CORE_TRUST_PUBLISHER_PASSWORD": secrets.token_urlsafe(24),
            "FOUNDATION_KEYCLOAK_DB_PASSWORD": secrets.token_urlsafe(24),
            "KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME": f"admin-{secrets.token_hex(4)}",
            "KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD": secrets.token_urlsafe(24),
            "FOUNDATION_POSTGRES_PORT": _free_port(),
            "FOUNDATION_KEYCLOAK_HTTP_PORT": _free_port(),
            "FOUNDATION_KEYCLOAK_MANAGEMENT_PORT": _free_port(),
        }
    )
    return env


def _compose_json(env: dict[str, str] | None = None) -> dict:
    result = subprocess.run(
        [
            "docker",
            "compose",
            "--project-name",
            "foundation-core-config-test",
            "--file",
            str(COMPOSE_FILE),
            "--profile",
            "test",
            "config",
            "--format",
            "json",
        ],
        cwd=REPO_ROOT,
        env=_compose_environment() if env is None else env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, "docker compose config failed"
    return json.loads(result.stdout)


def test_compose_digest_profile_network_port_volume_and_health_contract() -> None:
    document = _compose_json()
    services = document["services"]
    assert set(services) == {"postgres", "keycloak"}
    assert services["postgres"]["image"] == POSTGRES_IMAGE
    assert services["keycloak"]["image"] == KEYCLOAK_IMAGE
    assert services["postgres"]["profiles"] == ["test"]
    assert services["keycloak"]["profiles"] == ["test"]
    assert document["networks"]["core-internal"]["internal"] is True
    assert "foundation-postgres-data" in document["volumes"]
    assert set(services["postgres"]["networks"]) == {"core-internal", "core-postgres-edge"}
    assert set(services["keycloak"]["networks"]) == {"core-internal", "core-keycloak-edge"}
    for edge in ("core-postgres-edge", "core-keycloak-edge"):
        options = document["networks"][edge]["driver_opts"]
        assert options["com.docker.network.bridge.enable_ip_masquerade"] == "false"
        assert options["com.docker.network.bridge.enable_icc"] == "false"
    assert services["postgres"]["healthcheck"]["test"]
    assert services["keycloak"]["healthcheck"]["test"]
    assert services["keycloak"]["depends_on"]["postgres"]["condition"] == "service_healthy"
    for service in services.values():
        for mapping in service["ports"]:
            assert mapping["host_ip"] == "127.0.0.1"
    postgres_mounts = services["postgres"]["volumes"]
    assert any(item.get("target") == "/var/lib/postgresql/data" for item in postgres_mounts)
    assert any(item.get("target", "").startswith("/docker-entrypoint-initdb.d/") for item in postgres_mounts)
    assert services["keycloak"]["environment"]["KC_DB_URL_DATABASE"] == "foundation_keycloak"
    assert services["keycloak"]["environment"]["KC_DB_USERNAME"] == "foundation_keycloak"


def test_compose_nonempty_placeholder_passwords_are_accepted_and_preserved() -> None:
    env = _compose_environment()
    placeholders = {
        "FOUNDATION_BOOTSTRAP_PASSWORD": "CHANGE_ME_BOOTSTRAP_PASSWORD",
        "FOUNDATION_CORE_MIGRATOR_PASSWORD": "CHANGE_ME_MIGRATOR_PASSWORD",
        "FOUNDATION_CORE_APP_PASSWORD": "CHANGE_ME_APP_PASSWORD",
        "FOUNDATION_CORE_TRUST_PUBLISHER_PASSWORD": "CHANGE_ME_TRUST_PUBLISHER_PASSWORD",
        "FOUNDATION_KEYCLOAK_DB_PASSWORD": "CHANGE_ME_KEYCLOAK_DB_PASSWORD",
        "KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME": "CHANGE_ME_KEYCLOAK_ADMIN",
        "KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD": "CHANGE_ME_KEYCLOAK_ADMIN_PASSWORD",
    }
    env.update(placeholders)
    document = _compose_json(env)
    postgres_env = document["services"]["postgres"]["environment"]
    keycloak_env = document["services"]["keycloak"]["environment"]
    assert postgres_env["POSTGRES_PASSWORD"] == placeholders["FOUNDATION_BOOTSTRAP_PASSWORD"]
    assert postgres_env["FOUNDATION_CORE_MIGRATOR_PASSWORD"] == placeholders["FOUNDATION_CORE_MIGRATOR_PASSWORD"]
    assert postgres_env["FOUNDATION_CORE_APP_PASSWORD"] == placeholders["FOUNDATION_CORE_APP_PASSWORD"]
    assert (
        postgres_env["FOUNDATION_CORE_TRUST_PUBLISHER_PASSWORD"]
        == placeholders["FOUNDATION_CORE_TRUST_PUBLISHER_PASSWORD"]
    )
    assert keycloak_env["KC_DB_PASSWORD"] == placeholders["FOUNDATION_KEYCLOAK_DB_PASSWORD"]
    assert keycloak_env["KC_BOOTSTRAP_ADMIN_USERNAME"] == placeholders["KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME"]
    assert keycloak_env["KC_BOOTSTRAP_ADMIN_PASSWORD"] == placeholders["KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD"]


def test_compose_contains_no_floating_image_or_embedded_secret() -> None:
    text = COMPOSE_FILE.read_text(encoding="utf-8")
    assert POSTGRES_IMAGE in text
    assert KEYCLOAK_IMAGE in text
    assert ":latest" not in text
    for name in (
        "FOUNDATION_BOOTSTRAP_PASSWORD",
        "FOUNDATION_CORE_MIGRATOR_PASSWORD",
        "FOUNDATION_CORE_APP_PASSWORD",
        "FOUNDATION_CORE_TRUST_PUBLISHER_PASSWORD",
        "FOUNDATION_KEYCLOAK_DB_PASSWORD",
        "KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD",
    ):
        assert f"${{{name}:?" in text


def test_env_example_has_only_placeholders() -> None:
    values = {}
    for line in ENV_EXAMPLE.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        name, value = line.split("=", 1)
        values[name] = value
    expected = {
        "FOUNDATION_BOOTSTRAP_PASSWORD",
        "FOUNDATION_CORE_MIGRATOR_PASSWORD",
        "FOUNDATION_CORE_APP_PASSWORD",
        "FOUNDATION_CORE_TRUST_PUBLISHER_PASSWORD",
        "FOUNDATION_KEYCLOAK_DB_PASSWORD",
        "KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME",
        "KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD",
        "FOUNDATION_POSTGRES_PORT",
        "FOUNDATION_KEYCLOAK_HTTP_PORT",
        "FOUNDATION_KEYCLOAK_MANAGEMENT_PORT",
    }
    assert set(values) == expected
    assert all(value.startswith("CHANGE_ME_") for value in values.values())


def test_database_init_separates_core_and_keycloak_roles_and_databases() -> None:
    script = INIT_SCRIPT.read_text(encoding="utf-8")
    for role in (
        "foundation_migrator",
        "foundation_core_app",
        "foundation_trust_publisher",
        "foundation_keycloak",
    ):
        assert role in script
        assert "NOBYPASSRLS" in script
    assert "CREATE DATABASE foundation_core OWNER foundation_migrator" in script
    assert "CREATE DATABASE foundation_keycloak OWNER foundation_keycloak" in script
    assert "REVOKE ALL ON DATABASE foundation_core FROM foundation_keycloak" in script
    assert "REVOKE ALL ON DATABASE foundation_core FROM foundation_trust_publisher" in script
    assert "GRANT CONNECT ON DATABASE foundation_core TO foundation_trust_publisher" in script
    assert "REVOKE ALL ON DATABASE foundation_keycloak FROM foundation_core_app" in script
    assert "REVOKE ALL ON DATABASE foundation_keycloak FROM foundation_trust_publisher" in script
    assert INIT_SCRIPT.stat().st_mode & 0o111


def test_ci_provisions_an_isolated_trust_publisher_secret_and_exports_its_file() -> None:
    script = CI_SCRIPT.read_text(encoding="utf-8")
    assert 'TRUST_PUBLISHER_PASSWORD_FILE="$RUN_TMP/secrets/trust-publisher.pw"' in script
    assert 'FOUNDATION_CORE_TRUST_PUBLISHER_PASSWORD="$(cat "$TRUST_PUBLISHER_PASSWORD_FILE")"' in script
    assert 'export FOUNDATION_TEST_TRUST_PUBLISHER_PASSWORD_FILE="$TRUST_PUBLISHER_PASSWORD_FILE"' in script
    assert 'chmod 600 "$RUN_TMP/secrets"/*.pw' in script


_FAKE_DOCKER = r'''#!/bin/bash
set -u
printf '%s\n' "$*" >> "$CI_TEST_LOG"
if [[ "${1:-}" == "ps" ]]; then
  if [[ "${CI_TEST_FAIL_PROBE:-}" == "containers" ]]; then
    printf 'container-id-123\n'
    exit 23
  fi
  exit 0
fi
if [[ "${1:-}" == "volume" && "${2:-}" == "ls" ]]; then
  if [[ "${CI_TEST_FAIL_PROBE:-}" == "volumes" ]]; then
    printf 'volume-id-123\n'
    exit 23
  fi
  exit 0
fi
if [[ "${1:-}" == "network" && "${2:-}" == "ls" ]]; then
  if [[ "${CI_TEST_FAIL_PROBE:-}" == "networks" ]]; then
    printf 'network-id-123\n'
    exit 23
  fi
  exit 0
fi
action=""
for arg in "$@"; do
  case "$arg" in
    config|pull|up|down|port) action="$arg"; break ;;
  esac
done
if [[ "$action" == "config" ]]; then
  exec "$CI_TEST_REAL_DOCKER" "$@"
fi
case "$action" in
  pull|down|port)
    exit 0
    ;;
  up)
    if [[ "${CI_TEST_HOLD_UP:-}" == "1" ]]; then
      while :; do
        sleep 1
      done
    fi
    exit 17
    ;;
esac
exit 0
'''


def _write_executable(path: Path, contents: str) -> None:
    path.write_text(contents, encoding="utf-8")
    path.chmod(0o755)


def _ci_environment(
    tmp_path: Path,
    stub_dir: Path,
    extra: dict[str, str] | None = None,
) -> tuple[dict[str, str], Path]:
    run_tmp = tmp_path / "ci-tmp"
    run_tmp.mkdir()
    env = os.environ.copy()
    env["PATH"] = f"{stub_dir}:{env['PATH']}"
    env["TMPDIR"] = str(run_tmp)
    if REAL_DOCKER is not None:
        env["CI_TEST_REAL_DOCKER"] = REAL_DOCKER
    if extra:
        env.update(extra)
    return env, run_tmp


def test_ci_cleanup_trap_is_registered_before_temporary_directory_setup(tmp_path: Path) -> None:
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    _write_executable(stub_dir / "chmod", "#!/bin/bash\nexit 42\n")
    env, run_tmp = _ci_environment(tmp_path, stub_dir)
    result = subprocess.run(
        [str(BASH_BIN), str(CI_SCRIPT), "--skip-sync"],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=15,
    )
    assert result.returncode == 42
    assert list(run_tmp.iterdir()) == []


@pytest.mark.parametrize(
    ("probe", "resource", "resource_id"),
    (
        ("containers", "container", "container-id-123"),
        ("volumes", "volume", "volume-id-123"),
        ("networks", "network", "network-id-123"),
    ),
)
def test_ci_cleanup_treats_failed_docker_probe_as_failure_and_keeps_ids(
    tmp_path: Path,
    probe: str,
    resource: str,
    resource_id: str,
) -> None:
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    _write_executable(stub_dir / "docker", _FAKE_DOCKER)
    log_file = tmp_path / "docker-calls.log"
    env, run_tmp = _ci_environment(
        tmp_path,
        stub_dir,
        {"CI_TEST_LOG": str(log_file), "CI_TEST_FAIL_PROBE": probe},
    )
    result = subprocess.run(
        [str(BASH_BIN), str(CI_SCRIPT), "--skip-sync"],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
        timeout=15,
    )
    assert result.returncode == 1
    assert f"Core CI cleanup failed: scoped {probe} remain: {resource_id}" in result.stderr
    assert f"Core CI cleanup failed: {resource} residual probe exited 23" in result.stderr
    calls = log_file.read_text(encoding="utf-8")
    assert " down --volumes --remove-orphans" in calls
    assert "ps -aq --filter label=com.docker.compose.project=" in calls
    assert "volume ls -q --filter label=com.docker.compose.project=" in calls
    assert "network ls -q --filter label=com.docker.compose.project=" in calls
    assert "FOUNDATION_BOOTSTRAP_PASSWORD" not in calls
    assert "FOUNDATION_CORE_TRUST_PUBLISHER_PASSWORD" not in calls
    assert list(run_tmp.iterdir()) == []


@pytest.mark.parametrize(
    ("signal_number", "expected_exit"),
    (
        (signal.SIGINT, 130),
        (signal.SIGTERM, 143),
        (signal.SIGHUP, 129),
    ),
)
def test_ci_signal_traps_run_cleanup_and_preserve_exit_code(
    tmp_path: Path,
    signal_number: int,
    expected_exit: int,
) -> None:
    stub_dir = tmp_path / "bin"
    stub_dir.mkdir()
    _write_executable(stub_dir / "docker", _FAKE_DOCKER)
    log_file = tmp_path / "docker-calls.log"
    env, run_tmp = _ci_environment(
        tmp_path,
        stub_dir,
        {"CI_TEST_LOG": str(log_file), "CI_TEST_HOLD_UP": "1"},
    )
    process = subprocess.Popen(
        [str(BASH_BIN), str(CI_SCRIPT), "--skip-sync"],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    deadline = time.monotonic() + 10
    try:
        while time.monotonic() < deadline:
            if log_file.exists() and " up --detach --wait " in log_file.read_text(encoding="utf-8"):
                break
            if process.poll() is not None:
                stdout, stderr = process.communicate()
                pytest.fail(f"ci.sh exited before its up step: {process.returncode}\n{stdout}\n{stderr}")
            time.sleep(0.05)
        else:
            pytest.fail("ci.sh did not reach its up step before timeout")
        os.killpg(process.pid, signal_number)
        stdout, stderr = process.communicate(timeout=15)
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
    assert process.returncode == expected_exit, f"stdout={stdout}\nstderr={stderr}"
    calls = log_file.read_text(encoding="utf-8")
    assert " down --volumes --remove-orphans" in calls
    assert list(run_tmp.iterdir()) == []


def _fetch(url: str) -> dict:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=15) as response:
        assert response.status == 200
        return json.load(response)


def test_live_keycloak_health_oidc_discovery_and_public_jwks() -> None:
    management_port = os.environ.get("FOUNDATION_TEST_KEYCLOAK_MANAGEMENT_PORT")
    http_port = os.environ.get("FOUNDATION_TEST_KEYCLOAK_HTTP_PORT")
    if not management_port or not http_port:
        pytest.fail("real Keycloak smoke requires the Core CI test stack")
    health = _fetch(f"http://127.0.0.1:{management_port}/health/ready")
    assert health["status"] == "UP"
    issuer = f"http://127.0.0.1:{http_port}/realms/master"
    discovery = _fetch(f"{issuer}/.well-known/openid-configuration")
    assert discovery["issuer"] == issuer
    assert discovery["jwks_uri"].startswith(f"http://127.0.0.1:{http_port}/")
    jwks = _fetch(discovery["jwks_uri"])
    assert jwks["keys"]
    for key in jwks["keys"]:
        assert key["kty"] == "RSA"
        assert key.get("kid")
        assert not ({"d", "p", "q", "dp", "dq", "qi"} & set(key))
