from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import urllib.request
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = REPO_ROOT / "core/deploy/compose.yaml"
ENV_EXAMPLE = REPO_ROOT / "core/deploy/.env.example"
INIT_SCRIPT = REPO_ROOT / "core/deploy/postgres-init/01-create-roles-and-databases.sh"
POSTGRES_IMAGE = "docker.io/library/postgres:17.12@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57"
KEYCLOAK_IMAGE = "quay.io/keycloak/keycloak:26.8.4@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165"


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
            "FOUNDATION_KEYCLOAK_DB_PASSWORD": secrets.token_urlsafe(24),
            "KEYCLOAK_BOOTSTRAP_ADMIN_USERNAME": f"admin-{secrets.token_hex(4)}",
            "KEYCLOAK_BOOTSTRAP_ADMIN_PASSWORD": secrets.token_urlsafe(24),
            "FOUNDATION_POSTGRES_PORT": _free_port(),
            "FOUNDATION_KEYCLOAK_HTTP_PORT": _free_port(),
            "FOUNDATION_KEYCLOAK_MANAGEMENT_PORT": _free_port(),
        }
    )
    return env


def _compose_json() -> dict:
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
        env=_compose_environment(),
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


def test_compose_contains_no_floating_image_or_embedded_secret() -> None:
    text = COMPOSE_FILE.read_text(encoding="utf-8")
    assert POSTGRES_IMAGE in text
    assert KEYCLOAK_IMAGE in text
    assert ":latest" not in text
    for name in (
        "FOUNDATION_BOOTSTRAP_PASSWORD",
        "FOUNDATION_CORE_MIGRATOR_PASSWORD",
        "FOUNDATION_CORE_APP_PASSWORD",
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
    for role in ("foundation_migrator", "foundation_core_app", "foundation_keycloak"):
        assert role in script
        assert "NOBYPASSRLS" in script
    assert "CREATE DATABASE foundation_core OWNER foundation_migrator" in script
    assert "CREATE DATABASE foundation_keycloak OWNER foundation_keycloak" in script
    assert "REVOKE ALL ON DATABASE foundation_core FROM foundation_keycloak" in script
    assert "REVOKE ALL ON DATABASE foundation_keycloak FROM foundation_core_app" in script
    assert INIT_SCRIPT.stat().st_mode & 0o111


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
