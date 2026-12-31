from __future__ import annotations

import json
import os
from pathlib import Path

import pytest


AUDIENCE = "https://foundation-api.foundation.test"
ISSUER = "http://127.0.0.1:8080/realms/foundation-t15"


def protected_file(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def valid_pin(trust_domain: str = "trust-t15") -> dict[str, object]:
    return {
        "trust_domain": trust_domain,
        "root_id": "root-example",
        "min_root_revision": "1",
        "root_digest": "sha256:" + "a" * 64,
        "public_key_jwk": {"kty": "OKP", "crv": "Ed25519", "x": "A" * 43},
        "public_key_thumbprint": "A" * 43,
    }


def base_env(tmp_path: Path, *, pin: dict[str, object] | None = None) -> dict[str, str]:
    pin_path = protected_file(
        tmp_path / "root-pin.json", json.dumps(pin if pin is not None else valid_pin())
    )
    password_path = protected_file(tmp_path / "db.pw", "correct-horse-battery-staple")
    return {
        "FOUNDATION_API_PROFILE": "isolated-test",
        "FOUNDATION_API_BIND_HOST": "127.0.0.1",
        "FOUNDATION_API_PORT": "18080",
        "FOUNDATION_API_TENANT_ID": "tenant-t15-test",
        "FOUNDATION_API_API_AUDIENCE": AUDIENCE,
        "FOUNDATION_API_ADMIN_CLIENT_IDS": "admin-client,admin-client-2",
        "FOUNDATION_API_TRUST_DOMAIN": "trust-t15",
        "FOUNDATION_API_ROOT_PIN_FILE": str(pin_path),
        "FOUNDATION_API_MIN_TRUST_REVISION": "1",
        "FOUNDATION_API_REQUEST_TIMEOUT_MS": "5000",
        "FOUNDATION_OIDC_ISSUER": ISSUER,
        "FOUNDATION_OIDC_ALLOWED_AUDIENCES": AUDIENCE,
        "FOUNDATION_OIDC_JWKS_URL": f"{ISSUER}/protocol/openid-connect/certs",
        "FOUNDATION_OIDC_TIMEOUT_SECONDS": "2.0",
        "FOUNDATION_DB_HOST": "127.0.0.1",
        "FOUNDATION_DB_PORT": "5432",
        "FOUNDATION_DB_NAME": "foundation_core",
        "FOUNDATION_DB_USER": "foundation_core_app",
        "FOUNDATION_DB_PASSWORD_FILE": str(password_path),
        "FOUNDATION_DB_SSLMODE": "disable",
        "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "10",
        "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": "60000",
    }


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    return base_env(tmp_path)
