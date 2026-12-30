from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from foundation_contract.jsonio import canonicalize
from foundation_core.trust import TrustError
from foundation_core.trust_cli import main

from trust_support import TRUST_NOW, initial_trust, trust_stack


EFFECTIVE_TIME = "2026-12-30T12:00:00.000Z"
EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "trust" / "publish_bundle.py"


def _config_env(stack, *, reader: bool = False) -> dict[str, str]:
    db = stack.reader.db if reader else stack.publisher.db
    profile = stack.publisher.profile
    return {
        "FOUNDATION_DB_HOST": db.db_host,
        "FOUNDATION_DB_PORT": str(db.db_port),
        "FOUNDATION_DB_NAME": db.db_name,
        "FOUNDATION_DB_USER": db.db_user,
        "FOUNDATION_DB_PASSWORD_FILE": str(db.db_password_file),
        "FOUNDATION_DB_SSLMODE": db.db_sslmode,
        "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": str(db.connect_timeout_seconds),
        "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": str(db.statement_timeout_ms),
        "FOUNDATION_MIGRATIONS_DIR": str(db.migrations_dir),
        "FOUNDATION_TRUST_PROFILE": profile,
        "FOUNDATION_TRUST_READER_PASSWORD_FILE": str(stack.reader.db.db_password_file),
    }


def _write_json(path: Path, value: Any, mode: int = 0o644) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    path.chmod(mode)
    return path


def _bundle_count(stack) -> int:
    admin = stack.real_database.admin_connection(stack.real_database.db_name)
    try:
        return int(admin.execute("SELECT count(*) FROM foundation_trust.trust_bundles").fetchone()[0])
    finally:
        admin.close()


def test_cli_publish_validate_head_and_replay_are_stable_json(
    trust_stack,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    trust = initial_trust(tmp_path)
    body_file = _write_json(tmp_path / "body.json", trust.body)
    pin_file = _write_json(tmp_path / "pin.json", trust.pin, 0o600)
    for key, value in _config_env(trust_stack).items():
        monkeypatch.setenv(key, value)

    assert main(
        [
            "publish",
            "--bundle-body-file",
            str(body_file),
            "--pin-file",
            str(pin_file),
            "--signer-file",
            str(trust.content_key.path),
            "--signer-kid",
            trust.kid,
            "--effective-time",
            EFFECTIVE_TIME,
        ]
    ) == 0
    output = json.loads(capsys.readouterr().out)
    assert set(output) == {
        "status",
        "operation",
        "trust_domain",
        "trust_scope",
        "tenant_id",
        "trust_revision",
        "content_digest",
        "verified_kid",
        "head_changed",
        "replayed",
    }
    assert output["status"] == "ok" and output["head_changed"] is True

    assert main(
        [
            "publish",
            "--bundle-body-file",
            str(body_file),
            "--pin-file",
            str(pin_file),
            "--signer-file",
            str(trust.content_key.path),
            "--signer-kid",
            trust.kid,
            "--effective-time",
            EFFECTIVE_TIME,
        ]
    ) == 0
    replay = json.loads(capsys.readouterr().out)
    assert replay["replayed"] is True and replay["head_changed"] is False

    stored = trust_stack.service.get_bundle(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
        trust_revision=1,
        effective_now=TRUST_NOW,
    )
    assert stored is not None
    bundle_file = _write_json(tmp_path / "bundle.json", stored.document)
    assert main(
        [
            "validate",
            "--bundle-file",
            str(bundle_file),
            "--pin-file",
            str(pin_file),
            "--effective-time",
            EFFECTIVE_TIME,
        ]
    ) == 0
    validated = json.loads(capsys.readouterr().out)
    assert validated["status"] == "ok" and validated["verified_kid"] == trust.kid

    for key, value in _config_env(trust_stack, reader=True).items():
        monkeypatch.setenv(key, value)
    assert main(
        [
            "head",
            "--trust-domain",
            trust.trust_domain,
            "--trust-scope",
            "GLOBAL",
        ]
    ) == 0
    head = json.loads(capsys.readouterr().out)
    assert head["head"]["trust_revision"] == 1


def test_cli_bad_or_unprotected_pin_fails_without_side_effects(
    trust_stack,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    trust = initial_trust(tmp_path)
    body_file = _write_json(tmp_path / "body.json", trust.body)
    bad_pin = dict(trust.pin)
    bad_pin.pop("public_key_thumbprint")
    bad_file = _write_json(tmp_path / "bad-pin.json", bad_pin, 0o600)
    for key, value in _config_env(trust_stack).items():
        monkeypatch.setenv(key, value)

    assert main(
        [
            "publish",
            "--bundle-body-file",
            str(body_file),
            "--pin-file",
            str(bad_file),
            "--signer-file",
            str(trust.content_key.path),
            "--signer-kid",
            trust.kid,
            "--effective-time",
            EFFECTIVE_TIME,
        ]
    ) == 1
    error = json.loads(capsys.readouterr().err)
    assert error["error"] == "integrity_error"
    assert _bundle_count(trust_stack) == 0

    unsafe_file = _write_json(tmp_path / "unsafe-pin.json", trust.pin, 0o640)
    assert main(
        [
            "publish",
            "--bundle-body-file",
            str(body_file),
            "--pin-file",
            str(unsafe_file),
            "--signer-file",
            str(trust.content_key.path),
            "--signer-kid",
            trust.kid,
            "--effective-time",
            EFFECTIVE_TIME,
        ]
    ) == 2
    unsafe = json.loads(capsys.readouterr().err)
    assert unsafe["error"] == "configuration_error"
    assert "BEGIN PRIVATE KEY" not in json.dumps(unsafe)
    assert _bundle_count(trust_stack) == 0

    with pytest.raises(SystemExit) as missing:
        main(
            [
                "publish",
                "--bundle-body-file",
                str(body_file),
                "--signer-file",
                str(trust.content_key.path),
                "--signer-kid",
                trust.kid,
            ]
        )
    assert missing.value.code == 2
    assert _bundle_count(trust_stack) == 0


def test_executable_example_runs_through_real_cli_database_and_ed25519(
    trust_stack,
    tmp_path: Path,
) -> None:
    trust = initial_trust(tmp_path)
    body_file = _write_json(tmp_path / "example-body.json", trust.body)
    pin_file = _write_json(tmp_path / "example-pin.json", trust.pin, 0o600)
    env = os.environ.copy()
    env.update(_config_env(trust_stack))
    completed = subprocess.run(
        [
            sys.executable,
            str(EXAMPLE),
            "--bundle-body-file",
            str(body_file),
            "--pin-file",
            str(pin_file),
            "--signer-file",
            str(trust.content_key.path),
            "--signer-kid",
            trust.kid,
            "--effective-time",
            EFFECTIVE_TIME,
        ],
        env=env,
        cwd=tmp_path,
        text=True,
        capture_output=True,
        timeout=30,
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["status"] == "ok"
    stored = trust_stack.service.get_bundle(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
        trust_revision=1,
        effective_now=TRUST_NOW,
    )
    assert stored is not None
    assert canonicalize(stored.document) == stored.canonical_bytes
    assert "BEGIN PRIVATE KEY" not in completed.stdout + completed.stderr
