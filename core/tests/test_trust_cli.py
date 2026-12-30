from __future__ import annotations

import json
import os
import re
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
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = REPOSITORY_ROOT / "core" / "examples" / "trust" / "publish_bundle.py"
EXAMPLE_README = EXAMPLE.with_name("README.md")
DOCUMENTED_EXAMPLE_COMMAND = (
    "uv",
    "run",
    "--project",
    "core",
    "--frozen",
    "python",
    "core/examples/trust/publish_bundle.py",
)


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


def test_cli_bundle_reports_missing_revision_and_persisted_document(
    trust_stack,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    trust = initial_trust(tmp_path)
    for key, value in _config_env(trust_stack, reader=True).items():
        monkeypatch.setenv(key, value)
    argv = [
        "bundle",
        "--trust-domain",
        trust.trust_domain,
        "--trust-scope",
        "GLOBAL",
        "--trust-revision",
        "1",
        "--effective-time",
        EFFECTIVE_TIME,
    ]

    assert main(argv) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    missing = json.loads(captured.out)
    assert set(missing) == {
        "status",
        "operation",
        "trust_domain",
        "trust_scope",
        "tenant_id",
        "trust_revision",
        "bundle",
    }
    assert missing == {
        "status": "ok",
        "operation": "bundle",
        "trust_domain": trust.trust_domain,
        "trust_scope": "GLOBAL",
        "tenant_id": None,
        "trust_revision": 1,
        "bundle": None,
    }

    trust_stack.service.publish_bundle(
        bundle_body=trust.body,
        signers=[trust.content_signer],
        pin=trust.pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )
    stored = trust_stack.service.get_bundle(
        trust_domain=trust.trust_domain,
        trust_scope="GLOBAL",
        tenant_id=None,
        trust_revision=1,
        effective_now=TRUST_NOW,
    )
    assert stored is not None

    assert main(argv) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    present = json.loads(captured.out)
    assert present["status"] == "ok" and present["operation"] == "bundle"
    assert present["bundle"] == stored.document
    assert canonicalize(present["bundle"]) == stored.canonical_bytes


@pytest.mark.parametrize(
    ("scope_args", "message_fragment"),
    [
        (
            ["--trust-scope", "GLOBAL", "--trust-revision", "01"],
            "--trust-revision must be a canonical uint64 decimal",
        ),
        (
            ["--trust-scope", "GLOBAL", "--trust-revision", "18446744073709551616"],
            "--trust-revision is outside uint64",
        ),
        (
            ["--trust-scope", "GLOBAL", "--trust-revision", "1", "--tenant-id", "tenant-a"],
            "--tenant-id is forbidden for GLOBAL scope",
        ),
        (
            ["--trust-scope", "TENANT", "--trust-revision", "1"],
            "--tenant-id is required for TENANT scope",
        ),
    ],
)
def test_cli_bundle_argument_errors_use_json_envelope(
    trust_stack,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    scope_args: list[str],
    message_fragment: str,
) -> None:
    trust = initial_trust(tmp_path)
    for key, value in _config_env(trust_stack, reader=True).items():
        monkeypatch.setenv(key, value)

    assert main(
        [
            "bundle",
            "--trust-domain",
            trust.trust_domain,
            *scope_args,
            "--effective-time",
            EFFECTIVE_TIME,
        ]
    ) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    error = json.loads(captured.err)
    assert set(error) == {"status", "error", "message"}
    assert error["status"] == "error" and error["error"] == "configuration_error"
    assert message_fragment in error["message"]
    assert _bundle_count(trust_stack) == 0


def test_cli_bundle_requires_app_reader_role(
    trust_stack,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    trust = initial_trust(tmp_path)
    for key, value in _config_env(trust_stack).items():
        monkeypatch.setenv(key, value)

    assert main(
        [
            "bundle",
            "--trust-domain",
            trust.trust_domain,
            "--trust-scope",
            "GLOBAL",
            "--trust-revision",
            "1",
        ]
    ) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    error = json.loads(captured.err)
    assert error["error"] == "configuration_error"
    assert error["message"] == "bundle reads require FOUNDATION_DB_USER=foundation_core_app"
    assert _bundle_count(trust_stack) == 0


def test_cli_bundle_missing_revision_is_argparse_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as missing:
        main(["bundle", "--trust-domain", "foundation-main", "--trust-scope", "GLOBAL"])
    assert missing.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "--trust-revision" in captured.err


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


def test_cli_json_input_fifo_fails_immediately_with_configuration_error(tmp_path: Path) -> None:
    fifo = tmp_path / "bundle.fifo"
    os.mkfifo(fifo, 0o600)
    fifo.chmod(0o600)
    assert (fifo.stat().st_mode & 0o777) == 0o600
    pin_file = _write_json(tmp_path / "unused-pin.json", {}, 0o600)
    env = os.environ.copy()
    env["FOUNDATION_TRUST_PROFILE"] = "isolated-local"
    child = (
        "import sys; "
        "from foundation_core.trust_cli import main; "
        "raise SystemExit(main(sys.argv[1:]))"
    )
    try:
        completed = subprocess.run(
            [
                sys.executable,
                "-c",
                child,
                "validate",
                "--bundle-file",
                str(fifo),
                "--pin-file",
                str(pin_file),
            ],
            cwd=REPOSITORY_ROOT,
            env=env,
            text=True,
            capture_output=True,
            timeout=5,
        )
    except subprocess.TimeoutExpired:
        pytest.fail("CLI blocked while opening a FIFO instead of rejecting it")
    assert completed.returncode == 2
    assert completed.stdout == ""
    error = json.loads(completed.stderr)
    assert error["status"] == "error" and error["error"] == "configuration_error"
    assert "regular file" in error["message"]


def test_trust_example_readme_uses_the_declared_uv_project_entry() -> None:
    assert EXAMPLE.is_file()
    readme = EXAMPLE_README.read_text(encoding="utf-8")
    assert "uv sync --project core --frozen" in readme
    assert " ".join(DOCUMENTED_EXAMPLE_COMMAND) in readme
    assert re.search(
        r"^python3?\s+core/examples/trust/publish_bundle\.py",
        readme,
        flags=re.MULTILINE,
    ) is None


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
            *DOCUMENTED_EXAMPLE_COMMAND,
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
        cwd=REPOSITORY_ROOT,
        text=True,
        capture_output=True,
        timeout=60,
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
