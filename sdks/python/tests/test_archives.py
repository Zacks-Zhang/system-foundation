from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path


def _assert_isolated(names: list[str]) -> None:
    forbidden = ("conformance", "generator", "foundation_contract", "test", "fixture", "private_key")
    # S06 contract artifacts whose mandated names contain the substring "test"
    # (at-test-ation); the exemption is exact per archive path, every other
    # path carrying "test" is still rejected.
    allowed = {
        "foundation_sdk/_generated/schemas/attestation-request.json",
        "foundation_sdk/_generated/schemas/policy-attestation.json",
            "foundation_sdk/_generated/schemas/fence-attestation.json",
        "foundation_sdk-0.1.0/src/foundation_sdk/_generated/schemas/attestation-request.json",
        "foundation_sdk-0.1.0/src/foundation_sdk/_generated/schemas/policy-attestation.json",
            "foundation_sdk-0.1.0/src/foundation_sdk/_generated/schemas/fence-attestation.json",
    }
    assert not [name for name in names if name not in allowed and any(part in name.lower() for part in forbidden)]
    assert not [name for name in names if name.endswith((".pyc", ".pyo"))]


def _run(command: list[str], *, cwd: Path, env: dict[str, str] | None = None) -> None:
    completed = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr


def _install_and_probe_sdk(
    artifact: Path,
    target: Path,
    run_dir: Path,
) -> None:
    uv = shutil.which("uv")
    assert uv is not None
    target.mkdir()
    _run(
        [
            uv,
            "pip",
            "install",
            "--python",
            sys.executable,
            "--no-deps",
            "--target",
            str(target),
            str(artifact),
        ],
        cwd=artifact.parent,
    )
    run_dir.mkdir()
    probe = """
import sys
from pathlib import Path

import foundation_sdk
import foundation_sdk.policy as policy

target = Path(sys.argv[1]).resolve()
assert Path(foundation_sdk.__file__).resolve().is_relative_to(target)
assert Path(policy.__file__).resolve().is_relative_to(target)
assert not hasattr(policy, "_TEST_RUNTIME_FAULT")
assert "test_only_policy_fault" not in sys.modules
result = foundation_sdk.execute_policy_operation(b"{}")
assert result["accepted"] is False, result
assert result["error_code"] == "invalid_request", result
assert result["operation"] == "unknown", result
"""
    env = dict(
        os.environ,
        PYTHONPATH=str(target),
        PYTHONDONTWRITEBYTECODE="1",
    )
    _run([sys.executable, "-c", probe, str(target)], cwd=run_dir, env=env)


def test_built_archives_exclude_development_and_test_material(
    repository_root: Path, tmp_path: Path, vectors: dict[str, dict]
) -> None:
    subprocess.run(
        [sys.executable, "-m", "build", "--outdir", str(tmp_path), str(repository_root / "sdks/python")],
        cwd=repository_root,
        check=True,
        capture_output=True,
    )
    wheel = next(tmp_path.glob("*.whl"))
    sdist = next(tmp_path.glob("*.tar.gz"))
    with zipfile.ZipFile(wheel) as archive:
        wheel_names = archive.namelist()
        wheel_files = {
            name: archive.read(name)
            for name in wheel_names
            if not name.endswith("/")
        }
        wheel_contents = list(wheel_files.values())
        metadata_name = next(name for name in wheel_names if name.endswith(".dist-info/METADATA"))
        metadata = archive.read(metadata_name).decode("utf-8")
    with tarfile.open(sdist) as archive:
        sdist_names = archive.getnames()
        sdist_files = {
            name: archive.extractfile(name).read()
            for name in sdist_names
            if archive.getmember(name).isfile()
        }
        sdist_contents = list(sdist_files.values())
    _assert_isolated(wheel_names)
    _assert_isolated(sdist_names)
    assert "foundation_sdk/conformance_probe.py" not in wheel_names
    assert "foundation_sdk/_generated/catalog.json" in wheel_names
    assert "foundation_sdk/_generated/types.py" in wheel_names
    assert "foundation_sdk/workload_jws.py" in wheel_names
    wheel_policy = wheel_files["foundation_sdk/policy.py"]
    sdist_policy = sdist_files["foundation_sdk-0.1.0/src/foundation_sdk/policy.py"]
    for policy_source in (wheel_policy, sdist_policy):
        assert b"_TEST_RUNTIME_FAULT" not in policy_source
        assert b"create_policy_operation_dispatcher" in policy_source
    assert "Requires-Dist: cryptography==46.0.3" in metadata
    assert "Requires-Dist: rfc8785==0.1.4" in metadata
    assert "Requires-Dist: jsonschema==4.26.0" in metadata
    assert "Requires-Dist: rfc3986-validator==0.1.1" in metadata
    assert "Requires-Dist: pytest" not in metadata
    assert "Requires-Dist: build" not in metadata
    assert "foundation-sdk-generator" not in metadata

    sign_input = vectors["workload.jws.golden.sign-one"]["input"]
    trust = vectors["workload.jws.golden.verify-one"]["input"]["test_only_trust"]
    forbidden_content = {
        sign_input["test_only_private_jwk"]["d"],
        trust["profile"],
        str(repository_root),
        "contract/generated",
        "foundation_contract",
        *(key["root_id"] for key in trust["keys"]),
        *(key["kid"] for key in trust["keys"]),
        *(key["public_key_jwk"]["x"] for key in trust["keys"]),
        "_TEST_RUNTIME_FAULT",
        "test_only_policy_fault",
        "test-only-policy-fault",
    }
    for contents in (wheel_contents, sdist_contents):
        assert not [
            marker
            for marker in forbidden_content
            if any(marker.encode("utf-8") in content for content in contents)
        ]

    _install_and_probe_sdk(
        wheel,
        tmp_path / "wheel-install",
        tmp_path / "wheel-run",
    )
    _install_and_probe_sdk(
        sdist,
        tmp_path / "sdist-install",
        tmp_path / "sdist-run",
    )
