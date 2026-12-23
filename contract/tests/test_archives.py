from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
GENERATED = REPOSITORY / "contract" / "generated"


def _clean_environment() -> dict[str, str]:
    env = dict(os.environ)
    for key in ("PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV"):
        env.pop(key, None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    return env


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


def _assert_production_policy(contents: bytes) -> None:
    assert b"_TEST_RUNTIME_FAULT" not in contents
    assert b"create_policy_operation_dispatcher" in contents


def _generated_bytes() -> dict[str, bytes]:
    return {
        path.relative_to(GENERATED).as_posix(): path.read_bytes()
        for path in sorted(GENERATED.rglob("*"))
        if path.is_file()
    }


def _installed_generated_bytes(files: dict[str, bytes], prefix: str) -> dict[str, bytes]:
    return {
        name[len(prefix) :]: contents
        for name, contents in files.items()
        if name.startswith(prefix)
    }


def _probe_installed(python: Path, run_dir: Path) -> None:
    source = r"""
import json
import os
import sys
from pathlib import Path

import foundation_contract
from foundation_contract import context_envelope, identity_context, manifest, policy, semantics

package_root = Path(foundation_contract.__file__).resolve().parent
assert package_root.is_relative_to(Path(sys.prefix).resolve())
assert not Path.cwd().joinpath("contract").exists()
assert not os.environ.get("PYTHONPATH")
assert not hasattr(policy, "_TEST_RUNTIME_FAULT")
assert "test_only_policy_fault" not in sys.modules

catalogs = {
    "policy": policy._catalog(),
    "semantics": semantics._catalog(None),
    "context_envelope": context_envelope._catalog(None),
    "identity_context": identity_context._catalog(None),
    "manifest": manifest._catalog(None),
}
assert all(isinstance(value, dict) and value["artifacts"] for value in catalogs.values())
for artifact in catalogs["semantics"]["artifacts"]:
    assert package_root.joinpath("generated", *artifact["path"].split("/")).is_file()

assert semantics._schema("Problem", None)["title"] == "Problem"
assert context_envelope._schema("ContextEnvelope", None)["title"] == "ContextEnvelope"
assert identity_context._schema("ActorContext", None)["title"] == "ActorContext"
assert manifest._schema("Manifest", None)["title"] == "Manifest"
assert policy._schema("PolicyOperationRequest")["title"] == "PolicyOperationRequest"

assert semantics.problem_details("invalid_request", request_id="req_installed")["body"]["error_code"] == "invalid_request"
assert context_envelope.semantic_headers_digest({}).startswith("sha256:")

raw = json.dumps(
    {
        "operation": "policy_scope_validate",
        "value": {
            "scope_type": "GLOBAL",
            "tenant_id": None,
            "caller_id": None,
            "scope_key": "global",
        },
    },
    separators=(",", ":"),
).encode()
result = foundation_contract.execute_policy_operation(raw)
assert result["accepted"] is True, result
assert result["operation"] == "policy_scope_validate"
print(json.dumps({"package_root": str(package_root), "result": result}, sort_keys=True))
"""
    _run(
        [str(python), "-c", source],
        cwd=run_dir,
        env=_clean_environment(),
    )


def _install_artifact(uv: str, artifact: Path, venv: Path, run_dir: Path) -> Path:
    _run([uv, "venv", "--python", sys.executable, "--seed", "--clear", str(venv)], cwd=run_dir, env=_clean_environment())
    python = venv / "bin" / "python"
    _run(
        [uv, "pip", "install", "--python", str(python), "--no-cache", str(artifact)],
        cwd=run_dir,
        env=_clean_environment(),
    )
    return python


def test_built_archives_package_generated_resources_for_installed_runs(tmp_path: Path) -> None:
    uv = shutil.which("uv")
    assert uv is not None
    dist = tmp_path / "contract-dist"
    dist.mkdir()
    _run(
        [
            uv,
            "build",
            "--project",
            str(REPOSITORY / "contract"),
            "--out-dir",
            str(dist),
        ],
        cwd=REPOSITORY,
        env=_clean_environment(),
    )
    wheel = next(dist.glob("*.whl"))
    sdist = next(dist.glob("*.tar.gz"))

    with zipfile.ZipFile(wheel) as archive:
        wheel_names = archive.namelist()
        wheel_files = {
            name: archive.read(name)
            for name in wheel_names
            if not name.endswith("/")
        }
    with tarfile.open(sdist) as archive:
        sdist_names = archive.getnames()
        sdist_files = {
            member.name: archive.extractfile(member).read()
            for member in archive.getmembers()
            if member.isfile()
        }
    sdist_root_name = sdist_names[0].split("/", 1)[0]

    for names in (wheel_names, sdist_names):
        assert not [
            name
            for name in names
            if "test_only_policy_fault" in name.lower()
            or "test-only-policy-fault" in name.lower()
        ]

    wheel_policy = wheel_files["foundation_contract/policy.py"]
    sdist_policy = sdist_files[f"{sdist_root_name}/src/foundation_contract/policy.py"]
    _assert_production_policy(wheel_policy)
    _assert_production_policy(sdist_policy)
    production_files = [
        contents
        for name, contents in wheel_files.items()
        if name.startswith("foundation_contract/")
    ] + [
        contents
        for name, contents in sdist_files.items()
        if "/src/foundation_contract/" in name
    ]
    assert all(b"_TEST_RUNTIME_FAULT" not in contents for contents in production_files)

    generated = _generated_bytes()
    assert not (REPOSITORY / "contract/src/foundation_contract/generated").exists()
    assert _installed_generated_bytes(wheel_files, "foundation_contract/generated/") == generated
    assert _installed_generated_bytes(sdist_files, f"{sdist_root_name}/generated/") == generated

    extracted = tmp_path / "sdist-build-source"
    extracted.mkdir()
    with tarfile.open(sdist) as archive:
        archive.extractall(extracted, filter="data")
    sdist_root = extracted / sdist_root_name
    derived_dist = tmp_path / "sdist-derived-wheel"
    derived_dist.mkdir()
    _run(
        [uv, "build", "--project", str(sdist_root), "--out-dir", str(derived_dist)],
        cwd=tmp_path,
        env=_clean_environment(),
    )
    derived_wheel = next(derived_dist.glob("*.whl"))
    with zipfile.ZipFile(derived_wheel) as archive:
        derived_files = {
            name: archive.read(name)
            for name in archive.namelist()
            if not name.endswith("/")
        }
    assert _installed_generated_bytes(derived_files, "foundation_contract/generated/") == generated

    install_root = tmp_path / "isolated-installs"
    install_root.mkdir()
    wheel_python = _install_artifact(uv, wheel, install_root / "wheel-venv", install_root)
    _probe_installed(wheel_python, install_root)
    sdist_python = _install_artifact(uv, sdist, install_root / "sdist-venv", install_root)
    _probe_installed(sdist_python, install_root)
