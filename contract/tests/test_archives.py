from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]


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


def _probe_extracted_sdist(source_root: Path, run_dir: Path) -> None:
    run_dir.mkdir()
    source = """
import json
import sys
from pathlib import Path

import foundation_contract
import foundation_contract.policy as policy

source_root = Path(sys.argv[1]).resolve()
assert Path(foundation_contract.__file__).resolve().is_relative_to(source_root)
assert Path(policy.__file__).resolve().is_relative_to(source_root)
assert not hasattr(policy, "_TEST_RUNTIME_FAULT")
assert "test_only_policy_fault" not in sys.modules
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
"""
    env = dict(
        os.environ,
        PYTHONPATH=str(source_root / "src"),
        PYTHONDONTWRITEBYTECODE="1",
    )
    _run([sys.executable, "-c", source, str(source_root / "src")], cwd=run_dir, env=env)


def test_built_archives_exclude_runtime_fault_state(tmp_path: Path) -> None:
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

    # UNCOVERED: the Contract wheel on fixed main omits contract/generated and is
    # content-audited only. The extracted sdist retains src/ + generated/ and
    # executes the public entry from that exact source layout; it is not claimed
    # to be an installed package.
    extracted = tmp_path / "contract-sdist"
    extracted.mkdir()
    with tarfile.open(sdist) as archive:
        archive.extractall(extracted, filter="data")
    sdist_root = extracted / sdist_root_name
    assert (sdist_root / "generated/catalog.json").is_file()
    assert (sdist_root / "src/foundation_contract/policy.py").is_file()
    _probe_extracted_sdist(sdist_root, tmp_path / "contract-sdist-run")
