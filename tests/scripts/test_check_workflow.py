from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
VALIDATOR = Path("scripts/check_workflow.py")
WORKFLOWS = (
    Path(".github/workflows/ci.yml"),
    Path(".github/workflows/docs.yml"),
)


@pytest.fixture
def repo_root(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    (root / ".github" / "workflows").mkdir(parents=True)
    shutil.copy2(REPO_ROOT / VALIDATOR, root / VALIDATOR)
    for workflow in WORKFLOWS:
        shutil.copy2(REPO_ROOT / workflow, root / workflow)
    return root


def run_validator(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(root / VALIDATOR)],
        cwd=root,
        text=True,
        capture_output=True,
        check=False,
    )


def test_unmodified_layout_passes(repo_root: Path) -> None:
    result = run_validator(repo_root)
    assert result.returncode == 0, result.stderr
    assert "Workflow checks passed" in result.stdout


def test_boolean_timeout_is_rejected(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "ci.yml"
    text = workflow.read_text(encoding="utf-8")
    start = text.index("  typescript:\n")
    end = text.index("  conformance:", start)
    block, count = re.subn(r"timeout-minutes: \d+", "timeout-minutes: true", text[start:end], count=1)
    assert count == 1
    workflow.write_text(text[:start] + block + text[end:], encoding="utf-8")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "ci.yml:typescript" in output
    assert "True" in output
    assert "timeout-minutes must be an integer" in output


def test_dangling_symlink_is_rejected(repo_root: Path) -> None:
    gitea_dir = repo_root / ".gitea"
    gitea_dir.mkdir()
    os.symlink("/nonexistent/target", gitea_dir / "workflows")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "dangling symbolic link" in output


def test_regular_file_is_rejected(repo_root: Path) -> None:
    gitea_dir = repo_root / ".gitea"
    gitea_dir.mkdir()
    (gitea_dir / "workflows").write_text("not a directory\n", encoding="utf-8")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "regular file" in output


def test_unreadable_directory_is_rejected(repo_root: Path) -> None:
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        pytest.skip("os.geteuid 不可用，无法构造依赖 POSIX 权限位的不可读目录")
    if geteuid() == 0:
        pytest.skip("root 不受权限位约束，跳过真实不可读目录用例")

    workflow_dir = repo_root / ".gitea" / "workflows"
    workflow_dir.mkdir(parents=True)
    workflow_dir.chmod(0)
    try:
        result = run_validator(repo_root)
    finally:
        workflow_dir.chmod(0o755)

    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "cannot read its contents" in output


def test_unreadable_directory_simulation_is_rejected(repo_root: Path) -> None:
    # 通过替换 Path.iterdir 模拟不可读目录，不依赖权限位，root 下也会运行。
    workflow_dir = repo_root / ".gitea" / "workflows"
    workflow_dir.mkdir(parents=True)
    code = textwrap.dedent(
        f"""
        import importlib.util
        import pathlib

        root = pathlib.Path({str(repo_root)!r})
        target = root / ".gitea" / "workflows"
        original_iterdir = pathlib.Path.iterdir

        def fake_iterdir(self):
            if self == target:
                raise PermissionError(13, "Permission denied", str(self))
            return original_iterdir(self)

        pathlib.Path.iterdir = fake_iterdir
        spec = importlib.util.spec_from_file_location(
            "check_workflow", root / "scripts" / "check_workflow.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.main()
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=repo_root,
        text=True,
        capture_output=True,
        check=False,
    )
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "cannot read its contents" in output
