from __future__ import annotations

import re
import shutil
import subprocess
import sys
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


def test_checkout_with_null_is_rejected(repo_root: Path) -> None:
    workflow = repo_root / ".github" / "workflows" / "ci.yml"
    text = workflow.read_text(encoding="utf-8")
    block = "        with:\n          persist-credentials: false\n"
    assert text.count(block) == 4
    workflow.write_text(text.replace(block, "        with:\n", 1), encoding="utf-8")

    result = run_validator(repo_root)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "ci.yml:contract" in output
    assert "checkout with must be a mapping: None" in output
