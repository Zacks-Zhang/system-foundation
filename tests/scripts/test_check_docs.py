from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
CHECKER = Path("scripts/check_docs.py")
REQUIRED_FILES = (
    "LICENSE",
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "docs/governance.md",
    "docs/design/foundation/README.md",
    "docs/design/foundation/platform-design.md",
    "docs/design/foundation/sdk-design.md",
    "docs/design/foundation/wire-contract.md",
    ".github/ISSUE_TEMPLATE/bug_report.md",
    ".github/ISSUE_TEMPLATE/feature_request.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/workflows/docs.yml",
    ".github/workflows/ci.yml",
)
EXCLUDED_DIRECTORIES = (
    ".git",
    ".local-run",
    ".venv",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    "coverage",
)


def _write_minimal_repository(root: Path) -> None:
    (root / "scripts").mkdir(parents=True)
    shutil.copy2(REPO_ROOT / CHECKER, root / CHECKER)
    for relative in REQUIRED_FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")


def _run_checker(root: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(root / CHECKER), *arguments],
        cwd=root,
        text=True,
        capture_output=True,
        check=False,
    )


def _load_checker() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_docs_under_test", REPO_ROOT / CHECKER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    "parent_name",
    (".local-run", "build", "dist", "coverage", "node_modules"),
)
def test_parent_directory_name_does_not_exclude_repository_markdown(
    tmp_path: Path,
    parent_name: str,
) -> None:
    root = tmp_path / parent_name / "repo"
    _write_minimal_repository(root)

    result = _run_checker(root)

    expected_count = sum(path.endswith(".md") for path in REQUIRED_FILES)
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"Documentation checks passed: {expected_count} Markdown files.\n"


def test_only_repository_relative_exclusions_are_skipped(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    _write_minimal_repository(root)
    visible = root / "docs/visible.md"
    visible.write_text("# Visible\n", encoding="utf-8")
    ignored_files = [root / directory / "ignored.md" for directory in EXCLUDED_DIRECTORIES]
    ignored_files.append(root / "conformance/reports/ignored.md")
    for path in ignored_files:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("ignored trailing whitespace \n", encoding="utf-8")

    result = _run_checker(root)

    expected_count = sum(path.endswith(".md") for path in REQUIRED_FILES) + 1
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"Documentation checks passed: {expected_count} Markdown files.\n"


def test_zero_candidates_fail_closed_in_formal_scanner(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    ignored = root / "build/ignored.md"
    ignored.parent.mkdir(parents=True)
    ignored.write_text("# Ignored\n", encoding="utf-8")
    checker = _load_checker()

    assert checker.collect_markdown_files(root) == []
    with pytest.raises(ValueError, match="no Markdown files found to check"):
        checker.check_markdown_files(root)


@pytest.mark.parametrize(
    ("relative", "content", "expected_error"),
    (
        ("README.md", "# trailing \n", "README.md:1: trailing whitespace"),
        ("README.md", "```\n", "README.md: unbalanced code fence"),
        ("README.md", "[missing](missing.md)\n", "README.md: broken local link: missing.md"),
        ("README.md", "[outside](../../outside.md)\n", "README.md: link escapes repository: ../../outside.md"),
        ("docs/design/foundation/README.md", "TODO\n", "docs/design/foundation/README.md: unresolved marker: TODO"),
    ),
)
def test_existing_document_failures_remain_fatal(
    tmp_path: Path,
    relative: str,
    content: str,
    expected_error: str,
) -> None:
    root = tmp_path / "repo"
    _write_minimal_repository(root)
    (root / relative).write_text(content, encoding="utf-8")

    result = _run_checker(root)

    assert result.returncode == 1
    assert f"Documentation checks failed: {expected_error}" in result.stderr


def test_positional_arguments_remain_a_usage_error(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    _write_minimal_repository(root)

    result = _run_checker(root, "unexpected")

    assert result.returncode == 2
    assert "does not accept arguments" in result.stderr
    assert "Rejected arguments: ['unexpected']" in result.stderr


def test_docs_automation_runs_document_regressions() -> None:
    ci_command = (
        "python3 -m pytest tests/scripts/test_check_docs.py "
        "tests/scripts/test_check_workflow.py -q"
    )
    local_command = (
        ".venv/bin/python -m pytest tests/scripts/test_check_docs.py "
        "tests/scripts/test_check_workflow.py -q"
    )

    assert ci_command in (REPO_ROOT / ".github/workflows/docs.yml").read_text(encoding="utf-8")
    assert ci_command in (REPO_ROOT / "scripts/check_workflow.py").read_text(encoding="utf-8")
    assert local_command in (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert local_command in (REPO_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
