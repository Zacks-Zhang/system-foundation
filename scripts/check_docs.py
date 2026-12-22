#!/usr/bin/env python3
from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote


ROOT = Path(__file__).resolve().parents[1]
EXCLUDED_DIRECTORIES = frozenset(
    {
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
    }
)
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
LINK_PATTERN = re.compile(r"!?\[[^]]*\]\(([^)]+)\)")
def fail(message: str) -> None:
    raise ValueError(message)


def check_required_files(root: Path = ROOT) -> None:
    for relative in REQUIRED_FILES:
        if not (root / relative).is_file():
            fail(f"missing required file: {relative}")


def check_markdown(path: Path, root: Path = ROOT) -> None:
    text = path.read_text(encoding="utf-8")
    relative = path.relative_to(root)
    for line_number, line in enumerate(text.splitlines(), start=1):
        if line != line.rstrip():
            fail(f"{relative}:{line_number}: trailing whitespace")
    if text.count("```") % 2 or text.count("~~~") % 2:
        fail(f"{relative}: unbalanced code fence")

    for target in LINK_PATTERN.findall(text):
        target = target.strip().strip("<>")
        if not target or target.startswith(("#", "mailto:", "data:")):
            continue
        if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", target):
            continue
        local_target = unquote(target.split("#", 1)[0])
        if not local_target:
            continue
        resolved = (path.parent / local_target).resolve()
        try:
            resolved.relative_to(root)
        except ValueError:
            fail(f"{relative}: link escapes repository: {target}")
        if not resolved.exists():
            fail(f"{relative}: broken local link: {target}")


def check_design_placeholders(path: Path, root: Path = ROOT) -> None:
    text = path.read_text(encoding="utf-8")
    for marker in ("分批补全", "待补充", "TODO", "TBD"):
        if marker in text:
            fail(f"{path.relative_to(root)}: unresolved marker: {marker}")


def collect_markdown_files(root: Path = ROOT) -> list[Path]:
    paths = []
    for path in root.rglob("*.md"):
        relative = path.relative_to(root)
        if EXCLUDED_DIRECTORIES.intersection(relative.parts):
            continue
        if relative.parts[:2] == ("conformance", "reports"):
            continue
        paths.append(path)
    return sorted(paths)


def check_markdown_files(root: Path = ROOT) -> int:
    markdown_files = collect_markdown_files(root)
    if not markdown_files:
        fail("no Markdown files found to check")
    for path in markdown_files:
        check_markdown(path, root)
    for path in (root / "docs/design/foundation").glob("*.md"):
        check_design_placeholders(path, root)
    return len(markdown_files)


def main() -> int:
    if sys.argv[1:]:
        print(
            f"Usage: {sys.argv[0]}\n"
            f"Error: {sys.argv[0]} does not accept arguments; it always checks the whole repository. "
            f"Rejected arguments: {sys.argv[1:]}",
            file=sys.stderr,
        )
        return 2
    check_required_files()
    count = check_markdown_files()
    print(f"Documentation checks passed: {count} Markdown files.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, UnicodeError) as error:
        print(f"Documentation checks failed: {error}", file=sys.stderr)
        sys.exit(1)
