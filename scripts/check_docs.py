#!/usr/bin/env python3
from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote


ROOT = Path(__file__).resolve().parents[1]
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
    ".github/workflows/ai-pr-review.yml",
    ".github/workflows/quality-nightly.yml",
)
LINK_PATTERN = re.compile(r"!?\[[^]]*\]\(([^)]+)\)")
def fail(message: str) -> None:
    raise ValueError(message)


def check_required_files() -> None:
    for relative in REQUIRED_FILES:
        if not (ROOT / relative).is_file():
            fail(f"missing required file: {relative}")


def check_markdown(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    relative = path.relative_to(ROOT)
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
            resolved.relative_to(ROOT)
        except ValueError:
            fail(f"{relative}: link escapes repository: {target}")
        if not resolved.exists():
            fail(f"{relative}: broken local link: {target}")


def check_design_placeholders(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for marker in ("分批补全", "待补充", "TODO", "TBD"):
        if marker in text:
            fail(f"{path.relative_to(ROOT)}: unresolved marker: {marker}")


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
    ignored_parts = {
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
    markdown_files = []
    for path in sorted(ROOT.rglob("*.md")):
        relative_parts = path.relative_to(ROOT).parts
        if ignored_parts & set(relative_parts) or relative_parts[:2] == ("conformance", "reports"):
            continue
        markdown_files.append(path)
    for path in markdown_files:
        check_markdown(path)
    for path in (ROOT / "docs/design/foundation").glob("*.md"):
        check_design_placeholders(path)
    print(f"Documentation checks passed: {len(markdown_files)} Markdown files.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, UnicodeError) as error:
        print(f"Documentation checks failed: {error}", file=sys.stderr)
        sys.exit(1)
