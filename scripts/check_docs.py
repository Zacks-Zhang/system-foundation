#!/usr/bin/env python3
from __future__ import annotations

import json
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
)
LINK_PATTERN = re.compile(r"!?\[[^]]*\]\(([^)]+)\)")
CURRENT_STATUS_DOCUMENTS = (
    "README.md",
    "CONTRIBUTING.md",
    "contract/README.md",
    "sdks/python/README.md",
    "sdks/typescript/README.md",
    "conformance/README.md",
    "docs/design/foundation/README.md",
    "docs/design/foundation/platform-design.md",
    "docs/design/foundation/sdk-design.md",
)
COUNT_CLAIM_DOCUMENTS = (
    "README.md",
    "CONTRIBUTING.md",
    "contract/README.md",
    "conformance/README.md",
)
STALE_CURRENT_COPY = (
    "当前交付为 S04/OP305",
    "完整 PolicyExpr、DataScope 与 S05 后续字段策略不属于本片",
    "DelegationGrant 当前只接受 `null` PolicyExpr/DataScope",
    "Policy/Hook 目前只验证声明形状",
    "Policy/Trust/Fence/Approval 全量生产语义",
    "九份向量",
    "47 个 schema/57 个 artifacts",
    "395 条向量（98 accepted / 297 rejected）",
    "sha256:e980ec05bfbfab772427905608935c0d7aa03f7c2ace334398e85fc5b4e29817",
)
EXPECTED_GENERATED_COUNTS = {
    "schemas": 62,
    "object_schemas": 60,
    "vector_files": 10,
    "artifacts": 73,
    "json_files": 74,
    "vectors": 449,
    "accepted": 119,
    "rejected": 330,
    "policy_vectors": 54,
    "policy_accepted": 21,
    "policy_rejected": 33,
    "historical_vectors": 170,
    "historical_accepted": 41,
    "historical_rejected": 129,
    "manifest_vectors": 103,
    "manifest_accepted": 27,
    "manifest_rejected": 76,
    "identity_vectors": 64,
    "identity_accepted": 14,
    "identity_rejected": 50,
    "context_vectors": 58,
    "context_accepted": 16,
    "context_rejected": 42,
    "jws_vectors": 75,
    "jws_accepted": 6,
    "jws_rejected": 69,
}
HISTORICAL_VECTOR_FILES = {
    "compatibility.json",
    "jcs.json",
    "problem.json",
    "registration-facts.json",
    "workload-registration-jws.json",
    "workload-registration.json",
}
def fail(message: str) -> None:
    raise ValueError(message)


def load_json(relative: str) -> dict[str, object]:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def vector_counts(document: dict[str, object]) -> tuple[int, int, int]:
    vectors = document.get("vectors")
    if not isinstance(vectors, list):
        fail("generated vector envelope is missing vectors")
    accepted = sum(
        1
        for vector in vectors
        if isinstance(vector, dict)
        and isinstance(vector.get("expected"), dict)
        and vector["expected"].get("accepted") is True
    )
    return len(vectors), accepted, len(vectors) - accepted


def generated_inventory() -> dict[str, int]:
    generated = ROOT / "contract/generated"
    catalog = load_json("contract/generated/catalog.json")
    artifacts = catalog.get("artifacts")
    if not isinstance(artifacts, list):
        fail("generated catalog is missing artifacts")

    schema_entries = [entry for entry in artifacts if isinstance(entry, dict) and entry.get("kind") == "json-schema"]
    vector_entries = [entry for entry in artifacts if isinstance(entry, dict) and entry.get("kind") == "vectors"]
    schemas = [load_json(f"contract/generated/{entry['path']}") for entry in schema_entries]

    result = {
        "schemas": len(schema_entries),
        "object_schemas": sum(1 for schema in schemas if schema.get("type") == "object"),
        "vector_files": len(vector_entries),
        "artifacts": len(artifacts),
        "json_files": len(list(generated.rglob("*.json"))),
    }
    vector_totals = [0, 0, 0]
    by_name: dict[str, tuple[int, int, int]] = {}
    for entry in vector_entries:
        path = str(entry["path"])
        counts = vector_counts(load_json(f"contract/generated/{path}"))
        by_name[Path(path).name] = counts
        for index, value in enumerate(counts):
            vector_totals[index] += value

    historical = [by_name[name] for name in HISTORICAL_VECTOR_FILES]
    additions = {
        "vectors": vector_totals[0],
        "accepted": vector_totals[1],
        "rejected": vector_totals[2],
        "policy_vectors": by_name["policy.json"][0],
        "policy_accepted": by_name["policy.json"][1],
        "policy_rejected": by_name["policy.json"][2],
        "historical_vectors": sum(value[0] for value in historical),
        "historical_accepted": sum(value[1] for value in historical),
        "historical_rejected": sum(value[2] for value in historical),
        "manifest_vectors": by_name["manifest.json"][0],
        "manifest_accepted": by_name["manifest.json"][1],
        "manifest_rejected": by_name["manifest.json"][2],
        "identity_vectors": by_name["identity-context.json"][0],
        "identity_accepted": by_name["identity-context.json"][1],
        "identity_rejected": by_name["identity-context.json"][2],
        "context_vectors": by_name["context-envelope.json"][0],
        "context_accepted": by_name["context-envelope.json"][1],
        "context_rejected": by_name["context-envelope.json"][2],
        "jws_vectors": by_name["workload-registration-jws.json"][0],
        "jws_accepted": by_name["workload-registration-jws.json"][1],
        "jws_rejected": by_name["workload-registration-jws.json"][2],
    }
    result.update(additions)
    return result


def check_current_documentation() -> None:
    inventory = generated_inventory()
    if inventory != EXPECTED_GENERATED_COUNTS:
        differences = {
            key: (inventory.get(key), value)
            for key, value in EXPECTED_GENERATED_COUNTS.items()
            if inventory.get(key) != value
        }
        fail(f"generated inventory changed without documentation gate update: {differences}")

    documents = {relative: (ROOT / relative).read_text(encoding="utf-8") for relative in CURRENT_STATUS_DOCUMENTS}
    for relative, text in documents.items():
        for stale in STALE_CURRENT_COPY:
            if stale in text:
                fail(f"{relative}: stale pre-S05 status text: {stale}")
        if "S05" not in text or "PolicyBundle" not in text or "PolicyExpr" not in text or "DataScope" not in text:
            fail(f"{relative}: missing current S05 Policy/RBAC/DataScope status")

    required_claims = (
        ("62 schemas", re.compile(r"62\s*(?:份|个)\s*(?:JSON\s*)?Schema")),
        ("10 vector files", re.compile(r"10\s*(?:份|个)\s*(?:语言中立)?向量(?:文件)?")),
        ("73 artifacts", re.compile(r"73\s*(?:个|份)\s*(?:artifacts?|制品)")),
        ("74 generated JSON files", re.compile(r"74\s*个\s*(?:生成\s*)?JSON\s*文件")),
        ("449 vectors", re.compile(r"449\s*条")),
        ("119/330 vectors", re.compile(r"119\s*(?:accepted|条接受).*?330\s*(?:rejected|条拒绝)")),
        ("54 Policy vectors", re.compile(r"Policy\s*54\s*条")),
        ("21/33 Policy vectors", re.compile(r"21\s*(?:accepted|条接受).*?33\s*(?:rejected|条拒绝)")),
    )
    for relative in COUNT_CLAIM_DOCUMENTS:
        for label, pattern in required_claims:
            if pattern.search(documents[relative]) is None:
                fail(f"{relative}: missing current generated-count claim: {label}")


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
    check_required_files()
    check_current_documentation()
    markdown_files = sorted(
        path
        for path in ROOT.rglob("*.md")
        if not {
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
        } & set(path.parts)
        and path.relative_to(ROOT).parts[:2] != ("conformance", "reports")
    )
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
