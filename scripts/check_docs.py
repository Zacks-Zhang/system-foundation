#!/usr/bin/env python3
from __future__ import annotations

import hashlib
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
    "sdks/python/README.md",
    "sdks/typescript/README.md",
    "conformance/README.md",
)
STALE_CURRENT_COPY = (
    "当前交付为 S04/OP305",
    "完整 PolicyExpr、DataScope 与 S05 后续字段策略不属于本片",
    "DelegationGrant 当前只接受 `null` PolicyExpr/DataScope",
    "Policy/Hook 目前只验证声明形状",
    "Policy/Trust/Fence/Approval 全量生产语义",
    "npm 生产 tarball 固定为 22",
    "九份向量",
    "47 个 schema/57 个 artifacts",
    "395 条向量（98 accepted / 297 rejected）",
    "449 条向量（119 accepted / 330 rejected）",
    "Policy 54 条",
    "21 accepted / 33 rejected",
    "471 条向量（123 accepted / 348 rejected）",
    "Policy 76 条",
    "25 accepted / 51 rejected",
    "新增 22 条",
    "accepted +4",
    "rejected +18",
    "sha256:e980ec05bfbfab772427905608935c0d7aa03f7c2ace334398e85fc5b4e29817",
    "sha256:d919d2f3a6ca5f3025fcda23739c39181899d2ce38af41d653b2212c5e8d7f2e",
    "sha256:0e6df026f63e1c6b2ebf6636070d88404f7fa3b4bb7b803ff38974acc0d50511",
    "sha256:68bceb7d4ec0d216c033f2d53175c1df7e7c3f36ec66bcd830e9e3acc739a7f9",
    "sha256:b4c66ede0912b44eb22088f60278966b1ec9b982542767a27399a5463574edbc",
    "sha256:aa7e5c32833d643657406845c2318bdd9ed82fe21cacf80263a63cd52a6ea776",
    "sha256:eaba7aecfb38a65dc2e3dfcde54769fce636c737003a51dc3fa3cca598a26587",
    "sha256:79bba66fbabc1a5045e39344b030a2c06adac5f8c91f85c9270da8d52384d1fb",
    "sha256:b10b939c85b46e60ed89d2ef0b9a9aca876d05c5f6b1036493d7784247247052",
    "sha256:e5a0efb0a4508585e8382487e7e9457ca22a3515fc739054ec4f9d42459bda1a",
    "sha256:82ce3458bf49b70daf4d559742755c4e4e20f2e1640130583c9668fe1dfd563e",
    "sha256:2f941f95973368fbfa1febfa7da30e44050a25859f683ee58bcf1d263f09ccb3",
    "sha256:4d43dc7ec6d9b77f84b126ed2342df2cb742ade55e072cb5a82bddcc6834298a",
    "sha256:722edb91a7173accc63483a2533e57b20323ffcce132a758da462110157cec7b",
    "sha256:85282bab32f4616f353eee168ea06a69fd69ea45e1b8bf5a28d08bd1b8df7de9",
    "sha256:e4a1ae6aa651e9cc5359624f76acd4cb2a3bcf5cce8155518c929fbb19231c92",
    "sha256:0677b80430880a77e1bd21d1bca8f60e52b8a318e99ee7c19d4de17e84375a85",
    "sha256:98c132b78e91ff622de828f9a0644fd9d972cd42b2201d34f93d8cc75f3a5311",
    "sha256:c6990c7edaf7737892224370c1c109488cc31eacde94b628ad5b517eac0f9b27",
    "sha256:da9be21e9706e159ccb1d49cabc7b7886208ba79a6fa8627f358ce93ac91d98d",
    "sha256:63249882912e76e5eed4b425875143e9ca458f6ac68590cfd212447004bfc433",
)
EXPECTED_GENERATED_COUNTS = {
    "schemas": 63,
    "object_schemas": 61,
    "vector_files": 10,
    "artifacts": 74,
    "json_files": 75,
    "vectors": 487,
    "accepted": 130,
    "rejected": 357,
    "policy_vectors": 92,
    "policy_accepted": 32,
    "policy_rejected": 60,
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
EXPECTED_SOURCE_BINDINGS = {
    "docs/design/foundation/wire-contract.md": "30659f2210756f223f2e4a8bbb364ed0de42eecf93b16916fefc79bd11c10de1",
    "contract/generated/catalog.json": "e3c031a35c1de5fb690c815c68e56fed87a29cae2a58e436068ab8695d48b2e5",
    "contract/generated/openapi/foundation.json": "0f5212d1d9d016ded2155857a4705c253ff8d2bb2409d436f492fe8cf82d256a",
    "contract/generated/vectors/policy.json": "b0b2a3689759c341dfab4fba1a3e479a281318ec667a2ce227c3dcab35e9285e",
}
CATALOG_IDENTITY = "sha256:968b973b5018dae944a52b21c8229d818345ebe023d4ad7e259471128a73461d"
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


def check_source_bindings(documents: dict[str, str]) -> None:
    for relative, expected in EXPECTED_SOURCE_BINDINGS.items():
        actual = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
        if actual != expected:
            fail(f"{relative}: source binding changed from {expected} to {actual}")

    required = {
        "README.md": (*EXPECTED_SOURCE_BINDINGS.values(), CATALOG_IDENTITY),
        "contract/README.md": (*EXPECTED_SOURCE_BINDINGS.values(), CATALOG_IDENTITY),
        "conformance/README.md": (*EXPECTED_SOURCE_BINDINGS.values(), CATALOG_IDENTITY),
        "docs/migrations/foundation-contract-1.0.md": (*EXPECTED_SOURCE_BINDINGS.values(), CATALOG_IDENTITY),
        "sdks/python/README.md": (
            EXPECTED_SOURCE_BINDINGS["docs/design/foundation/wire-contract.md"],
            EXPECTED_SOURCE_BINDINGS["contract/generated/catalog.json"],
            EXPECTED_SOURCE_BINDINGS["contract/generated/openapi/foundation.json"],
            EXPECTED_SOURCE_BINDINGS["contract/generated/vectors/policy.json"],
            CATALOG_IDENTITY,
        ),
        "sdks/typescript/README.md": (
            EXPECTED_SOURCE_BINDINGS["docs/design/foundation/wire-contract.md"],
            EXPECTED_SOURCE_BINDINGS["contract/generated/catalog.json"],
            EXPECTED_SOURCE_BINDINGS["contract/generated/openapi/foundation.json"],
            EXPECTED_SOURCE_BINDINGS["contract/generated/vectors/policy.json"],
            CATALOG_IDENTITY,
        ),
    }
    for relative, bindings in required.items():
        text = documents.get(relative)
        if text is None:
            text = (ROOT / relative).read_text(encoding="utf-8")
        for binding in bindings:
            if binding not in text:
                fail(f"{relative}: missing current source binding: {binding}")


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
    check_source_bindings(documents)
    for relative, text in documents.items():
        for stale in STALE_CURRENT_COPY:
            if stale in text:
                fail(f"{relative}: stale pre-S05 status text: {stale}")
        if "S05" not in text or "PolicyBundle" not in text or "PolicyExpr" not in text or "DataScope" not in text:
            fail(f"{relative}: missing current S05 Policy/RBAC/DataScope status")

    required_claims = (
        ("63 schemas", re.compile(r"63\s*(?:份|个)\s*(?:JSON\s*)?Schema")),
        ("10 vector files", re.compile(r"10\s*(?:份|个)\s*(?:语言中立)?向量(?:文件)?")),
        ("74 artifacts", re.compile(r"74\s*(?:个|份)\s*(?:artifacts?|制品)")),
        ("75 generated JSON files", re.compile(r"75\s*个\s*(?:生成\s*)?JSON\s*文件")),
        ("487 vectors", re.compile(r"487\s*条")),
        ("130/357 vectors", re.compile(r"130\s*(?:accepted|条接受).*?357\s*(?:rejected|条拒绝)")),
        ("92 Policy vectors", re.compile(r"Policy\s*92\s*(?:条|个)")),
        ("32/60 Policy vectors", re.compile(r"32\s*(?:accepted|条接受).*?60\s*(?:rejected|条拒绝)")),
        ("16-vector review delta", re.compile(r"新增\s*16\s*条")),
        ("review accepted delta", re.compile(r"accepted\s*\+7|接受\s*\+7")),
        ("review rejected delta", re.compile(r"rejected\s*\+9|拒绝\s*\+9")),
    )
    for relative in COUNT_CLAIM_DOCUMENTS:
        for label, pattern in required_claims:
            if pattern.search(documents[relative]) is None:
                fail(f"{relative}: missing current generated-count claim: {label}")

    semantic_requirements = (
        ("DIRECT source digest", re.compile(r"DIRECT\s+source[_ ]digest", re.IGNORECASE)),
        ("conflicting RBAC inputs", re.compile(r"(?:重复或冲突的 RBAC|冲突 RBAC)", re.IGNORECASE)),
        ("JCS canonical ordering", re.compile(r"(?:RFC 8785|JCS)\s+canonical\s+bytes", re.IGNORECASE)),
        ("RBAC dependency binding", re.compile(r"rbac_inputs?.*dependency", re.IGNORECASE | re.DOTALL)),
        ("manifest-set recomputation", re.compile(r"manifest[-_]set.*重算", re.IGNORECASE | re.DOTALL)),
        ("feature closure", re.compile(r"(?:feature closure|feature 从实际内容推导|feature.*推导)", re.IGNORECASE)),
        ("PolicyHead scope/compiler monotonicity", re.compile(r"(?:PolicyHead|Head).*scope.*compiler", re.IGNORECASE | re.DOTALL)),
        ("explicit effective time", re.compile(r"(?:显式有效时间|explicit effective time)", re.IGNORECASE)),
        ("runtime canonical AST", re.compile(r"运行期.*(?:AST|AND/OR)", re.IGNORECASE | re.DOTALL)),
        ("null-tenant selector", re.compile(r"selector.*null.*tenant|tenant.*null.*selector", re.IGNORECASE | re.DOTALL)),
        ("unordered feature normalization", re.compile(r"无序\s*feature", re.IGNORECASE)),
        ("dispatcher error mapping", re.compile(r"dispatcher.*invalid_request", re.IGNORECASE | re.DOTALL)),
        ("STRING_SET element ordering", re.compile(r"STRING_SET.*完整元素.*JCS", re.IGNORECASE | re.DOTALL)),
        ("DataScope derived features", re.compile(r"DataScope.*features.*(?:精确推导|从实际)", re.IGNORECASE | re.DOTALL)),
        ("fragment duplicate identity", re.compile(r"fragment.*(?:重复|duplicate).*identity", re.IGNORECASE | re.DOTALL)),
        ("inactive binding history", re.compile(r"inactive binding.*历史.*digest.*stale", re.IGNORECASE | re.DOTALL)),
        ("PolicyCompileInput dual fields", re.compile(r"PolicyCompileInput.*resource_attribute_types.*resource_attribute_type_map", re.IGNORECASE | re.DOTALL)),
    )
    combined = "\n".join(documents.values())
    for label, pattern in semantic_requirements:
        if pattern.search(combined) is None:
            fail(f"current documentation is missing review-fix semantic: {label}")

    typescript = documents["sdks/typescript/README.md"]
    for required in ("24 个文件", "check-package.mjs", "Manifest", "身份", "Context", "conformance/check-isolation.sh"):
        if required not in typescript:
            fail(f"sdks/typescript/README.md: missing package-boundary fact: {required}")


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
