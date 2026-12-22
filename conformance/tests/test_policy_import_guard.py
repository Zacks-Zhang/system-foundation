"""Static import-closure guard for the S05-02 public Policy runtime modules.

The guard parses Python with `ast` and TypeScript with a small lexer plus an
ES-module grammar. It never imports the production modules and never executes
Node, so it also runs before `npm ci` in the conformance CI job. It follows the
explicit import statements reachable from each entry module, resolves
project-internal imports to files, and requires every external specifier to be
either explicitly allowed or absent from the forbidden capability modules.

Boundary: the guard only sees static import/export/require/import() specifiers.
It does not follow the implicit execution of a package `__init__.py`, and it
does not see computed module names, `importlib` dynamic loading, native calls,
callback fs, or worker paths. The OP420 OS-level Policy oracle sandbox contains
those runtime paths; this guard proves only the static import boundary.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import string

import pytest

REPOSITORY = Path(__file__).resolve().parents[2]
REPORT_PATH = REPOSITORY / "conformance" / "reports" / "policy-import-guard.json"

PYTHON_FORBIDDEN = frozenset(
    {
        "os",
        "subprocess",
        "socket",
        "ctypes",
        "shutil",
        "pathlib",
        "tempfile",
        "multiprocessing",
        "threading",
        "signal",
        "resource",
    }
)
PYTHON_ALLOWED = frozenset(
    {
        "copy",
        "hashlib",
        "json",
        "math",
        "re",
        "time",
        "functools",
        "typing",
        "base64",
        "dataclasses",
        "decimal",
        "importlib",
        "__future__",
        "jsonschema",
        "rfc8785",
    }
)
NODE_FORBIDDEN = frozenset(
    {
        "fs",
        "fs/promises",
        "child_process",
        "cluster",
        "worker_threads",
        "process",
        "net",
        "dgram",
        "http",
        "https",
        "dns",
        "tls",
    }
)
NODE_ALLOWED_EXACT = frozenset({"ajv", "ajv-formats", "canonicalize", "@humanwhocodes/momoa", "crypto"})
NODE_ALLOWED_PREFIXES = ("ajv/", "@noble/hashes/")

PYTHON_ENTRIES = {
    "contract": (
        REPOSITORY / "contract/src/foundation_contract/policy.py",
        REPOSITORY / "contract/src/foundation_contract",
        "foundation_contract",
    ),
    "python_sdk": (
        REPOSITORY / "sdks/python/src/foundation_sdk/policy.py",
        REPOSITORY / "sdks/python/src/foundation_sdk",
        "foundation_sdk",
    ),
}
TYPESCRIPT_ENTRY = REPOSITORY / "sdks/typescript/src/policy.ts"


class ImportGuardViolation(AssertionError):
    """A static import closure contains a forbidden, unlisted or unresolved import."""


# --------------------------------------------------------------------------- Python


def _module_file(base: Path) -> Path | None:
    candidate = base.with_suffix(".py")
    if candidate.is_file():
        return candidate
    if (base / "__init__.py").is_file():
        return base / "__init__.py"
    return None


def _classify_python(root: str) -> str:
    if root in PYTHON_FORBIDDEN:
        raise ImportGuardViolation(f"forbidden Python module imported: {root}")
    if root not in PYTHON_ALLOWED:
        raise ImportGuardViolation(f"Python module is not in the allow list: {root}")
    return "allowed"


def python_import_closure(entry: Path, package_root: Path, package_name: str) -> dict:
    """Return the explicit import closure of a Python entry module.

    `files` lists every project file reached; `imports` lists every import with
    its kind (`project`, `allowed`). Forbidden, unlisted or unresolved imports
    raise :class:`ImportGuardViolation`.
    """
    entry = entry.resolve()
    package_root = package_root.resolve()
    files: list[Path] = []
    imports: list[dict] = []
    queue = [entry]
    seen: set[Path] = set()
    while queue:
        path = queue.pop().resolve()
        if path in seen:
            continue
        if not path.is_file():
            raise ImportGuardViolation(f"project import does not resolve to a file: {path}")
        seen.add(path)
        files.append(path)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    parts = alias.name.split(".")
                    root = parts[0]
                    if root == package_name:
                        target = _module_file(package_root.joinpath(*parts[1:])) if parts[1:] else package_root / "__init__.py"
                        if target is None or not target.is_file():
                            raise ImportGuardViolation(f"unresolved project import: {alias.name} in {path.name}")
                        queue.append(target)
                        imports.append({"file": str(path), "line": node.lineno, "specifier": alias.name, "kind": "project"})
                    else:
                        imports.append({"file": str(path), "line": node.lineno, "specifier": alias.name, "kind": _classify_python(root)})
            elif isinstance(node, ast.ImportFrom):
                names = [alias.name for alias in node.names]
                if node.level == 0:
                    assert node.module is not None
                    parts = node.module.split(".")
                    root = parts[0]
                    if root == package_name:
                        base = package_root.joinpath(*parts[1:])
                        targets = []
                        resolved = _module_file(base) if parts[1:] else package_root / "__init__.py"
                        if resolved is None or not resolved.is_file():
                            raise ImportGuardViolation(f"unresolved project import: {node.module} in {path.name}")
                        targets.append(resolved)
                        if resolved.name == "__init__.py":
                            for name in names:
                                submodule = _module_file(base / name)
                                if submodule is not None:
                                    targets.append(submodule)
                        for target in targets:
                            queue.append(target)
                            imports.append({"file": str(path), "line": node.lineno, "specifier": node.module, "kind": "project"})
                    else:
                        imports.append({"file": str(path), "line": node.lineno, "specifier": "from " + node.module + " import ...", "kind": _classify_python(root)})
                    continue
                base = path.parent
                for _ in range(node.level - 1):
                    base = base.parent
                if node.module:
                    base = base.joinpath(*node.module.split("."))
                if not base.is_relative_to(package_root):
                    raise ImportGuardViolation(f"relative import escapes the package root: {node.module} in {path.name}")
                targets: list[Path] = []
                if node.module:
                    resolved = _module_file(base)
                    if resolved is None:
                        raise ImportGuardViolation(f"unresolved project import: {'.' * node.level}{node.module} in {path.name}")
                    targets.append(resolved)
                    if resolved.name == "__init__.py":
                        for name in names:
                            submodule = _module_file(base / name)
                            if submodule is not None:
                                targets.append(submodule)
                else:
                    for name in names:
                        submodule = _module_file(base / name)
                        if submodule is None:
                            raise ImportGuardViolation(
                                f"unresolved relative import: {name} in {path.name}"
                            )
                        targets.append(submodule)
                for target in targets:
                    if not target.is_file():
                        raise ImportGuardViolation(f"unresolved project import: {'.' * node.level}{node.module or ''} in {path.name}")
                    queue.append(target)
                    imports.append({"file": str(path), "line": node.lineno, "specifier": "." * node.level + (node.module or ""), "kind": "project"})
    return {
        "entry": str(entry),
        "files": sorted(str(item.relative_to(REPOSITORY)) if item.is_relative_to(REPOSITORY) else str(item) for item in files),
        "imports": sorted(imports, key=lambda item: (item["file"], item["line"], item["specifier"])),
    }


# --------------------------------------------------------------------------- TypeScript lexer

_IDENT_START = frozenset(string.ascii_letters + "_$")
_IDENT_CONT = frozenset(string.ascii_letters + string.digits + "_$")
_TWO_CHAR = frozenset({"=>", "==", "!=", "<=", ">=", "&&", "||", "??", "+=", "-=", "*=", "/=", "%=", "++", "--", "<<", ">>", "**", "?."})
_REGEX_KEYWORDS = frozenset(
    {"return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await"}
)


def tokenize_typescript(source: str) -> list[tuple[str, str | None, int]]:
    """Tokenize TypeScript enough to find module specifiers.

    Comments, strings, template raw text and regex literals are consumed as
    single tokens; code inside `${...}` substitutions is tokenized normally so
    dynamic `import()` inside a template is still visible.
    """
    tokens: list[tuple[str, str | None, int]] = []
    templates: list[dict] = []
    index, length, line = 0, len(source), 1

    def regex_allowed() -> bool:
        if not templates or templates[-1]["in_text"]:
            pass
        if not tokens:
            return True
        kind, value = tokens[-1][0], tokens[-1][1]
        if kind == "ident":
            return value in _REGEX_KEYWORDS
        if kind in {"number", "string", "template", "regex"}:
            return False
        if value in {")", "]"}:
            return False
        return True

    while index < length:
        if templates and templates[-1]["in_text"]:
            char = source[index]
            if char == "\\":
                index += 2
                continue
            if char == "\n":
                line += 1
                index += 1
                continue
            if char == "`":
                state = templates.pop()
                tokens.append(("template", None if state["has_sub"] else source[state["start"] : index], state["line"]))
                index += 1
                continue
            if source.startswith("${", index):
                templates[-1]["has_sub"] = True
                templates[-1]["in_text"] = False
                templates[-1]["brace"] = 0
                index += 2
                continue
            index += 1
            continue
        char = source[index]
        if char in " \t\r":
            index += 1
            continue
        if char == "\n":
            line += 1
            index += 1
            continue
        if source.startswith("//", index):
            end = source.find("\n", index)
            index = length if end == -1 else end
            continue
        if source.startswith("/*", index):
            end = source.find("*/", index + 2)
            if end == -1:
                raise ImportGuardViolation(f"unterminated block comment at line {line}")
            line += source.count("\n", index, end)
            index = end + 2
            continue
        if char in "'\"":
            end = index + 1
            while end < length and source[end] != char:
                end += 2 if source[end] == "\\" else 1
            if end >= length:
                raise ImportGuardViolation(f"unterminated string at line {line}")
            tokens.append(("string", source[index + 1 : end], line))
            index = end + 1
            continue
        if char == "`":
            templates.append({"in_text": True, "has_sub": False, "brace": 0, "start": index + 1, "line": line})
            index += 1
            continue
        if char == "/" and regex_allowed():
            end = index + 1
            in_class = False
            closed = False
            while end < length:
                current = source[end]
                if current == "\\":
                    end += 2
                    continue
                if current == "\n":
                    break
                if in_class:
                    in_class = current != "]"
                elif current == "[":
                    in_class = True
                elif current == "/":
                    closed = True
                    break
                end += 1
            if closed:
                end += 1
                while end < length and source[end] in "dgimsuvy":
                    end += 1
                tokens.append(("regex", None, line))
                index = end
                continue
            tokens.append(("punct", "/", line))
            index += 1
            continue
        if char in _IDENT_START:
            end = index + 1
            while end < length and source[end] in _IDENT_CONT:
                end += 1
            tokens.append(("ident", source[index:end], line))
            index = end
            continue
        if char.isdigit() or (char == "." and index + 1 < length and source[index + 1].isdigit()):
            end = index
            seen_dot = False
            while end < length and (source[end].isalnum() or source[end] == "_" or (source[end] == "." and not seen_dot)):
                seen_dot = seen_dot or source[end] == "."
                end += 1
            tokens.append(("number", source[index:end], line))
            index = end
            continue
        pair = source[index : index + 2]
        if pair in _TWO_CHAR:
            tokens.append(("punct", pair, line))
            index += 2
            continue
        if char == "{" and templates:
            templates[-1]["brace"] += 1
        if char == "}" and templates and templates[-1]["brace"] == 0:
            templates[-1]["in_text"] = True
            index += 1
            continue
        if char == "}" and templates:
            templates[-1]["brace"] -= 1
        tokens.append(("punct", char, line))
        index += 1
    if templates:
        raise ImportGuardViolation("unterminated template literal")
    return tokens


def _specifier_token(tokens: list[tuple[str, str | None, int]], position: int) -> tuple[str, int] | None:
    if position >= len(tokens):
        return None
    kind, value, line = tokens[position]
    if kind in {"string", "template"} and isinstance(value, str):
        return value, line
    return None


def typescript_specifiers(source: str) -> list[tuple[str, int, str]]:
    """Return every static or literal module specifier in a TypeScript source."""
    tokens = tokenize_typescript(source)
    specifiers: list[tuple[str, int, str]] = []
    index = 0
    while index < len(tokens):
        kind, value, line = tokens[index]
        nxt = tokens[index + 1] if index + 1 < len(tokens) else None
        if kind == "ident" and value == "import":
            if nxt is not None and nxt[0] == "punct" and nxt[1] == "(":
                found = _specifier_token(tokens, index + 2)
                if found is None:
                    raise ImportGuardViolation(f"dynamic import without a literal specifier at line {line}")
                specifiers.append((found[0], found[1], "import()"))
            elif nxt is not None and nxt[0] in {"string", "template"} and isinstance(nxt[1], str):
                specifiers.append((nxt[1], nxt[2], "import"))
            elif nxt is not None and nxt[0] == "punct" and nxt[1] == ".":
                pass  # import.meta
            else:
                depth = 0
                resolved = False
                cursor = index + 1
                while cursor < len(tokens):
                    token = tokens[cursor]
                    if token[0] == "punct" and token[1] in "([{":
                        depth += 1
                    elif token[0] == "punct" and token[1] in ")]}":
                        depth -= 1
                        if depth < 0:
                            break
                    elif depth == 0 and token[0] == "ident" and token[1] == "from":
                        found = _specifier_token(tokens, cursor + 1)
                        if found is None:
                            break
                        specifiers.append((found[0], found[1], "import"))
                        resolved = True
                        break
                    elif depth == 0 and token[0] == "punct" and token[1] == "=" and cursor + 3 < len(tokens):
                        if tokens[cursor + 1][1] == "require" and tokens[cursor + 2][1] == "(":
                            found = _specifier_token(tokens, cursor + 3)
                            if found is None:
                                break
                            specifiers.append((found[0], found[1], "import = require()"))
                            resolved = True
                            break
                    elif depth == 0 and token[0] == "punct" and token[1] == ";":
                        break
                    cursor += 1
                if not resolved:
                    raise ImportGuardViolation(f"import statement without a resolvable specifier at line {line}")
        elif kind == "ident" and value == "export":
            depth = 0
            cursor = index + 1
            while cursor < len(tokens):
                token = tokens[cursor]
                if token[0] == "punct" and token[1] in "([{":
                    depth += 1
                elif token[0] == "punct" and token[1] in ")]}":
                    depth -= 1
                    if depth < 0:
                        break
                elif depth == 0 and token[0] == "ident" and token[1] in {"import", "export"}:
                    break
                elif depth == 0 and token[0] == "ident" and token[1] == "from":
                    found = _specifier_token(tokens, cursor + 1)
                    if found is not None:
                        specifiers.append((found[0], found[1], "export from"))
                    break
                elif depth == 0 and token[0] == "punct" and token[1] in {"=", ";"}:
                    break
                cursor += 1
        elif kind == "ident" and value == "require" and nxt is not None and nxt[0] == "punct" and nxt[1] == "(":
            found = _specifier_token(tokens, index + 2)
            if found is None:
                raise ImportGuardViolation(f"require() without a literal specifier at line {line}")
            specifiers.append((found[0], found[1], "require()"))
        index += 1
    return specifiers


def _classify_node(specifier: str) -> str:
    normalized = specifier.replace("\\", "/")
    bare = normalized[5:] if normalized.startswith("node:") else normalized
    if "process.binding" in normalized:
        raise ImportGuardViolation(f"forbidden Node specifier: {specifier}")
    if bare in NODE_FORBIDDEN:
        raise ImportGuardViolation(f"forbidden Node specifier: {specifier}")
    if bare in NODE_ALLOWED_EXACT or bare.startswith(NODE_ALLOWED_PREFIXES):
        return "allowed"
    raise ImportGuardViolation(f"Node specifier is not in the allow list: {specifier}")


def _resolve_typescript(importer: Path, specifier: str) -> Path:
    base = (importer.parent / specifier).resolve()
    if base.suffix == ".js":
        base = base.with_suffix("")
    for candidate in (base.with_suffix(".ts"), base.with_suffix(".tsx"), base / "index.ts", base):
        if candidate.is_file():
            return candidate
    raise ImportGuardViolation(f"unresolved project import: {specifier} in {importer.name}")


def typescript_import_closure(entry: Path) -> dict:
    """Return the explicit import closure of a TypeScript entry module."""
    entry = entry.resolve()
    files: list[Path] = []
    imports: list[dict] = []
    queue = [entry]
    seen: set[Path] = set()
    while queue:
        path = queue.pop().resolve()
        if path in seen:
            continue
        seen.add(path)
        files.append(path)
        for specifier, line, form in typescript_specifiers(path.read_text(encoding="utf-8")):
            relative = specifier.startswith("./") or specifier.startswith("../")
            if relative:
                target = _resolve_typescript(path, specifier)
                queue.append(target)
                imports.append({"file": str(path), "line": line, "specifier": specifier, "form": form, "kind": "project"})
            else:
                imports.append({"file": str(path), "line": line, "specifier": specifier, "form": form, "kind": _classify_node(specifier)})
    return {
        "entry": str(entry),
        "files": sorted(str(item.relative_to(REPOSITORY)) if item.is_relative_to(REPOSITORY) else str(item) for item in files),
        "imports": sorted(imports, key=lambda item: (item["file"], item["line"], item["specifier"])),
    }


# --------------------------------------------------------------------------- real closures


@pytest.mark.parametrize("label", sorted(PYTHON_ENTRIES))
def test_python_policy_import_closure_is_allowed(label: str) -> None:
    entry, package_root, package_name = PYTHON_ENTRIES[label]
    closure = python_import_closure(entry, package_root, package_name)
    assert Path(closure["entry"]) == entry.resolve()
    assert closure["files"], label
    assert all(item["kind"] in {"project", "allowed"} for item in closure["imports"])
    assert any(item["kind"] == "allowed" for item in closure["imports"])


def test_typescript_policy_import_closure_is_allowed() -> None:
    closure = typescript_import_closure(TYPESCRIPT_ENTRY)
    src_root = "sdks/typescript/src/"
    assert {item.removeprefix(src_root) for item in closure["files"]} == {
        "policy.ts",
        "raw.ts",
        "json.ts",
        "errors.ts",
        "_generated/index.ts",
    }
    assert {item["specifier"] for item in closure["imports"] if item["kind"] == "allowed"} == {
        "ajv/dist/2020.js",
        "ajv",
        "ajv-formats",
        "@noble/hashes/sha2.js",
        "@noble/hashes/utils.js",
        "canonicalize",
        "@humanwhocodes/momoa",
    }


def test_static_import_guard_report_is_written() -> None:
    report = {
        "status": "PASS",
        "scope": "explicit import statements reachable from the three public policy runtime entries",
        "python": {label: python_import_closure(*paths) for label, paths in PYTHON_ENTRIES.items()},
        "typescript": typescript_import_closure(TYPESCRIPT_ENTRY),
        "boundaries": [
            "implicit execution of a package __init__.py is not followed",
            "computed module names, importlib loading, native calls, callback fs, and worker paths are not visible to this static import guard",
        ],
        "os_level_isolation": "OP420 OS sandbox contains dynamic, native, callback-fs, and worker paths; this report covers static imports only",
    }
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    assert json.loads(REPORT_PATH.read_text(encoding="utf-8"))["status"] == "PASS"


# --------------------------------------------------------------------------- Python mutations


def _python_package(tmp_path: Path, entry_source: str, **modules: str) -> tuple[Path, Path]:
    package = tmp_path / "pkg"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "entry.py").write_text(entry_source, encoding="utf-8")
    for name, source in modules.items():
        (package / name).write_text(source, encoding="utf-8")
    return package / "entry.py", package


@pytest.mark.parametrize(
    ("statement", "forbidden"),
    [
        ("import ctypes", "ctypes"),
        ("from os import path", "os"),
        ("import shutil", "shutil"),
        ("import pathlib", "pathlib"),
        ("from . import sibling", "socket"),
    ],
)
def test_python_forbidden_imports_are_rejected(tmp_path: Path, statement: str, forbidden: str) -> None:
    entry, package = _python_package(tmp_path, statement + "\n", **{"sibling.py": "import socket\n"})
    with pytest.raises(ImportGuardViolation, match=forbidden):
        python_import_closure(entry, package, "pkg")


def test_python_transitive_relative_import_is_rejected(tmp_path: Path) -> None:
    entry, package = _python_package(
        tmp_path,
        "from .helper import helper\n",
        **{"helper.py": "from . import socket_user\n", "socket_user.py": "import socket\n"},
    )
    with pytest.raises(ImportGuardViolation, match="socket"):
        python_import_closure(entry, package, "pkg")


def test_python_unlisted_import_is_rejected(tmp_path: Path) -> None:
    entry, package = _python_package(tmp_path, "import pickle\n")
    with pytest.raises(ImportGuardViolation, match="not in the allow list: pickle"):
        python_import_closure(entry, package, "pkg")


def test_python_allowed_import_passes(tmp_path: Path) -> None:
    entry, package = _python_package(tmp_path, "import hashlib\n")
    closure = python_import_closure(entry, package, "pkg")
    assert [item["specifier"] for item in closure["imports"]] == ["hashlib"]
    assert closure["imports"][0]["kind"] == "allowed"


@pytest.mark.parametrize(
    "statement",
    [
        "import socket as harmless\n",
        "from socket import socket as harmless\n",
        "from os import system as harmless\n",
    ],
)
def test_python_alias_does_not_hide_forbidden_module(
    tmp_path: Path, statement: str
) -> None:
    entry, package = _python_package(tmp_path, statement)
    with pytest.raises(ImportGuardViolation, match="socket|os"):
        python_import_closure(entry, package, "pkg")


def test_python_absolute_package_import_follows_submodule(tmp_path: Path) -> None:
    entry, package = _python_package(
        tmp_path,
        "from pkg import dangerous as harmless\n",
        **{"dangerous.py": "import socket\n"},
    )
    with pytest.raises(ImportGuardViolation, match="socket"):
        python_import_closure(entry, package, "pkg")


def test_python_relative_package_import_follows_aliased_submodule(
    tmp_path: Path,
) -> None:
    entry, package = _python_package(
        tmp_path,
        "from . import helper as harmless\n",
        **{"helper.py": "import hashlib\nvalue = hashlib.sha256\n"},
    )
    closure = python_import_closure(entry, package, "pkg")
    assert package / "helper.py" in {Path(item) for item in closure["files"]}


def test_python_unresolved_relative_import_is_rejected(tmp_path: Path) -> None:
    entry, package = _python_package(tmp_path, "from . import missing\n")
    with pytest.raises(ImportGuardViolation, match="unresolved relative import: missing"):
        python_import_closure(entry, package, "pkg")


def test_python_absolute_package_attribute_import_remains_supported(
    tmp_path: Path,
) -> None:
    entry, package = _python_package(tmp_path, "from pkg import CONFIG\n")
    initializer = package / "__init__.py"
    initializer.write_text("CONFIG = 1\n", encoding="utf-8")
    closure = python_import_closure(entry, package, "pkg")
    assert initializer.resolve() in {Path(item).resolve() for item in closure["files"]}


def test_python_aliased_reexport_is_rejected(tmp_path: Path) -> None:
    entry, package = _python_package(
        tmp_path,
        "from .facade import harmless\n",
        **{
            "facade.py": "from .danger import dangerous as harmless\n",
            "danger.py": "import socket\n",
        },
    )
    with pytest.raises(ImportGuardViolation, match="socket"):
        python_import_closure(entry, package, "pkg")


def test_python_safe_aliased_reexport_is_followed(tmp_path: Path) -> None:
    entry, package = _python_package(
        tmp_path,
        "from .facade import harmless\n",
        **{
            "facade.py": "from .implementation import value as harmless\n",
            "implementation.py": "import hashlib\nvalue = hashlib.sha256\n",
        },
    )
    closure = python_import_closure(entry, package, "pkg")
    files = {Path(item).resolve() for item in closure["files"]}
    assert (package / "facade.py").resolve() in files
    assert (package / "implementation.py").resolve() in files


# --------------------------------------------------------------------------- TypeScript mutations


def _typescript_entry(tmp_path: Path, source: str, **modules: str) -> Path:
    root = tmp_path / "src"
    root.mkdir(exist_ok=True)
    entry = root / "entry.ts"
    entry.write_text(source, encoding="utf-8")
    for name, text in modules.items():
        (root / name).write_text(text, encoding="utf-8")
    return entry


def test_typescript_decoys_in_comments_strings_templates_and_regex_are_not_imports(tmp_path: Path) -> None:
    source = (
        "// import fs from \"node:fs\"\n"
        "/* import dgram from \"node:dgram\" */\n"
        "const single = 'import net from \"node:net\"';\n"
        "const double = \"require('node:tls')\";\n"
        "const template = `import http from \"node:http\"`;\n"
        "const substituted = `x${\"import child_process from 'node:child_process'\"}`;\n"
        "const pattern = /import\\s+fs\\s+from\\s+\"node:fs\"/;\n"
        "const division = (a: number, b: number) => a / b / 2;\n"
        "export const decoys = [single, double, template, substituted, pattern, division];\n"
    )
    entry = _typescript_entry(tmp_path, source)
    closure = typescript_import_closure(entry)
    assert closure["imports"] == []


@pytest.mark.parametrize(
    ("snippet", "forbidden"),
    [
        ("import {\n  readFileSync,\n} from \"node:fs\";", "node:fs"),
        ("export * from \"node:fs\";", "node:fs"),
        ("const worker = await import(\"node:worker_threads\");", "node:worker_threads"),
        ("const dgram = require(\"node:dgram\");", "node:dgram"),
        ("import x = require(\"node:https\");", "node:https"),
        ("import process from \"node:process\";", "node:process"),
        ("import fs from \"fs/promises\";", "fs/promises"),
        ("export { readFile } from \"node:fs\";", "node:fs"),
    ],
)
def test_typescript_forbidden_specifiers_are_rejected(tmp_path: Path, snippet: str, forbidden: str) -> None:
    entry = _typescript_entry(tmp_path, snippet + "\n")
    with pytest.raises(ImportGuardViolation, match=forbidden):
        typescript_import_closure(entry)


def test_typescript_unlisted_specifier_is_rejected(tmp_path: Path) -> None:
    entry = _typescript_entry(tmp_path, "import leftPad from \"left-pad\";\n")
    with pytest.raises(ImportGuardViolation, match="not in the allow list: left-pad"):
        typescript_import_closure(entry)


def test_typescript_allowed_crypto_and_transitive_relative_import(tmp_path: Path) -> None:
    entry = _typescript_entry(tmp_path, "import crypto from \"node:crypto\";\nimport { helper } from \"./helper.js\";\n", **{"helper.ts": "export const helper = 1;\n"})
    closure = typescript_import_closure(entry)
    assert {(item["specifier"], item["kind"]) for item in closure["imports"]} == {("node:crypto", "allowed"), ("./helper.js", "project")}
    entry = _typescript_entry(tmp_path, "import { helper } from \"./helper.js\";\n", **{"helper.ts": "import net from \"net\";\nexport const helper = net;\n"})
    with pytest.raises(ImportGuardViolation, match="net"):
        typescript_import_closure(entry)


@pytest.mark.parametrize(
    "statement",
    [
        'import harmless from "node:fs";',
        'import { readFileSync as harmless } from "node:fs";',
        'export { readFileSync as harmless } from "node:fs";',
        'export * as harmless from "node:fs";',
    ],
)
def test_typescript_alias_does_not_hide_forbidden_specifier(
    tmp_path: Path, statement: str
) -> None:
    entry = _typescript_entry(tmp_path, statement + "\n")
    with pytest.raises(ImportGuardViolation, match="node:fs"):
        typescript_import_closure(entry)


def test_typescript_relative_alias_and_safe_reexport_are_followed(
    tmp_path: Path,
) -> None:
    entry = _typescript_entry(
        tmp_path,
        'export { publicValue as harmless } from "./facade.js";\n',
        **{
            "facade.ts": 'export { value as publicValue } from "./implementation.js";\n',
            "implementation.ts": 'import crypto from "node:crypto";\nexport const value = crypto;\n',
        },
    )
    closure = typescript_import_closure(entry)
    files = {Path(item).resolve() for item in closure["files"]}
    root = entry.parent
    assert (root / "facade.ts").resolve() in files
    assert (root / "implementation.ts").resolve() in files
    assert {"node:crypto", "./facade.js", "./implementation.js"} <= {
        item["specifier"] for item in closure["imports"]
    }


def test_typescript_transitive_aliased_reexport_is_rejected(tmp_path: Path) -> None:
    entry = _typescript_entry(
        tmp_path,
        'export { publicValue as harmless } from "./facade.js";\n',
        **{
            "facade.ts": 'export { dangerous as publicValue } from "./implementation.js";\n',
            "implementation.ts": 'export { readFileSync as dangerous } from "node:fs";\n',
        },
    )
    with pytest.raises(ImportGuardViolation, match="node:fs"):
        typescript_import_closure(entry)


def test_typescript_lexer_sees_dynamic_import_inside_template_substitution() -> None:
    source = "const name = `mod-${import(\"node:fs\")}`;\n"
    assert typescript_specifiers(source) == [("node:fs", 1, "import()")]


def test_typescript_lexer_token_kinds() -> None:
    source = (
        "const a = 1 / 2;\n"
        "const re = /[/]\"/g;\n"
        "const t = `x${1 + /a/.length}y`;\n"
        "const s = \"// not a comment\"; // comment\n"
    )
    tokens = tokenize_typescript(source)
    kinds = [token[0] for token in tokens]
    assert kinds.count("regex") == 2
    assert kinds.count("template") == 1
    assert kinds.count("string") == 1
    assert ("ident", "const", 1) in tokens
    assert not any(token[0] == "ident" and token[1] == "not" for token in tokens)

