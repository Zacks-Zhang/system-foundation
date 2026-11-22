from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from foundation_sdk._generated import CATALOG_DIGEST, CATALOG_FILE_SHA256
from foundation_sdk_generator import GenerationError, generate
from foundation_sdk_generator.cli import main


def _snapshot(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_checked_in_generated_files_and_source_digests(repository_root: Path) -> None:
    catalog = repository_root / "contract/generated/catalog.json"
    output = repository_root / "sdks/python/src/foundation_sdk/_generated"
    assert main(["--catalog", str(catalog), "--output", str(output), "--check"]) == 0
    assert CATALOG_FILE_SHA256 == "sha256:" + hashlib.sha256(catalog.read_bytes()).hexdigest()
    assert CATALOG_DIGEST == "sha256:21db920993622c0920316a8e77909f0750022e34e69b49b991c3f4042bc56552"


def test_generation_is_reproducible_and_detects_drift(repository_root: Path, tmp_path: Path) -> None:
    catalog = repository_root / "contract/generated/catalog.json"
    first = tmp_path / "first"
    second = tmp_path / "second"
    generate(catalog, first)
    generate(catalog, first)
    generate(catalog, second)
    assert _snapshot(first) == _snapshot(second)
    generate(catalog, first, check=True)

    changed = first / "types.py"
    changed.write_bytes(changed.read_bytes() + b"# hand edit\n")
    with pytest.raises(GenerationError, match="changed=.*types.py"):
        generate(catalog, first, check=True)

    changed.write_bytes(second.joinpath("types.py").read_bytes())
    changed.unlink()
    with pytest.raises(GenerationError, match="missing=.*types.py"):
        generate(catalog, first, check=True)


def test_schema_source_drift_fails_before_generation(repository_root: Path, tmp_path: Path) -> None:
    source = repository_root / "contract/generated"
    copied = tmp_path / "generated"
    for path in source.rglob("*.json"):
        destination = copied / path.relative_to(source)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(path.read_bytes())
    schema = copied / "json-schema/problem.json"
    schema.write_bytes(schema.read_bytes() + b"\n")
    with pytest.raises(GenerationError, match="schema digest mismatch"):
        generate(copied / "catalog.json", tmp_path / "output")
