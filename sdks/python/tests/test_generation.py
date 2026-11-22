from __future__ import annotations

import hashlib
import json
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
    assert CATALOG_DIGEST == "sha256:4cede95d80e2df7bb9921ee820efc0d063a00e9bd700e78eb12aaa0648f190a4"


def test_generation_is_reproducible_and_detects_drift(repository_root: Path, tmp_path: Path) -> None:
    catalog = repository_root / "contract/generated/catalog.json"
    first = tmp_path / "first"
    second = tmp_path / "second"
    generate(catalog, first)
    generate(catalog, first)
    generate(catalog, second)
    assert _snapshot(first) == _snapshot(second)
    generate(catalog, first, check=True)
    types = first.joinpath("types.py").read_text(encoding="utf-8")
    assert "class RegistrationFacts(TypedDict):" in types
    assert 'Literal["ACCEPTED", "ACTIVE", "DISABLED", "REVOKED"]' in types
    assert 'Literal["ACTIVE", "DISABLED", "REVOKED"]' in types
    manifest_type = types.split("class RegistrationFactsManifest", 1)[1].split(
        "class RegistrationFactsWorkload", 1
    )[0]
    workload_type = types.split("class RegistrationFactsWorkload", 1)[1].split(
        "class RegistrationFacts(", 1
    )[0]
    assert 'Literal["ACCEPTED", "ACTIVE", "DISABLED", "REVOKED"]' in manifest_type
    assert 'Literal["ACTIVE", "DISABLED", "REVOKED"]' in workload_type
    assert '"ACCEPTED"' not in workload_type
    manifest = json.loads(first.joinpath("manifest.json").read_bytes())
    assert set(manifest["schemas"]) == {
        "problem.json",
        "registration-facts.json",
        "workload-registration-descriptor-preimage.json",
        "workload-registration-descriptor.json",
    }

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
