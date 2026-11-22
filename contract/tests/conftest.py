from __future__ import annotations

import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE = REPO_ROOT / "docs/design/foundation/wire-contract.md"
GENERATED = REPO_ROOT / "contract/generated"
CATALOG = GENERATED / "catalog.json"


@pytest.fixture
def vectors() -> dict[str, dict]:
    result = {}
    for path in sorted((GENERATED / "vectors").glob("*.json")):
        for vector in json.loads(path.read_text(encoding="utf-8"))["vectors"]:
            result[vector["vector_id"]] = vector
    return result
