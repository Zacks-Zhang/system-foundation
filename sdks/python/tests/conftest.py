from __future__ import annotations

import json
from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def repository_root() -> Path:
    return Path(__file__).resolve().parents[3]


@pytest.fixture(scope="session")
def vector_documents(repository_root: Path) -> dict[str, dict]:
    root = repository_root / "contract/generated/vectors"
    documents = {path.name: json.loads(path.read_bytes()) for path in sorted(root.glob("*.json"))}
    vectors = [vector for document in documents.values() for vector in document["vectors"]]
    assert len(vectors) == 145
    assert len({vector["vector_id"] for vector in vectors}) == 145
    return documents


@pytest.fixture(scope="session")
def vectors(vector_documents: dict[str, dict]) -> dict[str, dict]:
    return {
        vector["vector_id"]: vector
        for document in vector_documents.values()
        for vector in document["vectors"]
    }
