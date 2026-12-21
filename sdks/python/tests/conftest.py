from __future__ import annotations

import json
from pathlib import Path

import pytest


EXPECTED_VECTOR_COUNTS = {
    "compatibility.json": 11,
    "context-envelope.json": 58,
    "identity-context.json": 64,
    "jcs.json": 16,
    "manifest.json": 103,
    "problem.json": 15,
    "registration-facts.json": 25,
    "workload-registration-jws.json": 75,
    "workload-registration.json": 28,
    "snapshot.json": 98,
    "fence-approval.json": 46,
    "http-events.json": 22,
}


@pytest.fixture(scope="session")
def repository_root() -> Path:
    return Path(__file__).resolve().parents[3]


@pytest.fixture(scope="session")
def vector_documents(repository_root: Path) -> dict[str, dict]:
    root = repository_root / "contract/generated/vectors"
    documents = {path.name: json.loads(path.read_bytes()) for path in sorted(root.glob("*.json"))}
    assert set(documents) == set(EXPECTED_VECTOR_COUNTS) | {"policy.json"}
    for name, count in EXPECTED_VECTOR_COUNTS.items():
        assert len(documents[name]["vectors"]) == count
    policy = documents["policy.json"]
    assert policy["source_id"] == "vectors.policy.v1"
    assert policy["inventory_only"] is True
    assert policy["runnable_operations"] == []
    assert len(policy["vectors"]) == 92
    runtime_documents = {name: document for name, document in documents.items() if name != "policy.json"}
    vectors = [vector for document in runtime_documents.values() for vector in document["vectors"]]
    assert len(vectors) == 561
    assert len({vector["vector_id"] for vector in vectors}) == 561
    catalog = json.loads((repository_root / "contract/generated/catalog.json").read_bytes())
    catalog_vectors = [
        artifact["path"].removeprefix("vectors/")
        for artifact in catalog["artifacts"]
        if artifact["kind"] == "vectors"
    ]
    assert set(catalog_vectors) == set(documents)
    return runtime_documents


@pytest.fixture(scope="session")
def vectors(vector_documents: dict[str, dict]) -> dict[str, dict]:
    return {
        vector["vector_id"]: vector
        for document in vector_documents.values()
        for vector in document["vectors"]
    }
