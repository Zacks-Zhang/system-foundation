from __future__ import annotations

import json
from pathlib import Path

import pytest

from foundation_sdk import ContractError
from foundation_sdk.fence_approval import (
    FENCE_OPERATIONS,
    execute_fence_approval_operation,
)


ROOT = Path(__file__).resolve().parents[3]
DOCUMENT = json.loads((ROOT / "contract/generated/vectors/fence-approval.json").read_text())


def result(vector: dict) -> dict:
    try:
        material = execute_fence_approval_operation(
            vector["operation"], vector["input"], signer=lambda _payload, _domain: "fixture.signature.part"
        )
    except ContractError as error:
        return {"accepted": False, "error_code": error.error_code}
    return {"accepted": True, "error_code": None, "digest": material.digest}


def test_vector_inventory_is_closed_and_test_only() -> None:
    assert DOCUMENT["test_only"] is True
    assert len(DOCUMENT["vectors"]) == 36
    assert {item["operation"] for item in DOCUMENT["vectors"]}.issubset(FENCE_OPERATIONS)


@pytest.mark.parametrize("vector", DOCUMENT["vectors"], ids=lambda item: item["vector_id"])
def test_fence_approval_language_neutral_vectors(vector: dict) -> None:
    actual = result(vector)
    assert actual["accepted"] is vector["expected"]["accepted"]
    assert actual["error_code"] == vector["expected"]["error_code"]
    if vector["expected"]["accepted"]:
        assert actual["digest"] == vector["expected"]["digest"]
