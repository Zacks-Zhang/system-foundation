from __future__ import annotations

import json
from pathlib import Path

import pytest

from foundation_sdk import ContractError
from foundation_sdk.http_events import HTTP_EVENT_OPERATIONS, execute_http_event_operation


ROOT = Path(__file__).resolve().parents[3]
DOCUMENT = json.loads((ROOT / "contract/generated/vectors/http-events.json").read_text())


def run(vector: dict) -> dict:
    try:
        material = execute_http_event_operation(vector["operation"], vector["input"])
        return {"accepted": True, "error_code": None, "canonical_hex": material.canonical.hex(), "digest": material.digest}
    except ContractError as error:
        return {"accepted": False, "error_code": error.error_code}


def test_http_event_inventory_is_routed_completely() -> None:
    assert {vector["operation"] for vector in DOCUMENT["vectors"]} == HTTP_EVENT_OPERATIONS


@pytest.mark.parametrize("vector", DOCUMENT["vectors"], ids=lambda item: item["vector_id"])
def test_http_event_vectors(vector: dict) -> None:
    assert run(vector) == vector["expected"]
