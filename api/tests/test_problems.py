from __future__ import annotations

import json

import pytest

from foundation_api.problems import (
    RequestIdError,
    generate_request_id,
    lenient_request_id,
    problem_response,
    request_id_values,
    resolve_request_id,
    success_response,
)


def test_generate_request_id_is_32_hex() -> None:
    value = generate_request_id()
    assert len(value) == 32
    assert all(char in "0123456789abcdef" for char in value)


def test_resolve_request_id_accepts_canonical_values() -> None:
    hex_id = "a" * 32
    assert resolve_request_id([]) != hex_id
    assert len(resolve_request_id([])) == 32
    assert resolve_request_id([hex_id]) == hex_id
    assert request_id_values(["req_01"]) == "req_01"
    assert resolve_request_id(["req_01"]) == "req_01"


@pytest.mark.parametrize("value", ["BAD!", "", "A" * 32, "req with spaces", "0" * 31, "x" * 129])
def test_invalid_request_id_is_rejected(value: str) -> None:
    with pytest.raises(RequestIdError):
        resolve_request_id([value])


def test_duplicate_request_id_is_rejected() -> None:
    with pytest.raises(RequestIdError):
        resolve_request_id(["a" * 32, "b" * 32])


def test_lenient_request_id_generates_for_invalid_values() -> None:
    value = lenient_request_id(["BAD!"])
    assert len(value) == 32
    assert lenient_request_id(["req_valid"]) == "req_valid"


def test_object_level_not_found_problem_matches_frozen_shape() -> None:
    response = problem_response("not_found", request_id="a" * 32, object_level=True)
    assert response.status == 404
    body = json.loads(response.body)
    assert body == {
        "type": "urn:omni:error:foundation:not_found",
        "title": "not_found",
        "status": 404,
        "detail": "not_found",
        "instance": "urn:omni:request:not_found",
        "contract_version": "1.0",
        "error_code": "not_found",
        "request_id": "a" * 32,
        "retryable": False,
        "revision": None,
        "retry_after_ms": None,
        "outcome_unknown": False,
    }
    assert response.header("Content-Type") == "application/problem+json"
    assert response.header("X-Contract-Version") == "1.0"
    assert response.header("X-Request-Id") == "a" * 32
    assert response.header("Cache-Control") == "no-store"


def test_problem_status_codes_and_headers() -> None:
    expected = {
        "invalid_request": 400,
        "unauthenticated": 401,
        "forbidden": 403,
        "idempotency_conflict": 409,
        "unavailable": 503,
        "internal": 500,
    }
    for code, status in expected.items():
        response = problem_response(code, request_id="b" * 32)
        body = json.loads(response.body)
        assert response.status == status
        assert body["error_code"] == code
        assert body["status"] == status
        assert body["request_id"] == "b" * 32
        assert response.header("Content-Type") == "application/problem+json"
        assert response.header("X-Contract-Version") == "1.0"
        assert response.header("Cache-Control") == "no-store"


def test_success_response_shape_and_replay_header() -> None:
    response = success_response(revision="7", request_id="c" * 32)
    assert response.status == 200
    assert response.body == b'{"status":"ok"}'
    assert response.header("Content-Type") == "application/json"
    assert response.header("X-Contract-Version") == "1.0"
    assert response.header("X-Request-Id") == "c" * 32
    assert response.header("X-Revision") == "7"
    assert response.header("Cache-Control") == "no-store"
    assert response.header("Idempotency-Replayed") is None
    replayed = success_response(revision="7", request_id="c" * 32, replayed=True)
    assert replayed.header("Idempotency-Replayed") == "true"
