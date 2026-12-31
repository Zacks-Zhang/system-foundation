from __future__ import annotations

import base64
import json
from datetime import datetime, timezone

import pytest

from foundation_contract.http_events import create_idempotency_record, evaluate_idempotency
from foundation_api.sessions import (
    IDEMPOTENCY_TTL,
    SESSION_REVOKE_ACTION,
    RequestValidationError,
    RevokeRequest,
    build_request_digest,
    canonical_time,
    normalize_content_type,
    parse_revoke_body,
    validate_request_inputs,
    validate_session_id,
)


def test_normalize_content_type_accepts_json_and_utf8_charset() -> None:
    assert normalize_content_type(["application/json"]) == ("application/json", True)
    assert normalize_content_type(["Application/JSON; charset=UTF-8"]) == (
        "application/json; charset=utf-8",
        True,
    )
    assert normalize_content_type(['application/json; charset="utf-8"']) == (
        "application/json; charset=utf-8",
        True,
    )
    for values in (
        [],
        ["application/json", "application/json"],
        ["text/plain"],
        ["application/json; charset=latin-1"],
        ["application/json; boundary=x"],
        ["application/json;"],
        [""],
    ):
        _normalized, valid = normalize_content_type(values)
        assert valid is False


def test_parse_revoke_body_accepts_only_closed_empty_request() -> None:
    parse_revoke_body(b'{"request":{}}')
    parse_revoke_body(b' { "request" : { } }\n')
    cases = [
        b"",
        b"\xef\xbb\xbf{\"request\":{}}",
        b"{}",
        b'{"request":[]}',
        b'{"request":{"a":1}}',
        b'{"request":{},"extra":1}',
        b'{"request":{},"request":{}}',
        b"not-json",
        b'{"request":{},"n":NaN}',
        b"\xff\xfe",
        b'{"request":{}}' + b" " * 16_384,
    ]
    for raw in cases:
        with pytest.raises(RequestValidationError):
            parse_revoke_body(raw)
    with pytest.raises(RequestValidationError):
        parse_revoke_body(b'{"request":{}}', truncated=True)


def test_session_id_must_match_canonical_grammar() -> None:
    assert validate_session_id("sess_0123456789abcdef") == "sess_0123456789abcdef"
    for value in ("", "Upper", "sess.bad", "a" * 129, "1abc", "sess/../x", "sess space"):
        with pytest.raises(RequestValidationError):
            validate_session_id(value)


def test_request_digest_is_stable_and_binds_path_body_and_content_type() -> None:
    raw = b'{"request":{}}'
    first = build_request_digest(path="/v1/foundation/sessions/sess_a:revoke", content_type="application/json", raw_body=raw)
    assert first == build_request_digest(path="/v1/foundation/sessions/sess_a:revoke", content_type="application/json", raw_body=raw)
    assert first != build_request_digest(path="/v1/foundation/sessions/sess_b:revoke", content_type="application/json", raw_body=raw)
    assert first != build_request_digest(path="/v1/foundation/sessions/sess_a:revoke", content_type="application/json", raw_body=b'{"request":{}} ')
    assert first != build_request_digest(path="/v1/foundation/sessions/sess_a:revoke", content_type="application/json; charset=utf-8", raw_body=raw)
    assert first.startswith("sha256:") and len(first) == 71
    assert SESSION_REVOKE_ACTION == "urn:omni:action:foundation.session:revoke"


def test_validate_request_inputs_accepts_valid_request() -> None:
    request = RevokeRequest(
        session_id="sess_abc",
        path="/v1/foundation/sessions/sess_abc:revoke",
        content_type="application/json",
        content_type_valid=True,
        query_ok=True,
        raw_body=b'{"request":{}}',
        body_truncated=False,
        request_id="a" * 32,
        idempotency_key="idem-key-0123456789",
        caller_id="caller_admin",
        now=datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc),
    )
    validate_request_inputs(request)


def test_idempotency_record_roundtrip_uses_frozen_contract() -> None:
    now = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
    created_at = canonical_time(now)
    expires_at = canonical_time(now + IDEMPOTENCY_TTL)
    digest = build_request_digest(
        path="/v1/foundation/sessions/sess_abc:revoke",
        content_type="application/json",
        raw_body=b'{"request":{}}',
    )
    body = b'{"status":"ok"}'
    headers = ("Cache-Control", "no-store")
    record = create_idempotency_record(
        tenant_id="tenant-t15-test",
        caller_id="caller_admin",
        operation_id="session_revoke",
        idempotency_key="idem-key-0123456789",
        request_digest=digest,
        state="COMPLETED",
        created_at=created_at,
        expires_at=expires_at,
        response_status=200,
        response_headers={"Cache-Control": "no-store", "X-Revision": "2"},
        response_body_base64=base64.b64encode(body).decode("ascii"),
    )
    assert record["operation_id"] == "session_revoke"
    assert record["response_status"] == 200
    assert headers[0] == "Cache-Control"
    decision = evaluate_idempotency(
        record,
        tenant_id="tenant-t15-test",
        caller_id="caller_admin",
        operation_id="session_revoke",
        idempotency_key="idem-key-0123456789",
        request_digest=digest,
    )
    assert decision.action == "REPLAY"
    assert json.loads(base64.b64decode(decision.record["response_body_base64"])) == {"status": "ok"}
