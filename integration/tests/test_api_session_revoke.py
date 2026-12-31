"""Foundation API session revoke joint tests across two real API instances."""

from __future__ import annotations

import base64
import json
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import (
    Stack,
    api_revoke,
    core_config,
    create_stack,
    new_idempotency_key,
    new_request_id,
    portal_session_row,
    receipt_rows,
    revocation_rows,
    secret_inventory,
    session_row,
)
from support import portal_flow as pf
from support.python_ports import read_secret_file, tenant_query, write_protected


def _admin_token(state) -> str:
    return pf.client_credentials_token(state, state["admin_client_id"], state["admin_client_secret_file"])


def _realm_token(state, realm: str, client_id: str, secret_file: str) -> str:
    secret = read_secret_file(secret_file)
    payload = pf.keycloak_token(
        f"{state['keycloak_base_url']}/realms/{realm}/protocol/openid-connect/token",
        {"grant_type": "client_credentials", "client_id": client_id, "client_secret": secret},
    )
    return str(payload["access_token"])


def _assert_problem(response, status: int, error_code: str) -> dict:
    assert response.status == status
    body = response.json()
    assert body["status"] == status
    assert body["error_code"] == error_code
    assert body["contract_version"] == "1.0"
    assert body["title"] == error_code
    assert response.header("Content-Type") == "application/problem+json"
    assert response.header("X-Contract-Version") == "1.0"
    assert response.header("X-Request-Id") == body["request_id"]
    assert response.header("Cache-Control") == "no-store"
    return body


def _assert_not_found(response) -> dict:
    body = _assert_problem(response, 404, "not_found")
    assert body["detail"] == "not_found"
    assert body["instance"] == "urn:omni:request:not_found"
    assert body["revision"] is None
    assert body["retryable"] is False
    assert body["outcome_unknown"] is False
    return body


@pytest.fixture(scope="module")
def ctx(stack_env: dict[str, str]):
    bff_port = pf.pick_port()
    stack = create_stack(stack_env, redirect_uris=[f"http://127.0.0.1:{bff_port}/bff/callback"])
    api_a = stack.api("api-a", port=pf.pick_port())
    api_b = stack.api("api-b", port=pf.pick_port())
    bff = stack.bff("bff-api", port=bff_port, view_base_url="http://127.0.0.1:9")
    context = SimpleNamespace(stack=stack, api_a=api_a, api_b=api_b, bff=bff, state=stack.state)
    try:
        yield context
    finally:
        stack.close()


def _new_session(ctx) -> dict:
    return ctx.stack.login(ctx.bff).session


def test_revoke_advances_once_and_replays_across_api_instances(ctx) -> None:
    state = ctx.state
    session = _new_session(ctx)
    session_id = session["session_id"]
    before_session = session_row(state, session_id)
    before_portal = portal_session_row(state, session_id)
    assert before_session["state"] == "ACTIVE"
    assert before_session["session_epoch"] == 1
    assert before_session["revision"] == 1
    assert before_portal["state"] == "ACTIVE"
    assert before_portal["refresh_token"] is not None
    token = _admin_token(state)
    key = new_idempotency_key()
    request_id = new_request_id()

    first = api_revoke(
        ctx.api_a, token=token, session_id=session_id, idempotency_key=key, request_id=request_id
    )
    assert first.status == 200
    assert first.body == b'{"status":"ok"}'
    assert first.header("Content-Type") == "application/json"
    assert first.header("X-Contract-Version") == "1.0"
    assert first.header("X-Request-Id") == request_id
    assert first.header("X-Revision") == "2"
    assert first.header("Cache-Control") == "no-store"
    assert first.header("Idempotency-Replayed") is None

    after_session = session_row(state, session_id)
    assert after_session["state"] == "REVOKED"
    assert after_session["session_epoch"] == 2
    assert after_session["revision"] == 2
    assert after_session["revoked_at"] is not None
    after_portal = portal_session_row(state, session_id)
    assert after_portal["state"] == "REVOKED"
    assert after_portal["revocation_reason"] == "SESSION_REVOKE"
    assert after_portal["revoked_at"] is not None
    assert after_portal["refresh_token"] == before_portal["refresh_token"]
    assert after_portal["access_token"] == before_portal["access_token"]
    revocations = revocation_rows(state, session_id)
    assert len(revocations) == 1
    revocation = revocations[0]
    assert revocation["state"] == "PENDING"
    assert revocation["reason_code"] == "SESSION_LOGOUT"
    assert revocation["attempts"] == 0
    assert str(revocation["revocation_id"]).startswith("rev_") and len(revocation["revocation_id"]) == 36

    receipts = [
        row
        for row in receipt_rows(state, "caller_admin")
        if row["idempotency_key"] == key
    ]
    assert len(receipts) == 1
    receipt = receipts[0]
    assert receipt["operation_id"] == "session_revoke"
    assert receipt["caller_id"] == "caller_admin"
    assert str(receipt["request_digest"]).startswith("sha256:")
    result_body = receipt["result_body"]
    if isinstance(result_body, str):
        result_body = json.loads(result_body)
    assert result_body["state"] == "COMPLETED"
    assert result_body["operation_id"] == "session_revoke"
    assert result_body["response_status"] == 200
    assert result_body["response_headers"]["X-Revision"] == "2"

    replay = api_revoke(
        ctx.api_b,
        token=token,
        session_id=session_id,
        idempotency_key=key,
        request_id=new_request_id(),
    )
    assert replay.status == 200
    assert replay.body == b'{"status":"ok"}'
    assert replay.header("X-Revision") == "2"
    assert replay.header("Idempotency-Replayed") == "true"
    assert replay.header("X-Request-Id") == request_id

    new_key = new_idempotency_key()
    again = api_revoke(
        ctx.api_b, token=token, session_id=session_id, idempotency_key=new_key
    )
    assert again.status == 200
    assert again.body == b'{"status":"ok"}'
    assert again.header("X-Revision") == "2"
    assert again.header("Idempotency-Replayed") is None
    assert session_row(state, session_id)["revision"] == 2
    assert session_row(state, session_id)["session_epoch"] == 2
    assert len(revocation_rows(state, session_id)) == 1


def test_missing_session_returns_uniform_404_and_replays(ctx) -> None:
    state = ctx.state
    token = _admin_token(state)
    key = new_idempotency_key()
    request_id = new_request_id()
    missing_id = "sess_missing_" + secrets.token_hex(8)
    first = api_revoke(
        ctx.api_a, token=token, session_id=missing_id, idempotency_key=key, request_id=request_id
    )
    body = _assert_not_found(first)
    assert body["request_id"] == request_id
    replay = api_revoke(
        ctx.api_b,
        token=token,
        session_id=missing_id,
        idempotency_key=key,
        request_id=new_request_id(),
    )
    replay_body = _assert_not_found(replay)
    assert replay_body["request_id"] == request_id
    assert replay.header("Idempotency-Replayed") == "true"
    assert replay.header("X-Request-Id") == request_id


def test_cross_tenant_session_is_uniform_404(ctx) -> None:
    state = ctx.state
    token = _admin_token(state)
    other_session = state["other_session_id"]
    other_tenant = state["other_tenant_id"]
    before = tenant_query(
        core_config(state),
        other_tenant,
        "SELECT state, session_epoch::text AS session_epoch, revision::text AS revision FROM foundation_identity.sessions WHERE tenant_id = %s AND session_id = %s",
        (other_tenant, other_session),
    )
    assert len(before) == 1 and before[0]["state"] == "ACTIVE"
    response = api_revoke(
        ctx.api_a,
        token=token,
        session_id=other_session,
        idempotency_key=new_idempotency_key(),
    )
    _assert_not_found(response)
    after = tenant_query(
        core_config(state),
        other_tenant,
        "SELECT state, session_epoch::text AS session_epoch, revision::text AS revision FROM foundation_identity.sessions WHERE tenant_id = %s AND session_id = %s",
        (other_tenant, other_session),
    )
    assert after == before
    assert cancellation_check(ctx, other_session) is False


def cancellation_check(ctx, session_id: str) -> bool:
    rows = tenant_query(
        core_config(ctx.state),
        ctx.state["tenant_id"],
        "SELECT 1 FROM foundation_identity.portal_session_revocations WHERE tenant_id = %s AND session_id = %s",
        (ctx.state["tenant_id"], session_id),
    )
    return bool(rows)


@pytest.mark.parametrize(
    ("label", "kwargs"),
    [
        ("bad-session-upper", {"session_id": "Bad_Session"}),
        ("bad-session-dot", {"session_id": "sess.bad"}),
        ("bad-session-long", {"session_id": "a" * 129}),
        ("bad-session-digit", {"session_id": "1sess"}),
        ("content-type-text", {"content_type": "text/plain"}),
        ("content-type-form", {"content_type": "application/x-www-form-urlencoded"}),
        ("content-type-charset", {"content_type": "application/json; charset=latin-1"}),
        ("content-type-missing", {"content_type": None}),
        ("body-empty", {"body": b""}),
        ("body-empty-object", {"body": b"{}"}),
        ("body-non-empty-request", {"body": b'{"request":{"x":1}}'}),
        ("body-extra-field", {"body": b'{"request":{},"extra":1}'}),
        ("body-duplicate-key", {"body": b'{"request":{},"request":{}}'}),
        ("body-bom", {"body": b'\xef\xbb\xbf{"request":{}}'}),
        ("body-invalid-utf8", {"body": b"\xff\xfe"}),
        ("body-not-json", {"body": b"not-json"}),
        ("body-too-large", {"body": b'{"request":{}}' + b" " * 16384}),
        ("query-rejected", {"query": "x=1"}),
    ],
)
def test_validation_errors_are_recorded_and_replayed(ctx, label: str, kwargs: dict) -> None:
    state = ctx.state
    token = _admin_token(state)
    session_id = kwargs.get("session_id", "sess_validation_probe")
    body = kwargs.get("body", b'{"request":{}}')
    content_type = kwargs.get("content_type", "application/json")
    target = None
    if kwargs.get("query"):
        target = f"/v1/foundation/sessions/{session_id}:revoke?{kwargs['query']}"
    key = new_idempotency_key()
    request_id = new_request_id()
    first = api_revoke(
        ctx.api_a,
        token=token,
        session_id=session_id,
        idempotency_key=key,
        body=body,
        content_type=content_type,
        request_id=request_id,
        target=target,
    )
    problem = _assert_problem(first, 400, "invalid_request")
    assert problem["request_id"] == request_id
    replay = api_revoke(
        ctx.api_b,
        token=token,
        session_id=session_id,
        idempotency_key=key,
        body=body,
        content_type=content_type,
        target=target,
    )
    replay_problem = _assert_problem(replay, 400, "invalid_request")
    assert replay_problem["request_id"] == request_id
    assert replay.header("Idempotency-Replayed") == "true"
    conflict_body = (
        b'{"other":{}}' + b" " * 16384 if label == "body-too-large" else body + b" "
    )
    conflict = api_revoke(
        ctx.api_b,
        token=token,
        session_id=session_id,
        idempotency_key=key,
        body=conflict_body,
        content_type=content_type,
        target=target,
    )
    conflict_problem = _assert_problem(conflict, 409, "idempotency_conflict")
    assert conflict_problem["error_code"] == "idempotency_conflict"
    assert conflict.header("Idempotency-Replayed") is None


def test_missing_or_invalid_idempotency_key_and_request_id(ctx) -> None:
    state = ctx.state
    token = _admin_token(state)
    session = _new_session(ctx)
    session_id = session["session_id"]
    receipts_before = len(receipt_rows(state))

    missing_key = api_revoke(ctx.api_a, token=token, session_id=session_id, idempotency_key=None)
    _assert_problem(missing_key, 400, "invalid_request")
    for invalid in ("short", "has space 0123456789", "A" * 129, "bad+plus+key+0123456789"):
        response = api_revoke(ctx.api_a, token=token, session_id=session_id, idempotency_key=invalid)
        _assert_problem(response, 400, "invalid_request")
    for invalid_request_id in ("BAD!", "A" * 32, "0" * 31):
        response = api_revoke(
            ctx.api_a,
            token=token,
            session_id=session_id,
            idempotency_key=new_idempotency_key(),
            request_id=invalid_request_id,
        )
        problem = _assert_problem(response, 400, "invalid_request")
        assert problem["request_id"] != invalid_request_id
        assert len(problem["request_id"]) == 32
        assert response.header("X-Request-Id") == problem["request_id"]
    duplicate_request_id = api_revoke(
        ctx.api_a,
        token=token,
        session_id=session_id,
        idempotency_key=new_idempotency_key(),
        extra_headers=[("X-Request-Id", "a" * 32), ("X-Request-Id", "b" * 32)],
    )
    problem = _assert_problem(duplicate_request_id, 400, "invalid_request")
    assert problem["request_id"] not in {"a" * 32, "b" * 32}

    assert len(receipt_rows(state)) == receipts_before
    assert session_row(state, session_id)["state"] == "ACTIVE"


def test_auth_negatives_against_real_keycloak(ctx) -> None:
    state = ctx.state
    token = _admin_token(state)
    session = _new_session(ctx)
    session_id = session["session_id"]
    receipts_before = len(receipt_rows(state))

    def attempt(token_value, *, key=None, extra_headers=None, token_supplied=True):
        headers: list[tuple[str, str]] = []
        idem = key or new_idempotency_key()
        headers.append(("Idempotency-Key", idem))
        headers.append(("Content-Type", "application/json"))
        if token_supplied:
            if token_value is not None:
                headers.append(("Authorization", token_value))
        for name, value in extra_headers or []:
            headers.append((name, value))
        path = f"/v1/foundation/sessions/{session_id}:revoke"
        return pf.raw_http("127.0.0.1", ctx.api_a.port, "POST", path, headers=headers, body=b'{"request":{}}'), idem

    response, _ = attempt(None, token_supplied=False)
    _assert_problem(response, 401, "unauthenticated")
    for value in ("Basic abc", "Bearer", "Bearer ", "Bearer a b", "bearer"):
        response, _ = attempt(value)
        _assert_problem(response, 401, "unauthenticated")
    response, _ = attempt(None, extra_headers=[("Authorization", f"Bearer {token}"), ("Authorization", f"Bearer {token}")])
    _assert_problem(response, 401, "unauthenticated")

    tampered = token.split(".")
    import base64 as _b64

    sig = tampered[2]
    index = len(sig) // 2
    tampered[2] = sig[:index] + ("A" if sig[index] != "A" else "B") + sig[index + 1 :]
    response, _ = attempt("Bearer " + ".".join(tampered))
    _assert_problem(response, 401, "unauthenticated")

    wrong_audience = pf.client_credentials_token(
        state, state["no_audience_client_id"], state["no_audience_client_secret_file"]
    )
    response, _ = attempt(f"Bearer {wrong_audience}")
    _assert_problem(response, 401, "unauthenticated")

    secondary = _realm_token(
        state, state["secondary_realm"], state["secondary_client_id"], state["secondary_client_secret_file"]
    )
    response, _ = attempt(f"Bearer {secondary}")
    _assert_problem(response, 401, "unauthenticated")

    short_token = _realm_token(
        state, state["short_realm"], state["short_client_id"], state["short_client_secret_file"]
    )
    time.sleep(2.2)
    response, _ = attempt(f"Bearer {short_token}")
    _assert_problem(response, 401, "unauthenticated")

    id_token = portal_session_row(state, session_id)["id_token"]
    assert isinstance(id_token, str) and id_token
    response, _ = attempt(f"Bearer {id_token}")
    _assert_problem(response, 401, "unauthenticated")

    admin_unmapped = pf.client_credentials_token(
        state,
        state["admin_allowlist_unmapped_client_id"],
        state["admin_allowlist_unmapped_client_secret_file"],
    )
    response, _ = attempt(f"Bearer {admin_unmapped}")
    _assert_problem(response, 401, "unauthenticated")

    mapped_not_allowlisted = pf.client_credentials_token(
        state, state["other_client_id"], state["other_client_secret_file"]
    )
    key = new_idempotency_key()
    response, _ = attempt(f"Bearer {mapped_not_allowlisted}", key=key)
    problem = _assert_problem(response, 403, "forbidden")
    assert "admin" not in response.text().lower()
    assert state["admin_client_id"] not in response.text()

    unmapped_not_allowlisted = pf.client_credentials_token(
        state, state["unmapped_client_id"], state["unmapped_client_secret_file"]
    )
    response, _ = attempt(f"Bearer {unmapped_not_allowlisted}")
    _assert_problem(response, 403, "forbidden")

    assert len(receipt_rows(state)) == receipts_before
    matching = [row for row in receipt_rows(state) if row["idempotency_key"] == key]
    assert matching == []
    assert session_row(state, session_id)["state"] == "ACTIVE"


def test_idempotency_conflict_rolls_back_and_discards_revoke(ctx) -> None:
    state = ctx.state
    token = _admin_token(state)
    session1 = _new_session(ctx)
    session2 = _new_session(ctx)
    key = new_idempotency_key()
    first = api_revoke(ctx.api_a, token=token, session_id=session1["session_id"], idempotency_key=key)
    assert first.status == 200 and first.header("X-Revision") == "2"
    before_session2 = session_row(state, session2["session_id"])
    conflict = api_revoke(ctx.api_b, token=token, session_id=session2["session_id"], idempotency_key=key)
    problem = _assert_problem(conflict, 409, "idempotency_conflict")
    assert problem["request_id"] == conflict.header("X-Request-Id")
    after_session2 = session_row(state, session2["session_id"])
    assert after_session2["state"] == "ACTIVE"
    assert after_session2["session_epoch"] == before_session2["session_epoch"]
    assert after_session2["revision"] == before_session2["revision"]
    assert revocation_rows(state, session2["session_id"]) == []

    session3 = _new_session(ctx)
    key2 = new_idempotency_key()
    ok = api_revoke(
        ctx.api_a, token=token, session_id=session3["session_id"], idempotency_key=key2
    )
    assert ok.status == 200
    different_body = api_revoke(
        ctx.api_b,
        token=token,
        session_id=session3["session_id"],
        idempotency_key=key2,
        body=b'{"request":{}} ',
    )
    _assert_problem(different_body, 409, "idempotency_conflict")
    assert session_row(state, session3["session_id"])["revision"] == 2


def test_concurrent_same_key_across_api_instances_advances_once(ctx) -> None:
    state = ctx.state
    token = _admin_token(state)
    session = _new_session(ctx)
    session_id = session["session_id"]
    key = new_idempotency_key()
    barrier = threading.Barrier(2)

    def call(api):
        barrier.wait(timeout=10)
        return api_revoke(
            api,
            token=token,
            session_id=session_id,
            idempotency_key=key,
            request_id=new_request_id(),
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(call, ctx.api_a), pool.submit(call, ctx.api_b)]
        responses = [future.result(timeout=30) for future in futures]
    assert [response.status for response in responses] == [200, 200]
    assert {response.header("X-Revision") for response in responses} == {"2"}
    replayed = [response.header("Idempotency-Replayed") for response in responses]
    assert replayed.count("true") == 1, replayed
    row = session_row(state, session_id)
    assert row["state"] == "REVOKED"
    assert row["session_epoch"] == 2
    assert row["revision"] == 2
    assert len(revocation_rows(state, session_id)) == 1
    matching = [
        item for item in receipt_rows(state, "caller_admin") if item["idempotency_key"] == key
    ]
    assert len(matching) == 1


def test_uniform_404_routes_and_capabilities_not_implemented(ctx) -> None:
    token = _admin_token(ctx.state)
    probes = [
        ("GET", "/v1/foundation/sessions/sess_x:revoke", None),
        ("PUT", "/v1/foundation/sessions/sess_x:revoke", b'{"request":{}}'),
        ("DELETE", "/v1/foundation/sessions/sess_x:revoke", None),
        ("PATCH", "/v1/foundation/sessions/sess_x:revoke", b'{"request":{}}'),
        ("GET", "/v1/foundation/capabilities", None),
        ("POST", "/v1/foundation/bootstrap", b"{}"),
        ("GET", "/v1/foundation/sync/head", None),
        ("POST", "/v1/foundation/sessions/sess_x:revoke/extra", b"{}"),
        ("GET", "/unknown", None),
    ]
    for method, path, body in probes:
        headers = [("Content-Type", "application/json"), ("Idempotency-Key", new_idempotency_key())]
        response = pf.raw_http("127.0.0.1", ctx.api_a.port, method, path, headers=headers, body=body)
        _assert_not_found(response)
    # The known revoke path with POST and a real admin token still returns the
    # uniform object-level 404 for a missing session (same error body shape).
    response = pf.raw_http(
        "127.0.0.1",
        ctx.api_a.port,
        "POST",
        "/v1/foundation/sessions/sess_x:revoke",
        headers=[("Authorization", f"Bearer {token}"), ("Content-Type", "application/json"), ("Idempotency-Key", new_idempotency_key())],
        body=b'{"request":{}}',
    )
    _assert_not_found(response)


def test_revoke_disabled_session_and_session_without_portal_row(ctx) -> None:
    state = ctx.state
    token = _admin_token(state)
    session = _new_session(ctx)
    session_id = session["session_id"]
    from support.python_ports import tenant_execute

    tenant_execute(
        core_config(state),
        state["tenant_id"],
        """
        UPDATE foundation_identity.sessions
           SET state = 'DISABLED', session_epoch = session_epoch + 1, revision = revision + 1,
               updated_at = clock_timestamp()
         WHERE tenant_id = %s AND session_id = %s AND state = 'ACTIVE'
        """,
        (state["tenant_id"], session_id),
    )
    disabled = session_row(state, session_id)
    assert disabled["state"] == "DISABLED"
    response = api_revoke(
        ctx.api_a, token=token, session_id=session_id, idempotency_key=new_idempotency_key()
    )
    assert response.status == 200
    assert response.header("X-Revision") == str(int(disabled["revision"]) + 1)
    revoked = session_row(state, session_id)
    assert revoked["state"] == "REVOKED"
    assert revoked["session_epoch"] == int(disabled["session_epoch"]) + 1
    assert revoked["revision"] == int(disabled["revision"]) + 1

    direct_session_id = "sess_direct_" + secrets.token_hex(8)
    now = datetime.now(timezone.utc)
    tenant_execute(
        core_config(state),
        state["tenant_id"],
        """
        INSERT INTO foundation_identity.sessions
          (tenant_id, session_id, user_id, membership_id, caller_id, client_mapping_id,
           session_epoch, revision, state, not_before, valid_until)
        VALUES (%s, %s, %s, %s, %s, %s, 1, 1, 'ACTIVE', %s, %s)
        """,
        (
            state["tenant_id"],
            direct_session_id,
            state["user_id"],
            state["membership_id"],
            state["portal_caller_id"],
            state["login_client_mapping_id"],
            now - timedelta(minutes=5),
            now + timedelta(hours=1),
        ),
    )
    direct = api_revoke(
        ctx.api_b, token=token, session_id=direct_session_id, idempotency_key=new_idempotency_key()
    )
    assert direct.status == 200
    assert direct.header("X-Revision") == "2"
    assert session_row(state, direct_session_id)["state"] == "REVOKED"
    assert revocation_rows(state, direct_session_id) == []


def test_api_logs_never_contain_tokens_or_secrets(ctx) -> None:
    state = ctx.state
    token = _admin_token(state)
    session = _new_session(ctx)
    response = api_revoke(
        ctx.api_a,
        token=token,
        session_id=session["session_id"],
        idempotency_key=new_idempotency_key(),
        request_id=new_request_id(),
    )
    assert response.status == 200
    time.sleep(0.2)
    logs = ctx.api_a.process.log_text() + ctx.api_b.process.log_text()
    secrets = secret_inventory(state) + [token, session["csrf_token"], "Bearer "]
    for value in secrets:
        assert value not in logs
    for marker in ("access_token", "refresh_token", "id_token", "PRIVATE KEY"):
        assert marker not in logs
