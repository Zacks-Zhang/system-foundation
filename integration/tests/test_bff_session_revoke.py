"""BFF session, API revoke, RFC 7009 maintenance and T10 carried boundaries."""

from __future__ import annotations

import json
import secrets
import time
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
    revocation_rows,
    secret_inventory,
    session_row,
)
from support import portal_flow as pf
from support.python_ports import read_secret_file, tenant_execute, tenant_query


def _admin_token(state) -> str:
    return pf.client_credentials_token(state, state["admin_client_id"], state["admin_client_secret_file"])


@pytest.fixture(scope="module")
def ctx(stack_env: dict[str, str]):
    view_port = pf.pick_port()
    bff_a_port = pf.pick_port()
    bff_b_port = pf.pick_port()
    stack = create_stack(
        stack_env,
        redirect_uris=[
            f"http://127.0.0.1:{bff_a_port}/bff/callback",
            f"http://127.0.0.1:{bff_b_port}/bff/callback",
        ],
    )
    proxy = pf.RecordingProxy(view_port)
    stack.proxies.append(proxy)
    view = stack.view_api("view", port=view_port, public_origin=proxy.origin)
    bff_a = stack.bff("bff-a", port=bff_a_port, view_base_url=proxy.origin)
    bff_b = stack.bff("bff-b", port=bff_b_port, view_base_url=proxy.origin)
    api_a = stack.api("api-a", port=pf.pick_port())
    context = SimpleNamespace(
        stack=stack,
        state=stack.state,
        proxy=proxy,
        view=view,
        bff_a=bff_a,
        bff_b=bff_b,
        api_a=api_a,
    )
    try:
        yield context
    finally:
        stack.close()


def _bff_get(bff: pf.BffInstance, target: str, *, cookie: str | None = None) -> pf.HttpResponse:
    headers = [] if cookie is None else [("Cookie", cookie)]
    return pf.raw_http("127.0.0.1", bff.port, "GET", target, headers=headers)


def _logout(bff: pf.BffInstance, *, cookie: str, csrf: str | None, origin: str | None) -> pf.HttpResponse:
    headers = [("Cookie", cookie), ("Content-Type", "application/json")]
    if csrf is not None:
        headers.append(("X-Portal-CSRF", csrf))
    if origin is not None:
        headers.append(("Origin", origin))
    return pf.raw_http("127.0.0.1", bff.port, "POST", "/bff/logout", headers=headers, body=b"{}")


def test_api_revoke_invalidates_both_bff_instances_and_closes_o01(ctx) -> None:
    state = ctx.state
    login = ctx.stack.login(ctx.bff_a)
    session = login.session
    session_id = session["session_id"]
    second_login = ctx.stack.login(ctx.bff_b)
    second_session = second_login.session

    session_view = _bff_get(ctx.bff_a, "/bff/session", cookie=login.session_cookie)
    assert session_view.status == 200
    assert session_view.json()["session_id"] == session_id
    assert session_view.json()["csrf_token"] == login.csrf_token

    view_response = _bff_get(ctx.bff_a, "/bff/api/views/identity", cookie=login.session_cookie)
    assert view_response.status == 200
    view_body = view_response.json()
    assert "csrf_token" not in view_body["session"]
    assert view_body["view"]["session"]["session_id"] == session_id
    assert view_body["view"]["session"]["state"] == "ACTIVE"
    upstream_before = len(ctx.proxy.requests)
    assert upstream_before == 1

    stored = portal_session_row(state, session_id)
    refresh_token = stored["refresh_token"]
    access_token = stored["access_token"]
    id_token = stored["id_token"]
    assert all(isinstance(value, str) and value for value in (refresh_token, access_token, id_token))

    admin = _admin_token(state)
    revoke = api_revoke(
        ctx.api_a,
        token=admin,
        session_id=session_id,
        idempotency_key=new_idempotency_key(),
        request_id=new_request_id(),
    )
    assert revoke.status == 200
    assert revoke.header("X-Revision") == "2"

    for bff in (ctx.bff_a, ctx.bff_b):
        after_session = _bff_get(bff, "/bff/session", cookie=login.session_cookie)
        assert after_session.status == 401
        assert after_session.json()["error_code"] == "unauthenticated"
        set_cookies = after_session.header_values("Set-Cookie")
        assert any("__Host-portal_session=" in value and "Max-Age=0" in value for value in set_cookies)
        after_view = _bff_get(bff, "/bff/api/views/identity", cookie=login.session_cookie)
        assert after_view.status == 401
        assert after_view.json()["error_code"] == "unauthenticated"
    assert len(ctx.proxy.requests) == upstream_before

    second_ok = _bff_get(ctx.bff_a, "/bff/session", cookie=second_login.session_cookie)
    assert second_ok.status == 200
    assert second_ok.json()["session_id"] == second_session["session_id"]

    after_row = portal_session_row(state, session_id)
    assert after_row["state"] == "REVOKED"
    assert after_row["revocation_reason"] == "SESSION_REVOKE"
    assert after_row["refresh_token"] == refresh_token
    rows = revocation_rows(state, session_id)
    assert len(rows) == 1
    assert rows[0]["state"] == "PENDING"
    assert rows[0]["reason_code"] == "SESSION_LOGOUT"

    maintenance_rc, maintenance, maintenance_err = pf.run_maintenance_revoke_pending(ctx.bff_a.env, limit=10)
    assert maintenance_rc == 0, maintenance_err
    assert maintenance["status"] == "ok"
    assert maintenance["operation"] == "revoke-pending"
    assert maintenance["processed"] >= 1
    assert maintenance["done"] >= 1
    assert maintenance["pending"] == 0
    assert maintenance["failed"] == 0

    done_row = revocation_rows(state, session_id)[0]
    assert done_row["state"] == "DONE"
    assert done_row["completed_at"] is not None
    assert done_row["attempts"] >= 1
    cleared = portal_session_row(state, session_id)
    assert cleared["id_token"] is None
    assert cleared["access_token"] is None
    assert cleared["refresh_token"] is None
    refresh_status = pf.refresh_token_request(
        state, refresh_token, client_id=state["client_id"], secret_file=state["client_secret_file"]
    )
    assert refresh_status == 400

    repeat_rc, repeat, _ = pf.run_maintenance_revoke_pending(ctx.bff_a.env, limit=10)
    assert repeat_rc == 0
    assert repeat["processed"] == 0

    again = api_revoke(
        ctx.api_a, token=admin, session_id=session_id, idempotency_key=new_idempotency_key()
    )
    assert again.status == 200
    assert again.header("X-Revision") == "2"
    assert session_row(state, session_id)["revision"] == 2
    assert session_row(state, session_id)["session_epoch"] == 2

    time.sleep(0.2)
    logs = (
        ctx.bff_a.process.log_text()
        + ctx.bff_b.process.log_text()
        + ctx.api_a.process.log_text()
    )
    leaks = secret_inventory(state) + [
        refresh_token,
        access_token,
        id_token,
        login.csrf_token,
        second_login.csrf_token,
        login.session_cookie.split("=", 1)[1],
        second_login.session_cookie.split("=", 1)[1],
    ]
    for value in leaks:
        assert value not in logs
    for marker in ("PRIVATE KEY", "access_token", "refresh_token", "id_token", "Bearer "):
        assert marker not in logs


def test_o01_out_of_band_sql_revoke_keeps_residual_boundary(ctx) -> None:
    state = ctx.state
    login = ctx.stack.login(ctx.bff_a)
    session_id = login.session["session_id"]
    stored = portal_session_row(state, session_id)
    refresh_token = stored["refresh_token"]
    tenant_execute(
        core_config(state),
        state["tenant_id"],
        """
        UPDATE foundation_identity.sessions
           SET state = 'REVOKED', session_epoch = session_epoch + 1, revision = revision + 1,
               revoked_at = clock_timestamp(), updated_at = clock_timestamp()
         WHERE tenant_id = %s AND session_id = %s AND state = 'ACTIVE'
        """,
        (state["tenant_id"], session_id),
    )
    assert portal_session_row(state, session_id)["state"] == "ACTIVE"
    after = _bff_get(ctx.bff_a, "/bff/session", cookie=login.session_cookie)
    assert after.status == 401
    logout = _logout(
        ctx.bff_a,
        cookie=login.session_cookie,
        csrf=login.csrf_token,
        origin=ctx.bff_a.origin,
    )
    assert logout.status == 204
    assert revocation_rows(state, session_id) == []
    assert portal_session_row(state, session_id)["state"] == "ACTIVE"
    refresh_status = pf.refresh_token_request(
        state, refresh_token, client_id=state["client_id"], secret_file=state["client_secret_file"]
    )
    assert refresh_status == 200


def test_m02_login_transaction_consumed_even_without_login_cookie(ctx) -> None:
    state = ctx.state
    password = read_secret_file(str(state["user_password_file"]))
    username = str(state["username"])

    def portal_rows() -> int:
        return len(
            tenant_query(
                core_config(state),
                state["tenant_id"],
                "SELECT session_handle_digest FROM foundation_identity.portal_sessions WHERE tenant_id = %s",
                (state["tenant_id"],),
            )
        )

    def latest_transaction() -> dict:
        rows = tenant_query(
            core_config(state),
            state["tenant_id"],
            "SELECT state_digest, consumed_at, expires_at FROM foundation_identity.portal_login_transactions WHERE tenant_id = %s ORDER BY created_at DESC, state_digest DESC",
            (state["tenant_id"],),
        )
        assert rows
        return rows[0]

    sessions_before = portal_rows()

    begin = pf.begin_login(ctx.bff_a.origin)
    assert begin.status == 302 and begin.login_cookie and begin.location
    callback_url = pf.authorize_at_keycloak(begin.location, username=username, password=password)
    missing_cookie = pf.submit_callback(ctx.bff_a.origin, callback_url, login_cookie=None)
    assert missing_cookie.status == 401
    assert missing_cookie.json()["error_code"] == "unauthenticated"
    assert portal_rows() == sessions_before
    transaction = latest_transaction()
    assert transaction["consumed_at"] is not None

    begin_wrong = pf.begin_login(ctx.bff_a.origin)
    assert begin_wrong.status == 302 and begin_wrong.login_cookie and begin_wrong.location
    callback_wrong = pf.authorize_at_keycloak(begin_wrong.location, username=username, password=password)
    wrong_cookie = "__Host-portal_login=" + secrets.token_urlsafe(32)
    wrong = pf.submit_callback(ctx.bff_a.origin, callback_wrong, login_cookie=wrong_cookie)
    assert wrong.status == 401
    assert portal_rows() == sessions_before
    assert latest_transaction()["consumed_at"] is not None


def test_cross_session_csrf_and_origin_rejection_leave_database_unchanged(ctx) -> None:
    state = ctx.state
    login_a = ctx.stack.login(ctx.bff_a)
    login_b = ctx.stack.login(ctx.bff_b)
    before_a = portal_session_row(state, login_a.session["session_id"])
    before_b = portal_session_row(state, login_b.session["session_id"])

    def refresh(bff: pf.BffInstance, *, cookie: str, csrf: str | None, origin: str | None) -> pf.HttpResponse:
        headers = [("Cookie", cookie), ("Content-Type", "application/json")]
        if csrf is not None:
            headers.append(("X-Portal-CSRF", csrf))
        if origin is not None:
            headers.append(("Origin", origin))
        return pf.raw_http("127.0.0.1", bff.port, "POST", "/bff/session/refresh", headers=headers, body=b"{}")

    cross = refresh(ctx.bff_a, cookie=login_a.session_cookie, csrf=login_b.csrf_token, origin=ctx.bff_a.origin)
    assert cross.status == 403
    assert cross.json()["error_code"] == "csrf_failed"
    missing_origin = refresh(ctx.bff_a, cookie=login_a.session_cookie, csrf=login_a.csrf_token, origin=None)
    assert missing_origin.status == 403
    assert missing_origin.json()["error_code"] == "origin_rejected"
    cross_origin = refresh(
        ctx.bff_a,
        cookie=login_a.session_cookie,
        csrf=login_a.csrf_token,
        origin="http://127.0.0.1:9",
    )
    assert cross_origin.status == 403
    assert cross_origin.json()["error_code"] == "origin_rejected"
    after_a = portal_session_row(state, login_a.session["session_id"])
    after_b = portal_session_row(state, login_b.session["session_id"])
    assert after_a["identity_revision"] == before_a["identity_revision"]
    assert after_a["state"] == before_a["state"]
    assert after_b["identity_revision"] == before_b["identity_revision"]
