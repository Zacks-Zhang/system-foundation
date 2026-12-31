"""Real HTTP Envelope/RequestBinding, View API negatives and cross-instance replay."""

from __future__ import annotations

import asyncio
import json
import secrets
import shutil
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import (
    Stack,
    api_revoke,
    core_config,
    create_stack,
    make_consumer_inputs,
    new_idempotency_key,
    run_python_consumer,
    write_inputs,
)
from foundation_sdk import Cancellation, Deadline, PortBinding, ReplayDisposition
from support import portal_flow as pf
from support import python_ports as ports
from support.python_ports import PgReplayStore, tenant_query


@pytest.fixture(scope="module")
def ctx(stack_env: dict[str, str]):
    view_port = pf.pick_port()
    bff_port = pf.pick_port()
    stack = create_stack(stack_env, redirect_uris=[f"http://127.0.0.1:{bff_port}/bff/callback"])
    view = stack.view_api("view", port=view_port, public_origin=f"http://127.0.0.1:{view_port}")
    bff = stack.bff("bff-a", port=bff_port, view_base_url=view.origin)
    login = stack.login(bff)
    inputs = make_consumer_inputs(stack.state, login.session, view_api_origin=view.origin)
    inputs_path = write_inputs(stack.workdir, inputs, "http")
    report = run_python_consumer(
        stack.fixture.state_file_path,
        inputs_path,
        out=stack.workdir / "report-http.json",
        artifacts=stack.workdir / "artifacts-http.json",
    )
    context = SimpleNamespace(
        stack=stack,
        state=stack.state,
        view=view,
        bff=bff,
        login=login,
        inputs=inputs,
        inputs_path=inputs_path,
        report=report,
        artifacts_path=stack.workdir / "artifacts-http.json",
        artifacts=json.loads((stack.workdir / "artifacts-http.json").read_text(encoding="utf-8")),
    )
    try:
        yield context
    finally:
        stack.close()


def _view_request(
    ctx,
    *,
    envelope: str | None,
    traceparent: str | None,
    path: str = "/views/identity",
    context_id: str | None = None,
    extra_headers: list[tuple[str, str]] | None = None,
    method: str = "GET",
    body: bytes | None = None,
) -> pf.HttpResponse:
    headers: list[tuple[str, str]] = [
        ("X-Request-Id", "req_" + secrets.token_hex(8)),
        ("Accept", "application/json"),
    ]
    if envelope is not None:
        headers.append(("Omni-Foundation-Context", envelope))
    if traceparent is not None:
        headers.append(("traceparent", traceparent))
    if context_id is not None:
        headers.append(("Omni-Foundation-Context-Id", context_id))
    for name, value in extra_headers or []:
        headers.append((name, value))
    return pf.raw_http("127.0.0.1", ctx.view.port, method, path, headers=headers, body=body)


def test_http_envelope_positive_and_view_api_negative_matrix(ctx) -> None:
    cases = ctx.report["cases"]
    assert cases["http_view"]["status"] == 200
    assert cases["http_view"]["view"]["principal_digest"] == cases["oidc_claims"]["principal_digest"]
    assert cases["http_view"]["view"]["execution_context_digest"] == cases["actor_assertion"]["execution_context_digest"]
    assert cases["http_replay"] == {"status": 409, "error_code": "replay_detected"}
    assert cases["view_api_replay_shared"] == {"accept": False, "error_code": "replay_detected"}
    assert cases["envelope"]["verified_kid"] == "workload-primary"
    assert cases["replay_guard"]["local_read_consumed"] is True

    envelope = ctx.artifacts["envelope"]
    traceparent = ctx.artifacts["traceparent"]
    jti = ctx.artifacts["jti"]

    missing = _view_request(ctx, envelope=None, traceparent=traceparent)
    assert missing.status == 401 and missing.json()["error_code"] == "context_missing"

    duplicate = _view_request(
        ctx,
        envelope=envelope,
        traceparent=traceparent,
        extra_headers=[("Omni-Foundation-Context", envelope)],
    )
    assert duplicate.status == 401 and duplicate.json()["error_code"] == "context_invalid"

    wrong_context_id = _view_request(
        ctx, envelope=envelope, traceparent=traceparent, context_id="jti_" + "0" * 32
    )
    assert wrong_context_id.status == 401 and wrong_context_id.json()["error_code"] == "context_invalid"

    correct_context_id = _view_request(
        ctx, envelope=envelope, traceparent=traceparent, context_id=jti
    )
    assert correct_context_id.status == 409
    assert correct_context_id.json()["error_code"] == "replay_detected"

    missing_traceparent = _view_request(ctx, envelope=envelope, traceparent=None)
    assert missing_traceparent.status == 401
    assert missing_traceparent.json()["error_code"] == "context_invalid"

    wrong_traceparent = _view_request(
        ctx, envelope=envelope, traceparent="00-" + "1" * 32 + "-" + "2" * 16 + "-01"
    )
    assert wrong_traceparent.status == 401
    assert wrong_traceparent.json()["error_code"] == "context_invalid"

    credential_header = _view_request(
        ctx,
        envelope=envelope,
        traceparent=traceparent,
        extra_headers=[("Authorization", "Bearer not-a-real-token")],
    )
    assert credential_header.status == 401
    assert credential_header.json()["error_code"] == "context_invalid"

    cookie_header = _view_request(
        ctx,
        envelope=envelope,
        traceparent=traceparent,
        extra_headers=[("Cookie", "session=forbidden")],
    )
    assert cookie_header.status == 401
    assert cookie_header.json()["error_code"] == "context_invalid"

    parts = envelope.split(".")
    index = len(parts[2]) // 2
    parts[2] = parts[2][:index] + ("A" if parts[2][index] != "A" else "B") + parts[2][index + 1 :]
    tampered_signature = _view_request(
        ctx, envelope=".".join(parts), traceparent=traceparent
    )
    assert tampered_signature.status == 401
    assert tampered_signature.json()["error_code"] == "context_invalid"

    payload_parts = envelope.split(".")
    payload_index = len(payload_parts[1]) // 2
    payload_parts[1] = (
        payload_parts[1][:payload_index]
        + ("A" if payload_parts[1][payload_index] != "A" else "B")
        + payload_parts[1][payload_index + 1 :]
    )
    tampered_payload = _view_request(
        ctx, envelope=".".join(payload_parts), traceparent=traceparent
    )
    assert tampered_payload.status == 401
    assert tampered_payload.json()["error_code"] in {"context_invalid", "context_mismatch"}

    query_tamper = _view_request(
        ctx, envelope=envelope, traceparent=traceparent, path="/views/identity?extra=1"
    )
    assert query_tamper.status == 401
    assert query_tamper.json()["error_code"] == "context_mismatch"

    body_tamper = _view_request(
        ctx,
        envelope=envelope,
        traceparent=traceparent,
        extra_headers=[("Content-Type", "application/json")],
        body=b"{}",
    )
    assert body_tamper.status == 401
    assert body_tamper.json()["error_code"] == "context_mismatch"

    other_view = _view_request(
        ctx, envelope=envelope, traceparent=traceparent, path="/views/organization"
    )
    assert other_view.status == 401
    assert other_view.json()["error_code"] == "context_mismatch"

    post_view = _view_request(
        ctx, envelope=envelope, traceparent=traceparent, method="POST", body=b"{}"
    )
    assert post_view.status == 405
    assert post_view.json()["error_code"] == "method_not_allowed"

    unknown_view = _view_request(
        ctx, envelope=envelope, traceparent=traceparent, path="/views/unknown"
    )
    assert unknown_view.status == 404
    assert unknown_view.json()["error_code"] == "not_found"


def test_fresh_local_read_envelope_is_consumed_and_persisted(ctx) -> None:
    state = ctx.state
    login = ctx.stack.login(ctx.bff)
    inputs = make_consumer_inputs(state, login.session, view_api_origin=ctx.view.origin)
    inputs_path = write_inputs(ctx.stack.workdir, inputs, "http-fresh")
    run_python_consumer(
        ctx.stack.fixture.state_file_path,
        inputs_path,
        out=ctx.stack.workdir / "report-http-fresh.json",
        artifacts=ctx.stack.workdir / "artifacts-http-fresh.json",
        skip_http=True,
    )
    fresh = json.loads((ctx.stack.workdir / "artifacts-http-fresh.json").read_text(encoding="utf-8"))
    jti = fresh["jti"]
    records_before = tenant_query(
        core_config(state),
        state["tenant_id"],
        "SELECT owner_key FROM foundation_identity.portal_replay_records WHERE tenant_id = %s AND namespace = 'context_envelope_jti'",
        (state["tenant_id"],),
    )
    first = _view_request(ctx, envelope=fresh["envelope"], traceparent=fresh["traceparent"])
    assert first.status == 200
    assert first.json()["view"]["principal_digest"]
    second = _view_request(ctx, envelope=fresh["envelope"], traceparent=fresh["traceparent"])
    assert second.status == 409
    assert second.json()["error_code"] == "replay_detected"
    records_after = tenant_query(
        core_config(state),
        state["tenant_id"],
        "SELECT owner_key, binding_digest FROM foundation_identity.portal_replay_records WHERE tenant_id = %s AND namespace = 'context_envelope_jti'",
        (state["tenant_id"],),
    )
    assert len(records_after) == len(records_before) + 1
    before_keys = {row["owner_key"] for row in records_before}
    added = [row for row in records_after if row["owner_key"] not in before_keys]
    assert len(added) == 1
    assert added[0]["binding_digest"] == fresh["request_binding_digest"]
    assert fresh["jti"].startswith("jti_")


def test_pg_replay_store_conflict_persistence_and_expiry_replacement(ctx) -> None:
    state = ctx.state
    core = core_config(state)
    binding = PortBinding(str(state["trust_domain"]), "portal-bff", "portal-bff")
    store = PgReplayStore(core, binding, str(state["tenant_id"]))
    clock = ports.AnchoredSystemClock()
    namespace = "context_envelope_jti"
    key = "omni.foundation.replay-owner.v1:conflict-" + secrets.token_hex(8)
    digest_a = "sha256:" + "a" * 64
    digest_b = "sha256:" + "b" * 64

    def consume(target_store, digest, ttl=timedelta(seconds=60)):
        return asyncio.run(
            target_store.consume(
                namespace,
                key,
                digest,
                ttl,
                deadline=Deadline.from_timeout_ms(5000, monotonic_now_ns=clock.monotonic()),
                cancellation=Cancellation(),
            )
        )

    assert consume(store, digest_a) is ReplayDisposition.NEW
    assert consume(store, digest_b) is ReplayDisposition.CONFLICT
    assert consume(store, digest_a) is ReplayDisposition.REPLAY
    second_instance = PgReplayStore(core, binding, str(state["tenant_id"]))
    assert consume(second_instance, digest_a) is ReplayDisposition.REPLAY
    assert consume(second_instance, digest_b) is ReplayDisposition.CONFLICT
    assert store.recorded[-1]["key"] == key

    expiring_key = "omni.foundation.replay-owner.v1:expiry-" + secrets.token_hex(8)

    def consume_named(name: str, digest: str, ttl: timedelta):
        return asyncio.run(
            store.consume(
                namespace,
                name,
                digest,
                ttl,
                deadline=Deadline.from_timeout_ms(5000, monotonic_now_ns=clock.monotonic()),
                cancellation=Cancellation(),
            )
        )

    assert consume_named(expiring_key, digest_a, timedelta(milliseconds=100)) is ReplayDisposition.NEW
    time.sleep(0.25)
    assert consume_named(expiring_key, digest_b, timedelta(seconds=60)) is ReplayDisposition.NEW
    assert consume_named(expiring_key, digest_a, timedelta(seconds=60)) is ReplayDisposition.CONFLICT


def test_revoked_session_and_identity_epoch_change_reject_view_api(stack_env) -> None:
    view_port = pf.pick_port()
    bff_port = pf.pick_port()
    stack = create_stack(stack_env, redirect_uris=[f"http://127.0.0.1:{bff_port}/bff/callback"])
    workdir = stack.workdir
    try:
        view = stack.view_api("view-revoke", port=view_port, public_origin=f"http://127.0.0.1:{view_port}")
        bff = stack.bff("bff-revoke", port=bff_port, view_base_url=view.origin)
        api = stack.api("api-revoke", port=pf.pick_port())
        state = stack.state

        login = stack.login(bff)
        session_id = login.session["session_id"]
        inputs = make_consumer_inputs(state, login.session, view_api_origin=view.origin)
        inputs_path = write_inputs(workdir, inputs, "revoked")
        run_python_consumer(
            stack.fixture.state_file_path,
            inputs_path,
            out=workdir / "report-revoked.json",
            artifacts=workdir / "artifacts-revoked.json",
            skip_http=True,
        )
        envelope = json.loads((workdir / "artifacts-revoked.json").read_text(encoding="utf-8"))
        admin = pf.client_credentials_token(state, state["admin_client_id"], state["admin_client_secret_file"])
        revoke = api_revoke(
            api,
            token=admin,
            session_id=session_id,
            idempotency_key=new_idempotency_key(),
        )
        assert revoke.status == 200
        rejected = pf.raw_http(
            "127.0.0.1",
            view.port,
            "GET",
            "/views/identity",
            headers=[
                ("Omni-Foundation-Context", envelope["envelope"]),
                ("traceparent", envelope["traceparent"]),
                ("X-Request-Id", "req_" + secrets.token_hex(8)),
                ("Accept", "application/json"),
            ],
        )
        assert rejected.status == 401
        assert rejected.json()["error_code"] == "revocation"

        login2 = stack.login(bff)
        inputs2 = make_consumer_inputs(state, login2.session, view_api_origin=view.origin)
        inputs2_path = write_inputs(workdir, inputs2, "epoch")
        run_python_consumer(
            stack.fixture.state_file_path,
            inputs2_path,
            out=workdir / "report-epoch.json",
            artifacts=workdir / "artifacts-epoch.json",
            skip_http=True,
        )
        fresh = json.loads((workdir / "artifacts-epoch.json").read_text(encoding="utf-8"))
        changed = stack.fixture.identity_op("disable-org-unit")
        assert int(changed["identity_epoch"]) >= 1
        rejected_epoch = pf.raw_http(
            "127.0.0.1",
            view.port,
            "GET",
            "/views/identity",
            headers=[
                ("Omni-Foundation-Context", fresh["envelope"]),
                ("traceparent", fresh["traceparent"]),
                ("X-Request-Id", "req_" + secrets.token_hex(8)),
                ("Accept", "application/json"),
            ],
        )
        assert rejected_epoch.status == 401
        assert rejected_epoch.json()["error_code"] == "revocation"
    finally:
        stack.close()
