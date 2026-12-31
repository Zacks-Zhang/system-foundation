"""Fault injection: real PostgreSQL/Keycloak stop-start and API instance failure."""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from datetime import datetime, timedelta, timezone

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
    session_row,
    submit_create_saga,
    wait_keycloak_token,
    wait_port_closed,
)
from foundation_contract.errors import ContractError as CoreContractError
from foundation_sdk import Cancellation, ContractError as SdkContractError, Deadline, PortBinding
from support import portal_flow as pf
from support import python_ports as ports
from support.python_ports import PgReplayStore, b64url, read_secret_file, tenant_query

CONTRACT_ERRORS = (CoreContractError, SdkContractError)


def _admin_token(state) -> str:
    return pf.client_credentials_token(state, state["admin_client_id"], state["admin_client_secret_file"])


def _problem(response, status: int, code: str) -> dict:
    assert response.status == status
    body = response.json()
    assert body["error_code"] == code
    assert body["status"] == status
    assert response.header("Content-Type") == "application/problem+json"
    assert response.header("X-Contract-Version") == "1.0"
    assert response.header("X-Request-Id") == body["request_id"]
    return body


def _mapping_row(state, mapping_id: str) -> dict | None:
    rows = tenant_query(
        core_config(state),
        str(state["tenant_id"]),
        "SELECT * FROM foundation_identity.client_mappings WHERE tenant_id = %s AND mapping_id = %s",
        (str(state["tenant_id"]), mapping_id),
    )
    return rows[0] if rows else None


def _saga_row(state, saga_id: str) -> dict:
    rows = tenant_query(
        core_config(state),
        str(state["tenant_id"]),
        "SELECT * FROM foundation_identity.client_sagas WHERE tenant_id = %s AND saga_id = %s",
        (str(state["tenant_id"]), saga_id),
    )
    assert len(rows) == 1
    return rows[0]


def test_postgres_outage_fail_closed_and_recovery(stack_env, session_results) -> None:
    bff_port = pf.pick_port()
    stack = create_stack(stack_env, redirect_uris=[f"http://127.0.0.1:{bff_port}/bff/callback"])
    env = stack.env
    try:
        state = stack.state
        api = stack.api("api-pg", port=pf.pick_port())
        bff = stack.bff("bff-pg", port=bff_port, view_base_url="http://127.0.0.1:9")
        login = stack.login(bff)
        session_id = login.session["session_id"]
        before = session_row(state, session_id)
        admin = _admin_token(state)
        key = new_idempotency_key()
        core = core_config(state)
        binding = PortBinding(str(state["trust_domain"]), "portal-bff", "portal-bff")
        store = PgReplayStore(core, binding, str(state["tenant_id"]))
        clock = ports.AnchoredSystemClock()

        def consume_store():
            return asyncio.run(
                store.consume(
                    "context_envelope_jti",
                    "omni.foundation.replay-owner.v1:pg-outage-" + secrets.token_hex(6),
                    "sha256:" + "a" * 64,
                    timedelta(seconds=60),
                    deadline=Deadline.from_timeout_ms(5000, monotonic_now_ns=clock.monotonic()),
                    cancellation=Cancellation(),
                )
            )

        try:
            pf.compose_control(env, "stop", "postgres")
            wait_port_closed(int(env["FOUNDATION_TEST_BOOTSTRAP_PORT"]), timeout=30)
            pf.wait_for_http(f"http://127.0.0.1:{api.port}/readyz", timeout=30, accept=(503,))
            blocked = api_revoke(
                api,
                token=admin,
                session_id=session_id,
                idempotency_key=key,
                request_id=new_request_id(),
            )
            _problem(blocked, 503, "unavailable")
            with pytest.raises(CONTRACT_ERRORS) as replay_error:
                consume_store()
            assert getattr(replay_error.value, "error_code", None) == "unavailable"
        finally:
            pf.compose_control(env, "start", "postgres")
            pf.wait_for_postgres_ready(env, timeout=90)

        pf.wait_for_http(f"http://127.0.0.1:{api.port}/readyz", timeout=30)
        after = session_row(state, session_id)
        assert after["state"] == "ACTIVE"
        assert after["session_epoch"] == before["session_epoch"]
        assert after["revision"] == before["revision"]
        assert revocation_rows(state, session_id) == []
        assert portal_session_row(state, session_id)["state"] == "ACTIVE"

        retry = api_revoke(
            api,
            token=admin,
            session_id=session_id,
            idempotency_key=key,
            request_id=new_request_id(),
        )
        assert retry.status == 200
        assert retry.header("X-Revision") == str(int(before["revision"]) + 1)
        replay = api_revoke(
            api, token=admin, session_id=session_id, idempotency_key=key
        )
        assert replay.status == 200
        assert replay.header("Idempotency-Replayed") == "true"
        assert replay.header("X-Revision") == retry.header("X-Revision")
        wait_keycloak_token(state, timeout=60)
        session_results["fault_injection"]["cases"].append("postgres_outage_fail_closed_and_recovery")
    finally:
        stack.close()


def test_keycloak_outage_fail_closed_and_recovery(stack_env, session_results) -> None:
    bff_port = pf.pick_port()
    stack = create_stack(stack_env, redirect_uris=[f"http://127.0.0.1:{bff_port}/bff/callback"])
    env = stack.env
    try:
        state = stack.state
        api_a = stack.api("api-kc-a", port=pf.pick_port())
        bff = stack.bff("bff-kc", port=bff_port, view_base_url="http://127.0.0.1:9")
        login = stack.login(bff)
        admin = _admin_token(state)
        # Warm the JWKS cache and prove the admin token works before the outage.
        warm = api_revoke(
            api_a,
            token=admin,
            session_id="sess_warmup_missing",
            idempotency_key=new_idempotency_key(),
        )
        assert warm.status == 404

        suffix = secrets.token_hex(4)
        saga_client_id = f"t15-kc-outage-{suffix}"
        saga_mapping_id = f"clientmap-kc-outage-{suffix}"
        saga_secret_path = stack.workdir / f"kc-outage-{suffix}.secret"
        saga = submit_create_saga(
            state,
            client_id=saga_client_id,
            mapping_id=saga_mapping_id,
            secret_path=str(saga_secret_path),
            idempotency_key=f"t15-kc-outage-{suffix}",
        )
        findings_before = tenant_query(
            core_config(state),
            str(state["tenant_id"]),
            "SELECT finding_id FROM foundation_identity.reconciliation_findings WHERE tenant_id = %s",
            (str(state["tenant_id"]),),
        )

        api_during = None
        try:
            pf.compose_control(env, "stop", "keycloak")
            wait_port_closed(int(env["FOUNDATION_TEST_KEYCLOAK_HTTP_PORT"]), timeout=30)
            wait_port_closed(int(env["FOUNDATION_TEST_KEYCLOAK_MANAGEMENT_PORT"]), timeout=30)

            api_during = stack.api("api-kc-during", port=pf.pick_port(), wait_ready=False)
            pf.wait_for_http(f"http://127.0.0.1:{api_during.port}/healthz", timeout=20)
            readyz = pf.raw_http("127.0.0.1", api_during.port, "GET", "/readyz")
            assert readyz.status == 200
            during = api_revoke(
                api_during,
                token=admin,
                session_id=login.session["session_id"],
                idempotency_key=new_idempotency_key(),
            )
            _problem(during, 503, "unavailable")

            token_parts = admin.split(".")
            header = json.loads(__import__("base64").urlsafe_b64decode(token_parts[0] + "=="))
            header["kid"] = "unknown-kid-during-outage"
            import hashlib as _hashlib

            forged_header = b64url(
                json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
            )
            unknown_kid_token = f"{forged_header}.{token_parts[1]}.{token_parts[2]}"
            unknown = api_revoke(
                api_a,
                token=unknown_kid_token,
                session_id=login.session["session_id"],
                idempotency_key=new_idempotency_key(),
            )
            assert unknown.status in {401, 503}
            assert unknown.json()["error_code"] in {"unauthenticated", "unavailable"}

            rc, run_payload, stderr = pf.run_worker_once(
                state, stack.workdir, name="worker-kc-outage", worker_id="worker-kc-outage", kind="run"
            )
            assert rc == 0, stderr
            assert run_payload["claimed"] == 1
            assert run_payload["completed"] == 0
            assert run_payload["failed"] == 0
            assert run_payload["retried"] == 1
            retried_row = _saga_row(state, saga.saga_id)
            assert retried_row["state"] in {"PENDING", "RUNNING"}
            assert retried_row["last_error_code"] == "keycloak_unavailable"
            mapping = _mapping_row(state, saga_mapping_id)
            assert mapping is None or mapping["state"] == "DISABLED"
            assert not saga_secret_path.exists()

            rc, reconcile_payload, stderr = pf.run_worker_once(
                state,
                stack.workdir,
                name="reconcile-kc-outage",
                worker_id="worker-kc-reconcile",
                kind="reconcile",
            )
            assert rc == 1, stderr
            assert reconcile_payload["status"] == "error"
            assert reconcile_payload["state"] == "FAILED"
            assert reconcile_payload["last_error_code"] == "keycloak_unavailable"
            assert reconcile_payload["finding_count"] == 0
            findings_during = tenant_query(
                core_config(state),
                str(state["tenant_id"]),
                "SELECT finding_id FROM foundation_identity.reconciliation_findings WHERE tenant_id = %s",
                (str(state["tenant_id"]),),
            )
            assert len(findings_during) == len(findings_before)
        finally:
            pf.compose_control(env, "start", "keycloak")
            pf.wait_for_keycloak_ready(env, timeout=120)

        wait_keycloak_token(state, timeout=60)
        if api_during is not None:
            pf.wait_for_http(f"http://127.0.0.1:{api_during.port}/readyz", timeout=30)
        recovery_login = stack.login(bff)
        recovered = api_revoke(
            api_during or api_a,
            token=_admin_token(state),
            session_id=recovery_login.session["session_id"],
            idempotency_key=new_idempotency_key(),
        )
        assert recovered.status == 200

        # The retryable saga is claimable after its bounded retry delay and completes.
        deadline = time.monotonic() + 30
        while True:
            row = _saga_row(state, saga.saga_id)
            next_attempt = row["next_attempt_at"]
            if isinstance(next_attempt, datetime) and next_attempt <= datetime.now(timezone.utc):
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(0.3)
        rc, final_payload, stderr = pf.run_worker_once(
            state, stack.workdir, name="worker-kc-recovered", worker_id="worker-kc-recovered", kind="run"
        )
        assert rc == 0, stderr
        assert final_payload["completed"] == 1
        assert _saga_row(state, saga.saga_id)["state"] == "COMPLETED"
        mapping = _mapping_row(state, saga_mapping_id)
        assert mapping is not None and mapping["state"] == "ACTIVE"
        assert saga_secret_path.exists()
        assert (saga_secret_path.stat().st_mode & 0o777) == 0o600
        session_results["fault_injection"]["cases"].append("keycloak_outage_fail_closed_and_recovery")
    finally:
        stack.close()


def test_api_instance_failure_and_failover(stack_env, session_results) -> None:
    bff_port = pf.pick_port()
    stack = create_stack(stack_env, redirect_uris=[f"http://127.0.0.1:{bff_port}/bff/callback"])
    try:
        state = stack.state
        api_a = stack.api("api-a", port=pf.pick_port())
        api_b = stack.api("api-b", port=pf.pick_port())
        bff = stack.bff("bff-failover", port=bff_port, view_base_url="http://127.0.0.1:9")
        login = stack.login(bff)
        session_id = login.session["session_id"]
        admin = _admin_token(state)
        key = new_idempotency_key()
        first = api_revoke(
            api_a, token=admin, session_id=session_id, idempotency_key=key, request_id=new_request_id()
        )
        assert first.status == 200
        assert first.header("X-Revision") == "2"
        api_a.process.kill()
        assert not api_a.process.alive()

        replay = api_revoke(
            api_b,
            token=admin,
            session_id=session_id,
            idempotency_key=key,
            request_id=new_request_id(),
        )
        assert replay.status == 200
        assert replay.header("Idempotency-Replayed") == "true"
        assert replay.header("X-Revision") == "2"

        session2 = stack.login(bff).session
        second = api_revoke(
            api_b,
            token=admin,
            session_id=session2["session_id"],
            idempotency_key=new_idempotency_key(),
        )
        assert second.status == 200
        assert second.header("X-Revision") == "2"

        restarted = stack.api("api-a-restarted", port=pf.pick_port())
        replay_after_restart = api_revoke(
            restarted,
            token=admin,
            session_id=session_id,
            idempotency_key=key,
            request_id=new_request_id(),
        )
        assert replay_after_restart.status == 200
        assert replay_after_restart.header("Idempotency-Replayed") == "true"
        assert replay_after_restart.header("X-Revision") == "2"
        session_results["fault_injection"]["cases"].append("api_instance_failure_and_failover")
    finally:
        stack.close()
