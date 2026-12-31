#!/usr/bin/env python3
"""Executable real-stack example for the T15 identity joint-acceptance slice.

Runs only against the real isolated PostgreSQL 17.12 / Keycloak 26.8.4 stack
started by ``integration/scripts/ci.sh``. It sets up an isolated realm/fixture,
starts the real Foundation API, Portal BFF and View API processes, performs a
real PKCE login and BFF signed Context view call, runs both real SDK consumers
for cross-language Context verification, revokes the session through the real
Foundation API, proves the BFF rejects the revoked session, completes RFC 7009
revocation with the existing T10 maintenance CLI and cleans everything up.

Output contains only bounded status and digest summaries; tokens, cookies,
secrets, private keys and raw subjects are never printed.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

INTEGRATION_ROOT = Path(__file__).resolve().parents[1]
if str(INTEGRATION_ROOT) not in sys.path:
    sys.path.insert(0, str(INTEGRATION_ROOT))

from support import portal_flow as pf  # noqa: E402
from support.python_ports import utc_ms, write_protected  # noqa: E402

CONSUMER_PY = INTEGRATION_ROOT / "consumers" / "python_consumer.py"
CONSUMER_MJS = INTEGRATION_ROOT / "consumers" / "node_consumer.mjs"

UNCOVERED = [
    "Policy/PEP/DataScope/Decision, PolicyBundle/EffectiveActionDescriptor, PolicyAttestation/FenceAttestation",
    "other frozen /v1/foundation/** endpoints (capabilities, bootstrap, sync, fence, manifests, approvals, grants, audit, usage, delegation)",
    "session revoke fence advance and signed Revocation log",
    "production KMS/HSM, TLS, HA, backup/PITR, production secret manager, deployment and GA",
    "Portal Web/@foundation/sdk-web, multi-tenant/issuer routing, full OIDC discovery/JWKS rotation, delegation/multi-hop",
    "real SDK Runtime bootstrap/attestation/snapshot/readiness",
]


def _consumer_inputs(state: dict[str, Any], session: dict[str, Any], view_origin: str) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    base = (now - timedelta(seconds=1)).replace(microsecond=0)
    return {
        "session": {
            key: session[key]
            for key in ("session_id", "session_epoch", "session_revision", "identity_revision", "identity_epoch")
        },
        "base_time": utc_ms(base),
        "not_after": utc_ms(base + timedelta(seconds=50)),
        "ttl": 60,
        "assertion_id": "asrt_" + secrets.token_hex(16),
        "assertion_issued_at": utc_ms(base - timedelta(seconds=10)),
        "assertion_not_before": utc_ms(base - timedelta(seconds=10)),
        "assertion_expires_at": utc_ms(base + timedelta(seconds=100)),
        "assertion_verified_at": utc_ms(base - timedelta(seconds=5)),
        "source_request_id": "req_" + secrets.token_hex(16),
        "http_request_id": "req_" + secrets.token_hex(16),
        "view_api_origin": view_origin,
    }


def _run_consumer(argv: list[str]) -> dict[str, Any]:
    result = subprocess.run(
        argv,
        cwd=pf.REPO_ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=120,
    )
    if result.returncode != 0:
        raise RuntimeError("SDK consumer failed")
    return {}


def main() -> int:
    env = pf.require_stack_env()
    base_tmp = Path(env.get("TMPDIR") or tempfile.gettempdir())
    base_tmp.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="t15-example-", dir=str(base_tmp)))
    os.chmod(workdir, 0o700)
    stage = "setup"
    fixture = None
    processes: list[Any] = []
    try:
        view_port = pf.pick_port()
        bff_port = pf.pick_port()
        api_port = pf.pick_port()
        fixture = pf.setup_fixture(
            env, redirect_uris=[f"http://127.0.0.1:{bff_port}/bff/callback"]
        )
        state = fixture.state
        state_file = fixture.state_file_path
        stage = "start-processes"
        view = pf.start_view_api(
            state, workdir, name="view", port=view_port, public_origin=f"http://127.0.0.1:{view_port}"
        )
        processes.append(view)
        bff = pf.start_bff(state, workdir, name="bff", port=bff_port, view_base_url=view.origin)
        processes.append(bff)
        api = pf.start_api(state, workdir, name="api", port=api_port)
        processes.append(api)

        stage = "login"
        login = pf.login_portal(state, bff.origin)
        if login.session is None or login.session_cookie is None:
            raise RuntimeError("real PKCE login did not establish a session")
        session = login.session

        stage = "bff-view"
        view_response = pf.raw_http(
            "127.0.0.1",
            bff.port,
            "GET",
            "/bff/api/views/identity",
            headers=[("Cookie", login.session_cookie)],
        )
        if view_response.status != 200:
            raise RuntimeError("BFF signed Context view call failed")
        view_document = view_response.json()

        stage = "dual-sdk"
        inputs = _consumer_inputs(state, session, view.origin)
        inputs_path = workdir / "inputs.json"
        write_protected(inputs_path, json.dumps(inputs, ensure_ascii=True, sort_keys=True) + "\n")
        py_report_path = workdir / "report-python.json"
        node_report_path = workdir / "report-node.json"
        _run_consumer(
            [
                sys.executable,
                str(CONSUMER_PY),
                "--state",
                str(state_file),
                "--input",
                str(inputs_path),
                "--out",
                str(py_report_path),
                "--artifacts",
                str(workdir / "artifacts-python.json"),
            ]
        )
        _run_consumer(
            [
                "node",
                str(CONSUMER_MJS),
                "--state",
                str(state_file),
                "--input",
                str(inputs_path),
                "--out",
                str(node_report_path),
                "--artifacts",
                str(workdir / "artifacts-node.json"),
            ]
        )
        py_cases = json.loads(py_report_path.read_text(encoding="utf-8"))["cases"]
        node_cases = json.loads(node_report_path.read_text(encoding="utf-8"))["cases"]
        if py_cases["oidc_claims"]["principal_digest"] != node_cases["oidc_claims"]["principal_digest"]:
            raise RuntimeError("dual SDK principal parity failed")
        if py_cases["envelope"]["scope_digest"] != node_cases["envelope"]["scope_digest"]:
            raise RuntimeError("dual SDK scope parity failed")
        if (
            py_cases["envelope"]["request_binding_digest"]
            != node_cases["envelope"]["request_binding_digest"]
        ):
            raise RuntimeError("dual SDK binding parity failed")
        if py_cases["http_view"]["status"] != 200 or node_cases["http_view"]["status"] != 200:
            raise RuntimeError("dual SDK View API call failed")
        if (
            py_cases["http_replay"]["error_code"] != "replay_detected"
            or node_cases["http_replay"]["error_code"] != "replay_detected"
        ):
            raise RuntimeError("dual SDK replay was not rejected")

        stage = "revoke"
        admin = pf.client_credentials_token(
            state, state["admin_client_id"], state["admin_client_secret_file"]
        )
        revoke = pf.raw_http(
            "127.0.0.1",
            api.port,
            "POST",
            f"/v1/foundation/sessions/{session['session_id']}:revoke",
            headers=[
                ("Authorization", f"Bearer {admin}"),
                ("Idempotency-Key", "idem-example-" + secrets.token_hex(8)),
                ("Content-Type", "application/json"),
                ("X-Request-Id", secrets.token_hex(16)),
            ],
            body=b'{"request":{}}',
        )
        if revoke.status != 200:
            raise RuntimeError("Foundation API session revoke failed")
        replay = pf.raw_http(
            "127.0.0.1",
            api.port,
            "POST",
            f"/v1/foundation/sessions/{session['session_id']}:revoke",
            headers=[
                ("Authorization", f"Bearer {admin}"),
                ("Idempotency-Key", "idem-example-" + secrets.token_hex(8)),
                ("Content-Type", "application/json"),
            ],
            body=b'{"request":{}}',
        )
        if replay.status != 200 or replay.header("X-Revision") != revoke.header("X-Revision"):
            raise RuntimeError("Foundation API target-state idempotency failed")

        stage = "bff-after-revoke"
        after = pf.raw_http(
            "127.0.0.1",
            bff.port,
            "GET",
            "/bff/session",
            headers=[("Cookie", login.session_cookie)],
        )
        if after.status != 401:
            raise RuntimeError("BFF session remained active after revoke")

        stage = "maintenance"
        maintenance_rc, maintenance, _ = pf.run_maintenance_revoke_pending(bff.env, limit=10)
        if maintenance_rc != 0 or maintenance.get("done", 0) < 1:
            raise RuntimeError("T10 maintenance revoke-pending did not complete RFC 7009")

        summary = {
            "status": "ok",
            "example": "joint-identity-slice",
            "session_id_digest": "sha256:" + hashlib.sha256(str(session["session_id"]).encode()).hexdigest(),
            "principal_digest": py_cases["oidc_claims"]["principal_digest"],
            "execution_context_digest": py_cases["actor_assertion"]["execution_context_digest"],
            "scope_digest": py_cases["envelope"]["scope_digest"],
            "request_binding_digest": py_cases["envelope"]["request_binding_digest"],
            "dual_sdk": {
                "python": {
                    "sdk": "foundation-sdk",
                    "oidc_accepted": py_cases["oidc_claims"]["accept"],
                    "actor_assertion_accepted": py_cases["actor_assertion"]["accept"],
                    "http_view_status": py_cases["http_view"]["status"],
                    "http_replay_error": py_cases["http_replay"]["error_code"],
                },
                "node": {
                    "sdk": "@foundation/sdk-node",
                    "oidc_accepted": node_cases["oidc_claims"]["accept"],
                    "actor_assertion_accepted": node_cases["actor_assertion"]["accept"],
                    "http_view_status": node_cases["http_view"]["status"],
                    "http_replay_error": node_cases["http_replay"]["error_code"],
                },
                "parity": True,
            },
            "bff": {
                "view_status": view_response.status,
                "view_principal_digest": view_document["view"]["principal_digest"],
                "after_revoke_status": after.status,
            },
            "api": {
                "revoke_status": revoke.status,
                "revision": revoke.header("X-Revision"),
                "idempotent_revision": replay.header("X-Revision"),
            },
            "revocation": {
                "processed": maintenance.get("processed"),
                "done": maintenance.get("done"),
                "pending": maintenance.get("pending"),
                "failed": maintenance.get("failed"),
            },
            "uncovered": UNCOVERED,
        }
        print(json.dumps(summary, ensure_ascii=True, sort_keys=True))
        return 0
    except Exception:
        print(
            json.dumps({"status": "error", "example": "joint-identity-slice", "stage": stage}),
            file=sys.stderr,
        )
        return 1
    finally:
        for process in reversed(processes):
            try:
                process.close()
            except Exception:
                pass
        if fixture is not None:
            try:
                fixture.cleanup()
            except Exception:
                pass
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
