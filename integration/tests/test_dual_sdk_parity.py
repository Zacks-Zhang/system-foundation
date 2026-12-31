"""Dual SDK (Python + Node) parity, cross-language verification and reports."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import (
    Stack,
    create_stack,
    make_consumer_inputs,
    run_node_consumer,
    run_node_cross,
    run_python_consumer,
    run_python_cross,
    secret_inventory,
    t07_resolve_end_user,
    write_inputs,
)
from support import component_record
from support import portal_flow as pf
from support.python_ports import read_secret_file


@pytest.fixture(scope="module")
def ctx(stack_env: dict[str, str]):
    view_port = pf.pick_port()
    bff_port = pf.pick_port()
    stack = create_stack(stack_env, redirect_uris=[f"http://127.0.0.1:{bff_port}/bff/callback"])
    proxy = pf.RecordingProxy(view_port)
    stack.proxies.append(proxy)
    view = stack.view_api("view", port=view_port, public_origin=proxy.origin)
    bff = stack.bff("bff-a", port=bff_port, view_base_url=proxy.origin)
    login = stack.login(bff)
    inputs = make_consumer_inputs(stack.state, login.session, view_api_origin=proxy.origin)
    inputs_path = write_inputs(stack.workdir, inputs, "parity")
    state_file = stack.fixture.state_file_path
    workdir = stack.workdir
    python_report = run_python_consumer(
        state_file, inputs_path, out=workdir / "report-python.json", artifacts=workdir / "artifacts-python.json"
    )
    node_report = run_node_consumer(
        state_file, inputs_path, out=workdir / "report-node.json", artifacts=workdir / "artifacts-node.json"
    )
    context = SimpleNamespace(
        stack=stack,
        state=stack.state,
        login=login,
        inputs=inputs,
        inputs_path=inputs_path,
        python_report=python_report,
        node_report=node_report,
        python_artifacts=workdir / "artifacts-python.json",
        node_artifacts=workdir / "artifacts-node.json",
        report_paths=(workdir / "report-python.json", workdir / "report-node.json"),
    )
    try:
        yield context
    finally:
        stack.close()


def _parity_checks(py: dict, node: dict) -> list[tuple[str, object, object]]:
    checks: list[tuple[str, object, object]] = []
    for case in ("oidc_claims", "oidc_no_claims"):
        for field in (
            "accept",
            "method",
            "actor_kind",
            "principal_digest",
            "external_subject_digest",
            "identity_revision",
            "identity_epoch",
            "verified_kid",
            "key_thumbprint",
            "claims",
        ):
            checks.append((f"{case}.{field}", py[case][field], node[case][field]))
    checks.append(("oidc_claims_vs_no_claims.principal_digest", py["oidc_claims"]["principal_digest"], py["oidc_no_claims"]["principal_digest"]))
    checks.append(("node_oidc_claims_vs_no_claims.principal_digest", node["oidc_claims"]["principal_digest"], node["oidc_no_claims"]["principal_digest"]))
    for case in (
        "oidc_tampered",
        "oidc_wrong_audience",
        "oidc_unmapped_user",
        "actor_assertion_tampered",
        "actor_assertion_wrong_issuer",
        "actor_assertion_unknown_kid",
    ):
        checks.append((f"{case}.accept", py[case]["accept"], node[case]["accept"]))
        checks.append((f"{case}.error_code", py[case]["error_code"], node[case]["error_code"]))
    for field in (
        "accept",
        "method",
        "actor_kind",
        "principal_digest",
        "execution_context_digest",
        "assertion_digest",
        "verified_kid",
    ):
        checks.append((f"actor_assertion.{field}", py["actor_assertion"][field], node["actor_assertion"][field]))
    checks.append(("actor_principal_equals_oidc_principal_py", py["actor_assertion"]["principal_digest"], py["oidc_claims"]["principal_digest"]))
    checks.append(("actor_principal_equals_oidc_principal_node", node["actor_assertion"]["principal_digest"], node["oidc_claims"]["principal_digest"]))
    for field in (
        "created",
        "verified",
        "iss",
        "aud",
        "not_after",
        "scope_digest",
        "request_binding_digest",
        "verified_kid",
    ):
        checks.append((f"envelope.{field}", py["envelope"][field], node["envelope"][field]))
    checks.append(("envelope.jti_distinct", py["envelope"]["jti"] != node["envelope"]["jti"], True))
    checks.append(("envelope.exp_close", abs(py["envelope"]["exp"] - node["envelope"]["exp"]) <= 2, True))
    checks.append(("http_view.status", py["http_view"]["status"], node["http_view"]["status"]))
    for field in (
        "tenant_id",
        "caller_id",
        "user_id",
        "membership_id",
        "org_unit_ids",
        "principal_digest",
        "execution_context_digest",
        "identity_revision",
        "identity_epoch",
    ):
        checks.append((f"http_view.view.{field}", py["http_view"]["view"][field], node["http_view"]["view"][field]))
    for field in ("session_id", "session_epoch", "session_revision", "state"):
        checks.append((f"http_view.session.{field}", py["http_view"]["view"]["session"][field], node["http_view"]["view"]["session"][field]))
    checks.append(("http_view.principal_matches_report_py", py["http_view"]["view"]["principal_digest"], py["oidc_claims"]["principal_digest"]))
    checks.append(("http_view.principal_matches_report_node", node["http_view"]["view"]["principal_digest"], node["oidc_claims"]["principal_digest"]))
    checks.append(("http_replay.error_code", py["http_replay"]["error_code"], node["http_replay"]["error_code"]))
    checks.append(("http_replay.status", py["http_replay"]["status"], node["http_replay"]["status"]))
    checks.append(("view_api_replay_shared.error_code", py["view_api_replay_shared"]["error_code"], node["view_api_replay_shared"]["error_code"]))
    checks.append(("replay_guard.first.disposition", py["replay_guard"]["first"]["disposition"], node["replay_guard"]["first"]["disposition"]))
    checks.append(("replay_guard.local_read_consumed", py["replay_guard"]["local_read_consumed"], node["replay_guard"]["local_read_consumed"]))
    checks.append(("replay_guard.duplicate.error_code", py["replay_guard"]["duplicate"]["error_code"], node["replay_guard"]["duplicate"]["error_code"]))
    checks.append(("replay_guard.namespace", py["replay_guard"]["namespace"], node["replay_guard"]["namespace"]))
    py_receipt = py["replay_guard"]["first"]["receipt"]
    node_receipt = node["replay_guard"]["first"]["receipt"]
    for field in ("iss", "aud", "request_binding_digest"):
        checks.append((f"receipt.{field}", py_receipt[field], node_receipt[field]))
    checks.append(("receipt.retain_minus_expires_py", _seconds_between(py_receipt["expires_at"], py_receipt["retain_until"]), 120.0))
    checks.append(("receipt.retain_minus_expires_node", _seconds_between(node_receipt["expires_at"], node_receipt["retain_until"]), 120.0))
    checks.append(
        (
            "receipt.expires_close",
            abs(_seconds_between(py_receipt["expires_at"], node_receipt["expires_at"])) <= 2.0,
            True,
        )
    )
    for field in (
        "pin_fields",
        "pin_valid",
        "bundle_valid",
        "verified_kid",
        "root_digest",
        "bundle_content_digest",
        "trust_revision",
    ):
        checks.append((f"trust.{field}", py["trust"][field], node["trust"][field]))
    for field in ("constructed", "production_ports", "runtime_bootstrap_attempted", "bootstrap_error_code"):
        checks.append((f"sdk_config.{field}", py["sdk_config"][field], node["sdk_config"][field]))
    return checks


def _seconds_between(first: str, second: str) -> float:
    from support.python_ports import parse_utc_ms

    return (parse_utc_ms(second) - parse_utc_ms(first)).total_seconds()


def test_dual_sdk_reports_and_three_way_parity(ctx, session_results) -> None:
    state = ctx.state
    py = ctx.python_report["cases"]
    node = ctx.node_report["cases"]
    assert ctx.python_report["schema"] == ctx.node_report["schema"] == "foundation-integration.sdk-report.v1"
    assert ctx.python_report["sdk"]["name"] == "foundation-sdk"
    assert ctx.python_report["sdk"]["language"] == "python"
    assert ctx.python_report["sdk"]["version"]
    assert ctx.node_report["sdk"]["name"] == "@foundation/sdk-node"
    assert ctx.node_report["sdk"]["language"] == "node"
    assert ctx.node_report["sdk"]["version"] == "0.1.0"

    checks = _parity_checks(py, node)
    mismatches = [(name, left, right) for name, left, right in checks if left != right]
    assert mismatches == [], mismatches
    for name, left, right in checks:
        assert left == right, (name, left, right)

    assert py["oidc_claims"]["claims"]["groups"] is True
    assert py["oidc_claims"]["claims"]["realm_access"] is True
    assert py["oidc_no_claims"]["claims"] == {"groups": False, "realm_access": False, "resource_access": False}
    assert node["oidc_claims"]["claims"] == py["oidc_claims"]["claims"]
    assert node["oidc_no_claims"]["claims"] == py["oidc_no_claims"]["claims"]
    assert node["oidc_claims"]["principal_digest"] == node["oidc_no_claims"]["principal_digest"]

    for case in (
        "oidc_tampered",
        "oidc_wrong_audience",
        "oidc_unmapped_user",
        "actor_assertion_tampered",
        "actor_assertion_wrong_issuer",
        "actor_assertion_unknown_kid",
    ):
        assert py[case]["accept"] is False
        assert py[case]["error_code"]
        assert node[case]["error_code"] == py[case]["error_code"]
    assert py["oidc_tampered"]["error_code"] == "unauthenticated"
    assert py["oidc_wrong_audience"]["error_code"] == "unauthenticated"
    assert py["oidc_unmapped_user"]["error_code"] == "unauthenticated"

    # Three-way parity: direct T07 verifier + IdentityService resolution.
    password = read_secret_file(str(state["user_password_file"]))
    token_payload = pf.password_token(
        state,
        str(state["consumer_client_id"]),
        str(state["consumer_client_secret_file"]),
        str(state["username"]),
        password,
        scope=f"openid {state['claims_scope_name']}",
    )
    resolved = t07_resolve_end_user(state, str(token_payload["access_token"]))
    three_way = {
        "principal_digest": resolved.principal_digest,
        "external_subject_digest": resolved.external_subject_digest,
        "identity_revision": str(resolved.identity_revision),
        "identity_epoch": str(resolved.identity_epoch),
    }
    for field, expected in three_way.items():
        assert py["oidc_claims"][field] == expected, field
        assert node["oidc_claims"][field] == expected, field
        assert py["oidc_no_claims"][field] == expected, field
        assert node["oidc_no_claims"][field] == expected, field
    assert py["http_view"]["status"] == 200
    assert node["http_view"]["status"] == 200
    assert py["http_view"]["view"]["session"]["session_id"] == ctx.login.session["session_id"]
    assert py["http_replay"]["status"] == 409
    assert py["view_api_replay_shared"]["error_code"] == "replay_detected"
    assert py["sdk_config"]["bootstrap_error_code"] == "unavailable"
    assert py["trust"]["bundle_content_digest"].startswith("sha256:")
    assert py["trust"]["verified_kid"] == "content-primary"

    session_results["dual_sdk"] = {
        "schema": "foundation-integration.dual-sdk-summary.v1",
        "sdk_names": [ctx.python_report["sdk"]["name"], ctx.node_report["sdk"]["name"]],
        "sdk_versions": [ctx.python_report["sdk"]["version"], ctx.node_report["sdk"]["version"]],
        "parity_cases": len(checks),
        "parity_mismatches": len(mismatches),
        "three_way_parity": True,
        "claims_presence_toggle": True,
        "error_code_parity": True,
        "reports": {
            "python": component_record.file_sha256(ctx.report_paths[0]),
            "node": component_record.file_sha256(ctx.report_paths[1]),
        },
        "trust_revision": str(py["trust"]["trust_revision"]),
        "bundle_content_digest": str(py["trust"]["bundle_content_digest"]),
        "principal_digest": str(py["oidc_claims"]["principal_digest"]),
    }


def test_cross_language_verify_replay_and_owner_key(ctx, session_results) -> None:
    state_file = ctx.stack.fixture.state_file_path
    workdir = ctx.stack.workdir
    node_verifies_python = run_node_cross(
        state_file,
        ctx.inputs_path,
        ctx.python_artifacts,
        workdir / "cross-node-verifies-python.json",
    )
    python_verifies_node = run_python_cross(
        state_file,
        ctx.inputs_path,
        ctx.node_artifacts,
        workdir / "cross-python-verifies-node.json",
    )
    python_artifacts = json.loads(ctx.python_artifacts.read_text(encoding="utf-8"))
    node_artifacts = json.loads(ctx.node_artifacts.read_text(encoding="utf-8"))

    assert node_verifies_python["verifier"] == "node"
    assert node_verifies_python["producer"] == "python"
    assert node_verifies_python["verified"] is True
    assert node_verifies_python["jti"] == python_artifacts["jti"]
    assert node_verifies_python["scope_digest"] == python_artifacts["scope_digest"]
    assert node_verifies_python["request_binding_digest"] == python_artifacts["request_binding_digest"]
    assert node_verifies_python["not_after"] == python_artifacts["not_after"]
    assert node_verifies_python["replay"] == {"accept": False, "error_code": "replay_detected"}
    assert node_verifies_python["owner_key"] == python_artifacts["owner_key"]
    assert node_verifies_python["namespace"] == "context_envelope_jti"

    assert python_verifies_node["verifier"] == "python"
    assert python_verifies_node["producer"] == "node"
    assert python_verifies_node["verified"] is True
    assert python_verifies_node["jti"] == node_artifacts["jti"]
    assert python_verifies_node["scope_digest"] == node_artifacts["scope_digest"]
    assert python_verifies_node["request_binding_digest"] == node_artifacts["request_binding_digest"]
    assert python_verifies_node["not_after"] == node_artifacts["not_after"]
    assert python_verifies_node["replay"] == {"accept": False, "error_code": "replay_detected"}
    assert python_verifies_node["owner_key"] == node_artifacts["owner_key"]

    # A fresh consumer process (restart) still rejects the consumed jti.
    restarted = run_python_cross(
        state_file,
        ctx.inputs_path,
        ctx.python_artifacts,
        workdir / "cross-restart.json",
    )
    assert restarted["replay"] == {"accept": False, "error_code": "replay_detected"}
    assert restarted["owner_key"] == python_artifacts["owner_key"]

    session_results["dual_sdk"].update(
        {
            "cross_language_verified": True,
            "cross_language_replay_rejected": True,
            "owner_key_parity": True,
            "restart_replay_rejected": True,
            "cross_language_cases": 4,
        }
    )


def test_consumer_reports_and_artifacts_contain_no_secrets(ctx) -> None:
    state = ctx.state
    secrets = secret_inventory(state) + [str(state["subject"])]
    for path in (*ctx.report_paths, ctx.python_artifacts, ctx.node_artifacts):
        assert (path.stat().st_mode & 0o777) == 0o600
        text = path.read_text(encoding="utf-8")
        for value in secrets:
            assert value not in text, path.name
        for marker in ("access_token", "refresh_token", "id_token", 'PRIVATE KEY', "Bearer ", '"d":'):
            assert marker not in text, (path.name, marker)
    for report_path in ctx.report_paths:
        report_text = report_path.read_text(encoding="utf-8")
        assert "cookie" not in report_text.lower()
