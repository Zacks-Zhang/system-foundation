"""Component, migration, health, trust-positive and trust-negative joint tests."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from conftest import (
    Stack,
    create_stack,
    db_roles,
    node_verify_pin,
    read_evidence_json,
    run_trust_tool,
    secret_inventory,
)
from foundation_contract.errors import ContractError as CoreContractError
from foundation_contract.jsonio import canonicalize
from foundation_contract.snapshot import trust_root_digest
from foundation_sdk import (
    BootstrapTrustPin,
    ContractError as SdkContractError,
    public_key_thumbprint,
    validate_bootstrap_pin,
)
from foundation_sdk.snapshot import TRUST_BUNDLE_DOMAIN, TRUST_BUNDLE_TYP
from support import component_record
from support import portal_flow as pf
from support import python_ports as ports
from support.python_ports import b64url, read_protected_json, utc_ms, write_protected

CONTRACT_ERRORS = (CoreContractError, SdkContractError)


def _assert_rejected(operation, label: str) -> None:
    try:
        operation()
    except CONTRACT_ERRORS as error:
        assert getattr(error, "error_code", None), label
        return
    raise AssertionError(f"{label} was unexpectedly accepted")


def _sign_bundle(body: dict, content_key: Ed25519PrivateKey) -> dict:
    digest = "sha256:" + hashlib.sha256(
        TRUST_BUNDLE_DOMAIN.encode("utf-8") + b"\x00" + canonicalize(body)
    ).hexdigest()
    header = {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": TRUST_BUNDLE_DOMAIN,
        "kid": "content-primary",
        "typ": TRUST_BUNDLE_TYP,
    }
    protected = b64url(canonicalize(header))
    payload = b64url(canonicalize(body))
    signature = b64url(content_key.sign(f"{protected}.{payload}".encode("ascii")))
    bundle = dict(body)
    bundle["content_digest"] = digest
    bundle["content_signatures"] = [f"{protected}.{payload}.{signature}"]
    return bundle


def _fresh_root_pin(trust_domain: str) -> tuple[dict, dict]:
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url(raw)}
    root_id = "root-external"
    usages = ["CONTENT", "ACTOR", "WORKLOAD"]
    pin = {
        "trust_domain": trust_domain,
        "root_id": root_id,
        "min_root_revision": "1",
        "root_digest": trust_root_digest(
            {
                "trust_domain": trust_domain,
                "root_id": root_id,
                "usages": usages,
                "public_key_jwk": jwk,
            }
        ),
        "public_key_jwk": jwk,
        "public_key_thumbprint": public_key_thumbprint(jwk),
    }
    return pin, jwk


@pytest.fixture(scope="module")
def components(stack_env: dict[str, str]):
    bff_port = pf.pick_port()
    stack = create_stack(
        stack_env, redirect_uris=[f"http://127.0.0.1:{bff_port}/bff/callback"]
    )
    stack.bff_port = bff_port  # type: ignore[attr-defined]
    stack.api_a = stack.api("api-a", port=pf.pick_port())
    stack.api_b = stack.api("api-b", port=pf.pick_port())
    bff = stack.bff("bff-components", port=bff_port, view_base_url="http://127.0.0.1:9")
    login = stack.login(bff)
    stack.session = login.session
    stack.login_result = login
    try:
        yield stack
    finally:
        stack.close()


def test_migrate_health_roles_trust_and_component_record(components: Stack) -> None:
    state = components.state
    migrate_first = read_evidence_json("migrate-first.json")
    migrate_second = read_evidence_json("migrate-second.json")
    health = read_evidence_json("health.json")
    compose_config = read_evidence_json("compose-config.json")
    assert migrate_first["applied_versions"] == [1, 2, 3, 4, 5, 6]
    assert migrate_first["head"] == "0006_policy_compiler.sql"
    assert migrate_second["applied_versions"] == []
    assert migrate_second["head"] == "0006_policy_compiler.sql"
    assert health["status"] == "ok"
    assert health["user"] == "foundation_core_app"
    assert health["applied_count"] == 6
    assert health["head"] == "0006_policy_compiler.sql"
    assert health["server_version"].startswith("17.12")

    roles = db_roles(state)
    assert "foundation_bootstrap" in roles
    assert set(component_record.PROVISIONED_ROLES).issubset(roles)
    assert set(roles) == {"foundation_bootstrap", *component_record.PROVISIONED_ROLES}

    bundle = ports.read_trust_bundle(state)
    assert bundle["trust_revision"] == "1"
    assert bundle["trust_domain"] == state["trust_domain"]
    assert {key["kid"] for key in bundle["keys"]} == {
        "content-primary",
        "actor-primary",
        "workload-primary",
        "view-workload-primary",
        "admin-workload-primary",
    }
    python_trust = run_trust_tool("python", components.fixture.state_file_path)
    node_trust = run_trust_tool("node", components.fixture.state_file_path)
    for key in (
        "pin_fields",
        "pin_valid",
        "bundle_valid",
        "verified_kid",
        "root_digest",
        "bundle_content_digest",
        "trust_revision",
    ):
        assert python_trust[key] == node_trust[key], key
    assert python_trust["pin_fields"] == 6
    assert python_trust["verified_kid"] == "content-primary"
    assert python_trust["bundle_content_digest"] == bundle["content_digest"]

    record = component_record.build_record(
        state=state,
        migrate_first=migrate_first,
        migrate_second=migrate_second,
        health=health,
        compose_config=compose_config,
        trust_bundle=bundle,
        results={"dual_sdk": {"placeholder": True}},
        residuals={"containers": 0, "volumes": 0, "networks": 0, "run_tmp_removed": True},
        session_id=components.session["session_id"],
    )
    assert record["schema"] == "foundation-integration.components.v1"
    assert record["commit"] and len(record["commit"]) == 40
    assert record["tree"] and len(record["tree"]) == 40
    git_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ports.REPO_ROOT, text=True, capture_output=True, check=True
    ).stdout.strip()
    assert record["commit"] == git_commit
    assert record["toolchain"] == {"python": "3.12.12", "node": "22.22.0", "uv": "0.9.8"}
    assert record["images"] == component_record.EXPECTED_IMAGES
    assert record["database"]["applied_versions_first"] == [1, 2, 3, 4, 5, 6]
    assert record["database"]["applied_versions_second"] == []
    assert record["database"]["head"] == "0006_policy_compiler.sql"
    assert record["database"]["health"]["user"] == "foundation_core_app"
    assert record["database"]["trust_revision"] == "1"
    assert record["database"]["trust_bundle_content_digest"] == bundle["content_digest"]
    assert record["database"]["trust_root_digest"].startswith("sha256:")
    assert set(record["config"]) == {"api", "worker", "bff", "view_api", "secrets"}
    assert record["config"]["api"]["admin_client_ids"] == [
        state["admin_client_id"],
        state["admin_allowlist_unmapped_client_id"],
    ]
    assert record["config"]["api"]["root_pin_fields"] == sorted(
        ["trust_domain", "root_id", "min_root_revision", "root_digest", "public_key_jwk", "public_key_thumbprint"]
    )
    assert record["config"]["secrets"]["db_password_file"] == "[REDACTED PATH]"
    assert record["fixtures"]["primary_realm"] == state["primary_realm"]
    assert record["fixtures"]["clients"]["bff"] == state["client_id"]
    assert record["fixtures"]["clients"]["admin"] == state["admin_client_id"]
    assert record["fixtures"]["client_mapping_ids"]["login"] == state["login_client_mapping_id"]
    assert record["fixtures"]["session_id_digest"] == component_record.sha256_text(
        components.session["session_id"]
    )
    assert record["results"] == {"dual_sdk": {"placeholder": True}}
    assert record["cleanup"]["containers"] == 0

    secrets = secret_inventory(state) + [str(state["subject"]), str(components.session["session_id"])]
    problems = component_record.redaction_problems(record, secrets)
    assert problems == [], problems
    summary = component_record.summarize(record)
    assert summary["status"] == "ok"
    assert summary["database"]["health_user"] == "foundation_core_app"


def test_api_healthz_and_readyz_positive(components: Stack) -> None:
    for api in (components.api_a, components.api_b):
        healthz = pf.raw_http("127.0.0.1", api.port, "GET", "/healthz")
        assert healthz.status == 200
        assert healthz.json() == {"status": "ok"}
        assert healthz.header("Cache-Control") == "no-store"
        assert healthz.header("X-Contract-Version") == "1.0"
        request_id = healthz.header("X-Request-Id")
        assert request_id is not None and len(request_id) == 32
        readyz = pf.raw_http(
            "127.0.0.1",
            api.port,
            "GET",
            "/readyz",
            headers=[("X-Request-Id", "req_readyz_probe")],
        )
        assert readyz.status == 200
        assert readyz.json() == {"status": "ready"}
        assert readyz.header("X-Request-Id") == "req_readyz_probe"
        assert readyz.header("Cache-Control") == "no-store"


def test_api_trust_readiness_fails_closed_when_expired(components: Stack) -> None:
    from foundation_api.config import load_api_config
    from foundation_api.trust import TrustUnavailable, load_trust_state

    env = pf.make_api_env(components.state, port=pf.pick_port())
    config = load_api_config(env)
    now = datetime.now(timezone.utc)
    trusted = load_trust_state(config, effective_now=now)
    assert trusted.trust_revision == 1
    assert trusted.verified_kid == "content-primary"
    with pytest.raises(TrustUnavailable):
        load_trust_state(config, effective_now=now + timedelta(hours=6))
    stale = now + timedelta(seconds=300)
    with pytest.raises(TrustUnavailable):
        load_trust_state(config, effective_now=stale + timedelta(seconds=1))


def test_pin_and_bundle_negative_validation(components: Stack) -> None:
    state = components.state
    bundle = ports.read_trust_bundle(state)
    pin = read_protected_json(str(state["root_pin_file"]), "root pin file")
    now = datetime.now(timezone.utc)
    workdir = components.workdir

    # Positive control on both real SDKs first.
    material = validate_bootstrap_pin(pin, trust_bundle=bundle, effective_now=now)
    assert material.verified_kid == "content-primary"
    assert node_verify_pin(pin, bundle, workdir=workdir)["ok"] is True

    digest_only = {
        "trust_domain": pin["trust_domain"],
        "root_id": pin["root_id"],
        "min_root_revision": pin["min_root_revision"],
    }
    _assert_rejected(lambda: validate_bootstrap_pin(digest_only, trust_bundle=bundle, effective_now=now), "digest-only pin")
    _assert_rejected(lambda: BootstrapTrustPin.from_mapping(digest_only), "digest-only pin object")
    node_verify_pin(digest_only, bundle, workdir=workdir)

    missing_jwk = dict(pin)
    missing_jwk["public_key_jwk"] = {"kty": "OKP", "crv": "Ed25519"}
    _assert_rejected(lambda: validate_bootstrap_pin(missing_jwk, trust_bundle=bundle, effective_now=now), "missing JWK field")
    _assert_rejected(lambda: BootstrapTrustPin.from_mapping(missing_jwk), "missing JWK field object")

    wrong_thumbprint = dict(pin, public_key_thumbprint="A" * 43)
    _assert_rejected(lambda: validate_bootstrap_pin(wrong_thumbprint, trust_bundle=bundle, effective_now=now), "wrong thumbprint")
    _assert_rejected(lambda: BootstrapTrustPin.from_mapping(wrong_thumbprint), "wrong thumbprint object")

    wrong_domain = dict(pin, trust_domain="other-trust")
    _assert_rejected(lambda: validate_bootstrap_pin(wrong_domain, trust_bundle=bundle, effective_now=now), "trust domain mismatch")

    wrong_root_digest = dict(pin, root_digest="sha256:" + "0" * 64)
    _assert_rejected(lambda: validate_bootstrap_pin(wrong_root_digest, trust_bundle=bundle, effective_now=now), "root digest mismatch")

    other_pin, _other_jwk = _fresh_root_pin(str(state["trust_domain"]))
    _assert_rejected(lambda: validate_bootstrap_pin(other_pin, trust_bundle=bundle, effective_now=now), "self-signed external root")
    assert node_verify_pin(other_pin, bundle, workdir=workdir)["ok"] is False

    content_key = serialization.load_pem_private_key(
        Path(str(workdir / "content-signer.pem")).read_bytes(), password=None
    )
    body = {key: value for key, value in bundle.items() if key not in {"content_digest", "content_signatures"}}
    revoked_body = dict(body)
    revoked_body["roots"] = [dict(root, state="REVOKED") for root in body["roots"]]
    revoked_bundle = _sign_bundle(revoked_body, content_key)
    _assert_rejected(lambda: validate_bootstrap_pin(pin, trust_bundle=revoked_bundle, effective_now=now), "REVOKED anchor")
    assert node_verify_pin(pin, revoked_bundle, workdir=workdir)["ok"] is False

    _assert_rejected(
        lambda: validate_bootstrap_pin(pin, trust_bundle=bundle, effective_now=now + timedelta(hours=6)),
        "expired trust bundle",
    )

    # Also assert Node rejects the digest-only / missing / wrong-thumbprint / mismatch family.
    for label, candidate in (
        ("missing JWK", missing_jwk),
        ("wrong thumbprint", wrong_thumbprint),
        ("wrong domain", wrong_domain),
        ("wrong root digest", wrong_root_digest),
    ):
        result = node_verify_pin(candidate, bundle, workdir=workdir)
        assert result["ok"] is False, label


def test_api_readyz_fails_closed_with_mismatched_pin(components: Stack) -> None:
    state = components.state
    other_pin, _ = _fresh_root_pin(str(state["trust_domain"]))
    pin_file = components.workdir / "mismatched-pin.json"
    write_protected(pin_file, json.dumps(other_pin, ensure_ascii=True, sort_keys=True))
    port = pf.pick_port()
    api = components.api(
        "api-mismatched-pin",
        port=port,
        overrides={"FOUNDATION_API_ROOT_PIN_FILE": str(pin_file)},
        wait_ready=False,
    )
    try:
        pf.wait_for_http(f"http://127.0.0.1:{port}/healthz", timeout=20)
        healthz = pf.raw_http("127.0.0.1", port, "GET", "/healthz")
        assert healthz.status == 200
        readyz = pf.raw_http("127.0.0.1", port, "GET", "/readyz")
        assert readyz.status == 503
        payload = readyz.json()
        assert payload["error_code"] == "unavailable"
        assert "public_key" not in readyz.text()
        assert "root_digest" not in readyz.text()
    finally:
        api.close()


def test_api_startup_and_db_failure_fail_closed(components: Stack) -> None:
    state = components.state
    base_env = pf.make_api_env(state, port=pf.pick_port())

    missing_allowlist = dict(base_env)
    del missing_allowlist["FOUNDATION_API_ADMIN_CLIENT_IDS"]
    result = subprocess.run(
        [pf.api_bin(), "serve"],
        cwd=ports.REPO_ROOT,
        env=missing_allowlist,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 2
    assert json.loads(result.stderr.strip().splitlines()[-1])["error"] == "configuration_error"

    bad_pin = components.workdir / "bad-permissions-pin.json"
    write_protected(bad_pin, Path(state["root_pin_file"]).read_text(encoding="utf-8"))
    os.chmod(bad_pin, 0o644)
    result = subprocess.run(
        [pf.api_bin(), "serve"],
        cwd=ports.REPO_ROOT,
        env=dict(base_env, FOUNDATION_API_ROOT_PIN_FILE=str(bad_pin)),
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 2
    assert json.loads(result.stderr.strip().splitlines()[-1])["error"] == "configuration_error"

    production_env = dict(
        base_env,
        FOUNDATION_API_PROFILE="production",
        FOUNDATION_API_BIND_HOST="0.0.0.0",
    )
    result = subprocess.run(
        [pf.api_bin(), "serve"],
        cwd=ports.REPO_ROOT,
        env=production_env,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 2

    closed_port = pf.pick_port()
    port = pf.pick_port()
    unreachable = components.api(
        "api-db-unreachable",
        port=port,
        overrides={
            "FOUNDATION_DB_PORT": str(closed_port),
            "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "1",
        },
        wait_ready=False,
    )
    try:
        pf.wait_for_http(f"http://127.0.0.1:{port}/healthz", timeout=20)
        assert pf.raw_http("127.0.0.1", port, "GET", "/healthz").status == 200
        pf.wait_for_http(f"http://127.0.0.1:{port}/readyz", timeout=20, accept=(503,))
        readyz = pf.raw_http("127.0.0.1", port, "GET", "/readyz")
        assert readyz.status == 503
        assert readyz.json()["error_code"] == "unavailable"
    finally:
        unreachable.close()


def test_missing_real_component_environment_fails_closed() -> None:
    with pytest.raises(pf.StackError):
        pf.require_stack_env({})
    with pytest.raises(pf.StackError):
        pf.require_stack_env({"FOUNDATION_TEST_BOOTSTRAP_HOST": "127.0.0.1"})
