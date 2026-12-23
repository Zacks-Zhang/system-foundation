from __future__ import annotations

import copy
import base64
import hashlib
import inspect
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import foundation_sdk
import foundation_sdk.policy as policy_module
import pytest
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from foundation_sdk import (
    ContractError,
    apply_revocation_page,
    execute_snapshot_operation,
    load_snapshot,
    match_org_unit,
    parse_snapshot_time,
    registration_coverage_digest,
    snapshot_content_digest,
    trust_root_digest,
    validate_bootstrap_pin,
    validate_identity_snapshot,
    validate_policy_attestation,
    validate_registration_snapshot,
    validate_revocation,
    validate_snapshot_head,
    validate_trust_bundle,
    verify_root_rotation,
)
from foundation_sdk.snapshot import ORG_UNIT_RECORD_DOMAIN

REPOSITORY = Path(__file__).resolve().parents[3]
CATALOG = REPOSITORY / "contract/generated/catalog.json"
DOCUMENT = json.loads((REPOSITORY / "contract/generated/vectors/snapshot.json").read_bytes())
VECTORS = {vector["vector_id"]: vector for vector in DOCUMENT["vectors"]}
NOW = parse_snapshot_time("2026-12-10T00:04:00.000Z")
SIGNED = {
    "bootstrap_pin_validate", "identity_snapshot_validate", "policy_attestation_validate", "registration_snapshot_validate",
    "revocation_validate", "root_rotation_verify", "snapshot_head_validate", "trust_bundle_validate",
}


def _wire_values() -> dict[str, Any]:
    from foundation_sdk.contract import parse_json

    blocks: list[dict[str, Any]] = []
    text = (REPOSITORY / "docs/design/foundation/wire-contract.md").read_text(encoding="utf-8").split(chr(10))
    index = 0
    while index < len(text):
        if text[index] != "```foundation-contract":
            index += 1
            continue
        start = index + 1
        index = start
        while index < len(text) and text[index] != "```":
            index += 1
        block = parse_json(chr(10).join(text[start:index]).encode("utf-8"))
        if isinstance(block, dict) and block.get("source_id") == "vectors.snapshot.v1":
            blocks.append(block)
        index += 1
    assert len(blocks) == 1
    return blocks[0]["payload"]["values"]


VALUES = _wire_values()


@pytest.fixture
def host_policy_clock() -> None:
    """Keep the production monotonic clock for tests asserting the default."""


@pytest.fixture(autouse=True)
def frozen_policy_clock(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep snapshot semantics off the Policy dispatcher host clock (OP600)."""

    if "host_policy_clock" in request.fixturenames:
        return
    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: 0.0)


def _run(vector_id: str) -> dict[str, Any]:
    vector = VECTORS[vector_id]
    try:
        material = execute_snapshot_operation(vector["operation"], vector["input"])
    except ContractError as error:
        return {"accepted": False, "error_code": error.error_code}
    result: dict[str, Any] = {
        "accepted": True,
        "error_code": None,
        "canonical_hex": material.canonical.hex() if material.canonical else None,
        "digest": material.digest,
    }
    if material.verified_kid is not None:
        result["verified_kid"] = material.verified_kid
    if material.next_cursor is not None:
        result["next_cursor"] = material.next_cursor
    return result


def _rejects(vector_id: str, code: str) -> None:
    assert _run(vector_id) == {"accepted": False, "error_code": code}, vector_id


def _accepts(vector_id: str) -> None:
    result = _run(vector_id)
    assert all(result.get(key) == value for key, value in VECTORS[vector_id]["expected"].items()), vector_id


@pytest.mark.parametrize("vector_id", sorted(VECTORS), ids=lambda value: value.removeprefix("snapshot."))
def test_sdk_matches_every_snapshot_vector(vector_id: str) -> None:
    expected = VECTORS[vector_id]["expected"]
    result = _run(vector_id)
    assert result["accepted"] is expected["accepted"]
    assert result["error_code"] == expected["error_code"]
    if expected["accepted"]:
        assert all(result.get(key) == value for key, value in expected.items())
    else:
        assert set(result) == {"accepted", "error_code"}


def test_probe_emits_the_closed_projection_for_every_snapshot_vector() -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location("snapshot_example", REPOSITORY / "sdks/python/examples/snapshot.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for vector in DOCUMENT["vectors"]:
        result = module.run_vector(vector)
        fields = {"vector_id", "canonical_hex", "digest", "accepted", "error_code"}
        if vector["operation"] in SIGNED:
            fields.add("verified_kid")
        if vector["operation"] == "revocation_page_apply":
            fields.add("next_cursor")
        assert set(result) == fields, vector["vector_id"]
        assert all(result[key] == value for key, value in vector["expected"].items()), vector["vector_id"]
        if not result["accepted"]:
            assert all(result[field] is None for field in fields - {"vector_id", "accepted", "error_code"})


def test_example_runs_end_to_end() -> None:
    completed = subprocess.run([sys.executable, str(REPOSITORY / "sdks/python/examples/snapshot.py")], check=True, capture_output=True, text=True)
    report = json.loads(completed.stdout)
    assert report["contract_version"] == "1.0"
    assert report["bootstrap_pin"] == "content-key"
    assert report["attestation"] == "attest-key"
    assert report["ready"] == report["head"]
    assert report["UNCOVERED"]


# ---- brief failure paths through the public SDK API -----------------------
def test_digest_only_missing_jwk_missing_thumbprint_and_self_signed_pins() -> None:
    _rejects("snapshot.bootstrap.reject.digest-only-pin", "invalid_request")
    _rejects("snapshot.bootstrap.reject.missing-jwk", "invalid_request")
    _rejects("snapshot.bootstrap.reject.missing-thumbprint", "invalid_request")
    _rejects("snapshot.bootstrap.reject.self-signed-root", "unauthenticated")
    _rejects("snapshot.bootstrap.reject.test-only-fixture-root", "unauthenticated")
    with pytest.raises(ContractError):
        validate_bootstrap_pin({**VALUES["trust_pin"], "kind": "SHA256_DIGEST"}, trust_bundle=VALUES["trust_bundle"], effective_now=NOW)
    with pytest.raises(ContractError):
        trust_root_digest(VALUES["trust_pin_digest_only"])


def test_root_revision_rollback_is_rejected() -> None:
    _rejects("snapshot.bootstrap.reject.root-revision-below-min", "revision_conflict")
    _rejects("snapshot.root-rotation.reject.new-revision-regression", "integrity_error")
    with pytest.raises(ContractError) as kind:
        verify_root_rotation(
            VALUES["rotation_proof_revision_regression"],
            old_root_public_jwk=VALUES["root_pinned"]["public_key_jwk"],
            new_root_public_jwk=VALUES["root_current"]["public_key_jwk"],
            effective_now=NOW,
        )
    assert kind.value.error_code == "integrity_error"


def test_disabled_org_unit_is_not_matched() -> None:
    _rejects("snapshot.org-unit.reject.disabled-org-unit", "forbidden")
    _rejects("snapshot.org-unit.reject.cross-tenant", "forbidden")
    _rejects("snapshot.org-unit.reject.disabled-membership", "forbidden")
    with pytest.raises(ContractError) as kind:
        match_org_unit(VALUES["identity_snapshot"], membership_id="m-1", org_unit_ids=["ou-acme-finance"], tenant_id="acme", effective_now=NOW)
    assert kind.value.error_code == "forbidden"


def test_org_unit_selector_digest_domain_is_registered_and_used() -> None:
    assert ORG_UNIT_RECORD_DOMAIN == "omni.foundation.org-unit-record.v1"
    snapshot = VALUES["identity_snapshot"]
    unit = next(item for item in snapshot["org_units"] if item["org_unit_id"] == "ou-acme-eng")
    material = match_org_unit(
        snapshot, membership_id="m-1", org_unit_ids=["ou-acme-eng"], tenant_id="acme", effective_now=NOW,
    )
    expected = "sha256:" + hashlib.sha256(
        ORG_UNIT_RECORD_DOMAIN.encode("ascii") + b"\x00" + rfc8785.dumps(unit)
    ).hexdigest()
    assert material.digest == expected == VECTORS["snapshot.org-unit.accept.active-engineering"]["expected"]["digest"]


def test_tombstone_and_coverage_are_enforced_by_the_registration_snapshot() -> None:
    _rejects("snapshot.registration.reject.tombstone-missing-after-1000-revocations", "integrity_error")
    _rejects("snapshot.registration.reject.coverage-missing-workload", "integrity_error")
    _rejects("snapshot.revocation-page.reject.gap-flag", "revocation_gap")
    inputs = VECTORS["snapshot.registration.accept.complete-coverage"]["input"]
    with pytest.raises(ContractError) as kind:
        validate_registration_snapshot(
            VALUES["registration_snapshot_missing_tombstone"], requesting_workload_id=inputs["requesting_workload_id"],
            manifest_digests=inputs["manifest_digests"], view_artifact_digests=inputs["view_artifact_digests"],
            trust_bundle=VALUES["trust_bundle"], effective_now=NOW, revocation_page=VALUES["revocation_page_truncated"],
        )
    assert kind.value.error_code == "integrity_error"


def test_same_revision_cannot_reuse_an_attestation() -> None:
    _rejects("snapshot.attestation.reject.same-attestation-replayed", "snapshot_stale")
    _rejects("snapshot.attestation.reject.issued-at-not-advancing", "snapshot_stale")
    with pytest.raises(ContractError) as kind:
        validate_policy_attestation(
            VALUES["policy_attestation"], attestation_request=VALUES["attestation_request"], snapshot_content=VALUES["snapshot_content"],
            trust_bundle=VALUES["trust_bundle"], effective_now=NOW, previous_attestation=VALUES["policy_attestation"],
        )
    assert kind.value.error_code == "snapshot_stale"


def test_offline_restart_is_not_ready_and_warm_gaps_block() -> None:
    _rejects("snapshot.load.reject.offline-restart-without-anchor", "snapshot_stale")
    _rejects("snapshot.load.reject.warm-start-page-gap", "revocation_gap")
    inputs = copy.deepcopy(VECTORS["snapshot.load.accept.online-refresh-after-restart"]["input"])
    with pytest.raises(ContractError) as kind:
        load_snapshot(
            snapshot_head=inputs["snapshot_head"], snapshot_content=inputs["snapshot_content"],
            policy_attestation=inputs["policy_attestation"], attestation_request=inputs["attestation_request"],
            persisted_state=inputs["persisted_state"], trust_bundle=inputs["trust_bundle"], effective_now=NOW,
            process={"restarted": True, "monotonic_anchor": False},
        )
    assert kind.value.error_code == "snapshot_stale"


def test_trust_bundle_identity_head_and_page_negative_paths() -> None:
    _rejects("snapshot.trust-bundle.reject.unknown-kid", "unauthenticated")
    _rejects("snapshot.trust-bundle.reject.key-usage-exceeds-root", "integrity_error")
    _rejects("snapshot.identity.reject.membership-references-missing-org-unit", "integrity_error")
    _rejects("snapshot.identity.reject.invalid-signature", "unauthenticated")
    _rejects("snapshot.head.reject.persisted-head-higher", "snapshot_stale")
    _rejects("snapshot.head.reject.composition-digest-mismatch", "integrity_error")
    _rejects("snapshot.revocation-page.reject.same-sequence-different-digest", "integrity_error")
    _rejects("snapshot.revocation-page.reject.empty-page-from-ahead", "cursor_stale")
    with pytest.raises(ContractError) as kind:
        validate_trust_bundle(VALUES["trust_bundle_expired"], effective_now=NOW)
    assert kind.value.error_code == "snapshot_stale"
    with pytest.raises(ContractError) as kind:
        validate_identity_snapshot(VALUES["identity_snapshot"], trust_bundle=VALUES["trust_bundle"], effective_now=parse_snapshot_time("2027-01-01T00:00:00.000Z"))
    assert kind.value.error_code in {"snapshot_stale", "unauthenticated"}
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            VALUES["revocation_page_from3"], highest_cursor="rev:caller:acme:portal:1",
            highest_digest=VALUES["revocation_page"]["entries"][0]["revocation_digest"],
            trust_bundle=VALUES["trust_bundle"], effective_now=NOW,
        )
    assert kind.value.error_code == "revocation_gap"
    with pytest.raises(ContractError) as kind:
        validate_snapshot_head(VALUES["snapshot_head"], snapshot_content=VALUES["snapshot_content"], trust_bundle=VALUES["trust_bundle"], effective_now=NOW, persisted_head=VALUES["persisted_head_higher"])
    assert kind.value.error_code == "snapshot_stale"


def test_revocation_page_uses_inclusive_start_and_empty_page_semantics() -> None:
    inputs = {"trust_bundle": VALUES["trust_bundle"], "effective_now": NOW}
    cur2 = "rev:caller:acme:portal:2"
    seq2_digest = VALUES["revocation_page"]["entries"][1]["revocation_digest"]
    _accepts("snapshot.revocation-page.accept.continuous-from-genesis")
    non_genesis = apply_revocation_page(
        VALUES["revocation_page_from3"], highest_cursor=cur2, highest_digest=seq2_digest, **inputs,
    )
    assert non_genesis.next_cursor == "rev:caller:acme:portal:4"
    empty = apply_revocation_page(
        VALUES["revocation_page_empty_2"], highest_cursor=cur2, highest_digest=seq2_digest, **inputs,
    )
    assert empty.next_cursor == cur2
    _rejects("snapshot.revocation-page.reject.previous-cursor-equals-from-cursor", "integrity_error")
    _rejects("snapshot.revocation-page.reject.empty-page-next-cursor-mismatch", "integrity_error")


def test_coverage_digest_is_order_independent() -> None:
    assert registration_coverage_digest(VALUES["coverage_subjects"]).digest == registration_coverage_digest(VALUES["coverage_subjects_unordered"]).digest
    with pytest.raises(ContractError):
        registration_coverage_digest(VALUES["coverage_subjects_duplicate"])
    assert snapshot_content_digest(VALUES["snapshot_content"]).digest == VECTORS["snapshot.snapshot-content.accept"]["expected"]["digest"]



def test_s06_review_regressions_b01_b03_i01() -> None:
    # B-01: external TrustBundle validation and identity, head binding, PolicyBundle self-validation
    # and Manifest descriptor digest recomputation all reject tampered load probes.
    for vector_id in (
        "snapshot.load.reject.external-trust-bundle-invalid",
        "snapshot.load.reject.external-trust-bundle-divergent",
        "snapshot.load.reject.snapshot-head-divergence",
        "snapshot.load.reject.policy-bundle-self-validation",
        "snapshot.load.reject.manifest-descriptor-digest-mismatch",
    ):
        _rejects(vector_id, "integrity_error")
    _accepts("snapshot.load.accept.first-start-ready")
    inputs = copy.deepcopy(VECTORS["snapshot.load.accept.first-start-ready"]["input"])
    inputs["trust_bundle"] = {
        **inputs["trust_bundle"], "trust_domain": "evil-domain",
        "content_digest": "sha256:" + "0" * 64, "trust_revision": "999",
    }
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("snapshot_load", inputs)
    assert kind.value.error_code == "integrity_error"
    # B-03: a tampered revocation JWS is rejected; the intact one reports the verifying kid.
    _rejects("snapshot.revocation.reject.tampered-signature", "unauthenticated")
    accepted = _run("snapshot.revocation.accept.manifest")
    assert accepted["verified_kid"] == "revoke-key-1"
    # I-01: overlapping page advancing past the local cursor with a different digest is rejected.
    _rejects("snapshot.revocation-page.reject.overlap-highest-digest-mismatch", "integrity_error")


# e47: fixed TEST ONLY keys from vectors.snapshot.v1; never production material.
_E47_CONTENT_SEED = base64.urlsafe_b64decode("czA2LWNvbnRlbnQta2V5LTAwMDAwMDAwMDAwMDAwMDM=")
_E47_ATTEST_SEED = base64.urlsafe_b64decode("czA2LWF0dGVzdC1rZXktMDAwMDAwMDAwMDAwMDAwMDQ=")
_E47_POLICY_DOMAIN = "omni.foundation.policy-bundle.v1"
_E47_POLICY_TYP = "omni-policy-bundle+jws"


def _e47_b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _e47_sign(seed: bytes, kid: str, typ: str, domain: str, payload: bytes, extra: dict[str, str] | None = None) -> str:
    header = {
        "alg": "EdDSA", "kid": kid, "typ": typ,
        "contract_version": "1.0", "digest_domain": domain,
        **(extra or {}),
    }
    signing_input = _e47_b64(rfc8785.dumps(header)) + "." + _e47_b64(payload)
    key = Ed25519PrivateKey.from_private_bytes(seed)
    return signing_input + "." + _e47_b64(key.sign(signing_input.encode("ascii")))


def _e47_digest(domain: str, value: Any) -> str:
    return "sha256:" + hashlib.sha256(domain.encode("ascii") + b"\x00" + rfc8785.dumps(value)).hexdigest()


def _e47_resign_policy(
    inputs: dict[str, Any], *, seed: bytes = _E47_CONTENT_SEED, kid: str = "content-key-1", typ: str = _E47_POLICY_TYP,
) -> None:
    policy = inputs["snapshot_content"]["policy_bundle"]
    body = {key: value for key, value in policy.items() if key not in {"content_digest", "content_signatures"}}
    policy["content_digest"] = _e47_digest(_E47_POLICY_DOMAIN, body)
    policy["content_signatures"] = [
        _e47_sign(seed, kid, typ, _E47_POLICY_DOMAIN, rfc8785.dumps(body))
    ]


def _e47_rewrap(inputs: dict[str, Any], suffix: str) -> None:
    snapshot_id = "snap-e47-" + suffix
    attestation_id = "att-e47-" + suffix
    inputs["snapshot_head"]["snapshot_id"] = snapshot_id
    inputs["attestation_request"]["snapshot_id"] = snapshot_id
    inputs["policy_attestation"]["snapshot_id"] = snapshot_id
    inputs["policy_attestation"]["attestation_id"] = attestation_id
    content = inputs["snapshot_content"]
    content_digest = _e47_digest("omni.foundation.snapshot-content.v1", content)
    inputs["attestation_request"]["known_content_digest"] = content_digest
    attestation = inputs["policy_attestation"]
    attestation["component_digests"]["policy_bundle_digest"] = content["policy_bundle"]["content_digest"]
    attestation["content_digest"] = content_digest
    head = inputs["snapshot_head"]
    head["snapshot_digest"] = content_digest
    head_body = {key: value for key, value in head.items() if key not in {"head_digest", "head_signatures"}}
    head["head_digest"] = _e47_digest("omni.foundation.snapshot-head.v1", head_body)
    head["head_signatures"] = [
        _e47_sign(
            _E47_ATTEST_SEED, "attest-key-1", "omni-snapshot-head+jws",
            "omni.foundation.snapshot-head.v1", rfc8785.dumps(head_body),
        )
    ]
    attestation["request_digest"] = _e47_digest("omni.foundation.attestation-request.v1", inputs["attestation_request"])
    attestation["head"] = copy.deepcopy(head)
    attestation_body = {
        key: value for key, value in attestation.items() if key not in {"attestation_digest", "signatures"}
    }
    attestation["attestation_digest"] = _e47_digest("omni.foundation.policy-attestation.v1", attestation_body)
    attestation["signatures"] = [
        _e47_sign(
            _E47_ATTEST_SEED, "attest-key-1", "omni-policy-attestation+jws",
            "omni.foundation.policy-attestation.v1", rfc8785.dumps(attestation_body), {"attestation_id": attestation_id},
        )
    ]


def _e47_load_result(mutate: Any, suffix: str) -> dict[str, Any]:
    inputs = copy.deepcopy(VECTORS["snapshot.load.accept.first-start-ready"]["input"])
    mutate(inputs)
    _e47_rewrap(inputs, suffix)
    try:
        load_snapshot(
            snapshot_head=inputs["snapshot_head"], snapshot_content=inputs["snapshot_content"],
            policy_attestation=inputs["policy_attestation"], attestation_request=inputs["attestation_request"],
            persisted_state=inputs["persisted_state"], trust_bundle=inputs["trust_bundle"],
            effective_now=NOW, process=inputs["process"],
        )
    except ContractError as error:
        return {"accepted": False, "error_code": error.error_code}
    return {"accepted": True, "error_code": None}


def _e47_tamper_policy_signature(inputs: dict[str, Any]) -> None:
    signature = inputs["snapshot_content"]["policy_bundle"]["content_signatures"][0]
    inputs["snapshot_content"]["policy_bundle"]["content_signatures"][0] = signature[:-1] + (
        "A" if signature[-1] != "A" else "B"
    )


def _e47_wrong_purpose_policy_signature(inputs: dict[str, Any]) -> None:
    _e47_resign_policy(inputs, seed=_E47_ATTEST_SEED, kid="attest-key-1")


def _e47_wrong_kid_policy_signature(inputs: dict[str, Any]) -> None:
    _e47_resign_policy(inputs, kid="attest-key-1")


def _e47_empty_policy_signatures(inputs: dict[str, Any]) -> None:
    inputs["snapshot_content"]["policy_bundle"]["content_signatures"] = []


def _e47_multiple_policy_signatures(inputs: dict[str, Any]) -> None:
    _e47_resign_policy(inputs)
    policy = inputs["snapshot_content"]["policy_bundle"]
    body = {key: value for key, value in policy.items() if key not in {"content_digest", "content_signatures"}}
    policy["content_signatures"].insert(
        0, _e47_sign(_E47_ATTEST_SEED, "attest-key-1", _E47_POLICY_TYP, _E47_POLICY_DOMAIN, rfc8785.dumps(body)),
    )


def _e47_expired_policy(inputs: dict[str, Any], valid_until: str = "2026-12-10T00:03:00.000Z") -> None:
    inputs["snapshot_content"]["policy_bundle"]["valid_until"] = valid_until
    _e47_resign_policy(inputs)


def _e47_future_policy(inputs: dict[str, Any]) -> None:
    inputs["snapshot_content"]["policy_bundle"]["not_before"] = "2026-12-10T00:05:00.000Z"
    _e47_resign_policy(inputs)


def _e47_policy_stale_budget_at_equality(inputs: dict[str, Any]) -> None:
    inputs["snapshot_content"]["policy_bundle"]["max_stale_ms"] = 240000
    _e47_resign_policy(inputs)


def test_e47_b01a_snapshot_load_verifies_policy_content_signatures() -> None:
    assert _e47_load_result(_e47_tamper_policy_signature, "tampered") == {"accepted": False, "error_code": "unauthenticated"}
    assert _e47_load_result(_e47_wrong_purpose_policy_signature, "purpose") == {"accepted": False, "error_code": "unauthenticated"}
    assert _e47_load_result(_e47_wrong_kid_policy_signature, "kid") == {"accepted": False, "error_code": "unauthenticated"}
    assert _e47_load_result(_e47_empty_policy_signatures, "empty") == {"accepted": False, "error_code": "invalid_request"}
    assert _e47_load_result(_e47_multiple_policy_signatures, "multi") == {"accepted": True, "error_code": None}
    assert _e47_load_result(lambda _: None, "valid") == {"accepted": True, "error_code": None}


def test_snapshot_policy_self_validation_uses_injected_clock_and_restores_default(
    monkeypatch: pytest.MonkeyPatch, host_policy_clock: None
) -> None:
    assert policy_module._TEST_CLOCK is None
    assert not hasattr(foundation_sdk, "_TEST_CLOCK")
    assert "_TEST_CLOCK" not in foundation_sdk.__all__
    private = policy_module._execute_policy_operation
    assert inspect.signature(private).parameters["clock"].default is time.monotonic

    def fixed_clock() -> float:
        return 0.0

    def perturbed_production_clock() -> float:
        raise AssertionError("snapshot semantic path consulted the production monotonic clock")

    kwdefaults = private.__kwdefaults__
    assert kwdefaults is not None
    with monkeypatch.context() as scoped:
        scoped.setattr(policy_module, "_TEST_CLOCK", fixed_clock)
        scoped.setitem(kwdefaults, "clock", perturbed_production_clock)
        assert _e47_load_result(lambda _: None, "clock-isolated") == {
            "accepted": True, "error_code": None,
        }

    assert policy_module._TEST_CLOCK is None
    assert inspect.signature(private).parameters["clock"].default is time.monotonic


def test_e47_b01b_snapshot_load_enforces_policy_window_and_stale_budget() -> None:
    assert _e47_load_result(_e47_future_policy, "future") == {"accepted": False, "error_code": "snapshot_stale"}
    assert _e47_load_result(_e47_expired_policy, "expired") == {"accepted": False, "error_code": "snapshot_stale"}
    assert _e47_load_result(lambda inputs: _e47_expired_policy(inputs, "2026-12-10T00:04:00.000Z"), "boundary") == {
        "accepted": False, "error_code": "snapshot_stale",
    }
    assert _e47_load_result(_e47_policy_stale_budget_at_equality, "age") == {"accepted": False, "error_code": "snapshot_stale"}


def test_e47_i01_gap_page_checks_overlapping_digest_before_gap() -> None:
    inputs = copy.deepcopy(VECTORS["snapshot.revocation-page.reject.gap-flag"]["input"])
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            inputs["value"], highest_cursor="rev:caller:acme:portal:1", highest_digest="sha256:" + "9" * 64,
            trust_bundle=inputs["trust_bundle"], effective_now=NOW,
        )
    assert kind.value.error_code == "integrity_error"
    same_digest = inputs["value"]["entries"][0]["revocation_digest"]
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            inputs["value"], highest_cursor="rev:caller:acme:portal:1", highest_digest=same_digest,
            trust_bundle=inputs["trust_bundle"], effective_now=NOW,
        )
    assert kind.value.error_code == "revocation_gap"


def _e47_set_policy_scope(inputs: dict[str, Any], scope: dict[str, Any]) -> None:
    policy = inputs["snapshot_content"]["policy_bundle"]
    dependencies = copy.deepcopy(policy["policy_dependencies"])
    policy["scope"] = copy.deepcopy(scope)
    if scope["scope_type"] == "GLOBAL":
        dependencies = dependencies[:1]
    elif scope["scope_type"] == "TENANT":
        dependencies = dependencies[:2]
    else:
        dependencies[2]["scope"] = copy.deepcopy(scope)
    policy["policy_dependencies"] = dependencies
    policy["rbac_input_digest"] = _e47_digest(
        "omni.foundation.policy-rbac-inputs.v1",
        [
            {"scope": dependency["scope"], "role_definitions": [], "role_bindings": []}
            for dependency in dependencies
        ],
    )
    policy["composition_digest"] = _e47_digest(
        "omni.foundation.policy-composition.v1",
        {
            "scope": policy["scope"],
            "rbac_compiler_owner": policy["rbac_compiler_owner"],
            "rbac_compiler_revision": policy["rbac_compiler_revision"],
            "rbac_compiler_version": policy["rbac_compiler_version"],
            "policy_dependencies": dependencies,
        },
    )
    inputs["snapshot_head"]["policy_dependencies"] = copy.deepcopy(dependencies)
    inputs["snapshot_head"]["policy_composition_digest"] = policy["composition_digest"]
    _e47_resign_policy(inputs)


@pytest.mark.parametrize(
    ("scope", "suffix"),
    [
        ({"scope_type": "TENANT", "tenant_id": "acme", "caller_id": None, "scope_key": "tenant:acme"}, "tenant"),
        ({"scope_type": "GLOBAL", "tenant_id": None, "caller_id": None, "scope_key": "global"}, "global"),
        ({"scope_type": "CALLER", "tenant_id": "acme", "caller_id": "admin", "scope_key": "caller:acme:admin"}, "caller"),
    ],
)
def test_e47_b01c_snapshot_load_rejects_cross_scope_policy_bundle(scope: dict[str, Any], suffix: str) -> None:
    assert _e47_load_result(lambda inputs: _e47_set_policy_scope(inputs, scope), suffix) == {
        "accepted": False, "error_code": "integrity_error",
    }


def test_e47_b01c_snapshot_load_keeps_matching_scope_accepted() -> None:
    assert _e47_load_result(lambda _: None, "same-scope") == {"accepted": True, "error_code": None}

_E48_INVALID_SCOPE = {
    "scope_type": "CALLER", "tenant_id": "acme", "caller_id": "portal", "scope_key": "global",
}
_E48_TRUST_DOMAIN = "omni.foundation.trust-bundle.v1"
_E48_IDENTITY_DOMAIN = "omni.foundation.identity-snapshot.v1"
_E48_REVOCATION_DOMAIN = "omni.foundation.revocation.v1"
_E48_PAGE_DOMAIN = "omni.foundation.revocation-page.v1"
_E48_REGISTRATION_DOMAIN = "omni.foundation.registration-snapshot.v1"
_E48_HEAD_DOMAIN = "omni.foundation.snapshot-head.v1"
_E48_ATTESTATION_DOMAIN = "omni.foundation.policy-attestation.v1"


def _e48_resign(
    value: dict[str, Any], *, domain: str, digest_field: str, signature_field: str, typ: str,
    seed: bytes = _E47_CONTENT_SEED, kid: str = "content-key-1", extra: dict[str, str] | None = None,
) -> None:
    body = {key: item for key, item in value.items() if key not in {digest_field, signature_field}}
    value[digest_field] = _e47_digest(domain, body)
    value[signature_field] = [_e47_sign(seed, kid, typ, domain, rfc8785.dumps(body), extra)]


def _e48_rewrapped_inputs(mutate: Any, suffix: str) -> dict[str, Any]:
    inputs = copy.deepcopy(VECTORS["snapshot.load.accept.first-start-ready"]["input"])
    mutate(inputs)
    _e47_rewrap(inputs, suffix)
    return inputs


def _e48_refresh_policy_digests(inputs: dict[str, Any]) -> None:
    policy = inputs["snapshot_content"]["policy_bundle"]
    dependencies = policy["policy_dependencies"]
    policy["rbac_input_digest"] = _e47_digest(
        "omni.foundation.policy-rbac-inputs.v1",
        [
            {"scope": dependency["scope"], "role_definitions": [], "role_bindings": []}
            for dependency in dependencies
        ],
    )
    policy["composition_digest"] = _e47_digest(
        "omni.foundation.policy-composition.v1",
        {
            "scope": policy["scope"],
            "rbac_compiler_owner": policy["rbac_compiler_owner"],
            "rbac_compiler_revision": policy["rbac_compiler_revision"],
            "rbac_compiler_version": policy["rbac_compiler_version"],
            "policy_dependencies": dependencies,
        },
    )
    inputs["snapshot_head"]["policy_dependencies"] = copy.deepcopy(dependencies)
    inputs["snapshot_head"]["policy_composition_digest"] = policy["composition_digest"]
    _e47_resign_policy(inputs)


def _e48_invalid_scope_content(inputs: dict[str, Any]) -> None:
    content = inputs["snapshot_content"]
    _e47_set_policy_scope(inputs, _E48_INVALID_SCOPE)
    identity = content["identity_snapshot"]
    identity["scope"] = copy.deepcopy(_E48_INVALID_SCOPE)
    _e48_resign(
        identity, domain=_E48_IDENTITY_DOMAIN, digest_field="content_digest", signature_field="content_signatures",
        typ="omni-identity-snapshot+jws",
    )
    registration = content["registration_snapshot"]
    registration["scope"] = copy.deepcopy(_E48_INVALID_SCOPE)
    _e48_resign(
        registration, domain=_E48_REGISTRATION_DOMAIN, digest_field="snapshot_digest", signature_field="signatures",
        typ="omni-registration-snapshot+jws", seed=_E47_ATTEST_SEED, kid="attest-key-1",
    )
    page = content["revocation_page"]
    for entry in page["entries"]:
        entry["scope"] = copy.deepcopy(_E48_INVALID_SCOPE)
        _e48_resign(
            entry, domain=_E48_REVOCATION_DOMAIN, digest_field="revocation_digest", signature_field="signatures",
            typ="omni-revocation+jws",
        )
    page["scope"] = copy.deepcopy(_E48_INVALID_SCOPE)
    _e48_resign(
        page, domain=_E48_PAGE_DOMAIN, digest_field="page_digest", signature_field="signatures",
        typ="omni-revocation-page+jws",
    )
    inputs["snapshot_head"]["scope"] = copy.deepcopy(_E48_INVALID_SCOPE)
    inputs["policy_attestation"]["scope"] = copy.deepcopy(_E48_INVALID_SCOPE)


def _e48_invalid_dependency_scope(inputs: dict[str, Any]) -> None:
    policy = inputs["snapshot_content"]["policy_bundle"]
    policy["policy_dependencies"][0]["scope"] = copy.deepcopy(_E48_INVALID_SCOPE)
    _e48_refresh_policy_digests(inputs)


def test_e48_b01_warm_load_rejects_revocation_cursor_regression() -> None:
    inputs = copy.deepcopy(VECTORS["snapshot.load.accept.online-refresh-after-restart"]["input"])
    inputs["persisted_state"]["highest_revocation_cursor"] = "rev:caller:acme:portal:5"
    with pytest.raises(ContractError) as kind:
        load_snapshot(
            snapshot_head=inputs["snapshot_head"], snapshot_content=inputs["snapshot_content"],
            policy_attestation=inputs["policy_attestation"], attestation_request=inputs["attestation_request"],
            persisted_state=inputs["persisted_state"], trust_bundle=inputs["trust_bundle"],
            effective_now=NOW, process=inputs["process"],
        )
    assert kind.value.error_code == "snapshot_stale"
    _accepts("snapshot.load.accept.online-refresh-after-restart")


def test_e48_i01_rotation_proof_binds_the_new_root_revision() -> None:
    bundle = copy.deepcopy(VALUES["trust_bundle"])
    root = next(item for item in bundle["roots"] if item["root_id"] == "root-current")
    root["root_revision"] = "9"
    _e48_resign(
        bundle, domain=_E48_TRUST_DOMAIN, digest_field="content_digest", signature_field="content_signatures",
        typ="omni-trust-bundle+jws",
    )
    with pytest.raises(ContractError) as kind:
        validate_trust_bundle(bundle, effective_now=NOW)
    assert kind.value.error_code == "integrity_error"
    _accepts("snapshot.trust-bundle.accept.current")


def test_e48_i02_zero_stale_budget_is_a_stale_snapshot() -> None:
    bundle = copy.deepcopy(VALUES["trust_bundle"])
    bundle["max_stale_ms"] = 0
    _e48_resign(
        bundle, domain=_E48_TRUST_DOMAIN, digest_field="content_digest", signature_field="content_signatures",
        typ="omni-trust-bundle+jws",
    )
    with pytest.raises(ContractError) as kind:
        validate_trust_bundle(bundle, effective_now=NOW)
    assert kind.value.error_code == "snapshot_stale"
    identity = copy.deepcopy(VALUES["identity_snapshot"])
    identity["max_stale_ms"] = 0
    _e48_resign(
        identity, domain=_E48_IDENTITY_DOMAIN, digest_field="content_digest", signature_field="content_signatures",
        typ="omni-identity-snapshot+jws",
    )
    with pytest.raises(ContractError) as kind:
        validate_identity_snapshot(
            identity, trust_bundle=VALUES["trust_bundle"], effective_now=NOW,
        )
    assert kind.value.error_code == "snapshot_stale"
    for invalid_budget in (-1, 1.5):
        bundle = copy.deepcopy(VALUES["trust_bundle"])
        bundle["max_stale_ms"] = invalid_budget
        _e48_resign(
            bundle, domain=_E48_TRUST_DOMAIN, digest_field="content_digest", signature_field="content_signatures",
            typ="omni-trust-bundle+jws",
        )
        with pytest.raises(ContractError) as kind:
            validate_trust_bundle(bundle, effective_now=NOW)
        assert kind.value.error_code == "invalid_request"
        identity = copy.deepcopy(VALUES["identity_snapshot"])
        identity["max_stale_ms"] = invalid_budget
        _e48_resign(
            identity, domain=_E48_IDENTITY_DOMAIN, digest_field="content_digest", signature_field="content_signatures",
            typ="omni-identity-snapshot+jws",
        )
        with pytest.raises(ContractError) as kind:
            validate_identity_snapshot(identity, trust_bundle=VALUES["trust_bundle"], effective_now=NOW)
        assert kind.value.error_code == "invalid_request"


def test_e48_i03_malformed_snapshot_content_fails_as_invalid_request() -> None:
    malformed = {field: {} for field in ("policy_bundle", "trust_bundle", "identity_snapshot", "registration_snapshot", "revocation_page")}
    with pytest.raises(ContractError) as kind:
        snapshot_content_digest(malformed)
    assert kind.value.error_code == "invalid_request"
    inputs = VECTORS["snapshot.head.accept.bound-to-content"]["input"]
    with pytest.raises(ContractError) as kind:
        validate_snapshot_head(
            inputs["value"], snapshot_content=malformed, trust_bundle=inputs["trust_bundle"],
            effective_now=NOW,
        )
    assert kind.value.error_code == "invalid_request"


def test_e48_i04_snapshot_entrypoints_reject_semantically_invalid_scopes() -> None:
    identity = copy.deepcopy(VALUES["identity_snapshot"])
    identity["scope"] = copy.deepcopy(_E48_INVALID_SCOPE)
    _e48_resign(
        identity, domain=_E48_IDENTITY_DOMAIN, digest_field="content_digest", signature_field="content_signatures",
        typ="omni-identity-snapshot+jws",
    )
    for call in (
        lambda: validate_identity_snapshot(identity, trust_bundle=VALUES["trust_bundle"], effective_now=NOW),
        lambda: match_org_unit(
            identity, membership_id="m-1", org_unit_ids=["ou-acme-eng"], tenant_id="acme",
            effective_now=NOW,
        ),
    ):
        with pytest.raises(ContractError) as kind:
            call()
        assert kind.value.error_code == "invalid_request"


    revocation_inputs = copy.deepcopy(VECTORS["snapshot.revocation.accept.manifest"]["input"])
    revocation = revocation_inputs["value"]
    revocation["scope"] = copy.deepcopy(_E48_INVALID_SCOPE)
    _e48_resign(
        revocation, domain=_E48_REVOCATION_DOMAIN, digest_field="revocation_digest", signature_field="signatures",
        typ="omni-revocation+jws",
    )
    with pytest.raises(ContractError) as kind:
        validate_revocation(
            revocation, expected_scope=_E48_INVALID_SCOPE, trust_bundle=revocation_inputs["trust_bundle"],
            effective_now=NOW,
        )
    assert kind.value.error_code == "invalid_request"

    page_inputs = copy.deepcopy(VECTORS["snapshot.revocation-page.accept.continuous-from-genesis"]["input"])
    page = page_inputs["value"]
    for entry in page["entries"]:
        entry["scope"] = copy.deepcopy(_E48_INVALID_SCOPE)
        _e48_resign(
            entry, domain=_E48_REVOCATION_DOMAIN, digest_field="revocation_digest", signature_field="signatures",
            typ="omni-revocation+jws",
        )
    page["scope"] = copy.deepcopy(_E48_INVALID_SCOPE)
    _e48_resign(
        page, domain=_E48_PAGE_DOMAIN, digest_field="page_digest", signature_field="signatures",
        typ="omni-revocation-page+jws",
    )
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            page, highest_cursor=None, highest_digest=None, trust_bundle=page_inputs["trust_bundle"],
            effective_now=NOW,
        )
    assert kind.value.error_code == "invalid_request"

    registration_inputs = copy.deepcopy(VECTORS["snapshot.registration.accept.complete-coverage"]["input"])
    registration = registration_inputs["value"]
    registration["scope"] = copy.deepcopy(_E48_INVALID_SCOPE)
    _e48_resign(
        registration, domain=_E48_REGISTRATION_DOMAIN, digest_field="snapshot_digest", signature_field="signatures",
        typ="omni-registration-snapshot+jws", seed=_E47_ATTEST_SEED, kid="attest-key-1",
    )
    with pytest.raises(ContractError) as kind:
        validate_registration_snapshot(
            registration, requesting_workload_id=registration_inputs["requesting_workload_id"],
            manifest_digests=registration_inputs["manifest_digests"],
            view_artifact_digests=registration_inputs["view_artifact_digests"],
            trust_bundle=registration_inputs["trust_bundle"], effective_now=NOW,
            revocation_page=registration_inputs["revocation_page"],
        )
    assert kind.value.error_code == "invalid_request"

    invalid_inputs = _e48_rewrapped_inputs(_e48_invalid_scope_content, "invalid-content-scope")
    for call in (
        lambda: snapshot_content_digest(invalid_inputs["snapshot_content"]),
        lambda: validate_snapshot_head(
            invalid_inputs["snapshot_head"], snapshot_content=invalid_inputs["snapshot_content"],
            trust_bundle=invalid_inputs["trust_bundle"], effective_now=NOW,
        ),
        lambda: validate_policy_attestation(
            invalid_inputs["policy_attestation"], attestation_request=invalid_inputs["attestation_request"],
            snapshot_content=invalid_inputs["snapshot_content"], trust_bundle=invalid_inputs["trust_bundle"],
            effective_now=NOW,
        ),
    ):
        with pytest.raises(ContractError) as kind:
            call()
        assert kind.value.error_code == "invalid_request"

    dependency_inputs = _e48_rewrapped_inputs(_e48_invalid_dependency_scope, "invalid-dependency-scope")
    for call in (
        lambda: snapshot_content_digest(dependency_inputs["snapshot_content"]),
        lambda: validate_snapshot_head(
            dependency_inputs["snapshot_head"], snapshot_content=dependency_inputs["snapshot_content"],
            trust_bundle=dependency_inputs["trust_bundle"], effective_now=NOW,
        ),
    ):
        with pytest.raises(ContractError) as kind:
            call()
        assert kind.value.error_code == "invalid_request"


@pytest.mark.parametrize(
    ("effective_at", "accepted"),
    [
        ("2026-12-09T23:59:59.999Z", True),
        ("2026-12-10T00:00:00.000Z", True),
        ("2026-12-10T00:00:05.000Z", True),
        ("2026-12-10T00:00:05.001Z", False),
    ],
)
def test_e48_i05_revocation_effective_at_uses_the_fixed_5000ms_window(
    effective_at: str, accepted: bool,
) -> None:
    inputs = copy.deepcopy(VECTORS["snapshot.revocation.accept.manifest"]["input"])
    record = inputs["value"]
    record["effective_at"] = effective_at
    _e48_resign(
        record, domain=_E48_REVOCATION_DOMAIN, digest_field="revocation_digest", signature_field="signatures",
        typ="omni-revocation+jws",
    )
    if accepted:
        material = validate_revocation(
            record, expected_scope=inputs["expected_scope"], trust_bundle=inputs["trust_bundle"],
            effective_now=NOW,
        )
        assert material.verified_kid == "content-key-1"
    else:
        with pytest.raises(ContractError) as kind:
            validate_revocation(
                record, expected_scope=inputs["expected_scope"], trust_bundle=inputs["trust_bundle"],
                effective_now=NOW,
            )
        assert kind.value.error_code == "integrity_error"


_E49_REVOKE_SEED = base64.urlsafe_b64decode(
    "czA2LXJldm9rZS1rZXktMDAwMDAwMDAwMDAwMDAwMDY="
)


def _e49_load(inputs: dict[str, Any]) -> None:
    load_snapshot(
        snapshot_head=inputs["snapshot_head"], snapshot_content=inputs["snapshot_content"],
        policy_attestation=inputs["policy_attestation"], attestation_request=inputs["attestation_request"],
        persisted_state=inputs["persisted_state"], trust_bundle=inputs["trust_bundle"],
        effective_now=NOW, process=inputs["process"],
    )


def test_e49_f01_load_rejects_shared_content_and_attestation_key() -> None:
    inputs = copy.deepcopy(VECTORS["snapshot.load.accept.first-start-ready"]["input"])
    attestation = inputs["policy_attestation"]
    _e48_resign(
        attestation, domain=_E48_ATTESTATION_DOMAIN, digest_field="attestation_digest",
        signature_field="signatures", typ="omni-policy-attestation+jws",
        seed=_E49_REVOKE_SEED, kid="revoke-key-1",
        extra={"attestation_id": attestation["attestation_id"]},
    )
    with pytest.raises(ContractError) as kind:
        _e49_load(inputs)
    assert kind.value.error_code == "unauthenticated"
    _accepts("snapshot.load.accept.first-start-ready")


def test_e49_f01_load_rejects_shared_attestation_and_fence_key() -> None:
    inputs = copy.deepcopy(VECTORS["snapshot.load.accept.first-start-ready"]["input"])
    bundle = copy.deepcopy(inputs["trust_bundle"])
    key = next(item for item in bundle["keys"] if item["kid"] == "attest-key-1")
    key["usages"] = ["ATTESTATION", "FENCE_ATTESTATION"]
    _e48_resign(
        bundle, domain=_E48_TRUST_DOMAIN, digest_field="content_digest",
        signature_field="content_signatures", typ="omni-trust-bundle+jws",
    )
    inputs["trust_bundle"] = bundle
    inputs["snapshot_content"]["trust_bundle"] = copy.deepcopy(bundle)
    inputs["policy_attestation"]["component_digests"]["trust_bundle_digest"] = bundle["content_digest"]
    _e47_rewrap(inputs, "e49-f01-fence")
    with pytest.raises(ContractError) as kind:
        _e49_load(inputs)
    assert kind.value.error_code == "unauthenticated"
    _accepts("snapshot.load.accept.first-start-ready")

# e50 merge-review regressions: mutations below use fixed TEST ONLY vector keys.
def _e50_load(inputs: dict[str, Any]) -> Any:
    return load_snapshot(
        snapshot_head=inputs["snapshot_head"], snapshot_content=inputs["snapshot_content"],
        policy_attestation=inputs["policy_attestation"], attestation_request=inputs["attestation_request"],
        persisted_state=inputs["persisted_state"], trust_bundle=inputs["trust_bundle"],
        effective_now=NOW, process=inputs["process"],
    )


def _e50_registration_validate(inputs: dict[str, Any], *, revocation_page: Any = None) -> Any:
    content = inputs["snapshot_content"]
    registration = content["registration_snapshot"]
    manifest_digests = sorted({action["manifest_digest"] for action in content["policy_bundle"]["effective_actions"]})
    view_digests = sorted({
        view["artifact_digest"]
        for entry in registration["entries"] if entry["subject_type"] == "MANIFEST"
        for view in entry["descriptor"]["microfrontends"]
    })
    return validate_registration_snapshot(
        registration,
        requesting_workload_id=inputs["attestation_request"]["workload_id"],
        manifest_digests=manifest_digests,
        view_artifact_digests=view_digests,
        trust_bundle=inputs["trust_bundle"],
        effective_now=NOW,
        revocation_page=content["revocation_page"] if revocation_page is None else revocation_page,
    )


def _e50_set_registration_state(inputs: dict[str, Any], subject_type: str, state: str) -> None:
    registration = inputs["snapshot_content"]["registration_snapshot"]
    entry = next(item for item in registration["entries"] if item["subject_type"] == subject_type)
    entry["state"] = state
    entry["revision"] = str(int(entry["revision"]) + 1)
    registration["registration_revision"] = str(int(registration["registration_revision"]) + 1)
    _e48_resign(
        registration, domain=_E48_REGISTRATION_DOMAIN, digest_field="snapshot_digest",
        signature_field="signatures", typ="omni-registration-snapshot+jws",
        seed=_E47_ATTEST_SEED, kid="attest-key-1",
    )
    inputs["snapshot_head"]["registration_revision"] = registration["registration_revision"]
    inputs["snapshot_head"]["registration_snapshot_digest"] = registration["snapshot_digest"]
    inputs["policy_attestation"]["component_digests"]["registration_snapshot_digest"] = registration["snapshot_digest"]


@pytest.mark.parametrize("subject_type", ["WORKLOAD", "MANIFEST"])
@pytest.mark.parametrize("state", ["REVOKED", "DISABLED"])
def test_e50_b01_registration_api_subjects_must_be_active(subject_type: str, state: str) -> None:
    inputs = copy.deepcopy(VECTORS["snapshot.load.accept.first-start-ready"]["input"])
    _e50_set_registration_state(inputs, subject_type, state)
    with pytest.raises(ContractError) as kind:
        _e50_registration_validate(inputs)
    assert kind.value.error_code == "integrity_error"
    result = _e47_load_result(
        lambda value: _e50_set_registration_state(value, subject_type, state),
        f"b01-{subject_type.lower()}-{state.lower()}",
    )
    assert result == {"accepted": False, "error_code": "integrity_error"}
    _accepts("snapshot.load.accept.first-start-ready")


def test_e50_i01_org_unit_selector_binds_snapshot_scope_tenant() -> None:
    identity = copy.deepcopy(VALUES["identity_snapshot"])
    unit = next(item for item in identity["org_units"] if item["tenant_id"] == "acme" and item["org_unit_id"] == "ou-acme-eng")
    foreign = copy.deepcopy(unit)
    foreign["tenant_id"] = "other"
    identity["org_units"].append(foreign)
    _e48_resign(
        identity, domain=_E48_IDENTITY_DOMAIN, digest_field="content_digest",
        signature_field="content_signatures", typ="omni-identity-snapshot+jws",
    )
    validate_identity_snapshot(identity, trust_bundle=VALUES["trust_bundle"], effective_now=NOW)
    with pytest.raises(ContractError) as kind:
        match_org_unit(
            identity, membership_id="m-1", org_unit_ids=["ou-acme-eng"], tenant_id="other",
            effective_now=NOW,
        )
    assert kind.value.error_code == "forbidden"
    matched = match_org_unit(
        identity, membership_id="m-1", org_unit_ids=["ou-acme-eng"], tenant_id="acme",
        effective_now=NOW,
    )
    assert matched.digest == _e47_digest(ORG_UNIT_RECORD_DOMAIN, unit)


def _e50_warm_digest_inputs() -> tuple[dict[str, Any], str, str]:
    inputs = copy.deepcopy(VECTORS["snapshot.load.accept.online-refresh-after-restart"]["input"])
    page = inputs["snapshot_content"]["revocation_page"]
    entry = next(item for item in page["entries"] if item["cursor"] == "rev:caller:acme:portal:2")
    old_digest = entry["revocation_digest"]
    inputs["persisted_state"]["highest_revocation_digest"] = old_digest
    entry["reason_code"] = "SECURITY_INCIDENT"
    _e48_resign(
        entry, domain=_E48_REVOCATION_DOMAIN, digest_field="revocation_digest",
        signature_field="signatures", typ="omni-revocation+jws",
    )
    _e48_resign(
        page, domain=_E48_PAGE_DOMAIN, digest_field="page_digest",
        signature_field="signatures", typ="omni-revocation-page+jws",
    )
    inputs["policy_attestation"]["component_digests"]["revocation_page_digest"] = page["page_digest"]
    _e47_rewrap(inputs, "e50-warm-digest")
    assert entry["revocation_digest"] != old_digest
    return inputs, old_digest, entry["revocation_digest"]


def test_e50_i02_warm_start_preserves_highest_revocation_digest() -> None:
    inputs, old_digest, new_digest = _e50_warm_digest_inputs()
    with pytest.raises(ContractError) as kind:
        _e50_load(inputs)
    assert kind.value.error_code == "integrity_error"
    same_digest = copy.deepcopy(inputs)
    same_digest["persisted_state"]["highest_revocation_digest"] = new_digest
    loaded = _e50_load(same_digest)
    assert loaded.revocation_cursor == "rev:caller:acme:portal:2"
    missing_digest = copy.deepcopy(inputs)
    missing_digest["persisted_state"]["highest_revocation_digest"] = None
    with pytest.raises(ContractError) as kind:
        _e50_load(missing_digest)
    assert kind.value.error_code == "integrity_error"
    orphan_digest = copy.deepcopy(VECTORS["snapshot.load.accept.first-start-ready"]["input"])
    orphan_digest["persisted_state"]["highest_revocation_digest"] = old_digest
    with pytest.raises(ContractError) as kind:
        _e50_load(orphan_digest)
    assert kind.value.error_code == "integrity_error"
    _accepts("snapshot.load.accept.first-start-ready")
    _accepts("snapshot.load.accept.online-refresh-after-restart")


def _e50_resign_attestation(inputs: dict[str, Any], attestation_id: str, issued_at: str) -> None:
    attestation = inputs["policy_attestation"]
    attestation["attestation_id"] = attestation_id
    attestation["issued_at"] = issued_at
    _e48_resign(
        attestation, domain=_E48_ATTESTATION_DOMAIN, digest_field="attestation_digest",
        signature_field="signatures", typ="omni-policy-attestation+jws",
        seed=_E47_ATTEST_SEED, kid="attest-key-1", extra={"attestation_id": attestation_id},
    )


def test_e50_i03_snapshot_id_is_byte_immutable_for_content_and_head() -> None:
    first = copy.deepcopy(VECTORS["snapshot.load.accept.first-start-ready"]["input"])
    _e47_rewrap(first, "e50-same-id")
    second = copy.deepcopy(VECTORS["snapshot.load.accept.first-start-ready"]["input"])
    identity = second["snapshot_content"]["identity_snapshot"]
    identity["identity_revision"] = str(int(identity["identity_revision"]) + 1)
    _e48_resign(identity, domain=_E48_IDENTITY_DOMAIN, digest_field="content_digest", signature_field="content_signatures", typ="omni-identity-snapshot+jws")
    second["snapshot_head"]["identity_revision"] = identity["identity_revision"]
    second["policy_attestation"]["component_digests"]["identity_snapshot_digest"] = identity["content_digest"]
    _e47_rewrap(second, "e50-same-id")
    _e50_resign_attestation(second, "att-e50-same-id-b", "2026-12-10T00:01:00.000Z")
    with pytest.raises(ContractError) as kind:
        validate_policy_attestation(
            second["policy_attestation"], attestation_request=second["attestation_request"],
            snapshot_content=second["snapshot_content"], trust_bundle=second["trust_bundle"],
            effective_now=NOW, previous_attestation=first["policy_attestation"],
        )
    assert kind.value.error_code == "integrity_error"

    head_changed = copy.deepcopy(first)
    head_changed["snapshot_head"]["policy_head_revision"] = "8"
    _e48_resign(
        head_changed["snapshot_head"], domain=_E48_HEAD_DOMAIN, digest_field="head_digest",
        signature_field="head_signatures", typ="omni-snapshot-head+jws",
        seed=_E47_ATTEST_SEED, kid="attest-key-1",
    )
    head_changed["policy_attestation"]["head"] = copy.deepcopy(head_changed["snapshot_head"])
    _e50_resign_attestation(head_changed, "att-e50-same-id-head", "2026-12-10T00:01:00.000Z")
    with pytest.raises(ContractError) as kind:
        validate_policy_attestation(
            head_changed["policy_attestation"], attestation_request=head_changed["attestation_request"],
            snapshot_content=head_changed["snapshot_content"], trust_bundle=head_changed["trust_bundle"],
            effective_now=NOW, previous_attestation=first["policy_attestation"],
        )
    assert kind.value.error_code == "integrity_error"

    fresh = copy.deepcopy(VECTORS["snapshot.attestation.accept.fresh"]["input"])
    previous = copy.deepcopy(fresh["value"])
    previous["attestation_id"] = "att-0"
    previous["issued_at"] = "2026-12-09T23:59:59.000Z"
    previous["not_before"] = "2026-12-09T23:59:59.000Z"
    _e48_resign(
        previous, domain=_E48_ATTESTATION_DOMAIN, digest_field="attestation_digest",
        signature_field="signatures", typ="omni-policy-attestation+jws",
        seed=_E47_ATTEST_SEED, kid="attest-key-1", extra={"attestation_id": "att-0"},
    )
    validate_policy_attestation(
        fresh["value"], attestation_request=fresh["attestation_request"],
        snapshot_content=fresh["snapshot_content"], trust_bundle=fresh["trust_bundle"],
        effective_now=NOW, previous_attestation=previous,
    )

    new_id = copy.deepcopy(second)
    _e47_rewrap(new_id, "e50-new-id")
    _e50_resign_attestation(new_id, "att-e50-new-id", "2026-12-10T00:01:00.000Z")
    validate_policy_attestation(
        new_id["policy_attestation"], attestation_request=new_id["attestation_request"],
        snapshot_content=new_id["snapshot_content"], trust_bundle=new_id["trust_bundle"],
        effective_now=NOW, previous_attestation=first["policy_attestation"],
    )


def _e50_add_workload_revocation(inputs: dict[str, Any], suffix: str, *, subject_digest: str, subject_revision: str) -> None:
    page = inputs["snapshot_content"]["revocation_page"]
    entry = copy.deepcopy(VALUES["revocation_manifest"])
    entry.update({
        "revocation_id": "rev-e50-" + suffix,
        "subject_type": "WORKLOAD",
        "subject_id": "wl-api",
        "subject_digest": subject_digest,
        "subject_revision": subject_revision,
        "subject_epoch": None,
        "reason_code": "ADMIN_REVOKE",
        "effective_at": "2026-12-10T00:00:00.000Z",
        "recorded_at": "2026-12-10T00:00:00.000Z",
        "cursor": "rev:caller:acme:portal:3",
        "previous_cursor": page["next_cursor"],
        "scope": copy.deepcopy(page["scope"]),
    })
    _e48_resign(entry, domain=_E48_REVOCATION_DOMAIN, digest_field="revocation_digest", signature_field="signatures", typ="omni-revocation+jws")
    page["entries"].append(entry)
    page["next_cursor"] = entry["cursor"]
    _e48_resign(page, domain=_E48_PAGE_DOMAIN, digest_field="page_digest", signature_field="signatures", typ="omni-revocation-page+jws")
    inputs["snapshot_head"]["revocation_cursor"] = page["next_cursor"]
    inputs["policy_attestation"]["component_digests"]["revocation_page_digest"] = page["page_digest"]


def test_e50_i04_registration_and_revocation_page_bind_subject_identity() -> None:
    baseline = copy.deepcopy(VECTORS["snapshot.load.accept.first-start-ready"]["input"])
    current = next(item for item in baseline["snapshot_content"]["registration_snapshot"]["entries"] if item["subject_type"] == "WORKLOAD")
    conflict_digest = "sha256:" + "8" * 64
    assert conflict_digest != current["subject_digest"]

    for suffix, digest in (("digest-conflict", conflict_digest), ("state-conflict", current["subject_digest"])):
        inputs = copy.deepcopy(baseline)
        _e50_add_workload_revocation(inputs, suffix, subject_digest=digest, subject_revision=current["descriptor"]["registration_revision"])
        with pytest.raises(ContractError) as kind:
            _e50_registration_validate(inputs)
        assert kind.value.error_code == "integrity_error"
        _e47_rewrap(inputs, "e50-i04-" + suffix)
        with pytest.raises(ContractError) as kind:
            _e50_load(inputs)
        assert kind.value.error_code == "integrity_error"

    historical = copy.deepcopy(baseline)
    _e50_add_workload_revocation(
        historical, "historical-revision", subject_digest="sha256:" + "7" * 64, subject_revision="3",
    )
    _e50_registration_validate(historical)
    _e47_rewrap(historical, "e50-i04-historical")
    loaded = _e50_load(historical)
    assert loaded.revocation_cursor == "rev:caller:acme:portal:3"

# e51 non-author findings: fixed TEST ONLY workload key and descriptor bindings.
_E51_WORKLOAD_SEED = base64.urlsafe_b64decode("czA2LXdvcmtsb2FkLWtleS0wMDAwMDAwMDAwMDAwMDg=")
_E51_WORKLOAD_DOMAIN = "omni.foundation.workload-registration.v1"
_E51_WORKLOAD_TYP = "omni-workload-registration-descriptor+jws"
_E51_WORKLOAD_FIELDS = (
    "schema", "contract_version", "workload_id", "registration_revision",
    "manifest_digest", "workload_key_thumbprint",
)


def _e51_resign_workload_descriptor(descriptor: dict[str, Any]) -> str:
    preimage = {field: descriptor[field] for field in _E51_WORKLOAD_FIELDS}
    digest = _e47_digest(_E51_WORKLOAD_DOMAIN, preimage)
    descriptor["descriptor_digest"] = digest
    descriptor["signatures"] = [
        _e47_sign(
            _E51_WORKLOAD_SEED, "workload-key-1", _E51_WORKLOAD_TYP, _E51_WORKLOAD_DOMAIN,
            rfc8785.dumps(preimage),
        )
    ]
    return digest


def _e51_bind_workload(inputs: dict[str, Any], *, descriptor_digest: str | None = None,
                       workload_id: str | None = None, manifest_digest: str | None = None) -> None:
    registration = inputs["snapshot_content"]["registration_snapshot"]
    workload = next(entry for entry in registration["entries"] if entry["subject_type"] == "WORKLOAD")
    descriptor = workload["descriptor"]
    if descriptor_digest is not None:
        descriptor["descriptor_digest"] = descriptor_digest
    else:
        if workload_id is not None:
            descriptor["workload_id"] = workload_id
        if manifest_digest is not None:
            descriptor["manifest_digest"] = manifest_digest
        workload["subject_digest"] = _e51_resign_workload_descriptor(descriptor)
        subjects = [
            {"subject_type": entry["subject_type"], "subject_id": entry["subject_id"], "subject_digest": entry["subject_digest"]}
            for entry in registration["entries"]
        ]
        registration["coverage"]["required_subjects_digest"] = _e47_digest(
            "omni.foundation.registration-coverage.v1", sorted(subjects, key=rfc8785.dumps),
        )
    _e48_resign(
        registration, domain=_E48_REGISTRATION_DOMAIN, digest_field="snapshot_digest",
        signature_field="signatures", typ="omni-registration-snapshot+jws",
        seed=_E47_ATTEST_SEED, kid="attest-key-1",
    )
    inputs["snapshot_head"]["registration_snapshot_digest"] = registration["snapshot_digest"]
    inputs["policy_attestation"]["component_digests"]["registration_snapshot_digest"] = registration["snapshot_digest"]


def _e51_registration_operation(inputs: dict[str, Any]) -> dict[str, Any]:
    operation = copy.deepcopy(VECTORS["snapshot.registration.accept.complete-coverage"]["input"])
    operation["value"] = copy.deepcopy(inputs["snapshot_content"]["registration_snapshot"])
    operation["trust_bundle"] = copy.deepcopy(inputs["trust_bundle"])
    operation["revocation_page"] = copy.deepcopy(inputs["snapshot_content"]["revocation_page"])
    return operation


def test_e51_b01_registration_snapshot_binds_workload_descriptor_identity_and_coverage() -> None:
    cases = (
        ("descriptor_digest", {"descriptor_digest": "sha256:" + "9" * 64}),
        ("workload_identity", {"workload_id": "wl-other"}),
        ("manifest_coverage", {"manifest_digest": "sha256:" + "a" * 64}),
    )
    for suffix, mutation in cases:
        inputs = copy.deepcopy(VECTORS["snapshot.load.accept.first-start-ready"]["input"])
        _e51_bind_workload(inputs, **mutation)
        with pytest.raises(ContractError) as kind:
            _e50_registration_validate(inputs)
        assert kind.value.error_code == "integrity_error"
        with pytest.raises(ContractError) as kind:
            execute_snapshot_operation("registration_snapshot_validate", _e51_registration_operation(inputs))
        assert kind.value.error_code == "integrity_error"
        _e47_rewrap(inputs, "e51-b01-" + suffix)
        with pytest.raises(ContractError) as kind:
            _e50_load(inputs)
        assert kind.value.error_code == "integrity_error"
    _accepts("snapshot.load.accept.first-start-ready")
    _accepts("snapshot.registration.accept.complete-coverage")


def test_e51_i01_revocation_page_apply_requires_paired_cursor_and_valid_digest() -> None:
    inputs = copy.deepcopy(VECTORS["snapshot.revocation-page.reject.overlap-highest-digest-mismatch"]["input"])
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            inputs["value"], highest_cursor=inputs["highest_cursor"], highest_digest=None,
            trust_bundle=inputs["trust_bundle"], effective_now=NOW,
        )
    assert kind.value.error_code == "integrity_error"
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            inputs["value"], highest_cursor=inputs["highest_cursor"],
            trust_bundle=inputs["trust_bundle"], effective_now=NOW,
        )
    assert kind.value.error_code == "integrity_error"
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            inputs["value"], highest_cursor=inputs["highest_cursor"], highest_digest=123,
            trust_bundle=inputs["trust_bundle"], effective_now=NOW,
        )
    assert kind.value.error_code == "integrity_error"
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            inputs["value"], highest_cursor=None, highest_digest=inputs["highest_digest"],
            trust_bundle=inputs["trust_bundle"], effective_now=NOW,
        )
    assert kind.value.error_code == "integrity_error"
    explicit_null = copy.deepcopy(inputs)
    explicit_null["highest_digest"] = None
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("revocation_page_apply", explicit_null)
    assert kind.value.error_code == "integrity_error"
    missing = copy.deepcopy(inputs)
    del missing["highest_digest"]
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("revocation_page_apply", missing)
    assert kind.value.error_code == "invalid_request"
    invalid_type = copy.deepcopy(inputs)
    invalid_type["highest_digest"] = 123
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("revocation_page_apply", invalid_type)
    assert kind.value.error_code == "integrity_error"
    _accepts("snapshot.revocation-page.accept.idempotent-replay")
    _rejects("snapshot.revocation-page.reject.overlap-highest-digest-mismatch", "integrity_error")
    _rejects("snapshot.revocation-page.reject.gap-flag", "revocation_gap")
    _rejects("snapshot.revocation-page.reject.empty-page-from-ahead", "cursor_stale")


def test_e51_m01_reachable_revocation_errors_are_stable() -> None:
    page = copy.deepcopy(VALUES["revocation_page"])
    digest = page["entries"][0]["revocation_digest"]
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            page, highest_cursor="not-a-cursor", highest_digest=digest, trust_bundle=VALUES["trust_bundle"],
            effective_now=NOW,
        )
    assert kind.value.error_code == "invalid_request"
    operation = {
        "value": page, "highest_cursor": "not-a-cursor", "highest_digest": digest,
        "trust_bundle": VALUES["trust_bundle"], "effective_now": "2026-12-10T00:04:00.000Z",
    }
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("revocation_page_apply", operation)
    assert kind.value.error_code == "invalid_request"
    inputs = copy.deepcopy(VECTORS["snapshot.load.accept.online-refresh-after-restart"]["input"])
    empty_page = copy.deepcopy(VECTORS["snapshot.revocation-page.reject.empty-page-from-ahead"]["input"]["value"])
    inputs["snapshot_content"]["revocation_page"] = empty_page
    inputs["snapshot_head"]["revocation_cursor"] = empty_page["next_cursor"]
    inputs["policy_attestation"]["component_digests"]["revocation_page_digest"] = empty_page["page_digest"]
    _e47_rewrap(inputs, "e51-cursor-stale")
    with pytest.raises(ContractError) as kind:
        _e50_load(inputs)
    assert kind.value.error_code == "cursor_stale"


def test_e51_m02_registration_snapshot_validate_rejects_explicit_null_revocation_page() -> None:
    vector = copy.deepcopy(VECTORS["snapshot.registration.accept.complete-coverage"])
    explicit_null = copy.deepcopy(vector["input"])
    explicit_null["revocation_page"] = None
    with pytest.raises(ContractError) as kind:
        validate_registration_snapshot(
            explicit_null["value"],
            requesting_workload_id=explicit_null["requesting_workload_id"],
            manifest_digests=explicit_null["manifest_digests"],
            view_artifact_digests=explicit_null["view_artifact_digests"],
            trust_bundle=explicit_null["trust_bundle"],
            effective_now=NOW,
            revocation_page=None,
        )
    assert kind.value.error_code == "invalid_request"
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("registration_snapshot_validate", explicit_null)
    assert kind.value.error_code == "invalid_request"
    omitted = copy.deepcopy(vector["input"])
    del omitted["revocation_page"]
    material = execute_snapshot_operation("registration_snapshot_validate", omitted)
    assert material.digest == vector["expected"]["digest"]
    assert material.canonical is not None and material.canonical.hex() == vector["expected"]["canonical_hex"]


# e52 non-author finding I01: subject_type must select the descriptor variant.
def _e52_mismatched_manifest_registration(inputs: dict[str, Any]) -> str:
    registration = inputs["snapshot_content"]["registration_snapshot"]
    manifest = next(entry for entry in registration["entries"] if entry["subject_type"] == "MANIFEST")
    workload = next(entry for entry in registration["entries"] if entry["subject_type"] == "WORKLOAD")
    descriptor = copy.deepcopy(workload["descriptor"])
    body = {key: value for key, value in descriptor.items() if key not in {"manifest_digest", "signatures"}}
    digest = _e47_digest("omni.foundation.manifest.v1", body)
    descriptor["manifest_digest"] = digest
    manifest["descriptor"] = descriptor
    manifest["subject_digest"] = digest
    manifest["subject_id"] = "manifest-" + digest[7:]
    workload["descriptor"]["manifest_digest"] = digest
    workload["subject_digest"] = _e51_resign_workload_descriptor(workload["descriptor"])
    subjects = [
        {"subject_type": entry["subject_type"], "subject_id": entry["subject_id"], "subject_digest": entry["subject_digest"]}
        for entry in registration["entries"]
    ]
    registration["coverage"]["required_subjects_digest"] = _e47_digest(
        "omni.foundation.registration-coverage.v1", sorted(subjects, key=rfc8785.dumps),
    )
    _e48_resign(
        registration, domain=_E48_REGISTRATION_DOMAIN, digest_field="snapshot_digest",
        signature_field="signatures", typ="omni-registration-snapshot+jws",
        seed=_E47_ATTEST_SEED, kid="attest-key-1",
    )
    inputs["snapshot_head"]["registration_snapshot_digest"] = registration["snapshot_digest"]
    inputs["policy_attestation"]["component_digests"]["registration_snapshot_digest"] = registration["snapshot_digest"]
    return digest


def test_e52_i01_registration_snapshot_rejects_mismatched_descriptor_variant() -> None:
    inputs = copy.deepcopy(VECTORS["snapshot.load.accept.first-start-ready"]["input"])
    digest = _e52_mismatched_manifest_registration(inputs)
    operation = _e51_registration_operation(inputs)
    operation["manifest_digests"] = [digest]

    with pytest.raises(ContractError) as kind:
        validate_registration_snapshot(
            operation["value"],
            requesting_workload_id=operation["requesting_workload_id"],
            manifest_digests=operation["manifest_digests"],
            view_artifact_digests=operation["view_artifact_digests"],
            trust_bundle=operation["trust_bundle"],
            effective_now=NOW,
            revocation_page=operation["revocation_page"],
        )
    assert kind.value.error_code == "integrity_error"
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("registration_snapshot_validate", operation)
    assert kind.value.error_code == "integrity_error"

    _e47_rewrap(inputs, "e52-i01")
    with pytest.raises(ContractError) as kind:
        _e50_load(inputs)
    assert kind.value.error_code == "integrity_error"
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("snapshot_load", inputs)
    assert kind.value.error_code == "integrity_error"
    _accepts("snapshot.registration.accept.complete-coverage")
    _accepts("snapshot.load.accept.first-start-ready")


_F02_NON_EPOCH_SUBJECT_TYPES = (
    "POLICY", "TRUST_ROOT", "SIGNING_KEY", "IDENTITY", "CLIENT_MAPPING", "APPROVAL_GRANT",
    "NAMESPACE", "MANIFEST", "WORKLOAD", "MICROFRONTEND",
)


def _f02_revocation_record(subject_type: str, subject_epoch: str | None) -> dict[str, Any]:
    if subject_type in {"MANIFEST", "WORKLOAD", "MICROFRONTEND"}:
        record = copy.deepcopy(VECTORS["snapshot.revocation.accept.manifest"]["input"]["value"])
        digest = record["subject_digest"]
        assert isinstance(digest, str) and digest.startswith("sha256:")
        record["subject_id"] = {
            "MANIFEST": "manifest-" + digest[7:],
            "WORKLOAD": "workload-1",
            "MICROFRONTEND": "view-" + digest[7:],
        }[subject_type]
        record["subject_type"] = subject_type
        record["subject_revision"] = "7"
    else:
        page = VECTORS["snapshot.revocation-page.accept.continuous-from-genesis"]["input"]["value"]
        record = copy.deepcopy(next(entry for entry in page["entries"] if entry["subject_type"] == "CLIENT_MAPPING"))
        record["subject_type"] = subject_type
        record["subject_id"] = subject_type.lower().replace("_", "-") + "-1"
        record["subject_digest"] = None
        record["subject_revision"] = None
    record["subject_epoch"] = subject_epoch
    _e48_resign(
        record, domain=_E48_REVOCATION_DOMAIN, digest_field="revocation_digest", signature_field="signatures",
        typ="omni-revocation+jws", seed=_E49_REVOKE_SEED, kid="revoke-key-1",
    )
    return record


def _f02_record_invalid_request_failures(failures: list[str], label: str, validate: Any) -> None:
    try:
        validate()
    except ContractError as error:
        assert error.error_code == "invalid_request", f"{label}: {error.error_code}"
    else:
        failures.append(label)


def test_f02_revocation_subject_epoch_must_be_null_outside_session_and_delegation() -> None:
    revocation_input = copy.deepcopy(VECTORS["snapshot.revocation.accept.manifest"]["input"])
    accepted: list[str] = []
    for subject_type in _F02_NON_EPOCH_SUBJECT_TYPES:
        record = _f02_revocation_record(subject_type, "1")
        operation = copy.deepcopy(revocation_input)
        operation["value"] = record
        _f02_record_invalid_request_failures(
            accepted, f"direct:{subject_type}",
            lambda record=record: validate_revocation(
                record, expected_scope=revocation_input["expected_scope"], trust_bundle=revocation_input["trust_bundle"],
                effective_now=NOW,
            ),
        )
        _f02_record_invalid_request_failures(
            accepted, f"dispatcher:{subject_type}",
            lambda operation=operation: execute_snapshot_operation("revocation_validate", operation),
        )

    page_input = copy.deepcopy(VECTORS["snapshot.revocation-page.accept.continuous-from-genesis"]["input"])
    page = page_input["value"]
    entry = next(item for item in page["entries"] if item["subject_type"] == "CLIENT_MAPPING")
    entry["subject_epoch"] = "1"
    _e48_resign(
        entry, domain=_E48_REVOCATION_DOMAIN, digest_field="revocation_digest", signature_field="signatures",
        typ="omni-revocation+jws", seed=_E49_REVOKE_SEED, kid="revoke-key-1",
    )
    _e48_resign(
        page, domain=_E48_PAGE_DOMAIN, digest_field="page_digest", signature_field="signatures",
        typ="omni-revocation-page+jws", seed=_E49_REVOKE_SEED, kid="revoke-key-1",
    )
    _f02_record_invalid_request_failures(
        accepted, "page:apply",
        lambda: apply_revocation_page(
            page, highest_cursor=page_input["highest_cursor"], highest_digest=page_input["highest_digest"],
            trust_bundle=page_input["trust_bundle"], effective_now=NOW,
        ),
    )
    _f02_record_invalid_request_failures(
        accepted, "page:dispatcher",
        lambda: execute_snapshot_operation("revocation_page_apply", page_input),
    )
    assert accepted == [], f"non-SESSION/DELEGATION non-null subject_epoch was accepted: {accepted}"

    for subject_type in ("SESSION", "DELEGATION"):
        for subject_epoch in ("2", None):
            record = _f02_revocation_record(subject_type, subject_epoch)
            operation = copy.deepcopy(revocation_input)
            operation["value"] = record
            expected_digest = record["revocation_digest"]
            assert validate_revocation(
                record, expected_scope=revocation_input["expected_scope"], trust_bundle=revocation_input["trust_bundle"],
                effective_now=NOW,
            ).digest == expected_digest
            assert execute_snapshot_operation("revocation_validate", operation).digest == expected_digest

    non_related_null = _f02_revocation_record("CLIENT_MAPPING", None)
    operation = copy.deepcopy(revocation_input)
    operation["value"] = non_related_null
    assert validate_revocation(
        non_related_null, expected_scope=revocation_input["expected_scope"],
        trust_bundle=revocation_input["trust_bundle"], effective_now=NOW,
    ).digest == non_related_null["revocation_digest"]
    assert execute_snapshot_operation("revocation_validate", operation).digest == non_related_null["revocation_digest"]
    _accepts("snapshot.revocation.accept.manifest")
    _accepts("snapshot.revocation-page.accept.continuous-from-genesis")
