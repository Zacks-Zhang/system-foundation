from __future__ import annotations

import copy
import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from foundation_contract.errors import ContractError
from foundation_contract.snapshot import (
    ORG_UNIT_RECORD_DOMAIN,
    SNAPSHOT_OPERATIONS,
    apply_revocation_page,
    attestation_request_digest,
    bootstrap_request_digest,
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

REPOSITORY = Path(__file__).resolve().parents[2]
CATALOG = REPOSITORY / "contract/generated/catalog.json"
DOCUMENT = json.loads((REPOSITORY / "contract/generated/vectors/snapshot.json").read_bytes())
VECTORS = {vector["vector_id"]: vector for vector in DOCUMENT["vectors"]}
from foundation_contract.generator import _blocks

WIRE = (REPOSITORY / "docs/design/foundation/wire-contract.md").read_text(encoding="utf-8")
VALUES = next(
    block["payload"]["values"]
    for _, block in _blocks(WIRE)
    if block["source_id"] == "vectors.snapshot.v1"
)
NOW = parse_snapshot_time("2026-12-10T00:04:00.000Z")


def _run(vector_id: str) -> dict[str, Any]:
    vector = VECTORS[vector_id]
    try:
        material = execute_snapshot_operation(vector["operation"], vector["input"], catalog_path=CATALOG)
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
    result = _run(vector_id)
    assert result == {"accepted": False, "error_code": code}, vector_id


def _accepts(vector_id: str) -> dict[str, Any]:
    result = _run(vector_id)
    expected = VECTORS[vector_id]["expected"]
    assert all(result.get(key) == value for key, value in expected.items()), vector_id
    return result


def test_snapshot_vector_inventory_is_closed_and_test_only() -> None:
    assert DOCUMENT["source_id"] == "vectors.snapshot.v1"
    assert DOCUMENT["test_only"] is True
    assert DOCUMENT["production_trust_bundle"] == "UNCOVERED"
    assert len(DOCUMENT["vectors"]) == 98
    assert {vector["operation"] for vector in DOCUMENT["vectors"]} == SNAPSHOT_OPERATIONS
    assert len(SNAPSHOT_OPERATIONS) == 16


@pytest.mark.parametrize("vector_id", sorted(VECTORS), ids=lambda value: value.removeprefix("snapshot."))
def test_every_snapshot_vector_matches_the_contract_dispatcher(vector_id: str) -> None:
    expected = VECTORS[vector_id]["expected"]
    result = _run(vector_id)
    assert result["accepted"] is expected["accepted"], vector_id
    assert result["error_code"] == expected["error_code"], vector_id
    if expected["accepted"]:
        assert all(result.get(key) == value for key, value in expected.items()), vector_id
    else:
        assert set(result) == {"accepted", "error_code"}, vector_id


# ---- brief failure paths (each one has an explicit vector) --------------------
def test_digest_only_missing_jwk_and_missing_thumbprint_pins_are_rejected() -> None:
    _rejects("snapshot.bootstrap.reject.digest-only-pin", "invalid_request")
    _rejects("snapshot.bootstrap.reject.missing-jwk", "invalid_request")
    _rejects("snapshot.bootstrap.reject.missing-thumbprint", "invalid_request")
    _rejects("snapshot.trust-root-digest.reject.digest-only-pin", "invalid_request")
    with pytest.raises(ContractError) as kind:
        trust_root_digest({**VALUES["trust_pin_digest_only"]})
    assert kind.value.error_code == "invalid_request"


def test_self_signed_and_test_only_roots_never_authorize_bootstrap() -> None:
    _rejects("snapshot.bootstrap.reject.self-signed-root", "unauthenticated")
    _rejects("snapshot.bootstrap.reject.test-only-fixture-root", "unauthenticated")
    _rejects("snapshot.bootstrap.reject.possession-proof-by-old-root", "unauthenticated")
    _rejects("snapshot.root-rotation.reject.self-signed-only", "unauthenticated")
    _accepts("snapshot.bootstrap.accept.pinned-root")


def test_root_revision_rollback_is_rejected() -> None:
    _rejects("snapshot.bootstrap.reject.root-revision-below-min", "revision_conflict")
    _rejects("snapshot.root-rotation.reject.new-revision-regression", "integrity_error")
    with pytest.raises(ContractError) as kind:
        verify_root_rotation(
            VALUES["rotation_proof_revision_regression"],
            old_root_public_jwk=VALUES["root_pinned"]["public_key_jwk"],
            new_root_public_jwk=VALUES["root_current"]["public_key_jwk"],
            effective_now=NOW,
            catalog_path=CATALOG,
        )
    assert kind.value.error_code == "integrity_error"


def test_disabled_org_unit_never_matches_even_when_membership_keeps_the_id() -> None:
    _rejects("snapshot.org-unit.reject.disabled-org-unit", "forbidden")
    _rejects("snapshot.org-unit.reject.cross-tenant", "forbidden")
    _rejects("snapshot.org-unit.reject.missing-org-unit", "forbidden")
    _rejects("snapshot.org-unit.reject.disabled-membership", "forbidden")
    _rejects("snapshot.org-unit.reject.expired-window", "forbidden")
    _accepts("snapshot.org-unit.accept.active-engineering")
    snapshot = copy.deepcopy(VALUES["identity_snapshot"])
    for unit in snapshot["org_units"]:
        if unit["org_unit_id"] == "ou-acme-eng":
            unit["state"] = "DISABLED"
            unit["revision"] = "3"
    snapshot["identity_epoch"] = "4"
    with pytest.raises(ContractError) as kind:
        match_org_unit(
            snapshot, membership_id="m-1", org_unit_ids=["ou-acme-eng"], tenant_id="acme", effective_now=NOW,
            catalog_path=CATALOG,
        )
    assert kind.value.error_code == "forbidden"


def test_org_unit_selector_digest_domain_is_registered_and_used() -> None:
    assert ORG_UNIT_RECORD_DOMAIN == "omni.foundation.org-unit-record.v1"
    row = next(line for line in WIRE.splitlines() if line.startswith("| OrgUnitRecord selector projection |"))
    assert "`omni.foundation.org-unit-record.v1`" in row
    assert "`identity_org_unit_match`" in row and "不得替换其他对象域" in row
    snapshot = VALUES["identity_snapshot"]
    unit = next(item for item in snapshot["org_units"] if item["org_unit_id"] == "ou-acme-eng")
    material = match_org_unit(
        snapshot, membership_id="m-1", org_unit_ids=["ou-acme-eng"], tenant_id="acme",
        effective_now=NOW, catalog_path=CATALOG,
    )
    expected = "sha256:" + hashlib.sha256(
        ORG_UNIT_RECORD_DOMAIN.encode("ascii") + b"\x00" + rfc8785.dumps(unit)
    ).hexdigest()
    assert material.digest == expected == VECTORS["snapshot.org-unit.accept.active-engineering"]["expected"]["digest"]


def test_tombstone_survives_a_truncated_page_and_coverage_must_be_complete() -> None:
    _rejects("snapshot.registration.reject.tombstone-missing-after-1000-revocations", "integrity_error")
    _accepts("snapshot.load.accept.tombstone-from-registration-snapshot-after-1000-revocations")
    _rejects("snapshot.registration.reject.coverage-missing-workload", "integrity_error")
    _rejects("snapshot.registration.reject.extra-entry", "integrity_error")
    _rejects("snapshot.registration.reject.duplicate-entry", "integrity_error")
    _rejects("snapshot.registration.reject.descriptor-digest-mismatch", "integrity_error")
    _rejects("snapshot.revocation-page.reject.gap-flag", "revocation_gap")


def test_same_revision_cannot_reuse_an_old_attestation() -> None:
    _rejects("snapshot.attestation.reject.same-attestation-replayed", "snapshot_stale")
    _rejects("snapshot.attestation.reject.issued-at-not-advancing", "snapshot_stale")
    _rejects("snapshot.attestation.reject.issued-at-in-future", "snapshot_stale")
    _rejects("snapshot.attestation.reject.age-exceeds-max-stale", "snapshot_stale")
    _rejects("snapshot.attestation.reject.fence-key-signature", "unauthenticated")
    _rejects("snapshot.attestation.reject.request-id-mismatch", "context_mismatch")
    _rejects("snapshot.attestation.reject.component-digest-mismatch", "integrity_error")
    _accepts("snapshot.attestation.accept.fresh")


def test_offline_restart_without_a_current_anchor_is_never_ready() -> None:
    _rejects("snapshot.load.reject.offline-restart-without-anchor", "snapshot_stale")
    _rejects("snapshot.load.reject.missing-monotonic-anchor", "snapshot_stale")
    _rejects("snapshot.load.reject.warm-start-page-gap", "revocation_gap")
    _rejects("snapshot.load.reject.attestation-binds-old-content", "context_mismatch")
    _accepts("snapshot.load.accept.first-start-ready")
    _accepts("snapshot.load.accept.online-refresh-after-restart")
    inputs = copy.deepcopy(VECTORS["snapshot.load.accept.online-refresh-after-restart"]["input"])
    inputs["process"] = {"restarted": True, "monotonic_anchor": False}
    with pytest.raises(ContractError) as kind:
        load_snapshot(
            snapshot_head=inputs["snapshot_head"], snapshot_content=inputs["snapshot_content"],
            policy_attestation=inputs["policy_attestation"], attestation_request=inputs["attestation_request"],
            persisted_state=inputs["persisted_state"], trust_bundle=inputs["trust_bundle"], effective_now=NOW,
            process=inputs["process"], catalog_path=CATALOG,
        )
    assert kind.value.error_code == "snapshot_stale"


def test_registration_facts_four_states_are_not_regressed() -> None:
    facts = json.loads((REPOSITORY / "contract/generated/vectors/registration-facts.json").read_bytes())
    states = {
        (vector["input"].get("value") or {}).get("manifest", {}).get("state")
        for vector in facts["vectors"]
    } - {None}
    assert {"ACCEPTED", "ACTIVE", "DISABLED", "REVOKED"} <= states
    pending = [v for v in facts["vectors"] if (v["input"].get("value") or {}).get("manifest", {}).get("state") == "PENDING"]
    assert pending and all(v["expected"]["accepted"] is False for v in pending)
    assert len(facts["vectors"]) == 25


def test_every_snapshot_operation_is_routed_through_the_contract_dispatcher() -> None:
    assert {
        "trust_root_digest", "trust_bundle_validate", "bootstrap_pin_validate", "bootstrap_request_digest",
        "attestation_request_digest", "root_rotation_verify", "identity_org_unit_match", "identity_snapshot_validate",
        "revocation_validate", "revocation_page_apply", "registration_coverage_digest", "registration_snapshot_validate",
        "snapshot_content_digest", "snapshot_head_validate", "policy_attestation_validate", "snapshot_load",
    } == SNAPSHOT_OPERATIONS
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("policy_bundle_validate", {}, catalog_path=CATALOG)
    assert kind.value.error_code == "invalid_request"


# ---- semantic branches beyond the vectors -------------------------------------
def _pin_inputs(bundle_ref: str = "trust_bundle", pin_ref: str = "trust_pin") -> dict[str, Any]:
    return {"trust_bundle": VALUES[bundle_ref], "pin": VALUES[pin_ref]}


def test_pin_rejects_kind_markers_and_thumbprint_mismatch() -> None:
    pin = {**VALUES["trust_pin"], "kind": "SHA256_DIGEST"}
    with pytest.raises(ContractError) as kind:
        validate_bootstrap_pin(pin, trust_bundle=VALUES["trust_bundle"], effective_now=NOW, catalog_path=CATALOG)
    assert kind.value.error_code == "invalid_request"
    forged = {**VALUES["trust_pin"], "public_key_thumbprint": VALUES["root_current"]["public_key_thumbprint"] if "public_key_thumbprint" in VALUES["root_current"] else "A" * 43}
    with pytest.raises(ContractError) as kind:
        validate_bootstrap_pin(forged, trust_bundle=VALUES["trust_bundle"], effective_now=NOW, catalog_path=CATALOG)
    assert kind.value.error_code in {"invalid_request", "integrity_error"}


def test_trust_bundle_rejects_key_usage_escalation_and_expired_windows() -> None:
    _rejects("snapshot.trust-bundle.reject.key-usage-exceeds-root", "integrity_error")
    _rejects("snapshot.trust-bundle.reject.root-digest-mismatch", "integrity_error")
    _rejects("snapshot.trust-bundle.reject.valid-until-passed", "snapshot_stale")
    _rejects("snapshot.trust-bundle.reject.unknown-kid", "unauthenticated")
    _rejects("snapshot.trust-bundle.reject.attestation-key-signs-content", "unauthenticated")
    _accepts("snapshot.trust-bundle.accept.current")


def test_revocation_page_replay_is_idempotent_and_gaps_never_advance() -> None:
    page = VALUES["revocation_page"]
    seq1_digest = page["entries"][0]["revocation_digest"]
    seq2_digest = page["entries"][1]["revocation_digest"]
    inputs = {"trust_bundle": VALUES["trust_bundle"], "effective_now": NOW}
    replay = apply_revocation_page(page, highest_cursor="rev:caller:acme:portal:2", highest_digest=seq2_digest, **inputs, catalog_path=CATALOG)
    assert replay.next_cursor == "rev:caller:acme:portal:2"
    genesis = apply_revocation_page(page, highest_cursor=None, highest_digest=None, **inputs, catalog_path=CATALOG)
    assert genesis.next_cursor == "rev:caller:acme:portal:2"
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(VALUES["revocation_page_from3"], highest_cursor="rev:caller:acme:portal:1", highest_digest=seq1_digest, **inputs, catalog_path=CATALOG)
    assert kind.value.error_code == "revocation_gap"
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(VALUES["revocation_page_same_seq"], highest_cursor="rev:caller:acme:portal:1", highest_digest=VALUES["revocation_manifest"]["revocation_digest"], **inputs, catalog_path=CATALOG)
    assert kind.value.error_code == "integrity_error"
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(VALUES["revocation_page_empty_5"], highest_cursor="rev:caller:acme:portal:2", highest_digest=seq2_digest, **inputs, catalog_path=CATALOG)
    assert kind.value.error_code == "cursor_stale"


def test_revocation_page_uses_inclusive_start_and_empty_page_semantics() -> None:
    inputs = {"trust_bundle": VALUES["trust_bundle"], "effective_now": NOW}
    cur2 = "rev:caller:acme:portal:2"
    seq2_digest = VALUES["revocation_page"]["entries"][1]["revocation_digest"]
    _accepts("snapshot.revocation-page.accept.continuous-from-genesis")
    non_genesis = apply_revocation_page(
        VALUES["revocation_page_from3"], highest_cursor=cur2, highest_digest=seq2_digest, **inputs, catalog_path=CATALOG,
    )
    assert non_genesis.next_cursor == "rev:caller:acme:portal:4"
    empty = apply_revocation_page(
        VALUES["revocation_page_empty_2"], highest_cursor=cur2, highest_digest=seq2_digest, **inputs, catalog_path=CATALOG,
    )
    assert empty.next_cursor == cur2
    _rejects("snapshot.revocation-page.reject.previous-cursor-equals-from-cursor", "integrity_error")
    _rejects("snapshot.revocation-page.reject.empty-page-next-cursor-mismatch", "integrity_error")


def test_revocation_subject_rules_and_cursor_scope() -> None:
    _rejects("snapshot.revocation.reject.session-carries-digest", "invalid_request")
    _rejects("snapshot.revocation.reject.manifest-without-digest", "invalid_request")
    _rejects("snapshot.revocation.reject.cursor-scope-mismatch", "invalid_request")
    _rejects("snapshot.revocation.reject.digest-tampered", "integrity_error")
    _accepts("snapshot.revocation.accept.manifest")
    with pytest.raises(ContractError) as kind:
        validate_revocation(
            VALUES["revocation_manifest"], expected_scope=VALUES["scope_tenant"],
            trust_bundle=VALUES["trust_bundle"], effective_now=NOW, catalog_path=CATALOG,
        )
    assert kind.value.error_code == "invalid_request"


def test_request_digests_reject_embedded_digest_and_foreign_fields() -> None:
    _rejects("snapshot.bootstrap-request-digest.reject.body-contains-request-digest", "invalid_request")
    _rejects("snapshot.attestation-request-digest.reject.body-contains-request-digest", "invalid_request")
    _rejects("snapshot.attestation-request-digest.reject.extra-issuer-field", "invalid_request")
    assert bootstrap_request_digest(VALUES["bootstrap_request"], catalog_path=CATALOG).digest == _run("snapshot.bootstrap-request-digest.accept")["digest"]
    assert attestation_request_digest(VALUES["attestation_request"], catalog_path=CATALOG).digest == _run("snapshot.attestation-request-digest.accept")["digest"]


def test_coverage_digest_is_order_independent_and_rejects_duplicates() -> None:
    ordered = registration_coverage_digest(VALUES["coverage_subjects"]).digest
    shuffled = registration_coverage_digest(VALUES["coverage_subjects_unordered"]).digest
    assert ordered == shuffled
    with pytest.raises(ContractError) as kind:
        registration_coverage_digest(VALUES["coverage_subjects_duplicate"])
    assert kind.value.error_code == "invalid_request"
    with pytest.raises(ContractError):
        registration_coverage_digest(VALUES["coverage_subjects_missing_digest"])


def test_head_binding_and_persisted_monotonicity() -> None:
    _rejects("snapshot.head.reject.registration-snapshot-digest-mismatch", "integrity_error")
    _rejects("snapshot.head.reject.composition-digest-mismatch", "integrity_error")
    _rejects("snapshot.head.reject.persisted-head-higher", "snapshot_stale")
    _rejects("snapshot.head.reject.invalid-signature", "unauthenticated")
    _accepts("snapshot.head.accept.bound-to-content")
    with pytest.raises(ContractError) as kind:
        validate_snapshot_head(
            VALUES["snapshot_head"], snapshot_content=VALUES["snapshot_content"], trust_bundle=VALUES["trust_bundle"],
            effective_now=NOW, persisted_head={**VALUES["persisted_head_higher"], "snapshot_id": "snap-1", "head_digest": "sha256:" + "0" * 64},
            catalog_path=CATALOG,
        )
    assert kind.value.error_code in {"snapshot_stale", "integrity_error"}


def test_snapshot_content_is_the_closed_five_member_object() -> None:
    assert snapshot_content_digest(VALUES["snapshot_content"]).digest == _run("snapshot.snapshot-content.accept")["digest"]
    _rejects("snapshot.snapshot-content.reject.missing-revocation-page", "invalid_request")
    with pytest.raises(ContractError):
        snapshot_content_digest({**VALUES["snapshot_content"], "extra": {}})


def test_snapshot_content_digest_propagates_explicit_catalog_outside_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert not Path.cwd().resolve().is_relative_to(REPOSITORY)
    vector = VECTORS["snapshot.snapshot-content.accept"]
    expected = vector["expected"]["digest"]
    content = vector["input"]["value"]
    assert snapshot_content_digest(content, catalog_path=CATALOG).digest == expected
    assert execute_snapshot_operation(
        "snapshot_content_digest", {"value": content}, catalog_path=CATALOG
    ).digest == expected


def test_snapshot_load_propagates_explicit_catalog_outside_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert not Path.cwd().resolve().is_relative_to(REPOSITORY)
    vector = VECTORS["snapshot.load.accept.first-start-ready"]
    inputs = copy.deepcopy(vector["input"])
    expected = vector["expected"]["digest"]
    direct = load_snapshot(
        snapshot_head=inputs["snapshot_head"], snapshot_content=inputs["snapshot_content"],
        policy_attestation=inputs["policy_attestation"], attestation_request=inputs["attestation_request"],
        persisted_state=inputs["persisted_state"], trust_bundle=inputs["trust_bundle"],
        effective_now=parse_snapshot_time(inputs["effective_now"]), process=inputs["process"],
        catalog_path=CATALOG,
    )
    assert direct.digest == expected
    dispatched = execute_snapshot_operation("snapshot_load", inputs, catalog_path=CATALOG)
    assert dispatched.digest == expected

    rejected_id = "snapshot.load.reject.offline-restart-without-anchor"
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation(
            "snapshot_load", copy.deepcopy(VECTORS[rejected_id]["input"]), catalog_path=CATALOG
        )
    assert kind.value.error_code == VECTORS[rejected_id]["expected"]["error_code"] == "snapshot_stale"


def test_identity_snapshot_rejects_duplicates_dangling_units_and_bad_signatures() -> None:
    _rejects("snapshot.identity.reject.duplicate-caller-id", "integrity_error")
    _rejects("snapshot.identity.reject.membership-references-missing-org-unit", "integrity_error")
    _rejects("snapshot.identity.reject.same-revision-different-state", "integrity_error")
    _rejects("snapshot.identity.reject.invalid-signature", "unauthenticated")
    _accepts("snapshot.identity.accept.current")
    # Far-future effective_now expires the snapshot window and its signing keys together.
    with pytest.raises(ContractError) as kind:
        validate_identity_snapshot(VALUES["identity_snapshot"], trust_bundle=VALUES["trust_bundle"], effective_now=parse_snapshot_time("2027-01-01T00:00:00.000Z"), catalog_path=CATALOG)
    assert kind.value.error_code in {"snapshot_stale", "unauthenticated"}


def test_registration_snapshot_requires_an_attestation_purpose_signature() -> None:
    inputs = VECTORS["snapshot.registration.accept.complete-coverage"]["input"]
    with pytest.raises(ContractError) as kind:
        validate_registration_snapshot(
            VALUES["registration_snapshot_bad_signature"], requesting_workload_id=inputs["requesting_workload_id"],
            manifest_digests=inputs["manifest_digests"], view_artifact_digests=inputs["view_artifact_digests"],
            trust_bundle=VALUES["trust_bundle"], effective_now=NOW, catalog_path=CATALOG,
        )
    assert kind.value.error_code == "unauthenticated"



def test_s06_review_regressions_b01_b03_i01() -> None:
    # B-01: the load chain validates the external TrustBundle, requires it to be identical to
    # SnapshotContent.trust_bundle, binds the attestation head to the supplied head, runs the
    # S05 PolicyBundle self-validation and recomputes Manifest descriptor digests.
    _rejects("snapshot.load.reject.external-trust-bundle-invalid", "integrity_error")
    _rejects("snapshot.load.reject.external-trust-bundle-divergent", "integrity_error")
    _rejects("snapshot.load.reject.snapshot-head-divergence", "integrity_error")
    _rejects("snapshot.load.reject.policy-bundle-self-validation", "integrity_error")
    _rejects("snapshot.load.reject.manifest-descriptor-digest-mismatch", "integrity_error")
    _accepts("snapshot.load.accept.first-start-ready")
    inputs = copy.deepcopy(VECTORS["snapshot.load.accept.first-start-ready"]["input"])
    inputs["trust_bundle"] = {
        **inputs["trust_bundle"], "trust_domain": "evil-domain",
        "content_digest": "sha256:" + "0" * 64, "trust_revision": "999",
    }
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("snapshot_load", inputs, catalog_path=CATALOG)
    assert kind.value.error_code == "integrity_error"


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
            effective_now=NOW, process=inputs["process"], catalog_path=CATALOG,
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
            trust_bundle=inputs["trust_bundle"], effective_now=NOW, catalog_path=CATALOG,
        )
    assert kind.value.error_code == "integrity_error"
    same_digest = inputs["value"]["entries"][0]["revocation_digest"]
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            inputs["value"], highest_cursor="rev:caller:acme:portal:1", highest_digest=same_digest,
            trust_bundle=inputs["trust_bundle"], effective_now=NOW, catalog_path=CATALOG,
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
    # B-03: the public revocation validator verifies the CONTENT signature with the bundle key.
    _rejects("snapshot.revocation.reject.tampered-signature", "unauthenticated")
    _accepts("snapshot.revocation.accept.manifest")
    tampered = copy.deepcopy(VALUES["revocation_manifest"])
    header, payload, signature = tampered["signatures"][0].split(".")
    replacement = "B" if signature[0] != "B" else "C"
    tampered["signatures"] = [header + "." + payload + "." + replacement + signature[1:]]
    with pytest.raises(ContractError) as kind:
        validate_revocation(
            tampered, expected_scope=VALUES["scope_caller"], trust_bundle=VALUES["trust_bundle"],
            effective_now=NOW, catalog_path=CATALOG,
        )
    assert kind.value.error_code == "unauthenticated"
    # I-01: a page that overlaps the local highest position and advances past it still compares
    # the digest recorded at that sequence.
    _rejects("snapshot.revocation-page.reject.overlap-highest-digest-mismatch", "integrity_error")
    _accepts("snapshot.revocation-page.accept.continuous-from-genesis")
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            VALUES["revocation_page"], highest_cursor="rev:caller:acme:portal:1",
            highest_digest="sha256:" + "9" * 64, trust_bundle=VALUES["trust_bundle"], effective_now=NOW,
            catalog_path=CATALOG,
        )
    assert kind.value.error_code == "integrity_error"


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
            effective_now=NOW, process=inputs["process"], catalog_path=CATALOG,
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
        validate_trust_bundle(bundle, effective_now=NOW, catalog_path=CATALOG)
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
        validate_trust_bundle(bundle, effective_now=NOW, catalog_path=CATALOG)
    assert kind.value.error_code == "snapshot_stale"
    identity = copy.deepcopy(VALUES["identity_snapshot"])
    identity["max_stale_ms"] = 0
    _e48_resign(
        identity, domain=_E48_IDENTITY_DOMAIN, digest_field="content_digest", signature_field="content_signatures",
        typ="omni-identity-snapshot+jws",
    )
    with pytest.raises(ContractError) as kind:
        validate_identity_snapshot(
            identity, trust_bundle=VALUES["trust_bundle"], effective_now=NOW, catalog_path=CATALOG,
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
            validate_trust_bundle(bundle, effective_now=NOW, catalog_path=CATALOG)
        assert kind.value.error_code == "invalid_request"
        identity = copy.deepcopy(VALUES["identity_snapshot"])
        identity["max_stale_ms"] = invalid_budget
        _e48_resign(
            identity, domain=_E48_IDENTITY_DOMAIN, digest_field="content_digest", signature_field="content_signatures",
            typ="omni-identity-snapshot+jws",
        )
        with pytest.raises(ContractError) as kind:
            validate_identity_snapshot(
                identity, trust_bundle=VALUES["trust_bundle"], effective_now=NOW, catalog_path=CATALOG,
            )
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
            effective_now=NOW, catalog_path=CATALOG,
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
        lambda: validate_identity_snapshot(identity, trust_bundle=VALUES["trust_bundle"], effective_now=NOW, catalog_path=CATALOG),
        lambda: match_org_unit(
            identity, membership_id="m-1", org_unit_ids=["ou-acme-eng"], tenant_id="acme",
            effective_now=NOW, catalog_path=CATALOG,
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
            effective_now=NOW, catalog_path=CATALOG,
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
            effective_now=NOW, catalog_path=CATALOG,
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
            revocation_page=registration_inputs["revocation_page"], catalog_path=CATALOG,
        )
    assert kind.value.error_code == "invalid_request"

    invalid_inputs = _e48_rewrapped_inputs(_e48_invalid_scope_content, "invalid-content-scope")
    for call in (
        lambda: snapshot_content_digest(invalid_inputs["snapshot_content"]),
        lambda: validate_snapshot_head(
            invalid_inputs["snapshot_head"], snapshot_content=invalid_inputs["snapshot_content"],
            trust_bundle=invalid_inputs["trust_bundle"], effective_now=NOW, catalog_path=CATALOG,
        ),
        lambda: validate_policy_attestation(
            invalid_inputs["policy_attestation"], attestation_request=invalid_inputs["attestation_request"],
            snapshot_content=invalid_inputs["snapshot_content"], trust_bundle=invalid_inputs["trust_bundle"],
            effective_now=NOW, catalog_path=CATALOG,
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
            trust_bundle=dependency_inputs["trust_bundle"], effective_now=NOW, catalog_path=CATALOG,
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
            effective_now=NOW, catalog_path=CATALOG,
        )
        assert material.verified_kid == "content-key-1"
    else:
        with pytest.raises(ContractError) as kind:
            validate_revocation(
                record, expected_scope=inputs["expected_scope"], trust_bundle=inputs["trust_bundle"],
                effective_now=NOW, catalog_path=CATALOG,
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
        effective_now=NOW, process=inputs["process"], catalog_path=CATALOG,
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
        effective_now=NOW, process=inputs["process"], catalog_path=CATALOG,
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
        catalog_path=CATALOG,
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
    validate_identity_snapshot(identity, trust_bundle=VALUES["trust_bundle"], effective_now=NOW, catalog_path=CATALOG)
    with pytest.raises(ContractError) as kind:
        match_org_unit(
            identity, membership_id="m-1", org_unit_ids=["ou-acme-eng"], tenant_id="other",
            effective_now=NOW, catalog_path=CATALOG,
        )
    assert kind.value.error_code == "forbidden"
    matched = match_org_unit(
        identity, membership_id="m-1", org_unit_ids=["ou-acme-eng"], tenant_id="acme",
        effective_now=NOW, catalog_path=CATALOG,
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
            effective_now=NOW, previous_attestation=first["policy_attestation"], catalog_path=CATALOG,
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
            effective_now=NOW, previous_attestation=first["policy_attestation"], catalog_path=CATALOG,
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
        effective_now=NOW, previous_attestation=previous, catalog_path=CATALOG,
    )

    new_id = copy.deepcopy(second)
    _e47_rewrap(new_id, "e50-new-id")
    _e50_resign_attestation(new_id, "att-e50-new-id", "2026-12-10T00:01:00.000Z")
    validate_policy_attestation(
        new_id["policy_attestation"], attestation_request=new_id["attestation_request"],
        snapshot_content=new_id["snapshot_content"], trust_bundle=new_id["trust_bundle"],
        effective_now=NOW, previous_attestation=first["policy_attestation"], catalog_path=CATALOG,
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
            execute_snapshot_operation("registration_snapshot_validate", _e51_registration_operation(inputs), catalog_path=CATALOG)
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
            trust_bundle=inputs["trust_bundle"], effective_now=NOW, catalog_path=CATALOG,
        )
    assert kind.value.error_code == "integrity_error"
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            inputs["value"], highest_cursor=inputs["highest_cursor"],
            trust_bundle=inputs["trust_bundle"], effective_now=NOW, catalog_path=CATALOG,
        )
    assert kind.value.error_code == "integrity_error"
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            inputs["value"], highest_cursor=inputs["highest_cursor"], highest_digest=123,
            trust_bundle=inputs["trust_bundle"], effective_now=NOW, catalog_path=CATALOG,
        )
    assert kind.value.error_code == "integrity_error"
    with pytest.raises(ContractError) as kind:
        apply_revocation_page(
            inputs["value"], highest_cursor=None, highest_digest=inputs["highest_digest"],
            trust_bundle=inputs["trust_bundle"], effective_now=NOW, catalog_path=CATALOG,
        )
    assert kind.value.error_code == "integrity_error"
    explicit_null = copy.deepcopy(inputs)
    explicit_null["highest_digest"] = None
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("revocation_page_apply", explicit_null, catalog_path=CATALOG)
    assert kind.value.error_code == "integrity_error"
    missing = copy.deepcopy(inputs)
    del missing["highest_digest"]
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("revocation_page_apply", missing, catalog_path=CATALOG)
    assert kind.value.error_code == "invalid_request"
    invalid_type = copy.deepcopy(inputs)
    invalid_type["highest_digest"] = 123
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("revocation_page_apply", invalid_type, catalog_path=CATALOG)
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
            effective_now=NOW, catalog_path=CATALOG,
        )
    assert kind.value.error_code == "invalid_request"
    operation = {
        "value": page, "highest_cursor": "not-a-cursor", "highest_digest": digest,
        "trust_bundle": VALUES["trust_bundle"], "effective_now": "2026-12-10T00:04:00.000Z",
    }
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("revocation_page_apply", operation, catalog_path=CATALOG)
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
            catalog_path=CATALOG,
        )
    assert kind.value.error_code == "invalid_request"
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("registration_snapshot_validate", explicit_null, catalog_path=CATALOG)
    assert kind.value.error_code == "invalid_request"
    omitted = copy.deepcopy(vector["input"])
    del omitted["revocation_page"]
    material = execute_snapshot_operation("registration_snapshot_validate", omitted, catalog_path=CATALOG)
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

    kwargs = {
        "requesting_workload_id": operation["requesting_workload_id"],
        "manifest_digests": operation["manifest_digests"],
        "view_artifact_digests": operation["view_artifact_digests"],
        "trust_bundle": operation["trust_bundle"],
        "effective_now": NOW,
        "revocation_page": operation["revocation_page"],
        "catalog_path": CATALOG,
    }
    with pytest.raises(ContractError) as kind:
        validate_registration_snapshot(operation["value"], **kwargs)
    assert kind.value.error_code == "integrity_error"
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("registration_snapshot_validate", operation, catalog_path=CATALOG)
    assert kind.value.error_code == "integrity_error"

    _e47_rewrap(inputs, "e52-i01")
    with pytest.raises(ContractError) as kind:
        _e50_load(inputs)
    assert kind.value.error_code == "integrity_error"
    with pytest.raises(ContractError) as kind:
        execute_snapshot_operation("snapshot_load", inputs, catalog_path=CATALOG)
    assert kind.value.error_code == "integrity_error"
    _accepts("snapshot.registration.accept.complete-coverage")
    _accepts("snapshot.load.accept.first-start-ready")


# e53 OP567 F-02: subject_epoch is only meaningful for SESSION/DELEGATION.
_E53_NON_EPOCH_SUBJECT_TYPES = (
    "POLICY",
    "TRUST_ROOT",
    "SIGNING_KEY",
    "IDENTITY",
    "CLIENT_MAPPING",
    "APPROVAL_GRANT",
    "NAMESPACE",
    "MANIFEST",
    "WORKLOAD",
    "MICROFRONTEND",
)


def _e53_resign_revocation(record: dict[str, Any]) -> None:
    _e48_resign(
        record,
        domain=_E48_REVOCATION_DOMAIN,
        digest_field="revocation_digest",
        signature_field="signatures",
        typ="omni-revocation+jws",
    )


def _e53_resign_page(page: dict[str, Any]) -> None:
    _e48_resign(
        page,
        domain=_E48_PAGE_DOMAIN,
        digest_field="page_digest",
        signature_field="signatures",
        typ="omni-revocation-page+jws",
    )


def _e53_revocation_record(subject_type: str) -> dict[str, Any]:
    record = copy.deepcopy(VECTORS["snapshot.revocation.accept.manifest"]["input"]["value"])
    digest = record["subject_digest"]
    assert isinstance(digest, str)
    record["subject_type"] = subject_type
    record["subject_epoch"] = None
    if subject_type == "MANIFEST":
        pass
    elif subject_type == "WORKLOAD":
        record["subject_id"] = "wl-subject-epoch"
        record["subject_revision"] = "7"
    elif subject_type == "MICROFRONTEND":
        record["subject_id"] = "view-" + digest[7:]
        record["subject_revision"] = "7"
    else:
        record["subject_id"] = "subject-" + subject_type.lower().replace("_", "-")
        record["subject_digest"] = None
        record["subject_revision"] = None
    _e53_resign_revocation(record)
    return record


def _e53_revocation_operation(
    record: dict[str, Any], *, expected_scope: dict[str, Any], trust_bundle: dict[str, Any],
) -> dict[str, Any]:
    return {
        "effective_now": "2026-12-10T00:04:00.000Z",
        "expected_scope": copy.deepcopy(expected_scope),
        "trust_bundle": copy.deepcopy(trust_bundle),
        "value": copy.deepcopy(record),
    }


def _e53_outcome(call: Any) -> tuple[bool, str | None]:
    try:
        call()
    except ContractError as error:
        return False, error.error_code
    return True, None


def test_e53_f02_non_epoch_subject_types_reject_non_null_subject_epoch() -> None:
    base = VECTORS["snapshot.revocation.accept.manifest"]["input"]
    trust_bundle = base["trust_bundle"]
    expected_scope = copy.deepcopy(base["value"]["scope"])
    rejected = {subject_type: (False, "invalid_request") for subject_type in _E53_NON_EPOCH_SUBJECT_TYPES}
    direct: dict[str, tuple[bool, str | None]] = {}
    dispatched: dict[str, tuple[bool, str | None]] = {}

    for subject_type in _E53_NON_EPOCH_SUBJECT_TYPES:
        valid = _e53_revocation_record(subject_type)
        assert valid["subject_epoch"] is None
        validate_revocation(
            valid, expected_scope=expected_scope, trust_bundle=trust_bundle, effective_now=NOW, catalog_path=CATALOG,
        )
        execute_snapshot_operation(
            "revocation_validate",
            _e53_revocation_operation(valid, expected_scope=expected_scope, trust_bundle=trust_bundle),
            catalog_path=CATALOG,
        )

        invalid = copy.deepcopy(valid)
        invalid["subject_epoch"] = "1"
        _e53_resign_revocation(invalid)
        operation = _e53_revocation_operation(invalid, expected_scope=expected_scope, trust_bundle=trust_bundle)
        direct[subject_type] = _e53_outcome(
            lambda: validate_revocation(
                invalid,
                expected_scope=expected_scope,
                trust_bundle=trust_bundle,
                effective_now=NOW,
                catalog_path=CATALOG,
            )
        )
        dispatched[subject_type] = _e53_outcome(
            lambda: execute_snapshot_operation("revocation_validate", operation, catalog_path=CATALOG)
        )

    assert direct == rejected
    assert dispatched == rejected


def test_e53_f02_revocation_page_rejects_non_null_epoch_for_non_epoch_subject() -> None:
    inputs = copy.deepcopy(VECTORS["snapshot.revocation-page.accept.continuous-from-genesis"]["input"])
    trust_bundle = inputs["trust_bundle"]
    page = inputs["value"]
    baseline = apply_revocation_page(
        page,
        highest_cursor=inputs["highest_cursor"],
        highest_digest=inputs["highest_digest"],
        trust_bundle=trust_bundle,
        effective_now=NOW,
        catalog_path=CATALOG,
    )
    assert baseline.next_cursor == "rev:caller:acme:portal:2"

    entry = next(item for item in page["entries"] if item["subject_type"] == "CLIENT_MAPPING")
    assert entry["subject_epoch"] is None
    entry["subject_epoch"] = "1"
    _e53_resign_revocation(entry)
    _e53_resign_page(page)

    direct = _e53_outcome(
        lambda: apply_revocation_page(
            page,
            highest_cursor=inputs["highest_cursor"],
            highest_digest=inputs["highest_digest"],
            trust_bundle=trust_bundle,
            effective_now=NOW,
            catalog_path=CATALOG,
        )
    )
    dispatched = _e53_outcome(
        lambda: execute_snapshot_operation(
            "revocation_page_apply", {**inputs, "value": copy.deepcopy(page)}, catalog_path=CATALOG,
        )
    )
    assert direct == (False, "invalid_request")
    assert dispatched == (False, "invalid_request")


@pytest.mark.parametrize("subject_type", ["SESSION", "DELEGATION"])
@pytest.mark.parametrize("subject_epoch", ["2", None])
def test_e53_f02_session_and_delegation_accept_null_or_non_null_epoch(
    subject_type: str, subject_epoch: str | None,
) -> None:
    page_input = VECTORS["snapshot.revocation-page.accept.continuous-from-genesis"]["input"]
    record = copy.deepcopy(page_input["value"]["entries"][0])
    record["subject_type"] = subject_type
    if subject_type == "DELEGATION":
        record["subject_id"] = "delegation-subject-epoch"
    record["subject_epoch"] = subject_epoch
    _e53_resign_revocation(record)

    validate_revocation(
        record,
        expected_scope=page_input["value"]["scope"],
        trust_bundle=page_input["trust_bundle"],
        effective_now=NOW,
        catalog_path=CATALOG,
    )
    execute_snapshot_operation(
        "revocation_validate",
        _e53_revocation_operation(
            record,
            expected_scope=page_input["value"]["scope"],
            trust_bundle=page_input["trust_bundle"],
        ),
        catalog_path=CATALOG,
    )
