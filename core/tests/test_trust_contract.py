from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from foundation_contract.jsonio import canonicalize
from foundation_contract.semantics import domain_separated_digest
from foundation_contract.snapshot import (
    ROOT_ROTATION_DOMAIN,
    ROTATION_APPROVAL_TYP,
    TRUST_BUNDLE_DOMAIN,
    TRUST_BUNDLE_TYP,
    validate_bootstrap_pin as contract_validate_bootstrap_pin,
)
from foundation_core.config import CoreConfig
from foundation_core.trust import TrustError, load_protected_pin_file
from foundation_core.trust_config import TrustConfig
from foundation_core.trust_service import TrustService

from trust_support import (
    ISSUED_AT,
    TRUST_DOMAIN,
    TRUST_NOW,
    bundle_body,
    initial_trust,
    issuer_trust_descriptor,
    make_key,
    pin_for_root,
    root_descriptor,
    signing_key_descriptor,
)


def _service(profile: str = "isolated-local") -> TrustService:
    db = CoreConfig(
        db_host="127.0.0.1",
        db_port=5432,
        db_name="foundation_core",
        db_user="foundation_core_app",
        db_password="unit-test-password",
        db_password_file=Path("/dev/null"),
        db_sslmode="disable",
        connect_timeout_seconds=10,
        statement_timeout_ms=60_000,
        migrations_dir=Path("migrations"),
    )
    return TrustService(TrustConfig(db=db, profile=profile))


def test_sign_bundle_reuses_contract_digest_and_verifies_exact_pin(tmp_path: Path) -> None:
    service = _service()
    trust = initial_trust(tmp_path)
    signed = service.sign_bundle(body=trust.body, signers=[trust.content_signer], now=TRUST_NOW)
    assert signed["content_digest"] == domain_separated_digest(TRUST_BUNDLE_DOMAIN, trust.body)
    assert len(signed["content_signatures"]) == 1
    validation = service.validate_bootstrap_pin(pin=trust.pin, bundle=signed, now=TRUST_NOW)
    assert validation.root_id == trust.root_id
    assert validation.pinned_root_revision == "1"
    assert validation.content_digest == signed["content_digest"]
    assert validation.verified_kid == trust.kid
    assert canonicalize(signed) == canonicalize(copy.deepcopy(signed))


def test_double_signing_and_rogue_or_wrong_purpose_signers_are_rejected(tmp_path: Path) -> None:
    service = _service()
    trust = initial_trust(tmp_path)
    second_key = make_key(tmp_path, "content-second")
    second = signing_key_descriptor(second_key, kid="content-second", root_id=trust.root_id)
    body = copy.deepcopy(trust.body)
    body["keys"].append(second)
    both = service.sign_bundle(
        body=body,
        signers=[trust.content_signer, second_key.signer("content-second")],
        now=TRUST_NOW,
    )
    assert len(both["content_signatures"]) == 2
    service.validate_bootstrap_pin(pin=trust.pin, bundle=both, now=TRUST_NOW)

    rogue_key = make_key(tmp_path, "rogue")
    with pytest.raises(TrustError) as rogue:
        service.sign_bundle(body=trust.body, signers=[rogue_key.signer("content-primary")], now=TRUST_NOW)
    assert rogue.value.code == "unauthenticated"

    wrong_material = make_key(tmp_path, "wrong-material")
    with pytest.raises(TrustError) as mismatch:
        service.sign_bundle(body=trust.body, signers=[wrong_material.signer(trust.kid)], now=TRUST_NOW)
    assert mismatch.value.code == "unauthenticated"

    attestation_only = copy.deepcopy(trust.body)
    attestation_only["keys"][0]["usages"] = ["ATTESTATION"]
    with pytest.raises(TrustError) as purpose:
        service.sign_bundle(body=attestation_only, signers=[trust.content_signer], now=TRUST_NOW)
    assert purpose.value.code == "unauthenticated"


def test_sign_bundle_sorts_signers_by_canonical_kid(tmp_path: Path) -> None:
    service = _service()
    trust = initial_trust(tmp_path)
    second_key = make_key(tmp_path, "sort-second")
    second = signing_key_descriptor(second_key, kid="content-zz", root_id=trust.root_id)
    body = copy.deepcopy(trust.body)
    body["keys"].append(second)
    forward = service.sign_bundle(
        body=body,
        signers=[trust.content_signer, second_key.signer("content-zz")],
        now=TRUST_NOW,
    )
    reversed_order = service.sign_bundle(
        body=body,
        signers=[second_key.signer("content-zz"), trust.content_signer],
        now=TRUST_NOW,
    )
    assert forward["content_signatures"] == reversed_order["content_signatures"]
    assert canonicalize(forward) == canonicalize(reversed_order)
    service.validate_bootstrap_pin(pin=trust.pin, bundle=reversed_order, now=TRUST_NOW)


@pytest.mark.parametrize(
    "field",
    ["trust_domain", "root_id", "min_root_revision", "root_digest", "public_key_jwk", "public_key_thumbprint"],
)
def test_pin_requires_all_six_fields(tmp_path: Path, field: str) -> None:
    service = _service()
    trust = initial_trust(tmp_path)
    signed = service.sign_bundle(body=trust.body, signers=[trust.content_signer], now=TRUST_NOW)
    pin = copy.deepcopy(trust.pin)
    pin.pop(field)
    with pytest.raises(TrustError) as error:
        service.validate_bootstrap_pin(pin=pin, bundle=signed, now=TRUST_NOW)
    assert error.value.code == "integrity_error"


def test_no_pin_self_signed_low_revision_and_wrong_pin_material_fail(tmp_path: Path) -> None:
    service = _service()
    trust = initial_trust(tmp_path)
    signed = service.sign_bundle(body=trust.body, signers=[trust.content_signer], now=TRUST_NOW)
    with pytest.raises(TrustError) as missing:
        service.validate_bootstrap_pin(pin=None, bundle=signed, now=TRUST_NOW)
    assert missing.value.code == "configuration_error"

    other_root = root_descriptor(make_key(tmp_path, "other-root"), trust_domain=TRUST_DOMAIN, root_id="root-other")
    with pytest.raises(TrustError) as self_signed:
        service.validate_bootstrap_pin(
            pin=pin_for_root(trust_domain=TRUST_DOMAIN, root=other_root),
            bundle=signed,
            now=TRUST_NOW,
        )
    assert self_signed.value.code == "unauthenticated"

    low = copy.deepcopy(trust.pin)
    low["min_root_revision"] = "2"
    with pytest.raises(TrustError) as low_error:
        service.validate_bootstrap_pin(pin=low, bundle=signed, now=TRUST_NOW)
    assert low_error.value.code == "revision_conflict"

    wrong_digest = copy.deepcopy(trust.pin)
    wrong_digest["root_digest"] = "sha256:" + "0" * 64
    with pytest.raises(TrustError) as digest:
        service.validate_bootstrap_pin(pin=wrong_digest, bundle=signed, now=TRUST_NOW)
    assert digest.value.code == "integrity_error"

    wrong_domain = copy.deepcopy(trust.pin)
    wrong_domain["trust_domain"] = "other-domain"
    with pytest.raises(TrustError) as domain:
        service.validate_bootstrap_pin(pin=wrong_domain, bundle=signed, now=TRUST_NOW)
    assert domain.value.code == "unauthenticated"

    wrong_thumbprint = copy.deepcopy(trust.pin)
    wrong_thumbprint["public_key_thumbprint"] = "A" * 43
    with pytest.raises(TrustError) as thumbprint:
        service.validate_bootstrap_pin(pin=wrong_thumbprint, bundle=signed, now=TRUST_NOW)
    assert thumbprint.value.code == "integrity_error"

    digest_only = {"root_digest": trust.root["root_digest"], "min_root_revision": "1"}
    with pytest.raises(TrustError):
        service.validate_bootstrap_pin(pin=digest_only, bundle=signed, now=TRUST_NOW)


def test_tampered_or_self_issued_content_signature_is_rejected(tmp_path: Path) -> None:
    service = _service()
    trust = initial_trust(tmp_path)
    signed = service.sign_bundle(body=trust.body, signers=[trust.content_signer], now=TRUST_NOW)
    tampered = copy.deepcopy(signed)
    signature = tampered["content_signatures"][0]
    tampered["content_signatures"] = [signature[:-1] + ("A" if signature[-1] != "A" else "B")]
    with pytest.raises(TrustError) as bad_signature:
        service.validate_bootstrap_pin(pin=trust.pin, bundle=tampered, now=TRUST_NOW)
    assert bad_signature.value.code in {"unauthenticated", "integrity_error"}

    other_material = make_key(tmp_path, "other-signer")
    rogue_signature = other_material.signer(trust.kid).sign_compact(
        protected={
            "alg": "EdDSA",
            "kid": trust.kid,
            "typ": TRUST_BUNDLE_TYP,
            "contract_version": "1.0",
            "digest_domain": TRUST_BUNDLE_DOMAIN,
        },
        payload=canonicalize(
            {key: value for key, value in signed.items() if key not in {"content_digest", "content_signatures"}}
        ),
    )
    self_issued = copy.deepcopy(signed)
    self_issued["content_signatures"] = [rogue_signature]
    with pytest.raises(TrustError) as wrong_key:
        service.validate_bootstrap_pin(pin=trust.pin, bundle=self_issued, now=TRUST_NOW)
    assert wrong_key.value.code == "unauthenticated"


def test_normal_rotation_and_out_of_band_new_pin_boundaries(tmp_path: Path) -> None:
    service = _service()
    old = initial_trust(tmp_path)
    new_root_id = "root-successor"
    new_kid = "content-successor"
    new_root_key = make_key(tmp_path, "successor-root")
    new_content_key = make_key(tmp_path, "successor-content")
    old_root_retiring = copy.deepcopy(old.root)
    old_root_retiring["state"] = "RETIRING"
    new_root = root_descriptor(
        new_root_key,
        trust_domain=TRUST_DOMAIN,
        root_id=new_root_id,
        root_revision="2",
    )
    old_key_retiring = copy.deepcopy(old.key)
    old_key_retiring["state"] = "RETIRING"
    new_key = signing_key_descriptor(
        new_content_key,
        kid=new_kid,
        root_id=new_root_id,
        key_revision="2",
    )
    proof = service.build_rotation_proof(
        old_root=old_root_retiring,
        new_root=new_root,
        old_signer=old.root_signer,
        new_signer=new_root_key.signer(new_root_id),
        trust_domain=TRUST_DOMAIN,
    )
    rotated_body = bundle_body(
        trust_revision="2",
        roots=[old_root_retiring, new_root],
        keys=[old_key_retiring, new_key],
        root_rotation_proofs=[proof],
        issuer_trusts=[issuer_trust_descriptor()],
        issued_at=ISSUED_AT,
    )
    rotated = service.sign_bundle(
        body=rotated_body,
        signers=[new_content_key.signer(new_kid)],
        now=TRUST_NOW,
    )
    old_pin_validation = service.validate_bootstrap_pin(pin=old.pin, bundle=rotated, now=TRUST_NOW)
    assert old_pin_validation.verified_kid == new_kid
    new_pin = pin_for_root(trust_domain=TRUST_DOMAIN, root=new_root)
    with pytest.raises(TrustError) as unanchored_retiring:
        service.validate_bootstrap_pin(pin=new_pin, bundle=rotated, now=TRUST_NOW)
    assert unanchored_retiring.value.code == "unauthenticated"

    missing_old_approval = copy.deepcopy(proof)
    missing_old_approval["old_root_signature"] = missing_old_approval["new_root_possession_proof"]
    invalid_body = copy.deepcopy(rotated_body)
    invalid_body["root_rotation_proofs"] = [missing_old_approval]
    with pytest.raises(TrustError) as invalid_proof:
        service.sign_bundle(body=invalid_body, signers=[new_content_key.signer(new_kid)], now=TRUST_NOW)
    assert invalid_proof.value.code == "unauthenticated"

    revoked_old = copy.deepcopy(old.body)
    revoked_old["roots"][0]["state"] = "REVOKED"
    revoked_old["keys"][0]["state"] = "REVOKED"
    with pytest.raises(TrustError) as revoked_signer:
        service.sign_bundle(body=revoked_old, signers=[old.content_signer], now=TRUST_NOW)
    assert revoked_signer.value.code == "unauthenticated"

    recovery_body = copy.deepcopy(rotated_body)
    recovery_body["roots"][0] = copy.deepcopy(old.root)
    recovery_body["roots"][0]["state"] = "REVOKED"
    recovery_body["keys"][0] = copy.deepcopy(old.key)
    recovery_body["keys"][0]["state"] = "REVOKED"
    recovery_body["root_rotation_proofs"] = []
    recovered = service.sign_bundle(
        body=recovery_body,
        signers=[new_content_key.signer(new_kid)],
        now=TRUST_NOW,
    )
    assert service.validate_bootstrap_pin(pin=new_pin, bundle=recovered, now=TRUST_NOW).verified_kid == new_kid
    with pytest.raises(TrustError) as old_pin_revoked:
        service.validate_bootstrap_pin(pin=old.pin, bundle=recovered, now=TRUST_NOW)
    assert old_pin_revoked.value.code == "unauthenticated"


def test_production_profile_fails_closed_at_service_signing_boundary(tmp_path: Path) -> None:
    service = _service("production")
    trust = initial_trust(tmp_path)
    with pytest.raises(TrustError) as error:
        service.sign_bundle(body=trust.body, signers=[trust.content_signer], now=TRUST_NOW)
    assert error.value.code == "configuration_error"
    assert "KMS/HSM" in str(error.value)


def test_protected_pin_file_rejects_unsafe_inputs_and_loads_exact_object(tmp_path: Path) -> None:
    trust = initial_trust(tmp_path)
    pin_path = tmp_path / "pin.json"
    pin_path.write_text(json.dumps(trust.pin), encoding="utf-8")
    pin_path.chmod(0o600)
    assert load_protected_pin_file(pin_path) == trust.pin
    pin_path.chmod(0o640)
    with pytest.raises(TrustError) as too_wide:
        load_protected_pin_file(pin_path)
    assert too_wide.value.code == "configuration_error"
    pin_path.chmod(0o600)
    link = tmp_path / "pin-link.json"
    link.symlink_to(pin_path)
    with pytest.raises(TrustError) as symlink:
        load_protected_pin_file(link)
    assert symlink.value.code == "configuration_error"
    empty = tmp_path / "empty-pin.json"
    empty.write_bytes(b"")
    empty.chmod(0o600)
    with pytest.raises(TrustError) as empty_error:
        load_protected_pin_file(empty)
    assert empty_error.value.code == "configuration_error"


def test_protected_pin_file_rejects_fifo_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "pin.fifo"
    os.mkfifo(fifo, 0o600)
    fifo.chmod(0o600)
    program = """import sys
from foundation_core.trust import TrustError, load_protected_pin_file
try:
    load_protected_pin_file(sys.argv[1])
except TrustError as error:
    if error.code != "configuration_error":
        raise SystemExit(f"unexpected error code: {error.code}")
else:
    raise SystemExit("expected configuration_error")
"""
    completed = subprocess.run(
        [sys.executable, "-c", program, str(fifo)],
        text=True,
        capture_output=True,
        timeout=2,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr


def test_future_expired_and_equality_stale_boundaries(tmp_path: Path) -> None:
    service = _service()
    trust = initial_trust(tmp_path)
    future = copy.deepcopy(trust.body)
    future["issued_at"] = "2026-12-30T12:00:05.001Z"
    with pytest.raises(TrustError) as future_error:
        service.sign_bundle(body=future, signers=[trust.content_signer], now=TRUST_NOW)
    assert future_error.value.code == "integrity_error"
    allowed_skew = copy.deepcopy(trust.body)
    allowed_skew["issued_at"] = "2026-12-30T12:00:05.000Z"
    service.sign_bundle(body=allowed_skew, signers=[trust.content_signer], now=TRUST_NOW)

    expired = copy.deepcopy(trust.body)
    expired["issued_at"] = "2026-12-30T11:59:59.000Z"
    expired["valid_until"] = "2026-12-30T11:59:59.500Z"
    with pytest.raises(TrustError):
        service.sign_bundle(body=expired, signers=[trust.content_signer], now=TRUST_NOW)
    equality_window = copy.deepcopy(trust.body)
    equality_window["issued_at"] = "2026-12-30T11:59:59.000Z"
    equality_window["valid_until"] = "2026-12-30T12:00:00.000Z"
    with pytest.raises(TrustError):
        service.sign_bundle(body=equality_window, signers=[trust.content_signer], now=TRUST_NOW)
    equality_stale = copy.deepcopy(trust.body)
    equality_stale["issued_at"] = "2026-12-30T11:59:00.000Z"
    equality_stale["max_stale_ms"] = 60_000
    with pytest.raises(TrustError):
        service.sign_bundle(body=equality_stale, signers=[trust.content_signer], now=TRUST_NOW)


def test_pin_closure_rejects_revoked_pinned_root_and_rogue_active_members(tmp_path: Path) -> None:
    service = _service()
    trust = initial_trust(tmp_path)
    successor_root_key = make_key(tmp_path, "closure-successor-root")
    successor_content_key = make_key(tmp_path, "closure-successor-content")
    successor_root = root_descriptor(
        successor_root_key,
        trust_domain=TRUST_DOMAIN,
        root_id="root-successor",
        root_revision="2",
    )
    successor_key = signing_key_descriptor(
        successor_content_key,
        kid="content-successor",
        root_id="root-successor",
    )
    retained_proof = service.build_rotation_proof(
        old_root=trust.root,
        new_root=successor_root,
        old_signer=trust.root_signer,
        new_signer=successor_root_key.signer("root-successor"),
        trust_domain=TRUST_DOMAIN,
    )
    revoked_root = copy.deepcopy(trust.root)
    revoked_root["state"] = "REVOKED"
    revoked_key = copy.deepcopy(trust.key)
    revoked_key["state"] = "REVOKED"
    retained_body = bundle_body(
        trust_revision="2",
        roots=[revoked_root, successor_root],
        keys=[revoked_key, successor_key],
        root_rotation_proofs=[retained_proof],
        issued_at="2026-12-30T11:59:30.000Z",
    )
    retained = service.sign_bundle(
        body=retained_body,
        signers=[successor_content_key.signer("content-successor")],
        now=TRUST_NOW,
    )
    contract_validate_bootstrap_pin(
        trust.pin,
        trust_bundle=retained,
        effective_now=TRUST_NOW,
    )
    with pytest.raises(TrustError) as revoked_pin:
        service.validate_bootstrap_pin(pin=trust.pin, bundle=retained, now=TRUST_NOW)
    assert revoked_pin.value.code == "unauthenticated"
    successor_pin = pin_for_root(trust_domain=TRUST_DOMAIN, root=successor_root)
    service.validate_bootstrap_pin(pin=successor_pin, bundle=retained, now=TRUST_NOW)

    rogue_root_key = make_key(tmp_path, "rogue-root")
    rogue_content_key = make_key(tmp_path, "rogue-content")
    rogue_root = root_descriptor(
        rogue_root_key,
        trust_domain=TRUST_DOMAIN,
        root_id="root-rogue",
        root_revision="1",
    )
    rogue_key = signing_key_descriptor(
        rogue_content_key,
        kid="content-rogue",
        root_id="root-rogue",
    )
    rogue_body = copy.deepcopy(trust.body)
    rogue_body["roots"] = [trust.root, rogue_root]
    rogue_body["keys"] = [trust.key, rogue_key]
    rogue_signed = service.sign_bundle(body=rogue_body, signers=[trust.content_signer], now=TRUST_NOW)
    contract_validate_bootstrap_pin(
        trust.pin,
        trust_bundle=rogue_signed,
        effective_now=TRUST_NOW,
    )
    with pytest.raises(TrustError) as rogue:
        service.validate_bootstrap_pin(pin=trust.pin, bundle=rogue_signed, now=TRUST_NOW)
    assert rogue.value.code == "unauthenticated"

    tombstone_active_key = bundle_body(
        trust_revision="2",
        roots=[revoked_root, successor_root],
        keys=[trust.key, successor_key],
        root_rotation_proofs=[],
        issued_at="2026-12-30T11:59:30.000Z",
    )
    tombstone_signed = service.sign_bundle(
        body=tombstone_active_key,
        signers=[successor_content_key.signer("content-successor")],
        now=TRUST_NOW,
    )
    with pytest.raises(TrustError) as tombstone:
        service.validate_bootstrap_pin(pin=successor_pin, bundle=tombstone_signed, now=TRUST_NOW)
    assert tombstone.value.code == "unauthenticated"


def test_rotation_proof_rejects_swapped_signers_headers_missing_and_tampering(tmp_path: Path) -> None:
    service = _service()
    old = initial_trust(tmp_path)
    new_root_key = make_key(tmp_path, "rotation-new-root")
    new_root_signer = new_root_key.signer("root-successor")
    new_content_key = make_key(tmp_path, "rotation-new-content")
    new_root = root_descriptor(
        new_root_key,
        trust_domain=TRUST_DOMAIN,
        root_id="root-successor",
        root_revision="2",
    )
    new_key = signing_key_descriptor(
        new_content_key,
        kid="content-successor",
        root_id="root-successor",
    )

    with pytest.raises(TrustError) as swapped_old:
        service.build_rotation_proof(
            old_root=old.root,
            new_root=new_root,
            old_signer=new_root_signer,
            new_signer=old.root_signer,
            trust_domain=TRUST_DOMAIN,
        )
    assert swapped_old.value.code == "unauthenticated"
    wrong_old_key = make_key(tmp_path, "rotation-wrong-old")
    with pytest.raises(TrustError) as wrong_jwk:
        service.build_rotation_proof(
            old_root=old.root,
            new_root=new_root,
            old_signer=wrong_old_key.signer(old.root_id),
            new_signer=new_root_signer,
            trust_domain=TRUST_DOMAIN,
        )
    assert wrong_jwk.value.code == "unauthenticated"
    wrong_new_key = make_key(tmp_path, "rotation-wrong-new")
    with pytest.raises(TrustError) as wrong_new_jwk:
        service.build_rotation_proof(
            old_root=old.root,
            new_root=new_root,
            old_signer=old.root_signer,
            new_signer=wrong_new_key.signer("root-successor"),
            trust_domain=TRUST_DOMAIN,
        )
    assert wrong_new_jwk.value.code == "unauthenticated"

    base_protected = {
        "alg": "EdDSA",
        "kid": "root-successor",
        "typ": ROTATION_APPROVAL_TYP,
        "contract_version": "1.0",
        "digest_domain": ROOT_ROTATION_DOMAIN,
        "rotation_digest": "sha256:" + "0" * 64,
    }
    wrong_domain = dict(base_protected, digest_domain=TRUST_BUNDLE_DOMAIN)
    with pytest.raises(TrustError) as domain_error:
        new_root_signer.sign_compact(protected=wrong_domain, payload=b"{}")
    assert domain_error.value.code == "unauthenticated"
    wrong_typ = dict(base_protected, typ=TRUST_BUNDLE_TYP)
    with pytest.raises(TrustError) as typ_error:
        new_root_signer.sign_compact(protected=wrong_typ, payload=b"{}")
    assert typ_error.value.code == "unauthenticated"

    proof = service.build_rotation_proof(
        old_root=old.root,
        new_root=new_root,
        old_signer=old.root_signer,
        new_signer=new_root_signer,
        trust_domain=TRUST_DOMAIN,
    )
    base_body = bundle_body(
        trust_revision="2",
        roots=[old.root, new_root],
        keys=[old.key, new_key],
        root_rotation_proofs=[proof],
        issued_at="2026-12-30T11:59:30.000Z",
    )
    missing_possession = copy.deepcopy(base_body)
    missing_possession["root_rotation_proofs"][0].pop("new_root_possession_proof")
    with pytest.raises(TrustError) as missing:
        service.sign_bundle(
            body=missing_possession,
            signers=[new_content_key.signer("content-successor")],
            now=TRUST_NOW,
        )
    assert missing.value.code == "integrity_error"
    tampered = copy.deepcopy(base_body)
    tampered["root_rotation_proofs"][0]["old_root_digest"] = "sha256:" + "f" * 64
    with pytest.raises(TrustError) as changed_payload:
        service.sign_bundle(
            body=tampered,
            signers=[new_content_key.signer("content-successor")],
            now=TRUST_NOW,
        )
    assert changed_payload.value.code == "integrity_error"


def test_pin_closure_walks_only_contiguous_non_revoked_rotation_chain(tmp_path: Path) -> None:
    service = _service()
    root1 = initial_trust(tmp_path)
    root2_key = make_key(tmp_path, "chain-root-2")
    root3_key = make_key(tmp_path, "chain-root-3")
    root2 = root_descriptor(
        root2_key,
        trust_domain=TRUST_DOMAIN,
        root_id="root-chain-2",
        root_revision="2",
    )
    root3 = root_descriptor(
        root3_key,
        trust_domain=TRUST_DOMAIN,
        root_id="root-chain-3",
        root_revision="3",
    )
    proof_1_2 = service.build_rotation_proof(
        old_root=root1.root,
        new_root=root2,
        old_signer=root1.root_signer,
        new_signer=root2_key.signer("root-chain-2"),
        trust_domain=TRUST_DOMAIN,
    )
    proof_2_3 = service.build_rotation_proof(
        old_root=root2,
        new_root=root3,
        old_signer=root2_key.signer("root-chain-2"),
        new_signer=root3_key.signer("root-chain-3"),
        trust_domain=TRUST_DOMAIN,
    )
    content_key = make_key(tmp_path, "chain-content-3")
    content_key_descriptor = signing_key_descriptor(
        content_key,
        kid="content-chain-3",
        root_id="root-chain-3",
    )
    body = bundle_body(
        trust_revision="3",
        roots=[root1.root, root2, root3],
        keys=[content_key_descriptor],
        root_rotation_proofs=[proof_1_2, proof_2_3],
        issued_at="2026-12-30T11:59:30.000Z",
    )
    signed = service.sign_bundle(
        body=body,
        signers=[content_key.signer("content-chain-3")],
        now=TRUST_NOW,
    )
    assert service.validate_bootstrap_pin(pin=root1.pin, bundle=signed, now=TRUST_NOW).verified_kid == "content-chain-3"

    broken_chain = copy.deepcopy(body)
    broken_chain["roots"][1]["state"] = "REVOKED"
    broken_signed = service.sign_bundle(
        body=broken_chain,
        signers=[content_key.signer("content-chain-3")],
        now=TRUST_NOW,
    )
    contract_validate_bootstrap_pin(root1.pin, trust_bundle=broken_signed, effective_now=TRUST_NOW)
    with pytest.raises(TrustError) as detached:
        service.validate_bootstrap_pin(pin=root1.pin, bundle=broken_signed, now=TRUST_NOW)
    assert detached.value.code == "unauthenticated"
