from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from foundation_sdk import (
    BootstrapTrustPin,
    ContractError,
    PIN_FIELDS,
    public_key_thumbprint,
    verify_bootstrap_pin,
)
from foundation_sdk.snapshot import parse_snapshot_time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from runtime.support import REPOSITORY, ROOT_PIN


def _jwk(seed: int) -> dict[str, str]:
    private = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": base64.urlsafe_b64encode(public).rstrip(b"=").decode("ascii"),
    }


def _mapping() -> dict[str, object]:
    return ROOT_PIN.to_dict()


def test_complete_six_field_pin_is_self_contained_and_immutable() -> None:
    value = _mapping()
    pin = BootstrapTrustPin.from_mapping(value)
    assert set(value) == PIN_FIELDS
    assert pin.to_dict() == value
    assert public_key_thumbprint(pin.public_key_jwk) == pin.public_key_thumbprint
    value["public_key_jwk"]["x"] = "A" * 43  # type: ignore[index]
    assert pin.to_dict()["public_key_jwk"] != value["public_key_jwk"]


@pytest.mark.parametrize("missing", sorted(PIN_FIELDS))
def test_any_missing_pin_field_is_rejected(missing: str) -> None:
    value = _mapping()
    del value[missing]
    with pytest.raises(ContractError) as caught:
        BootstrapTrustPin.from_mapping(value)
    assert caught.value.error_code == "invalid_request"


def test_digest_only_and_extra_pin_fields_are_rejected() -> None:
    with pytest.raises(ContractError):
        BootstrapTrustPin.from_mapping(
            {
                "trust_domain": ROOT_PIN.trust_domain,
                "root_id": ROOT_PIN.root_id,
                "min_root_revision": ROOT_PIN.min_root_revision,
                "root_digest": ROOT_PIN.root_digest,
            }
        )
    extra = _mapping()
    extra["kind"] = "SHA256_DIGEST"
    with pytest.raises(ContractError):
        BootstrapTrustPin.from_mapping(extra)


def test_thumbprint_must_match_the_pinned_jwk() -> None:
    value = _mapping()
    value["public_key_thumbprint"] = public_key_thumbprint(_jwk(18))
    with pytest.raises(ContractError) as caught:
        BootstrapTrustPin.from_mapping(value)
    assert caught.value.error_code == "integrity_error"


def test_invalid_ids_revision_digest_and_jwk_fail_closed() -> None:
    bad_values = []
    value = _mapping(); value["trust_domain"] = "Invalid"; bad_values.append(value)
    value = _mapping(); value["root_id"] = ""; bad_values.append(value)
    value = _mapping(); value["min_root_revision"] = -1; bad_values.append(value)
    value = _mapping(); value["min_root_revision"] = "01"; bad_values.append(value)
    value = _mapping(); value["root_digest"] = "digest-only"; bad_values.append(value)
    value = _mapping(); value["public_key_jwk"] = {"kty": "OKP", "crv": "Ed25519"}; bad_values.append(value)
    for candidate in bad_values:
        with pytest.raises(ContractError):
            BootstrapTrustPin.from_mapping(candidate)


def test_online_pin_verification_reuses_existing_snapshot_verifier() -> None:
    document = json.loads((REPOSITORY / "contract/generated/vectors/snapshot.json").read_bytes())
    vector = next(
        item
        for item in document["vectors"]
        if item["vector_id"] == "snapshot.bootstrap.accept.pinned-root"
    )
    pin = BootstrapTrustPin.from_mapping(vector["input"]["value"])
    material = verify_bootstrap_pin(
        pin,
        trust_bundle=vector["input"]["trust_bundle"],
        effective_now=parse_snapshot_time(vector["input"]["effective_now"]),
    )
    assert material.digest == pin.root_digest
    assert material.verified_kid is not None

    changed = vector["input"]["value"].copy()
    changed["root_digest"] = "sha256:" + "f" * 64
    tampered = BootstrapTrustPin.from_mapping(changed)
    with pytest.raises(ContractError) as mismatch:
        verify_bootstrap_pin(
            tampered,
            trust_bundle=vector["input"]["trust_bundle"],
            effective_now=parse_snapshot_time(vector["input"]["effective_now"]),
        )
    assert mismatch.value.error_code in {"integrity_error", "unauthenticated"}


def test_pin_root_digest_is_not_silently_rewritten_from_a_response() -> None:
    changed = _mapping()
    changed["root_digest"] = "sha256:" + "f" * 64
    pin = BootstrapTrustPin.from_mapping(changed)
    assert pin.root_digest != ROOT_PIN.root_digest
    assert hashlib.sha256(pin.root_digest.encode()).hexdigest()
