import copy
import tomllib
from pathlib import Path

import pytest
from joserfc import jwk, jws

from foundation_contract.errors import ContractError
from foundation_contract import workload_jws
from foundation_contract.workload_jws import verify_workload_registration_descriptor
from test_only_trust import TestOnlyTrustView, parse_test_time


class TrustSpy:
    def __init__(self, value) -> None:
        self.delegate = TestOnlyTrustView(value)
        self.kids = []

    def get_workload_registration_key(self, kid, *, issuer, effective_now):
        self.kids.append(kid)
        return self.delegate.get_workload_registration_key(kid, issuer=issuer, effective_now=effective_now)


def _verify(vector: dict, trust_view=None):
    inputs = vector["input"]
    return verify_workload_registration_descriptor(
        copy.deepcopy(inputs["value"]),
        trust_view=trust_view or TrustSpy(inputs["test_only_trust"]),
        issuer=inputs["issuer"],
        effective_now=parse_test_time(inputs["effective_now"]),
    )


def test_locked_jose_dependency_matches_rfc8037_known_answer() -> None:
    private = jwk.import_key(
        {
            "kty": "OKP",
            "crv": "Ed25519",
            "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        }
    )
    public = jwk.import_key(
        {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
    )
    expected = (
        "eyJhbGciOiJFZERTQSJ9."
        "RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc."
        "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
    )
    assert jws.serialize_compact({"alg": "EdDSA"}, b"Example of Ed25519 signing", private, algorithms=["EdDSA"]) == expected
    assert jws.deserialize_compact(expected, public, algorithms=["EdDSA"]).payload == b"Example of Ed25519 signing"


def test_locked_jose_dependency_hashes() -> None:
    lock = tomllib.loads((Path(__file__).parents[1] / "uv.lock").read_text())
    packages = {package["name"]: package for package in lock["package"]}
    assert packages["joserfc"]["sdist"]["hash"] == (
        "sha256:1b4cebf769eeb8105d2e3433cae49e7217c83e4abf8493e91e7d0f0ad3579fdd"
    )
    assert packages["cryptography"]["sdist"]["hash"] == (
        "sha256:a8b17438104fed022ce745b362294d9ce35b4c2e45c1d958ad4a4b019285f4a1"
    )
    assert packages["joserfc"]["wheels"] and packages["cryptography"]["wheels"]

def test_test_only_time_requires_fixed_utc_milliseconds() -> None:
    for value in (
        "2026-01-01X00:00:00.000Z",
        "2026-01-01 00:00:00.000Z",
        "2026-01-01T00:00:00Z",
        "2026-01-01T00:00:00.000+00:00",
        "2016-12-31T23:59:60.000Z",
        "2026-01-01T24:00:00.000Z",
    ):
        with pytest.raises(ContractError) as caught:
            parse_test_time(value)
        assert caught.value.error_code == "invalid_request"


def test_header_and_compact_fail_before_trust_lookup(vectors: dict) -> None:
    selected = [
        vector_id
        for vector_id in vectors
        if vector_id.startswith(("workload.jws.reject.header.", "workload.jws.reject.compact."))
    ]
    assert len(selected) >= 20
    for vector_id in selected:
        vector = vectors[vector_id]
        trust = TrustSpy(vector["input"]["test_only_trust"])
        with pytest.raises(ContractError) as caught:
            _verify(vector, trust)
        assert caught.value.error_code == vector["expected"]["error_code"], vector_id
        assert trust.kids == [], vector_id


def test_trust_and_signature_failures_never_parse_or_bind_payload(
    vectors: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = []

    def forbidden_payload_binding(*args):
        calls.append(args)
        raise AssertionError("payload parsing/binding was reached before trust and signature verification")

    monkeypatch.setattr(workload_jws, "_bind_payload", forbidden_payload_binding)
    for vector_id in (
        "workload.jws.reject.trust.unknown-kid",
        "workload.jws.reject.signature.invalid",
        "workload.jws.reject.signature.payload-tampered",
        "workload.jws.reject.signature.seven-valid-one-invalid",
    ):
        vector = vectors[vector_id]
        with pytest.raises(ContractError) as caught:
            _verify(vector)
        assert caught.value.error_code == vector["expected"]["error_code"], vector_id
    assert calls == []


def test_workload_thumbprint_is_never_used_as_foundation_signing_kid(vectors: dict) -> None:
    vector = vectors["workload.jws.golden.verify-one"]
    trust = TrustSpy(vector["input"]["test_only_trust"])
    result = _verify(vector, trust)
    assert trust.kids == ["foundation-registration-test-1"]
    assert trust.kids[0] != result.descriptor["workload_key_thumbprint"]


def test_signing_rejects_mismatched_private_and_public_jwk_before_signing(
    vectors: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    vector = vectors["workload.jws.reject.signing.private-jwk-public-mismatch"]

    def forbidden_signing(*args, **kwargs):
        raise AssertionError("Compact JWS signing was reached with mismatched JWK members")

    monkeypatch.setattr(workload_jws.jws, "serialize_compact", forbidden_signing)
    inputs = vector["input"]
    with pytest.raises(ContractError) as caught:
        workload_jws.sign_workload_registration_descriptor(
            inputs["value"], private_key_jwk=inputs["test_only_private_jwk"], kid=inputs["kid"], typ=inputs["typ"]
        )
    assert caught.value.error_code == "invalid_request"


def test_signing_enforces_compact_output_boundary(vectors: dict) -> None:
    inputs = vectors["workload.jws.golden.sign-one"]["input"]
    value = copy.deepcopy(inputs["value"])
    value["workload_id"] = "wl_examplex"
    descriptor = workload_jws.sign_workload_registration_descriptor(
        value, private_key_jwk=inputs["test_only_private_jwk"], kid=inputs["kid"], typ="a" * 11766
    )
    assert descriptor["descriptor_digest"] == "sha256:5c55405a502bceddff7f23c06a2af327b97f3f7be00e2cdc43e6653345029263"
    assert len(descriptor["signatures"][0]) == 16384
    workload_jws.validate_descriptor(descriptor, full=True)
    with pytest.raises(ContractError) as caught:
        workload_jws.sign_workload_registration_descriptor(
            value, private_key_jwk=inputs["test_only_private_jwk"], kid=inputs["kid"], typ="a" * 11767
        )
    assert caught.value.error_code == "invalid_request"
