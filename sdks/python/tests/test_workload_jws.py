from __future__ import annotations

import copy

import pytest

from foundation_sdk import workload_jws
from foundation_sdk.conformance_probe import TestOnlyTrustView, parse_test_time
from foundation_sdk.contract import ContractError
from foundation_sdk.workload_jws import verify_workload_registration_descriptor
from foundation_sdk.workload_jws import sign_workload_registration_descriptor


class TrustSpy:
    def __init__(self, value: dict) -> None:
        self.delegate = TestOnlyTrustView(value)
        self.kids: list[str] = []

    def get_workload_registration_key(self, kid: str, *, issuer: str, effective_now):
        self.kids.append(kid)
        return self.delegate.get_workload_registration_key(
            kid, issuer=issuer, effective_now=effective_now
        )


def _verify(vector: dict, trust_view=None):
    inputs = vector["input"]
    return verify_workload_registration_descriptor(
        copy.deepcopy(inputs["value"]),
        trust_view=trust_view or TrustSpy(inputs["test_only_trust"]),
        issuer=inputs["issuer"],
        effective_now=parse_test_time(inputs["effective_now"]),
    )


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


def test_header_and_structural_compact_fail_before_trust_lookup(vectors: dict[str, dict]) -> None:
    decoded_during_verification = {
        "workload.jws.reject.compact.payload-nonzero-pad-bits",
        "workload.jws.reject.compact.signature-nonzero-pad-bits",
    }
    selected = [
        vector_id
        for vector_id in vectors
        if vector_id.startswith(("workload.jws.reject.header.", "workload.jws.reject.compact."))
        and vector_id not in decoded_during_verification
    ]
    assert len(selected) >= 20
    for vector_id in selected:
        vector = vectors[vector_id]
        trust = TrustSpy(vector["input"]["test_only_trust"])
        with pytest.raises(ContractError) as caught:
            _verify(vector, trust)
        assert caught.value.error_code == vector["expected"]["error_code"], vector_id
        assert trust.kids == [], vector_id


@pytest.mark.parametrize(
    "vector_id",
    [
        "workload.jws.reject.compact.payload-nonzero-pad-bits",
        "workload.jws.reject.compact.signature-nonzero-pad-bits",
    ],
)
def test_compact_decoding_failures_follow_trust_lookup(
    vector_id: str, vectors: dict[str, dict]
) -> None:
    vector = vectors[vector_id]
    trust = TrustSpy(vector["input"]["test_only_trust"])
    with pytest.raises(ContractError) as caught:
        _verify(vector, trust)
    assert caught.value.error_code == "invalid_request"
    assert trust.kids == ["foundation-registration-test-1"]


def test_trust_and_signature_failures_never_parse_or_bind_payload(
    vectors: dict[str, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden_payload_binding(*args):
        raise AssertionError("payload parsing/binding was reached before trust and signature verification")

    monkeypatch.setattr(workload_jws, "_bind_payload", forbidden_payload_binding)
    monkeypatch.setattr(workload_jws, "_parse_payload", forbidden_payload_binding)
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


def test_workload_thumbprint_is_never_used_as_foundation_signing_kid(
    vectors: dict[str, dict]
) -> None:
    vector = vectors["workload.jws.golden.verify-one"]
    trust = TrustSpy(vector["input"]["test_only_trust"])
    result = _verify(vector, trust)
    assert trust.kids == ["foundation-registration-test-1"]
    assert trust.kids[0] != result.descriptor["workload_key_thumbprint"]


def test_payload_is_validated_before_full_descriptor_binding(
    vectors: dict[str, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    parse_payload = workload_jws._parse_payload
    validate_descriptor = workload_jws.validate_descriptor

    def payload_spy(payload: bytes):
        calls.append("payload")
        return parse_payload(payload)

    def descriptor_spy(value, *, full=False):
        if full:
            calls.append("descriptor")
        return validate_descriptor(value, full=full)

    monkeypatch.setattr(workload_jws, "_parse_payload", payload_spy)
    monkeypatch.setattr(workload_jws, "validate_descriptor", descriptor_spy)
    _verify(vectors["workload.jws.golden.verify-one"])
    assert calls == ["payload", "descriptor"]


def test_trust_lookup_precedes_payload_decoding(
    vectors: dict[str, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    vector = vectors["workload.jws.reject.trust.unknown-kid"]
    decode_base64url = workload_jws._decode_base64url

    def decode_spy(segment: str, label: str) -> bytes:
        if label == "payload":
            raise AssertionError("payload was decoded before local trust lookup")
        return decode_base64url(segment, label)

    monkeypatch.setattr(workload_jws, "_decode_base64url", decode_spy)
    with pytest.raises(ContractError) as caught:
        _verify(vector)
    assert caught.value.error_code == "unauthenticated"


def test_signing_rejects_mismatched_private_and_public_jwk(
    vectors: dict[str, dict], monkeypatch: pytest.MonkeyPatch
) -> None:
    vector = vectors["workload.jws.reject.signing.private-jwk-public-mismatch"]

    def forbidden_signing(*args, **kwargs):
        raise AssertionError("Ed25519 signing was reached with mismatched JWK members")

    monkeypatch.setattr(workload_jws.Ed25519PrivateKey, "sign", forbidden_signing)
    inputs = vector["input"]
    with pytest.raises(ContractError) as caught:
        sign_workload_registration_descriptor(
            inputs["value"], private_key_jwk=inputs["test_only_private_jwk"], kid=inputs["kid"], typ=inputs["typ"]
        )
    assert caught.value.error_code == "invalid_request"


def test_signing_enforces_compact_output_boundary(vectors: dict[str, dict]) -> None:
    inputs = vectors["workload.jws.golden.sign-one"]["input"]
    value = copy.deepcopy(inputs["value"])
    value["workload_id"] = "wl_examplex"
    descriptor = sign_workload_registration_descriptor(
        value, private_key_jwk=inputs["test_only_private_jwk"], kid=inputs["kid"], typ="a" * 11766
    )
    assert descriptor["descriptor_digest"] == "sha256:5c55405a502bceddff7f23c06a2af327b97f3f7be00e2cdc43e6653345029263"
    assert len(descriptor["signatures"][0]) == 16384
    workload_jws.validate_descriptor(descriptor, full=True)
    with pytest.raises(ContractError) as caught:
        sign_workload_registration_descriptor(
            value, private_key_jwk=inputs["test_only_private_jwk"], kid=inputs["kid"], typ="a" * 11767
        )
    assert caught.value.error_code == "invalid_request"
