from __future__ import annotations

import copy
from importlib.metadata import distribution, version

import pytest

from foundation_sdk.contract import (
    ContractError,
    canonicalize,
    canonicalize_json,
    check_compatibility,
    descriptor_digest,
    map_error,
    parse_json,
    validate_descriptor,
)

@pytest.mark.parametrize(
    ("package", "license_marker"),
    [
        ("rfc8785", "Apache License"),
        ("jsonschema", "Permission is hereby granted, free of charge"),
        ("rfc3986-validator", "MIT License"),
        ("cryptography", "Apache License"),
    ],
)
def test_locked_production_dependency_license(package: str, license_marker: str) -> None:
    dist = distribution(package)
    license_files = [file for file in dist.files or [] if "LICENSE" in str(file).upper()]
    assert license_files
    assert any(license_marker in dist.locate_file(file).read_text() for file in license_files)


def test_locked_versions_and_rfc8785_boundaries() -> None:
    assert version("rfc8785") == "0.1.4"
    assert version("jsonschema") == "4.26.0"
    assert version("rfc3986-validator") == "0.1.1"
    assert version("cryptography") == "46.0.3"
    assert canonicalize(9007199254740991) == b"9007199254740991"
    assert canonicalize(-9007199254740991) == b"-9007199254740991"
    for value in (9007199254740992, -9007199254740992):
        with pytest.raises(ContractError):
            canonicalize(value)
    for value in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ContractError):
            canonicalize(value)
    assert canonicalize({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    assert canonicalize({"\ue000": 1, "\U00010000": 2}) == b'{"\xf0\x90\x80\x80":2,"\xee\x80\x80":1}'

@pytest.mark.parametrize(
    "raw",
    [
        b'{"a":1,"a":2}',
        b'{"a":1,"\\u0061":2}',
        b'{"outer":{"a":1,"a":2}}',
        b'{"\\ud800":1}',
        b"1e999",
        b"NaN",
        b"Infinity",
        b"\xff",
    ],
)
def test_raw_json_rejection(raw: bytes) -> None:
    with pytest.raises(ContractError) as caught:
        parse_json(raw)
    assert caught.value.error_code == "invalid_request"


def test_oversized_raw_integer_has_stable_error_boundary() -> None:
    raw = b"9" * 5001
    for function in (parse_json, canonicalize_json):
        with pytest.raises(ContractError) as caught:
            function(raw)
        assert caught.value.error_code == "invalid_request"
    with pytest.raises(ContractError) as caught:
        canonicalize(10**5000)
    assert caught.value.error_code == "invalid_request"


def test_duplicate_is_rejected_before_jcs(monkeypatch: pytest.MonkeyPatch) -> None:
    import rfc8785

    def unexpected_call(value):
        raise AssertionError("JCS was reached after duplicate detection")

    monkeypatch.setattr(rfc8785, "dumps", unexpected_call)
    with pytest.raises(ContractError, match="duplicate"):
        validate_descriptor(b'{"contract_version":"1.0","contract_version":"1.0"}')


def test_workload_golden_is_exact(vectors: dict[str, dict]) -> None:
    value = vectors["workload.golden.preimage"]["input"]["value"]
    canonical = canonicalize(value)
    assert len(canonical) == 308
    assert canonical.hex() == vectors["workload.golden.preimage"]["expected"]["canonical_hex"]
    assert descriptor_digest(value) == "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae"


def test_full_descriptor_checks_shape_not_jws_payload(vectors: dict[str, dict]) -> None:
    value = copy.deepcopy(vectors["workload.golden.full-one-compact-shape"]["input"]["value"])
    value["signatures"] = ["AA._w.AA"]  # Canonical base64url for invalid UTF-8; it is not parsed.
    assert validate_descriptor(value, full=True) == value


def test_direct_objects_also_reject_lone_surrogates(vectors: dict[str, dict]) -> None:
    value = copy.deepcopy(vectors["workload.golden.preimage"]["input"]["value"])
    value["workload_key_thumbprint"] = "\ud800"
    with pytest.raises(ContractError):
        validate_descriptor(value)
    with pytest.raises(ContractError):
        map_error("invalid_request", request_id="req_example", detail="\ud800")


def test_full_descriptor_rejects_digest_mismatch_and_noncanonical_compact(vectors: dict[str, dict]) -> None:
    original = vectors["workload.golden.full-one-compact-shape"]["input"]["value"]
    value = copy.deepcopy(original)
    value["descriptor_digest"] = "sha256:" + "0" * 64
    with pytest.raises(ContractError) as caught:
        validate_descriptor(value, full=True)
    assert caught.value.error_code == "integrity_error"
    value = copy.deepcopy(original)
    value["signatures"] = ["AB.AA.AA"]
    with pytest.raises(ContractError) as caught:
        validate_descriptor(value, full=True)
    assert caught.value.error_code == "invalid_request"


def test_compatibility_and_problem_boundaries() -> None:
    result = check_compatibility("1.0", 2, 0, 1, ["approval-grant-v1"], [])
    assert (result.accepted, result.error_code, result.reason) == (False, "invalid_request", "major")
    with pytest.raises(ContractError):
        check_compatibility("01.0", 1, 0, 0, [], [])
    common = {"request_id": "req_example", "instance": "urn:omni:request:test"}
    assert map_error("unavailable", **common)["body"]["retryable"] is False
    assert map_error("unavailable", idempotent=True, **common)["body"]["retryable"] is True
    assert map_error("outcome_unknown", **common)["body"]["outcome_unknown"] is True
    assert map_error("rate_limited", retry_after_ms=2147483647, **common)["body"]["retry_after_ms"] == 2147483647
    with pytest.raises(ContractError):
        map_error("cursor_stale", retry_after_ms=0, **common)
    with pytest.raises(ContractError):
        map_error("rate_limited", retry_after_ms=2147483648, **common)
    with pytest.raises(ContractError):
        map_error("invalid_request", request_id="req_example", instance="/v1/items?token=secret")
    with pytest.raises(ContractError):
        map_error("invalid_request", request_id="req_example", instance="http://exa mple.com")
    with pytest.raises(ContractError):
        map_error("invalid_request", request_id="req_example", revision=1)
    with pytest.raises(ContractError):
        map_error("invalid_request", request_id="req_example", object_level="yes")


def test_compatibility_does_not_convert_unbounded_version_parts() -> None:
    major_mismatch = check_compatibility("9" * 5000 + ".0", 0, 0, 0, [], [])
    assert (major_mismatch.accepted, major_mismatch.error_code, major_mismatch.reason) == (
        False,
        "invalid_request",
        "major",
    )
    minor_is_not_numeric_input = check_compatibility("1." + "9" * 5000, 1, 0, 0, [], [])
    assert (minor_is_not_numeric_input.accepted, minor_is_not_numeric_input.error_code, minor_is_not_numeric_input.reason) == (
        True,
        None,
        None,
    )
    equal_large_major = check_compatibility("1" + "0" * 5000 + ".0", 10**5000, 0, 0, [], [])
    assert equal_large_major.accepted is True


def test_object_level_problem_is_indistinguishable() -> None:
    responses = [
        map_error(
            cause,
            request_id="req_example",
            instance="/v1/items/i1",
            detail="internal tenant detail",
            revision="9",
            object_level=True,
        )
        for cause in ("forbidden", "not_found", "cross_tenant")
    ]
    assert responses[0] == responses[1] == responses[2]
    assert responses[0]["body"]["status"] == 404
    assert responses[0]["body"]["detail"] == "not_found"
    assert responses[0]["body"]["revision"] is None


def test_problem_only_defaults_missing_instance() -> None:
    for instance in ("", False, 0):
        for object_level in (False, True):
            cause = "not_found" if object_level else "invalid_request"
            with pytest.raises(ContractError) as caught:
                map_error(cause, request_id="req_example", instance=instance, object_level=object_level)
            assert caught.value.error_code == "invalid_request"
    ordinary = map_error("invalid_request", request_id="req_example")
    concealed = map_error("not_found", request_id="req_example", object_level=True)
    assert ordinary["body"]["instance"] == "urn:omni:request:invalid_request"
    assert concealed["body"]["instance"] == "urn:omni:request:not_found"
