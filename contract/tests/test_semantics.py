from __future__ import annotations

from importlib.metadata import distribution, version

import pytest

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize, canonicalize_json, parse_json
from foundation_contract.semantics import (
    check_compatibility,
    descriptor_digest,
    problem_details,
    validate_descriptor,
    validate_registration_facts,
)


@pytest.mark.parametrize(
    ("package", "license_marker"),
    [
        ("rfc8785", "Apache License"),
        ("joserfc", "BSD 3-Clause License"),
        ("cryptography", "either"),
        ("jsonschema", "Permission is hereby granted, free of charge"),
        ("openapi-spec-validator", "Apache License"),
    ],
)
def test_locked_dependency_license_files(package: str, license_marker: str) -> None:
    dist = distribution(package)
    license_files = [file for file in dist.files or [] if "LICENSE" in str(file).upper()]
    assert license_files
    assert any(license_marker in dist.locate_file(file).read_text() for file in license_files)


def test_locked_rfc8785_low_level_capabilities() -> None:
    assert version("rfc8785") == "0.1.4"
    assert version("jsonschema") == "4.26.0"
    assert version("openapi-spec-validator") == "0.7.2"
    assert version("joserfc") == "1.4.2"
    assert version("cryptography") == "46.0.3"
    assert canonicalize(9007199254740991) == b"9007199254740991"
    assert canonicalize(-9007199254740991) == b"-9007199254740991"
    for value in (9007199254740992, -9007199254740992):
        with pytest.raises(ContractError):
            canonicalize(value)
    with pytest.raises(ContractError):
        canonicalize(float("nan"))
    with pytest.raises(ContractError):
        canonicalize(float("inf"))
    with pytest.raises(ContractError):
        canonicalize("\ud800")
    with pytest.raises(ContractError):
        parse_json(b'{"a":1,"a":2}')
    assert canonicalize({"b": 1, "a": 2}) == b'{"a":2,"b":1}'


def test_raw_duplicate_is_rejected_before_digest(vectors: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    import rfc8785

    def unexpected_call(value):
        raise AssertionError("JCS was reached after a duplicate-key failure")

    monkeypatch.setattr(rfc8785, "dumps", unexpected_call)
    raw = b'{"contract_version":"1.0","contract_version":"1.0"}'
    with pytest.raises(ContractError, match="duplicate") as caught:
        validate_descriptor(raw)
    assert caught.value.error_code == "invalid_request"


def test_full_descriptor_digest_mismatch_is_integrity_error(vectors: dict) -> None:
    import copy

    value = copy.deepcopy(vectors["workload.golden.full-one-compact-shape"]["input"]["value"])
    value["descriptor_digest"] = "sha256:" + "0" * 64
    with pytest.raises(ContractError) as caught:
        validate_descriptor(value, full=True)
    assert caught.value.error_code == "integrity_error"


def test_noncanonical_signature_base64url_is_rejected(vectors: dict) -> None:
    import copy

    value = copy.deepcopy(vectors["workload.golden.full-one-compact-shape"]["input"]["value"])
    value["signatures"] = ["AB.AA.AA"]
    with pytest.raises(ContractError) as caught:
        validate_descriptor(value, full=True)
    assert caught.value.error_code == "invalid_request"


def test_known_workload_answer_is_exact(vectors: dict) -> None:
    value = vectors["workload.golden.preimage"]["input"]["value"]
    expected = vectors["workload.golden.preimage"]["expected"]
    assert canonicalize(value).hex() == expected["canonical_hex"]
    assert descriptor_digest(value) == "sha256:8f9c3bb64035388ae75df0ba9b1c8ff5a8663f4415bb709487495f35d30daeae"


def _run_registration_vector(vector: dict, *, execute: bool):
    inputs = vector["input"]
    return validate_registration_facts(
        inputs["value"],
        expected_manifest_digest=inputs["expected_manifest_digest"],
        expected_workload_id=inputs["expected_workload_id"],
        registration_facts_digest=inputs["registration_facts_digest"],
        execute=execute,
    )


@pytest.mark.parametrize("state", ["accepted", "active", "disabled", "revoked"])
def test_manifest_states_are_readable_but_only_active_executes(vectors: dict, state: str) -> None:
    read = vectors[f"registration.read.manifest.{state}"]
    result = _run_registration_vector(read, execute=False)
    assert result.canonical.hex() == read["expected"]["canonical_hex"]
    assert result.digest == read["expected"]["digest"]
    execute = vectors[f"registration.execute.manifest.{state}"]
    if state == "active":
        assert _run_registration_vector(execute, execute=True).digest == execute["expected"]["digest"]
    else:
        with pytest.raises(ContractError) as caught:
            _run_registration_vector(execute, execute=True)
        assert caught.value.error_code == "forbidden"


@pytest.mark.parametrize("state", ["disabled", "revoked"])
def test_workload_terminal_states_are_readable_but_not_executable(vectors: dict, state: str) -> None:
    _run_registration_vector(vectors[f"registration.read.workload.{state}"], execute=False)
    with pytest.raises(ContractError) as caught:
        _run_registration_vector(vectors[f"registration.execute.workload.{state}"], execute=True)
    assert caught.value.error_code == "forbidden"


def test_workload_accepted_is_not_a_wire_state(vectors: dict) -> None:
    with pytest.raises(ContractError) as caught:
        _run_registration_vector(vectors["registration.read.workload.accepted-unknown"], execute=False)
    assert caught.value.error_code == "invalid_request"


def test_compatibility_has_no_new_public_error_codes() -> None:
    result = check_compatibility("1.0", 2, 0, 1, ["approval-grant-v1"], [])
    assert (result.accepted, result.error_code, result.reason) == (False, "invalid_request", "major")
    with pytest.raises(ContractError):
        check_compatibility("01.0", 1, 0, 0, [], [])


def test_problem_conditional_retry_and_boundaries() -> None:
    common = {"request_id": "req_example", "instance": "urn:omni:request:test"}
    assert problem_details("unavailable", **common)["body"]["retryable"] is False
    assert problem_details("unavailable", idempotent=True, **common)["body"]["retryable"] is True
    assert problem_details("outcome_unknown", **common)["body"]["outcome_unknown"] is True
    assert problem_details("rate_limited", retry_after_ms=2147483647, **common)["body"]["retry_after_ms"] == 2147483647
    cursor_stale = problem_details("cursor_stale", **common)
    assert cursor_stale["body"]["status"] == 410
    assert cursor_stale["body"]["retryable"] is False
    with pytest.raises(ContractError):
        problem_details("cursor_stale", retry_after_ms=0, **common)
    with pytest.raises(ContractError):
        problem_details("rate_limited", retry_after_ms=2147483648, **common)
    with pytest.raises(ContractError):
        problem_details("invalid_request", retry_after_ms=0, **common)
    with pytest.raises(ContractError):
        problem_details("invalid_request", request_id="req_example", instance="/v1/items?token=secret")
    with pytest.raises(ContractError):
        problem_details("invalid_request", request_id="req_example", revision=1)
    with pytest.raises(ContractError):
        problem_details("invalid_request", request_id="req_example", object_level="yes")


def test_problem_instance_default_is_only_used_for_none() -> None:
    omitted = problem_details("invalid_request", request_id="req_example")
    explicit_none = problem_details("invalid_request", request_id="req_example", instance=None)
    object_default = problem_details(
        "not_found", request_id="req_example", instance=None, object_level=True
    )
    for response in (omitted, explicit_none):
        assert response["body"]["instance"] == "urn:omni:request:invalid_request"
    assert object_default["body"]["instance"] == "urn:omni:request:not_found"
    for instance in ("/v1/foundation/manifests/m1", "urn:omni:manifest:m1"):
        assert problem_details("invalid_request", request_id="req_example", instance=instance)["body"]["instance"] == instance


@pytest.mark.parametrize("instance", ["", False, 0, [], {}])
@pytest.mark.parametrize(
    ("cause", "object_level"),
    [("invalid_request", False), ("not_found", True)],
)
def test_problem_rejects_explicit_falsy_instance(instance, cause: str, object_level: bool) -> None:
    with pytest.raises(ContractError) as caught:
        problem_details(
            cause,
            request_id="req_example",
            instance=instance,
            object_level=object_level,
        )
    assert caught.value.error_code == "invalid_request"


@pytest.mark.parametrize("newline", ["\n", "\r", "\r\n"])
def test_generated_patterns_reject_trailing_newlines(vectors: dict, newline: str) -> None:
    import copy

    value = copy.deepcopy(vectors["workload.golden.preimage"]["input"]["value"])
    value["workload_id"] += newline
    with pytest.raises(ContractError):
        validate_descriptor(value)
    with pytest.raises(ContractError):
        problem_details("invalid_request", request_id="req_example" + newline)


def test_problem_object_level_overrides_oracle_fields() -> None:
    responses = [
        problem_details(
            cause,
            request_id="req_example",
            instance="/v1/items/i1",
            detail="internal tenant detail that must not escape",
            revision="9",
            retry_after_ms=None,
            object_level=True,
        )
        for cause in ("forbidden", "not_found", "cross_tenant")
    ]
    assert responses[0] == responses[1] == responses[2]
    body = responses[0]["body"]
    assert body["revision"] is None
    assert body["retry_after_ms"] is None
    assert body["outcome_unknown"] is False
    assert responses[0]["headers"]["Content-Type"] == "application/problem+json"
