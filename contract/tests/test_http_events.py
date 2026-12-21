from __future__ import annotations

import json

import pytest

from foundation_contract.errors import ContractError
from foundation_contract.http_events import (
    HTTP_EVENT_OPERATIONS,
    UsageLedger,
    apply_cloud_event,
    check_wire_compatibility,
    execute_http_event_operation,
    http_request_digest,
    issue_cursor,
    validate_cloud_event,
    validate_idempotency_key,
    validate_rolling_upgrade,
    verify_cursor,
)
from conftest import GENERATED


D = lambda char: "sha256:" + char * 64


def test_s08_vector_operations_are_complete() -> None:
    document = json.loads((GENERATED / "vectors/http-events.json").read_text())
    assert {item["operation"] for item in document["vectors"]} == HTTP_EVENT_OPERATIONS
    for vector in document["vectors"]:
        if vector["expected"]["accepted"]:
            material = execute_http_event_operation(vector["operation"], vector["input"])
            assert material.canonical.hex() == vector["expected"]["canonical_hex"]
            assert material.digest == vector["expected"]["digest"]
        else:
            with pytest.raises(ContractError) as error:
                execute_http_event_operation(vector["operation"], vector["input"])
            assert error.value.error_code == vector["expected"]["error_code"]


def test_idempotency_key_and_request_digest_fail_closed() -> None:
    assert validate_idempotency_key("A" * 16) == "A" * 16
    with pytest.raises(ContractError):
        validate_idempotency_key("A" * 15)
    with pytest.raises(ContractError):
        validate_idempotency_key("A" * 129)
    request = {
        "method": "POST",
        "path": "/v1/foundation/manifests",
        "query": {},
        "semantic_headers": [],
        "body_digest": D("1"),
        "action": "urn:omni:action:manifests:publish",
    }
    assert http_request_digest(request).startswith("sha256:")
    with pytest.raises(ContractError):
        http_request_digest({**request, "method": "post"})


def test_cursor_is_opaque_and_bound_to_authorization_context() -> None:
    binding = {
        "schema": "omni.foundation.cursor-binding.v1",
        "contract_version": "1.0",
        "cursor_id": "cursor-main",
        "tenant_id": "acme",
        "caller_id": "portal",
        "operation_id": "audit_list",
        "filter_digest": D("3"),
        "authorization_digest": D("4"),
        "head_revision": "8",
        "sort_key": "time:desc",
        "issued_at": "2026-12-21T00:00:00.000Z",
        "expires_at": "2026-12-21T01:00:00.000Z",
        "query_version": "v1",
    }
    secret = "test-only-cursor-secret-32-bytes"
    token = issue_cursor(binding, secret, nonce=bytes.fromhex("00" * 16), now="2026-12-21T00:30:00.000Z")
    assert "acme" not in token and "portal" not in token
    args = dict(
        now="2026-12-21T00:30:00.000Z", tenant_id="acme", caller_id="portal",
        operation_id="audit_list", filter_digest=D("3"), authorization_digest=D("4"),
        head_revision="8", query_version="v1", page_size=50,
    )
    assert verify_cursor(token, secret, **args)["cursor_id"] == "cursor-main"
    with pytest.raises(ContractError) as error:
        verify_cursor(token, secret, **{**args, "tenant_id": "other"})
    assert error.value.error_code == "cursor_binding_mismatch"
    with pytest.raises(ContractError) as error:
        verify_cursor(token, secret, **{**args, "authorization_digest": D("5")})
    assert error.value.error_code == "cursor_stale"
    with pytest.raises(ContractError) as error:
        verify_cursor(token, secret, **{**args, "page_size": 201})
    assert error.value.error_code == "invalid_request"


def test_usage_corrections_are_append_only_and_cannot_over_reverse() -> None:
    dimensions = {"model": "gpt"}
    digest = __import__("foundation_contract.http_events", fromlist=["usage_dimensions_digest"]).usage_dimensions_digest(dimensions)
    def record(uid, pos, kind, value, target=None):
        value_obj = {
            "schema": "omni.foundation.usage-record.v1", "contract_version": "1.0",
            "usage_id": uid, "source_id": "billing", "source_position": str(pos),
            "aggregate_type": "USAGE", "aggregate_id": "agg", "sequence": str(pos),
            "occurred_at": "2026-12-21T00:00:00.000Z", "recorded_at": "2026-12-21T00:00:01.000Z",
            "tenant_id": "acme", "caller_id": "portal", "principal_digest": None,
            "meter": "urn:omni:meter:billing:tokens", "unit": "token", "value_type": "INTEGER",
            "value": value, "dimensions": dimensions, "record_kind": kind,
            "corrects_usage_id": target, "correction_reason_code": None, "correction_scope": None,
            "idempotency_key": f"usage-key-{uid}-1234567890", "record_digest": D("0"),
            "signatures": ["fixture.signature.part"],
        }
        if kind != "CHARGE":
            value_obj["correction_reason_code"] = "corrected"
            value_obj["correction_scope"] = {"schema": "omni.foundation.correction-scope.v1", "contract_version": "1.0", "meter": value_obj["meter"], "unit": "token", "dimensions_digest": digest}
        from foundation_contract.http_events import usage_record_digest
        value_obj["record_digest"] = usage_record_digest(value_obj)
        return value_obj
    ledger = UsageLedger()
    charge = record("charge", 1, "CHARGE", "10")
    assert ledger.append(charge).value == "10"
    assert ledger.append(record("reversal", 2, "REVERSAL", "4", "charge")).value == "6"
    with pytest.raises(ContractError):
        ledger.append(record("over", 3, "REVERSAL", "7", "charge"))
    assert len(ledger.records) == 2


def test_compatibility_and_rolling_upgrade_fail_closed() -> None:
    with pytest.raises(ContractError):
        check_wire_compatibility(
            contract_version="1.0", reader_major=1, reader_minor=0, min_reader_minor=0,
            required_features=[], reader_features=[], critical_extensions=["future"],
            supported_critical_extensions=[],
        )
    with pytest.raises(ContractError):
        validate_rolling_upgrade(["contract"])


def test_openapi_covers_complete_wire_10_surface() -> None:
    openapi = json.loads((GENERATED / "openapi/foundation.json").read_text())
    required = {
        "/v1/foundation/capabilities", "/v1/foundation/bootstrap", "/v1/foundation/manifests",
        "/v1/foundation/manifests/{publisher_id}/{module_id}/head",
        "/v1/foundation/manifests/{publisher_id}/{module_id}/revisions/{revision}",
        "/v1/foundation/manifests/{publisher_id}/{module_id}:activate",
        "/v1/foundation/manifests/{publisher_id}/{module_id}:revoke",
        "/v1/foundation/workload-registrations", "/v1/foundation/workload-registrations/{workload_id}",
        "/v1/foundation/sync/head", "/v1/foundation/sync/snapshots/{snapshot_id}",
        "/v1/foundation/sync/attestations", "/v1/foundation/sync/revocations",
        "/v1/foundation/fence:get-current", "/v1/foundation/approval-cases",
        "/v1/foundation/approval-cases/{case_id}", "/v1/foundation/approval-grants/{grant_id}",
        "/v1/foundation/approval-grants/{grant_id}:revoke", "/v1/foundation/execution-permits",
        "/v1/foundation/execution-permits:discover", "/v1/foundation/execution-permits/{permit_id}",
        "/v1/foundation/approval-callbacks", "/v1/foundation/audit/events",
        "/v1/foundation/usage/records", "/v1/foundation/audit/replay-requests",
        "/v1/foundation/sessions/{session_id}:revoke", "/v1/foundation/delegations",
        "/v1/foundation/delegations/{delegation_id}:revoke",
    }
    assert required == set(openapi["paths"])
    for path, item in openapi["paths"].items():
        for method, operation in item.items():
            for response in operation["responses"].values():
                assert response["headers"]["X-Request-Id"]
                assert response["headers"]["X-Contract-Version"]
            assert {"X-Request-Id", "X-Contract-Version"} <= set(response["headers"])
            assert any(code in operation["responses"] for code in ("404", "409", "410"))


def test_cloud_event_requires_explicit_trusted_audit_context() -> None:
    document = json.loads((GENERATED / "vectors/http-events.json").read_text())
    vector = next(item for item in document["vectors"] if item["vector_id"] == "event.accept")
    with pytest.raises(ContractError):
        validate_cloud_event(vector["input"]["event"])
    accepted = validate_cloud_event(
        vector["input"]["event"],
        audit_attribute_allowlist=vector["input"]["audit_attribute_allowlist"],
        expected_redaction_profile=vector["input"]["expected_redaction_profile"],
    )
    assert accepted["data"]["audit_id"] == "audit-1"


def test_usage_ledger_uses_exact_boundaries_for_large_and_decimal_values() -> None:
    document = json.loads((GENERATED / "vectors/http-events.json").read_text())
    equal = next(item for item in document["vectors"] if item["vector_id"] == "usage.ledger.accept.equal-big-reversal")
    ledger = UsageLedger(equal["input"]["records"])
    assert ledger.append(equal["input"]["record"]).value == "0"
    over = next(item for item in document["vectors"] if item["vector_id"] == "usage.ledger.reject.over-big-reversal-by-one")
    with pytest.raises(ContractError):
        UsageLedger(over["input"]["records"]).append(over["input"]["record"])
    decimal = next(item for item in document["vectors"] if item["vector_id"] == "usage.ledger.accept.eighteen-decimal-equal")
    assert UsageLedger(decimal["input"]["records"]).append(decimal["input"]["record"]).value == "0"
