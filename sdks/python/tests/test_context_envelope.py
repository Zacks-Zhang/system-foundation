from __future__ import annotations

import base64
import copy
import inspect
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from foundation_sdk import ContractError
from foundation_sdk.context_envelope import (
    _sign_compact,
    HTTPBody,
    InMemoryNonceStore,
    InMemoryReplayStore,
    ReplayGuard,
    VerifiedAuthorizationScope,
    VerifiedContext,
    async_context_record_digest,
    authorization_scope_digest,
    build_request_binding,
    normalize_request_uri,
    restore_async_context_record,
    validate_action_invocation,
    verify_async_context_record,
    validate_authorization_scope,
    verify_context_envelope,
    validate_resource_facts,
    verify_request_binding,
    raw_envelope_digest,
    sign_async_context_record,
    sign_context_envelope,
)
from foundation_sdk.identity_context import (
    execution_context_digest,
    field_projection_digest,
    principal_context_digest,
    validate_actor_context,
)
from foundation_sdk.contract import canonicalize, parse_json
from foundation_sdk.manifest import effective_action_digest

REPO_ROOT = Path(__file__).resolve().parents[3]
CATALOG = REPO_ROOT / "contract/generated/catalog.json"
AUDIENCE = "https://foundation.example.test"
ISSUER = "https://workload-issuer.example.test"
WORKLOAD = "workload-document"
RECORD_KID = "async-record-test1"
CONTEXT_KID = "context-envelope-test1"
PUBLIC_JWK = {
    "kty": "OKP",
    "crv": "Ed25519",
    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
}
PRIVATE_JWK = {
    **PUBLIC_JWK,
    "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
}
WRONG_PUBLIC_JWK = {
    "kty": "OKP",
    "crv": "Ed25519",
    "x": "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
}
ACTION = "urn:omni:action:documents:read"
RESOURCE_TYPE = "urn:omni:resource:documents:document"
INSTANCE_DIGEST = "sha256:" + "1" * 64
OPERATION_DIGEST = "sha256:" + "2" * 64
PAYLOAD_DIGEST = "sha256:" + "3" * 64
MANIFEST_DIGEST = "sha256:" + "4" * 64
NOW = datetime(2024, 1, 1, 0, 0, 10, tzinfo=timezone.utc)
TRACEPARENT = "00-" + "1" * 32 + "-" + "2" * 16 + "-01"


def trust_fixture(*, workload_id: str = WORKLOAD, public_jwk: dict | None = None) -> dict:
    return {
        "test_only": True,
        "warning": "test-only workload key; not a production TrustBundle",
        "issuer": ISSUER,
        "workload_id": workload_id,
        "keys": {CONTEXT_KID: public_jwk or PUBLIC_JWK, RECORD_KID: public_jwk or PUBLIC_JWK},
    }


class ContextTrust:
    def __init__(self, value: dict) -> None:
        self.value = value

    def get_context_envelope_key(self, kid, *, issuer, workload_id, effective_now):
        assert self.value["test_only"] is True
        assert "not a production TrustBundle" in self.value["warning"]
        if issuer != self.value["issuer"] or workload_id != self.value["workload_id"]:
            raise ContractError("unauthenticated", "context workload owner mismatch")
        try:
            return self.value["keys"][kid]
        except KeyError as error:
            raise ContractError("unauthenticated", "context workload key is not registered") from error


class AsyncTrust:
    def __init__(self, value: dict) -> None:
        self.value = value

    def get_async_context_record_key(self, kid, *, workload_id, effective_now):
        assert self.value["test_only"] is True
        assert "not a production TrustBundle" in self.value["warning"]
        if workload_id != self.value["workload_id"]:
            raise ContractError("unauthenticated", "async record workload owner mismatch")
        try:
            return self.value["keys"][kid]
        except KeyError as error:
            raise ContractError("unauthenticated", "async record key is not registered") from error


def unchecked_compact(payload: bytes, *, typ: str, kid: str = CONTEXT_KID, domain: str) -> str:
    header = {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": domain,
        "kid": kid,
        "typ": typ,
    }
    return _sign_compact(header, payload, PRIVATE_JWK)


def principal(*, tenant_id: str = "tenant-a") -> dict:
    return {
        "schema": "omni.foundation.principal-context.v1",
        "contract_version": "1.0",
        "tenant_id": tenant_id,
        "caller_id": "caller-doc",
        "actor_kind": "CALLER_ONLY",
        "client": {"client_id": "client-doc", "mapping_id": "mapping-doc"},
        "end_user": None,
        "extensions": {},
    }


def actor_context(*, tenant_id: str = "tenant-a") -> dict:
    principal_value = principal(tenant_id=tenant_id)
    principal_hash = principal_context_digest(principal_value)
    execution = {
        "schema": "omni.foundation.execution-context.v1",
        "contract_version": "1.0",
        "principal_digest": principal_hash,
        "session": None,
        "delegation": None,
        "assertion_reference": None,
        "identity_revision": "11",
        "identity_epoch": "2",
        "extensions": {},
    }
    return {
        "schema": "omni.foundation.actor-context.v1",
        "contract_version": "1.0",
        "principal": principal_value,
        "execution": execution,
        "principal_digest": principal_hash,
        "execution_context_digest": execution_context_digest(execution),
    }


def end_user_actor(*, session_state: str = "ACTIVE") -> dict:
    principal_value = {
        "schema": "omni.foundation.principal-context.v1",
        "contract_version": "1.0",
        "tenant_id": "tenant-a",
        "caller_id": "caller-doc",
        "actor_kind": "END_USER",
        "client": {"client_id": "client-doc", "mapping_id": "mapping-alice"},
        "end_user": {
            "user_id": "user-alice",
            "membership_id": "membership-alice",
            "org_unit_ids": ["org-a"],
        },
        "extensions": {},
    }
    principal_hash = principal_context_digest(principal_value)
    execution = {
        "schema": "omni.foundation.execution-context.v1",
        "contract_version": "1.0",
        "principal_digest": principal_hash,
        "session": {
            "session_id": "session-alice",
            "session_epoch": "3",
            "session_revision": "7",
            "state": session_state,
        },
        "delegation": None,
        "assertion_reference": None,
        "identity_revision": "11",
        "identity_epoch": "2",
        "extensions": {},
    }
    return {
        "schema": "omni.foundation.actor-context.v1",
        "contract_version": "1.0",
        "principal": principal_value,
        "execution": execution,
        "principal_digest": principal_hash,
        "execution_context_digest": execution_context_digest(execution),
    }


def delegation_actor(*, chain_state: str = "ACTIVE") -> dict:
    actor = end_user_actor()
    actor["execution"]["delegation"] = {
        "root_delegation_id": "delegation-root",
        "leaf_delegation_id": "delegation-leaf",
        "leaf_grant_digest": "sha256:" + "6" * 64,
        "remaining_depth": 1,
        "chain_digest": "sha256:" + "7" * 64,
        "chain_refs": [{
            "delegation_id": "delegation-root",
            "delegation_revision": "1",
            "state": chain_state,
        }],
    }
    actor["execution_context_digest"] = execution_context_digest(actor["execution"])
    return actor


def actor_with_assertion(assertion_digest: str) -> tuple[dict, dict[str, str]]:
    actor = actor_context()
    reference = {
        "actor_issuer": "https://assertion-issuer.example.test",
        "actor_issuer_key_thumbprint": "A" * 43,
        "assertion_digest": assertion_digest,
    }
    actor["execution"]["assertion_reference"] = reference
    actor["execution_context_digest"] = execution_context_digest(actor["execution"])
    return actor, reference


def resource_descriptor(*, instance_feature: bool = True) -> dict:
    return {
        "resource_type": RESOURCE_TYPE,
        "display_name": "Document",
        "attributes": [
            {"name": "owner_id", "type": "STRING", "required": True, "sensitive": False},
            {"name": "tags", "type": "STRING_SET", "required": False, "sensitive": False},
        ],
        "data_scope_features": ["owner_id", *(["resource-instance-digest-v1"] if instance_feature else [])],
    }


def effective_action() -> dict:
    action = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": ACTION,
        "resource_type": RESOURCE_TYPE,
        "declared_category": "LOCAL_READ",
        "effective_category": "LOCAL_READ",
        "effective_max_stale_ms": 120000,
        "approval_template_id": None,
        "approval_template_revision": None,
        "oa_capability": None,
        "approval_request_action": None,
        "approval_request_field_projection": None,
        "action_descriptor_digest": "sha256:" + "0" * 64,
        "manifest_digest": MANIFEST_DIGEST,
        "effective_revision": "7",
    }
    action["action_descriptor_digest"] = effective_action_digest(action)
    return action


def resource_facts() -> dict:
    return {
        "resource_id": "document-1",
        "version": "3",
        "attributes": {"owner_id": "u1", "tags": ["zeta", "alpha"]},
    }


def scope(*, projection: list[str] | None = None, deadline: str = "2024-01-01T00:01:20.000Z") -> dict:
    fields = ["title", "owner_id"] if projection is None else projection
    projection_value = {"fields": fields}
    facts_digest = validate_resource_facts(
        resource_facts(), resource_descriptor=resource_descriptor(), catalog_path=CATALOG
    ).digest
    return {
        "schema": "omni.foundation.authorization-scope.v1",
        "contract_version": "1.0",
        "action": ACTION,
        "resource": {
            "resource_type": RESOURCE_TYPE,
            "selector": {"kind": "INSTANCE", "resource_instance_digest": INSTANCE_DIGEST},
        },
        "data_scope": None,
        "data_scope_digest": None,
        "field_projection": projection_value,
        "field_projection_digest": field_projection_digest(projection_value),
        "effective_freshness_class": "LOCAL_READ",
        "approval_required": False,
        "not_after": deadline,
        "operation_digest": OPERATION_DIGEST,
        "request_payload_digest": PAYLOAD_DIGEST,
        "resource_attribute_digest": facts_digest,
        "parent_scope_digest": None,
    }


def semantic_headers() -> dict[str, list[str]]:
    return {"accept": ["application/json"], "idempotency-key": ["request-one"]}


def request_binding() -> dict:
    body = HTTPBody.create(b"")
    return build_request_binding(
        method="GET",
        uri=f"https://API.Example.TEST:443/v1/a/../documents?z=1&a=2",
        body=body,
        semantic_headers=semantic_headers(),
        operation_digest=OPERATION_DIGEST,
        catalog_path=CATALOG,
    )


def envelope() -> dict:
    return {
        "schema": "omni.foundation.context-envelope.v1",
        "iss": ISSUER,
        "sub": WORKLOAD,
        "aud": [AUDIENCE],
        "iat": 1704067200,
        "nbf": 1704067200,
        "exp": 1704067310,
        "not_after": "2024-01-01T00:01:30.000Z",
        "jti": "context-request-one",
        "actor": actor_context(),
        "assertion_digest": None,
        "authorization_scope": scope(),
        "request_binding": request_binding(),
        "policy_revision": "12",
        "trust_revision": "13",
        "identity_revision": "11",
        "fence_epoch": None,
        "hop": 0,
        "parent_envelope_digest": None,
        "traceparent": TRACEPARENT,
        "extensions": {},
    }


def signed_envelope(value: dict | None = None, *, kid: str = CONTEXT_KID) -> str:
    return sign_context_envelope(
        envelope() if value is None else value,
        private_key_jwk=PRIVATE_JWK,
        kid=kid,
        catalog_path=CATALOG,
    )


def validate_envelope(
    value: dict | str,
    *,
    trust_view: object | None = None,
    encode_payload: bool = True,
    **overrides,
):
    raw_jws = signed_envelope(value) if encode_payload and isinstance(value, dict) else value
    arguments = {
        "trust_view": ContextTrust(trust_fixture()) if trust_view is None else trust_view,
        "effective_action": effective_action(),
        "resource_descriptor": resource_descriptor(),
        "declared_fields": ["title", "owner_id"],
        "expected_issuer": ISSUER,
        "expected_workload_id": WORKLOAD,
        "expected_audience": AUDIENCE,
        "effective_now": NOW,
        "expected_resource_instance_digest": INSTANCE_DIGEST,
        "catalog_path": CATALOG,
        **overrides,
    }
    return verify_context_envelope(raw_jws, **arguments)


def async_record(*, actor: dict | None = None) -> dict:
    value = {
        "schema": "omni.foundation.async-context-record.v1",
        "contract_version": "1.0",
        "record_id": "record-one",
        "record_issued_at": "2024-01-01T00:00:10.000Z",
        "actor": actor_context() if actor is None else actor,
        "authorization_scope": scope(),
        "assertion_digest": None,
        "request_binding_digest": "sha256:" + "5" * 64,
        "original_workload_id": WORKLOAD,
        "original_not_after": "2024-01-01T00:01:30.000Z",
        "approval_ref": None,
        "permit_ref": None,
        "policy_revision": "12",
        "trust_revision": "13",
        "extensions": {},
        "record_digest": "sha256:" + "0" * 64,
        "record_signatures": ["a.b.c"],
    }
    value["record_digest"] = async_context_record_digest(value, catalog_path=CATALOG)
    return sign_async_context_record(
        value,
        private_key_jwk=PRIVATE_JWK,
        kid=RECORD_KID,
        catalog_path=CATALOG,
    )


def validate_async(value: dict, **overrides):
    current_actor = overrides.pop("current_actor", None)
    verifier = verify_async_context_record if current_actor is None else restore_async_context_record
    arguments = {}
    if current_actor is not None:
        arguments["current_actor"] = current_actor
    return verifier(
        value,
        trust_view=AsyncTrust(trust_fixture()),
        effective_action=effective_action(),
        resource_descriptor=resource_descriptor(),
        declared_fields=["title", "owner_id"],
        expected_original_workload_id=WORKLOAD,
        effective_now=NOW,
        expected_resource_instance_digest=INSTANCE_DIGEST,
        catalog_path=CATALOG,
        **arguments,
        **overrides,
    )


def resign_async(value: dict, *, kid: str = RECORD_KID) -> dict:
    value = copy.deepcopy(value)
    value["record_digest"] = "sha256:" + "0" * 64
    value["record_signatures"] = ["a.b.c"]
    value["record_digest"] = async_context_record_digest(value, catalog_path=CATALOG)
    return sign_async_context_record(
        value,
        private_key_jwk=PRIVATE_JWK,
        kid=kid,
        catalog_path=CATALOG,
    )


def test_envelope_binds_verified_actor_scope_and_request_without_side_effects() -> None:
    store = InMemoryReplayStore()
    verified = validate_envelope(envelope())
    assert store.records == ()
    assert verified.actor.value == actor_context()
    assert verified.scope.value["action"] == ACTION
    assert verified.request_binding["uri"] == "https://api.example.test/v1/documents?z=1&a=2"
    assert verified.verified_kid == CONTEXT_KID
    assert verified.raw_envelope_digest == raw_envelope_digest(verified.raw_jws)
    assert verified.payload_digest.startswith("sha256:")
    ReplayGuard(store).consume(verified, effective_now=NOW)
    assert len(store.records) == 1
    assert store.records[0].jti == "context-request-one"


def test_envelope_requires_real_ed25519_jws_and_exact_raw_byte_digest() -> None:
    raw = signed_envelope()
    first = validate_envelope(raw, encode_payload=False)
    reeponymous = validate_envelope(raw, encode_payload=False)
    assert first.raw_envelope_digest == reeponymous.raw_envelope_digest
    assert first.raw_envelope_digest == raw_envelope_digest(raw)
    other_payload = envelope()
    other_payload["jti"] = "context-request-other"
    other_raw = signed_envelope(other_payload)
    assert raw != other_raw
    assert first.raw_envelope_digest != raw_envelope_digest(other_raw)

    segments = raw.split(".")
    signature = segments[2]
    tampered = ".".join([segments[0], segments[1], ("A" if signature[0] != "A" else "B") + signature[1:]])
    with pytest.raises(ContractError) as caught:
        validate_envelope(tampered, encode_payload=False)
    assert caught.value.error_code in {"integrity_error", "unauthenticated"}

    with pytest.raises(ContractError) as wrong_key:
        validate_envelope(
            raw,
            encode_payload=False,
            trust_view=ContextTrust(trust_fixture(public_jwk=WRONG_PUBLIC_JWK)),
        )
    assert wrong_key.value.error_code in {"integrity_error", "unauthenticated"}

    bad_typ = unchecked_compact(
        canonicalize(envelope()),
        typ="omni-context-envelope+jwt",
        domain="omni.foundation.context-envelope.v1",
    )
    with pytest.raises(ContractError, match="typ"):
        validate_envelope(bad_typ, encode_payload=False)

    duplicate_payload = canonicalize(envelope()).replace(
        b'"schema":', b'"schema":"duplicate","schema":', 1
    )
    duplicate_jws = unchecked_compact(
        duplicate_payload,
        typ="omni-context-envelope+jws",
        domain="omni.foundation.context-envelope.v1",
    )
    with pytest.raises(ContractError, match="duplicate object key"):
        validate_envelope(duplicate_jws, encode_payload=False)


def test_envelope_rejects_non_active_session_and_delegation_refs_from_signed_jws() -> None:
    active = envelope()
    active["actor"] = delegation_actor()
    validate_envelope(signed_envelope(active), encode_payload=False)

    for actor, message in (
        (end_user_actor(session_state="REVOKED"), "session must be ACTIVE"),
        (delegation_actor(chain_state="REVOKED"), "delegation chain must be ACTIVE"),
    ):
        payload = envelope()
        payload["actor"] = actor
        raw = signed_envelope(payload)
        with pytest.raises(ContractError, match=message) as caught:
            validate_envelope(raw, encode_payload=False)
        assert caught.value.error_code == "forbidden"


def test_envelope_rejects_unverified_effective_action_digest() -> None:
    invalid_effective = effective_action()
    invalid_effective["action_descriptor_digest"] = "sha256:" + "9" * 64
    with pytest.raises(ContractError) as caught:
        validate_envelope(
            signed_envelope(),
            encode_payload=False,
            effective_action=invalid_effective,
        )
    assert caught.value.error_code == "integrity_error"


def test_signed_schema_valid_numeric_date_outside_python_calendar_is_stable_contract_error() -> None:
    payload = envelope()
    payload.update({"iat": 253402300680, "nbf": 253402300680, "exp": 253402300800})
    raw = sign_context_envelope(payload, private_key_jwk=PRIVATE_JWK, kid=CONTEXT_KID, catalog_path=CATALOG)
    with pytest.raises(ContractError) as caught:
        validate_envelope(raw, encode_payload=False, enforce_time=False)
    assert caught.value.error_code == "invalid_request"


def test_envelope_verifier_applies_closed_schema_to_signed_payload() -> None:
    invalid = envelope()
    invalid["scope_digest"] = authorization_scope_digest(
        scope(),
        effective_action=effective_action(),
        resource_descriptor=resource_descriptor(),
        declared_fields=["title", "owner_id"],
        expected_resource_instance_digest=INSTANCE_DIGEST,
        catalog_path=CATALOG,
    )
    raw = unchecked_compact(
        canonicalize(invalid),
        typ="omni-context-envelope+jws",
        domain="omni.foundation.context-envelope.v1",
    )
    with pytest.raises(ContractError, match="validation failed"):
        validate_envelope(raw, encode_payload=False)


def test_context_continuation_binds_parent_raw_jws_and_scope_digest() -> None:
    parent = validate_envelope(signed_envelope(), encode_payload=False)
    child_payload = envelope()
    child_payload["hop"] = 1
    child_payload["jti"] = "context-request-child"
    child_payload["parent_envelope_digest"] = parent.raw_envelope_digest
    child_payload["authorization_scope"]["parent_scope_digest"] = parent.scope.digest
    child_raw = signed_envelope(child_payload)
    child = validate_envelope(
        child_raw,
        encode_payload=False,
        parent_context=parent,
    )
    assert child.payload["parent_envelope_digest"] == raw_envelope_digest(parent.raw_jws)
    assert child.scope.value["parent_scope_digest"] == parent.scope.digest

    forged = copy.deepcopy(child_payload)
    forged["parent_envelope_digest"] = "sha256:" + "9" * 64
    with pytest.raises(ContractError) as caught:
        validate_envelope(
            signed_envelope(forged),
            encode_payload=False,
            parent_context=parent,
        )
    assert caught.value.error_code == "integrity_error"


def test_context_continuation_binds_assertion_reference_and_delegation_null_state() -> None:
    parent = validate_envelope(envelope())
    first_digest = "sha256:" + "8" * 64
    child_actor, _ = actor_with_assertion(first_digest)
    child_payload = envelope()
    child_payload.update({
        "hop": 1,
        "jti": "context-request-assertion-child",
        "parent_envelope_digest": parent.raw_envelope_digest,
        "actor": child_actor,
        "assertion_digest": first_digest,
    })
    child_payload["authorization_scope"]["parent_scope_digest"] = parent.scope.digest
    with pytest.raises(ContractError, match="assertion reference") as null_to_value:
        validate_envelope(
            signed_envelope(child_payload),
            encode_payload=False,
            parent_context=parent,
        )
    assert null_to_value.value.error_code == "forbidden"

    parent_value = envelope()
    parent_actor, parent_reference = actor_with_assertion("sha256:" + "6" * 64)
    parent_value["actor"] = parent_actor
    parent_value["assertion_digest"] = parent_reference["assertion_digest"]
    asserted_parent = validate_envelope(parent_value)
    second_digest = "sha256:" + "7" * 64
    replacement_actor, _ = actor_with_assertion(second_digest)
    replacement = copy.deepcopy(child_payload)
    replacement["jti"] = "context-request-assertion-replaced"
    replacement["parent_envelope_digest"] = asserted_parent.raw_envelope_digest
    replacement["authorization_scope"]["parent_scope_digest"] = asserted_parent.scope.digest
    replacement["actor"] = replacement_actor
    replacement["assertion_digest"] = second_digest
    with pytest.raises(ContractError, match="assertion reference") as replaced:
        validate_envelope(
            signed_envelope(replacement),
            encode_payload=False,
            parent_context=asserted_parent,
        )
    assert replaced.value.error_code == "forbidden"

    delegation_parent_value = envelope()
    delegation_parent_value["actor"] = end_user_actor()
    delegation_parent = validate_envelope(delegation_parent_value)
    adds_delegation = copy.deepcopy(child_payload)
    adds_delegation["jti"] = "context-request-delegation-added"
    adds_delegation["parent_envelope_digest"] = delegation_parent.raw_envelope_digest
    adds_delegation["authorization_scope"]["parent_scope_digest"] = delegation_parent.scope.digest
    adds_delegation["actor"] = delegation_actor()
    adds_delegation["assertion_digest"] = None
    with pytest.raises(ContractError, match="adds delegation") as delegation_error:
        validate_envelope(
            signed_envelope(adds_delegation),
            encode_payload=False,
            parent_context=delegation_parent,
        )
    assert delegation_error.value.error_code == "forbidden"


def test_first_hop_and_continuation_require_bound_parent_scope_digest() -> None:
    first_hop = envelope()
    first_hop["authorization_scope"]["parent_scope_digest"] = "sha256:" + "9" * 64
    with pytest.raises(ContractError, match="first-hop AuthorizationScope") as first_error:
        validate_envelope(first_hop)
    assert first_error.value.error_code == "invalid_request"

    parent = validate_envelope(envelope())
    child = envelope()
    child["hop"] = 1
    child["jti"] = "context-request-wrong-parent-scope"
    child["parent_envelope_digest"] = parent.raw_envelope_digest
    child["authorization_scope"]["parent_scope_digest"] = "sha256:" + "8" * 64
    with pytest.raises(ContractError) as scope_error:
        validate_envelope(
            signed_envelope(child),
            encode_payload=False,
            parent_context=parent,
        )
    assert scope_error.value.error_code == "integrity_error"


def test_context_continuation_uses_sealed_parent_security_snapshot() -> None:
    parent = validate_envelope(envelope())
    parent_raw_digest = parent.raw_envelope_digest
    parent_scope_digest = parent.scope.digest
    parent.payload["aud"] = ["https://forged.example.test"]
    parent.actor.value["execution"]["identity_revision"] = "999"
    parent.scope.value["action"] = "urn:omni:action:documents:write"
    parent.effective_action["effective_category"] = "CRITICAL_APPROVAL"
    parent.request_binding["body_digest"] = "sha256:" + "9" * 64

    child = envelope()
    child["hop"] = 1
    child["jti"] = "context-request-sealed-parent"
    child["parent_envelope_digest"] = parent_raw_digest
    child["authorization_scope"]["parent_scope_digest"] = parent_scope_digest
    verified = validate_envelope(
        signed_envelope(child),
        encode_payload=False,
        parent_context=parent,
    )
    assert verified.payload["parent_envelope_digest"] == parent_raw_digest


@pytest.mark.parametrize(
    "mutate,error",
    [
        (lambda value: value.update(scope_digest="sha256:" + "9" * 64), "invalid_request"),
        (lambda value: value.update(principal=copy.deepcopy(value["actor"]["principal"])), "invalid_request"),
        (lambda value: value["extensions"].update({"acme.context": {"access-token": "secret"}}), "invalid_request"),
        (lambda value: value.update(assertion_digest="sha256:" + "9" * 64), "integrity_error"),
        (lambda value: value.update(identity_revision="10"), "context_mismatch"),
        (lambda value: value.update(aud=["https://other.example.test"]), "unauthenticated"),
        (lambda value: value.update(exp=value["iat"] + 121), "invalid_request"),
    ],
)
def test_envelope_rejects_duplicate_facts_credentials_and_binding_errors(mutate, error: str) -> None:
    value = envelope()
    mutate(value)
    with pytest.raises(ContractError) as caught:
        validate_envelope(value)
    assert caught.value.error_code == error


def test_envelope_duplicate_and_nonfinite_json_are_rejected_before_schema() -> None:
    raw = canonicalize(envelope()).replace(b'"schema":', b'"schema":"duplicate","schema":', 1)
    with pytest.raises(ContractError, match="duplicate object key"):
        validate_envelope(parse_json(raw))
    value = envelope()
    value["extensions"]["acme.context"] = {"score": float("nan")}
    with pytest.raises(ContractError, match="non-finite"):
        validate_envelope(value)


def test_scope_digest_is_derived_from_complete_scope_and_field_order_is_stable() -> None:
    first = scope()
    second = copy.deepcopy(first)
    second["field_projection"]["fields"] = list(reversed(second["field_projection"]["fields"]))
    arguments = dict(
        effective_action=effective_action(),
        resource_descriptor=resource_descriptor(),
        declared_fields=["title", "owner_id"],
        expected_resource_instance_digest=INSTANCE_DIGEST,
        catalog_path=CATALOG,
    )
    assert authorization_scope_digest(first, **arguments) == authorization_scope_digest(second, **arguments)
    second["scope_digest"] = authorization_scope_digest(first, **arguments)
    with pytest.raises(ContractError, match="validation failed"):
        validate_authorization_scope(second, **arguments)


@pytest.mark.parametrize(
    "mutate,error",
    [
        (lambda value: value.update(action="urn:omni:action:documents:write"), "invalid_request"),
        (lambda value: value["resource"]["selector"].update(kind="COLLECTION", resource_instance_digest=None), "context_mismatch"),
        (lambda value: value["resource"]["selector"].update(resource_instance_digest="sha256:" + "9" * 64), "context_mismatch"),
        (lambda value: value["field_projection"].update(fields=["secret"]), "invalid_request"),
        (lambda value: value.update(field_projection_digest="sha256:" + "9" * 64), "integrity_error"),
        (lambda value: value.update(data_scope={"owner_id": "u1"}), "invalid_request"),
    ],
)
def test_scope_rejects_unknown_action_field_instance_and_digest_expansion(mutate, error: str) -> None:
    value = scope()
    mutate(value)
    with pytest.raises(ContractError) as caught:
        validate_authorization_scope(
            value,
            effective_action=effective_action(),
            resource_descriptor=resource_descriptor(),
            declared_fields=["title", "owner_id"],
            expected_resource_instance_digest=INSTANCE_DIGEST,
            catalog_path=CATALOG,
        )
    assert caught.value.error_code == error


def test_instance_scope_requires_declared_resource_feature() -> None:
    with pytest.raises(ContractError, match="resource-instance-digest-v1"):
        validate_authorization_scope(
            scope(),
            effective_action=effective_action(),
            resource_descriptor=resource_descriptor(instance_feature=False),
            declared_fields=["title", "owner_id"],
            expected_resource_instance_digest=INSTANCE_DIGEST,
            catalog_path=CATALOG,
        )


def test_collection_scope_cannot_be_evaluated_as_an_instance() -> None:
    collection = scope()
    collection["resource"]["selector"] = {"kind": "COLLECTION", "resource_instance_digest": None}
    with pytest.raises(ContractError) as caught:
        validate_authorization_scope(
            collection,
            effective_action=effective_action(),
            resource_descriptor=resource_descriptor(),
            declared_fields=["title", "owner_id"],
            expected_resource_instance_digest=INSTANCE_DIGEST,
            catalog_path=CATALOG,
        )
    assert caught.value.error_code == "context_mismatch"


def test_resource_facts_are_typed_filtered_and_bound_to_complete_facts() -> None:
    descriptor = resource_descriptor()
    material = validate_resource_facts(resource_facts(), resource_descriptor=descriptor, catalog_path=CATALOG)
    reordered = resource_facts()
    reordered["attributes"]["tags"] = ["alpha", "zeta"]
    assert validate_resource_facts(reordered, resource_descriptor=descriptor, catalog_path=CATALOG).digest == material.digest
    for mutation, message in (
        (lambda value: value["attributes"].update(unknown="x"), "undeclared"),
        (lambda value: value["attributes"].pop("owner_id"), "required"),
        (lambda value: value.update(version="not-revision"), "version"),
        (lambda value: value["attributes"].update(tags=["x", "x"]), "validation failed"),
    ):
        invalid = resource_facts()
        mutation(invalid)
        with pytest.raises(ContractError, match=message):
            validate_resource_facts(invalid, resource_descriptor=descriptor, catalog_path=CATALOG)


def invocation() -> dict:
    return {
        "action": ACTION,
        "resource": scope()["resource"],
        "resource_facts": resource_facts(),
        "operation_digest": OPERATION_DIGEST,
        "request_payload_digest": PAYLOAD_DIGEST,
        "field_projection": {"fields": ["owner_id"]},
    }


def test_action_invocation_uses_independent_scope_and_rejects_attribute_tamper() -> None:
    verified = validate_envelope(envelope())
    arguments = dict(
        expected_scope=verified.scope,
        effective_action=effective_action(),
        resource_descriptor=resource_descriptor(),
        declared_fields=["title", "owner_id"],
        expected_resource_instance_digest=INSTANCE_DIGEST,
        catalog_path=CATALOG,
    )
    validate_action_invocation(invocation(), **arguments)
    for mutate, error in (
        (lambda value: value.update(action="urn:omni:action:documents:write"), "context_mismatch"),
        (lambda value: value["resource_facts"]["attributes"].update(owner_id="u2"), "integrity_error"),
        (lambda value: value.update(field_projection=None), "forbidden"),
        (lambda value: value.update(expected_scope=scope()), "invalid_request"),
    ):
        value = invocation()
        mutate(value)
        with pytest.raises(ContractError) as caught:
            validate_action_invocation(value, **arguments)
        assert caught.value.error_code == error


def test_action_invocation_rejects_self_reported_scope_without_verified_provenance() -> None:
    verified = validate_envelope(envelope())
    assert isinstance(verified.scope, VerifiedAuthorizationScope)
    assert verified.scope.provenance == "context_envelope"
    assert verified.scope.raw_envelope_digest == verified.raw_envelope_digest
    detached_scope = verified.scope.value
    detached_scope["action"] = "urn:omni:action:documents:write"
    assert verified.scope.value["action"] == ACTION
    with pytest.raises(TypeError):
        VerifiedAuthorizationScope()

    self_reported = scope()
    self_reported["action"] = "urn:omni:action:documents:write"
    write_invocation = invocation()
    write_invocation["action"] = self_reported["action"]
    with pytest.raises(ContractError) as self_report_error:
        validate_action_invocation(
            write_invocation,
            expected_scope=self_reported,
            effective_action=effective_action(),
            resource_descriptor=resource_descriptor(),
            declared_fields=["title", "owner_id"],
            expected_resource_instance_digest=INSTANCE_DIGEST,
            catalog_path=CATALOG,
        )
    assert self_report_error.value.error_code == "invalid_request"

    with pytest.raises(ContractError) as read_write_error:
        validate_action_invocation(
            write_invocation,
            expected_scope=verified.scope,
            effective_action=effective_action(),
            resource_descriptor=resource_descriptor(),
            declared_fields=["title", "owner_id"],
            expected_resource_instance_digest=INSTANCE_DIGEST,
            catalog_path=CATALOG,
        )
    assert read_write_error.value.error_code == "context_mismatch"


def test_reflected_scope_replacement_cannot_change_signed_read_to_write() -> None:
    verified = validate_envelope(envelope())
    reflected_scope = copy.copy(verified.scope)
    write_scope = scope()
    write_scope["action"] = "urn:omni:action:documents:write"
    with pytest.raises(AttributeError):
        object.__setattr__(reflected_scope, "value", write_scope)
    assert not hasattr(reflected_scope, "__dict__")
    with pytest.raises(AttributeError):
        object.__setattr__(reflected_scope, "digest", "sha256:" + "0" * 64)
    with pytest.raises(TypeError):
        replace(reflected_scope)

    write_invocation = invocation()
    write_invocation["action"] = write_scope["action"]
    with pytest.raises(ContractError) as caught:
        validate_action_invocation(
            write_invocation,
            expected_scope=reflected_scope,
            effective_action=effective_action(),
            resource_descriptor=resource_descriptor(),
            declared_fields=["title", "owner_id"],
            expected_resource_instance_digest=INSTANCE_DIGEST,
            catalog_path=CATALOG,
        )
    assert caught.value.error_code == "invalid_request"


def test_scope_attenuation_cannot_change_resource_action_or_widen_fields() -> None:
    from foundation_sdk.context_envelope import attenuate_authorization_scope

    parent = scope(projection=["title"])
    child = scope(projection=["title"], deadline="2024-01-01T00:01:00.000Z")
    child["parent_scope_digest"] = authorization_scope_digest(
        parent,
        effective_action=effective_action(),
        resource_descriptor=resource_descriptor(),
        declared_fields=["title", "owner_id"],
        expected_resource_instance_digest=INSTANCE_DIGEST,
        catalog_path=CATALOG,
    )
    arguments = dict(
        effective_action=effective_action(),
        resource_descriptor=resource_descriptor(),
        declared_fields=["title", "owner_id"],
        expected_resource_instance_digest=INSTANCE_DIGEST,
        catalog_path=CATALOG,
    )
    attenuate_authorization_scope(parent, child, **arguments)
    expanded = copy.deepcopy(child)
    expanded["field_projection"]["fields"] = ["owner_id"]
    expanded["field_projection_digest"] = field_projection_digest(expanded["field_projection"])
    with pytest.raises(ContractError, match="widens field"):
        attenuate_authorization_scope(parent, expanded, **arguments)
    extended = copy.deepcopy(child)
    extended["not_after"] = "2024-01-01T00:01:21.000Z"
    with pytest.raises(ContractError, match="extends deadline"):
        attenuate_authorization_scope(parent, extended, **arguments)


def test_scope_attenuation_rejects_every_binding_or_permission_expansion() -> None:
    from foundation_sdk.context_envelope import attenuate_authorization_scope

    arguments = dict(
        effective_action=effective_action(),
        resource_descriptor=resource_descriptor(),
        declared_fields=["title", "owner_id"],
        expected_resource_instance_digest=INSTANCE_DIGEST,
        catalog_path=CATALOG,
    )
    baseline_parent = scope(projection=["title"])
    baseline_child = copy.deepcopy(baseline_parent)
    baseline_child["parent_scope_digest"] = authorization_scope_digest(
        baseline_parent, **arguments
    )
    mutations = (
        ("operation_digest", "sha256:" + "8" * 64, "changes operation_digest"),
        ("parent_scope_digest", "sha256:" + "7" * 64, "parent_scope_digest"),
        ("approval_required", False, "removes approval"),
        ("not_after", "2024-01-01T00:01:21.000Z", "extends deadline"),
    )
    for field, value, message in mutations:
        parent = copy.deepcopy(baseline_parent)
        child = copy.deepcopy(baseline_child)
        if field == "approval_required":
            parent[field] = True
            child[field] = value
            child["parent_scope_digest"] = authorization_scope_digest(parent, **arguments)
        else:
            child[field] = value
        with pytest.raises(ContractError, match=message):
            attenuate_authorization_scope(parent, child, **arguments)
    parent = copy.deepcopy(baseline_parent)
    parent["effective_freshness_class"] = "LOCAL_WRITE"
    child = copy.deepcopy(baseline_child)
    child["effective_freshness_class"] = "LOCAL_READ"
    child["parent_scope_digest"] = authorization_scope_digest(parent, **arguments)
    with pytest.raises(ContractError, match="lowers freshness"):
        attenuate_authorization_scope(parent, child, **arguments)


def test_request_uri_preserves_query_bytes_and_rejects_ambiguity() -> None:
    assert normalize_request_uri("HTTPS://API.Example.TEST:443/v1/a/../doc?z=%2F&a=2") == (
        "https://api.example.test/v1/doc?z=%2F&a=2"
    )
    assert normalize_request_uri("https://api.example.test/v1//doc") == "https://api.example.test/v1//doc"
    assert normalize_request_uri("https://api.example.test/v1/doc%20name") == (
        "https://api.example.test/v1/doc%20name"
    )
    for uri in (
        "https://api.example.test/v1/doc?a=1&a=2",
        "https://api.example.test/v1/doc?a=1&&b=2",
        "https://user@api.example.test/v1/doc",
        "https://api.example.test/v1/a/%2e%2e/doc",
        "https://api.example.test/v1/doc#fragment",
        "https://api.example.test/v1/doc?",
        "https://api.example.test:0/v1/doc",
        "https://api.example.test/v1/doc ",
        "https://api.example.test/v1/doc?a=hello world",
    ):
        with pytest.raises(ContractError):
            normalize_request_uri(uri)


def test_semantic_headers_preserve_duplicates_but_reject_ambiguous_or_secret_values() -> None:
    binding = request_binding()
    body = HTTPBody.create(b"")
    headers = {"accept": ["  application/json ", "application/problem+json", "application/json"]}
    rebuilt = build_request_binding(
        method="GET",
        uri="https://api.example.test/v1/documents?z=1&a=2",
        body=body,
        semantic_headers=headers,
        operation_digest=OPERATION_DIGEST,
        catalog_path=CATALOG,
    )
    assert rebuilt["semantic_headers_digest"] != binding["semantic_headers_digest"]
    for invalid in (
        {"Authorization": ["Bearer secret"]},
        {"x-auth-token": ["opaque-secret"]},
        {"x-access-token": ["opaque-secret"]},
        {"x-api-token": ["opaque-secret"]},
        {"x-session-token": ["opaque-secret"]},
        {"x-client-secret": ["opaque-secret"]},
        {"accept": ["Bearer raw-token"]},
        {"accept": ["prefix Bearer raw-token"]},
        {"accept": ["cookie=session=raw"]},
        {"accept": ["prefix; cookie=session=raw"]},
        {"accept": ["eyJhbGciOiJub25lIn0.e30."]},
        {"accept": ["prefix eyJhbGciOiJub25lIn0.e30.suffix"]},
        {"accept": ["-----BEGIN PRIVATE KEY-----secret"]},
        {"accept": []},
        {"accept": [""]},
        {"accept": ["line\nbreak"]},
    ):
        with pytest.raises(ContractError):
            build_request_binding(
                method="GET",
                uri="https://api.example.test/v1/doc",
                body=body,
                semantic_headers=invalid,
                operation_digest=OPERATION_DIGEST,
                catalog_path=CATALOG,
            )


def test_credential_keys_are_normalized_across_kebab_snake_and_camel_case() -> None:
    for field in (
        "privateKey",
        "token",
        "raw_token",
        "opaque_token",
        "accessToken",
        "accesstoken",
        "clientSecret",
    ):
        payload = envelope()
        payload["extensions"]["acme.context"] = {field: "credential-value"}
        with pytest.raises(ContractError) as sign_error:
            sign_context_envelope(payload, private_key_jwk=PRIVATE_JWK, kid=CONTEXT_KID, catalog_path=CATALOG)
        assert sign_error.value.error_code == "invalid_request"

        raw = unchecked_compact(
            canonicalize(payload),
            typ="omni-context-envelope+jws",
            domain="omni.foundation.context-envelope.v1",
        )
        with pytest.raises(ContractError) as verify_error:
            validate_envelope(raw, encode_payload=False)
        assert verify_error.value.error_code == "invalid_request"


def test_structural_credential_exemptions_do_not_leak_into_extensions_or_headers() -> None:
    for nested_key in ("authorization_scope", "authorization-scope", "token_id_digest", "token-id-digest"):
        payload = envelope()
        payload["extensions"]["acme.context"] = {nested_key: scope()}
        with pytest.raises(ContractError) as sign_error:
            sign_context_envelope(payload, private_key_jwk=PRIVATE_JWK, kid=CONTEXT_KID, catalog_path=CATALOG)
        assert sign_error.value.error_code == "invalid_request"

        raw = unchecked_compact(
            canonicalize(payload),
            typ="omni-context-envelope+jws",
            domain="omni.foundation.context-envelope.v1",
        )
        with pytest.raises(ContractError) as verify_error:
            validate_envelope(raw, encode_payload=False)
        assert verify_error.value.error_code == "invalid_request"

    body = HTTPBody.create(b"")
    for name in ("authorization-scope", "token-id-digest"):
        with pytest.raises(ContractError):
            build_request_binding(
                method="GET",
                uri="https://api.example.test/v1/documents",
                body=body,
                semantic_headers={name: ["opaque-value"]},
                operation_digest=OPERATION_DIGEST,
                catalog_path=CATALOG,
            )


def test_request_binding_hashes_raw_body_and_rejects_header_or_body_tamper() -> None:
    raw_marker = b"trace=HTTP_BODY_REPR_SECRET_MARKER"
    safe_body = HTTPBody.create(raw_marker, content_type="text/plain")
    rendered_body = repr(safe_body)
    assert raw_marker.decode("ascii") not in rendered_body
    assert "raw=" not in rendered_body
    assert f"byte_length={len(raw_marker)}" in rendered_body
    assert safe_body.digest in rendered_body
    assert not hasattr(safe_body, "raw")
    assert all("raw" not in name.lower() for name in dir(safe_body) if not name.startswith("_"))
    with pytest.raises(TypeError):
        HTTPBody(raw_marker, "text/plain", safe_body.digest)

    maximum_body = bytes(16 * 1024 * 1024)
    assert HTTPBody.create(maximum_body, content_type="application/octet-stream").byte_length == len(maximum_body)
    oversize_raw = maximum_body + b"x"
    with pytest.raises(ContractError) as oversize:
        HTTPBody.create(oversize_raw, content_type="application/octet-stream")
    assert oversize.value.error_code == "invalid_request"
    with pytest.raises(TypeError):
        HTTPBody(oversize_raw, "application/octet-stream", "sha256:" + "0" * 64)

    content_type_prefix = "text/plain;x="
    boundary_type = content_type_prefix + "a" * (256 - len(content_type_prefix))
    assert len(boundary_type) == 256
    HTTPBody.create(b"body", content_type=boundary_type)
    oversized_type = content_type_prefix + "a" * (1026 - len(content_type_prefix))
    assert len(oversized_type) == 1026
    with pytest.raises(ContractError, match="256"):
        HTTPBody.create(b"body", content_type=oversized_type)

    body = HTTPBody.create(b'{"n":1}', content_type="application/json")
    headers = {**semantic_headers(), "content-type": ["application/json"]}
    forged_digest = HTTPBody.create(b'{"n":1}', content_type="application/json")
    object.__setattr__(forged_digest, "_HTTPBody__digest", "sha256:" + "0" * 64)
    with pytest.raises(ContractError) as forged_error:
        build_request_binding(
            method="POST",
            uri="https://api.example.test/v1/documents?mode=exact",
            body=forged_digest,
            semantic_headers=headers,
            operation_digest=OPERATION_DIGEST,
            catalog_path=CATALOG,
        )
    assert forged_error.value.error_code == "integrity_error"
    noncanonical_type = HTTPBody.create(b'{"n":1}', content_type="application/json")
    object.__setattr__(noncanonical_type, "_HTTPBody__content_type", "Application/JSON")
    with pytest.raises(ContractError, match="content-type must be canonical"):
        build_request_binding(
            method="POST",
            uri="https://api.example.test/v1/documents?mode=exact",
            body=noncanonical_type,
            semantic_headers=headers,
            operation_digest=OPERATION_DIGEST,
            catalog_path=CATALOG,
        )
    oversized_private_type = HTTPBody.create(b'{"n":1}', content_type="application/json")
    object.__setattr__(oversized_private_type, "_HTTPBody__content_type", oversized_type)
    with pytest.raises(ContractError, match="256"):
        build_request_binding(
            method="POST",
            uri="https://api.example.test/v1/documents?mode=exact",
            body=oversized_private_type,
            semantic_headers=headers,
            operation_digest=OPERATION_DIGEST,
            catalog_path=CATALOG,
        )
    binding = build_request_binding(
        method="POST",
        uri="https://api.example.test/v1/documents?mode=exact",
        body=body,
        semantic_headers=headers,
        operation_digest=OPERATION_DIGEST,
        catalog_path=CATALOG,
    )
    verify_request_binding(
        binding,
        method="POST",
        uri="https://api.example.test/v1/documents?mode=exact",
        body=body,
        semantic_headers=headers,
        operation_digest=OPERATION_DIGEST,
        catalog_path=CATALOG,
    )
    for changed_body, changed_headers in (
        (HTTPBody.create(b'{"n":1 }', content_type="application/json"), headers),
        (body, {**headers, "accept": ["text/plain"]}),
    ):
        with pytest.raises(ContractError) as caught:
            verify_request_binding(
                binding,
                method="POST",
                uri="https://api.example.test/v1/documents?mode=exact",
                body=changed_body,
                semantic_headers=changed_headers,
                operation_digest=OPERATION_DIGEST,
                catalog_path=CATALOG,
            )
        assert caught.value.error_code == "integrity_error"
    with pytest.raises(ContractError, match="content-type"):
        HTTPBody.create(b"{}\n", content_type=None)
    for changed_uri, changed_operation in (
        ("https://api.example.test/v1/other?mode=exact", OPERATION_DIGEST),
        ("https://api.example.test/v1/documents?mode=changed", OPERATION_DIGEST),
        ("https://api.example.test/v1/documents?mode=exact", "sha256:" + "9" * 64),
    ):
        with pytest.raises(ContractError) as caught:
            verify_request_binding(
                binding,
                method="POST",
                uri=changed_uri,
                body=body,
                semantic_headers=headers,
                operation_digest=changed_operation,
                catalog_path=CATALOG,
            )
        assert caught.value.error_code == "integrity_error"
    with pytest.raises(ContractError, match="differs from semantic"):
        build_request_binding(
            method="POST",
            uri="https://api.example.test/v1/documents",
            body=body,
            semantic_headers={**headers, "content-type": ["text/plain"]},
            operation_digest=OPERATION_DIGEST,
            catalog_path=CATALOG,
        )


def test_replay_owner_is_exact_and_local_read_always_consumes() -> None:
    with pytest.raises(ContractError, match="created by verify_context_envelope"):
        VerifiedContext()

    store = InMemoryReplayStore()
    guard = ReplayGuard(store)
    verified = validate_envelope(envelope())
    assert store.records == ()
    original_binding_digest = verified.request_binding_digest
    verified.payload["jti"] = "forged-jti"
    verified.scope.value["effective_freshness_class"] = "PUBLIC_NONSECURITY"
    verified.effective_action["effective_category"] = "PUBLIC_NONSECURITY"
    verified.request_binding["body_digest"] = "sha256:" + "9" * 64
    for name, value in (
        ("audience", "https://forged.example.test"),
        ("request_binding_digest", "sha256:" + "8" * 64),
        ("_security_snapshot", object()),
    ):
        with pytest.raises(AttributeError):
            object.__setattr__(verified, name, value)
    assert not hasattr(verified, "__dict__")
    assert not hasattr(verified, "_security_snapshot")
    with pytest.raises(TypeError):
        replace(verified)
    reflected = copy.copy(verified)
    with pytest.raises(AttributeError):
        object.__setattr__(reflected, "jti", "forged-jti")

    record = guard.consume(verified, effective_now=NOW)
    assert record is not None
    assert record.jti == "context-request-one"
    assert record.aud == AUDIENCE
    assert record.request_binding_digest == original_binding_digest
    with pytest.raises(ContractError) as caught:
        guard.consume(verified, effective_now=NOW)
    assert caught.value.error_code == "integrity_error"
    with pytest.raises(ContractError) as reflected_error:
        guard.consume(reflected, effective_now=NOW)
    assert reflected_error.value.error_code == "invalid_request"

    class ForeignVerifiedContext:
        pass

    with pytest.raises(ContractError, match="only a VerifiedContext"):
        guard.consume(ForeignVerifiedContext(), effective_now=NOW)
    unavailable = InMemoryReplayStore(unavailable=True)
    with pytest.raises(ContractError) as closed:
        ReplayGuard(unavailable).consume(verified, effective_now=NOW)
    assert closed.value.error_code == "unavailable"


def test_replay_rejects_same_jti_different_binding_and_persisted_restart_record() -> None:
    first_store = InMemoryReplayStore()
    guard = ReplayGuard(first_store)
    verified = validate_envelope(envelope())
    first_record = guard.consume(verified, effective_now=NOW)
    changed_envelope = envelope()
    changed_envelope["request_binding"]["body_digest"] = "sha256:" + "9" * 64
    changed_binding = validate_envelope(changed_envelope)
    with pytest.raises(ContractError) as caught:
        guard.consume(changed_binding, effective_now=NOW)
    assert caught.value.error_code == "integrity_error"
    restarted = InMemoryReplayStore(initial_records=[first_record.as_dict()])
    with pytest.raises(ContractError) as restarted_error:
        ReplayGuard(restarted).consume(verified, effective_now=NOW)
    assert restarted_error.value.error_code == "integrity_error"


def test_retry_uses_new_jti_with_same_idempotency_binding() -> None:
    store = InMemoryReplayStore()
    guard = ReplayGuard(store)
    first = validate_envelope(envelope())
    retried_envelope = envelope()
    retried_envelope["jti"] = "context-request-retry"
    retried = validate_envelope(retried_envelope)
    assert first.request_binding_digest == retried.request_binding_digest
    guard.consume(first, effective_now=NOW)
    guard.consume(retried, effective_now=NOW)
    assert {record.jti for record in store.records} == {"context-request-one", "context-request-retry"}


def test_public_replay_exemption_is_derived_from_verified_facts() -> None:
    public_effective = effective_action()
    public_effective["declared_category"] = "PUBLIC_NONSECURITY"
    public_effective["effective_category"] = "PUBLIC_NONSECURITY"
    public_effective["effective_max_stale_ms"] = 0
    public_effective["action_descriptor_digest"] = effective_action_digest(public_effective)
    caller_value = envelope()
    caller_value["authorization_scope"]["effective_freshness_class"] = "PUBLIC_NONSECURITY"
    caller_verified = validate_envelope(caller_value, effective_action=public_effective)
    caller_store = InMemoryReplayStore()
    assert ReplayGuard(caller_store).consume(caller_verified, effective_now=NOW) is None
    assert caller_store.records == ()

    end_user_value = envelope()
    end_user_value["actor"] = end_user_actor()
    end_user_value["authorization_scope"]["effective_freshness_class"] = "PUBLIC_NONSECURITY"
    end_user_verified = validate_envelope(end_user_value, effective_action=public_effective)
    end_user_store = InMemoryReplayStore()
    assert ReplayGuard(end_user_store).consume(end_user_verified, effective_now=NOW) is not None
    assert len(end_user_store.records) == 1


def test_nonce_owner_separates_purpose_and_from_replay_jti() -> None:
    nonce = "a" * 21 + "g"
    valid_until = NOW + timedelta(seconds=30)
    nonce_store = InMemoryNonceStore()
    nonce_store.consume(purpose="FENCE", nonce=nonce, valid_until=valid_until, effective_now=NOW)
    nonce_store.consume(purpose="PERMIT_ISSUE", nonce=nonce, valid_until=valid_until, effective_now=NOW)
    with pytest.raises(ContractError) as caught:
        nonce_store.consume(purpose="FENCE", nonce=nonce, valid_until=valid_until, effective_now=NOW)
    assert caught.value.error_code == "integrity_error"
    replay_store = InMemoryReplayStore()
    replay_store.consume(
        iss=ISSUER,
        aud=AUDIENCE,
        jti=nonce,
        request_binding_digest="sha256:" + "6" * 64,
        expires_at=NOW + timedelta(seconds=60),
        effective_now=NOW,
    )
    assert len(replay_store.records) == 1
    assert {record.purpose for record in nonce_store.records} == {"FENCE", "PERMIT_ISSUE"}
    with pytest.raises(ContractError, match="16..32"):
        nonce_store.consume(purpose="FENCE", nonce="short", valid_until=valid_until, effective_now=NOW)


def test_nonce_store_fails_closed_when_unavailable_or_at_expiry() -> None:
    nonce = "a" * 21 + "g"
    with pytest.raises(ContractError) as unavailable:
        InMemoryNonceStore(unavailable=True).consume(
            purpose="FENCE", nonce=nonce, valid_until=NOW + timedelta(seconds=1), effective_now=NOW
        )
    assert unavailable.value.error_code == "unavailable"
    with pytest.raises(ContractError):
        InMemoryNonceStore().consume(
            purpose="FENCE", nonce=nonce, valid_until=NOW, effective_now=NOW
        )


def test_async_record_is_signed_complete_fact_without_scope_digest() -> None:
    verified = validate_async(async_record(), current_actor=actor_context())
    assert verified.digest == async_record()["record_digest"]
    assert verified.scope_digest == authorization_scope_digest(
        scope(),
        effective_action=effective_action(),
        resource_descriptor=resource_descriptor(),
        declared_fields=["title", "owner_id"],
        expected_resource_instance_digest=INSTANCE_DIGEST,
        catalog_path=CATALOG,
    )
    invalid = async_record()
    invalid["scope_digest"] = verified.scope_digest
    with pytest.raises(ContractError, match="validation failed"):
        validate_async(invalid)


def test_async_record_rejects_signature_body_digest_and_semantic_tamper() -> None:
    original = async_record()

    body_tamper = copy.deepcopy(original)
    body_tamper["request_binding_digest"] = "sha256:" + "9" * 64
    with pytest.raises(ContractError) as body_error:
        validate_async(body_tamper)
    assert body_error.value.error_code == "integrity_error"

    digest_tamper = copy.deepcopy(original)
    digest_tamper["record_digest"] = "sha256:" + "9" * 64
    with pytest.raises(ContractError) as digest_error:
        validate_async(digest_tamper)
    assert digest_error.value.error_code == "integrity_error"

    wrong_owner = async_record()
    wrong_owner["original_workload_id"] = "workload-other"
    wrong_owner = resign_async(wrong_owner)
    with pytest.raises(ContractError) as owner_error:
        validate_async(wrong_owner)
    assert owner_error.value.error_code == "unauthenticated"

    expired = async_record()
    expired["original_not_after"] = "2024-01-01T00:00:09.000Z"
    expired = resign_async(expired)
    with pytest.raises(ContractError) as expired_error:
        validate_async(expired)
    assert expired_error.value.error_code == "forbidden"

    credential = async_record()
    credential["extensions"]["acme.async"] = {"bearer_token": "secret"}
    with pytest.raises(ContractError) as credential_error:
        validate_async(credential)
    assert credential_error.value.error_code == "invalid_request"

    other_kid = resign_async(async_record(), kid="other-record-key")
    with pytest.raises(ContractError) as kid_error:
        validate_async(other_kid)
    assert kid_error.value.error_code == "unauthenticated"


def test_async_record_rejects_raw_signature_tamper_and_wrong_protected_typ() -> None:
    tampered = async_record()
    segments = tampered["record_signatures"][0].split(".")
    signature = segments[2]
    segments[2] = ("A" if signature[0] != "A" else "B") + signature[1:]
    tampered["record_signatures"] = [".".join(segments)]
    with pytest.raises(ContractError) as caught:
        validate_async(tampered)
    assert caught.value.error_code in {"integrity_error", "unauthenticated"}

    wrong_typ = async_record()
    body = {
        key: copy.deepcopy(value)
        for key, value in wrong_typ.items()
        if key not in {"record_digest", "record_signatures"}
    }
    header = {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": "omni.foundation.async-context-record.v1",
        "kid": RECORD_KID,
        "typ": "omni-context-envelope+jws",
    }
    wrong_typ["record_signatures"] = [_sign_compact(header, canonicalize(body), PRIVATE_JWK)]
    with pytest.raises(ContractError, match="protected typ"):
        validate_async(wrong_typ)


def test_async_record_rejects_signature_payload_not_equal_to_body() -> None:
    value = async_record()
    header = {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": "omni.foundation.async-context-record.v1",
        "kid": RECORD_KID,
        "typ": "omni-async-context-record+jws",
    }
    value["record_signatures"] = [
        _sign_compact(header, canonicalize({"not": "the record body"}), PRIVATE_JWK)
    ]
    with pytest.raises(ContractError) as caught:
        validate_async(value)
    assert caught.value.error_code == "integrity_error"


def test_async_restore_rejects_tenant_and_identity_replacement() -> None:
    with pytest.raises(ContractError) as caught:
        validate_async(async_record(), current_actor=actor_context(tenant_id="tenant-b"))
    assert caught.value.error_code == "forbidden"


def test_async_verify_and_worker_restore_are_distinct_entry_points() -> None:
    record = async_record(actor=end_user_actor())
    verify_parameters = inspect.signature(verify_async_context_record).parameters
    restore_parameters = inspect.signature(restore_async_context_record).parameters
    assert "current_actor" not in verify_parameters
    assert "current_actor" in restore_parameters
    assert restore_parameters["current_actor"].default is inspect.Parameter.empty
    assert verify_async_context_record(
        record,
        trust_view=AsyncTrust(trust_fixture()),
        effective_action=effective_action(),
        resource_descriptor=resource_descriptor(),
        declared_fields=["title", "owner_id"],
        expected_original_workload_id=WORKLOAD,
        effective_now=NOW,
        expected_resource_instance_digest=INSTANCE_DIGEST,
        catalog_path=CATALOG,
    ).digest == record["record_digest"]


def test_async_restore_rejects_null_to_nonnull_session_delegation_and_assertion() -> None:
    record = async_record(actor=end_user_actor())
    current_session = end_user_actor()
    current_session["execution"]["session"]["session_revision"] = "8"
    current_session["execution_context_digest"] = execution_context_digest(current_session["execution"])

    assertion_actor, _ = actor_with_assertion("sha256:" + "8" * 64)
    for current in (current_session, delegation_actor(), assertion_actor):
        with pytest.raises(ContractError) as caught:
            validate_async(record, current_actor=current)
        assert caught.value.error_code == "forbidden"


def test_async_restore_requires_exact_non_null_session_delegation_and_assertion() -> None:
    for record_actor, current_actor in (
        (end_user_actor(), lambda: end_user_actor(session_state="REVOKED")),
        (delegation_actor(), lambda: delegation_actor(chain_state="REVOKED")),
        (actor_with_assertion("sha256:" + "8" * 64)[0], lambda: actor_with_assertion("sha256:" + "9" * 64)[0]),
    ):
        record = async_record(actor=record_actor)
        if record_actor["execution"]["assertion_reference"] is not None:
            record["assertion_digest"] = record_actor["execution"]["assertion_reference"]["assertion_digest"]
            record = resign_async(record)
        with pytest.raises(ContractError) as caught:
            validate_async(record, current_actor=current_actor())
        assert caught.value.error_code == "forbidden"


def test_async_end_user_requires_active_current_session() -> None:
    record = async_record(actor=end_user_actor())
    validate_async(record, current_actor=end_user_actor())
    with pytest.raises(ContractError) as caught:
        validate_async(record, current_actor=end_user_actor(session_state="REVOKED"))
    assert caught.value.error_code == "forbidden"


def test_async_end_user_cannot_swap_session_id_or_epoch() -> None:
    record = async_record(actor=end_user_actor())
    for field, value in (("session_id", "session-other"), ("session_epoch", "4")):
        current = end_user_actor()
        current["execution"]["session"][field] = value
        current["execution_context_digest"] = execution_context_digest(
            current["execution"]
        )
        with pytest.raises(ContractError) as caught:
            validate_async(record, current_actor=current)
        assert caught.value.error_code == "forbidden"


def test_actor_context_remains_s2_s3_closed() -> None:
    actor = actor_context()
    validate_actor_context(actor)
    duplicate = copy.deepcopy(actor)
    duplicate["principal_id"] = duplicate["principal_digest"]
    with pytest.raises(ContractError, match="validation failed"):
        validate_actor_context(duplicate)
