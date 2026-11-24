from __future__ import annotations

import base64
import copy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from joserfc import jws
from joserfc.errors import JoseError

from foundation_contract.context_envelope import (
    HTTPBody,
    InMemoryNonceStore,
    InMemoryReplayStore,
    ReplayGuard,
    VerifiedContext,
    VerifiedAuthorizationScope,
    async_context_record_digest,
    authorization_scope_digest,
    build_request_binding,
    normalize_request_uri,
    validate_action_invocation,
    verify_async_context_record,
    validate_authorization_scope,
    verify_context_envelope,
    validate_resource_facts,
    verify_request_binding,
    raw_envelope_digest,
    restore_async_context_record,
    sign_async_context_record,
    sign_context_envelope,
)
from foundation_contract.errors import ContractError
from foundation_contract.identity_context import (
    execution_context_digest,
    field_projection_digest,
    principal_context_digest,
    validate_actor_context,
)
from foundation_contract.jsonio import canonicalize, parse_json
from foundation_contract.manifest import effective_action_digest
from foundation_contract.workload_jws import JWS_REGISTRY, _private_jwk

REPO_ROOT = Path(__file__).resolve().parents[2]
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
    try:
        return jws.serialize_compact(header, payload, _private_jwk(PRIVATE_JWK), registry=JWS_REGISTRY)
    except (JoseError, TypeError, ValueError) as error:  # pragma: no cover - test fixture failure
        raise AssertionError("test JWS signing failed") from error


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
    principal_hash = principal_context_digest(principal_value, catalog_path=CATALOG)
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
        "execution_context_digest": execution_context_digest(execution, catalog_path=CATALOG),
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
    principal_hash = principal_context_digest(principal_value, catalog_path=CATALOG)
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
        "execution_context_digest": execution_context_digest(execution, catalog_path=CATALOG),
    }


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
    action["action_descriptor_digest"] = effective_action_digest(action, catalog_path=CATALOG)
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
        "field_projection_digest": field_projection_digest(projection_value, catalog_path=CATALOG),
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
    verify = verify_async_context_record if current_actor is None else restore_async_context_record
    return verify(
        value,
        trust_view=AsyncTrust(trust_fixture()),
        effective_action=effective_action(),
        resource_descriptor=resource_descriptor(),
        declared_fields=["title", "owner_id"],
        expected_original_workload_id=WORKLOAD,
        effective_now=NOW,
        **({"current_actor": current_actor} if current_actor is not None else {}),
        expected_resource_instance_digest=INSTANCE_DIGEST,
        catalog_path=CATALOG,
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


def test_verified_context_registry_is_authoritative_after_public_tamper() -> None:
    with pytest.raises(TypeError):
        VerifiedContext()

    verified = validate_envelope(envelope())
    store = InMemoryReplayStore()
    assert store.records == ()

    effective_view = verified.effective_action
    effective_view["effective_category"] = "PUBLIC_NONSECURITY"
    scope_view = verified.scope
    scope_view.value["effective_freshness_class"] = "PUBLIC_NONSECURITY"
    actor_view = verified.actor
    actor_view.value["principal"]["tenant_id"] = "tenant-forged"
    binding_view = verified.request_binding
    binding_view["uri"] = "https://forged.example.test/"
    object.__setattr__(verified, "payload", {"jti": "forged-jti"})
    object.__setattr__(verified, "raw_jws", "forged.jws.value")
    assert not hasattr(verified, "_VerifiedContext__snapshot")
    with pytest.raises(AttributeError):
        object.__setattr__(verified, "_VerifiedContext__snapshot", object())

    record = ReplayGuard(store).consume(verified, effective_now=NOW)
    assert record is not None
    assert record.jti == "context-request-one"
    assert len(store.records) == 1

    forged = object.__new__(VerifiedContext)
    for field in VerifiedContext.__slots__:
        if field != "__weakref__":
            object.__setattr__(forged, field, None)
    with pytest.raises(ContractError) as caught:
        ReplayGuard(InMemoryReplayStore()).consume(forged, effective_now=NOW)
    assert caught.value.error_code == "unauthenticated"


def test_registered_read_scope_cannot_be_replaced_with_self_reported_write() -> None:
    verified = validate_envelope(envelope())
    sealed_scope = verified.scope
    write_value = copy.deepcopy(scope())
    write_value["action"] = "urn:omni:action:documents:write"

    with pytest.raises(TypeError):
        replace(sealed_scope, value=write_value)
    object.__setattr__(sealed_scope, "value", write_value)
    assert not hasattr(sealed_scope, "_VerifiedAuthorizationScope__snapshot")
    with pytest.raises(AttributeError):
        object.__setattr__(sealed_scope, "_VerifiedAuthorizationScope__snapshot", object())

    write_invocation = invocation()
    write_invocation["action"] = "urn:omni:action:documents:write"
    with pytest.raises(ContractError) as changed_scope:
        validate_action_invocation(
            write_invocation,
            expected_scope=sealed_scope,
            effective_action=effective_action(),
            resource_descriptor=resource_descriptor(),
            declared_fields=["title", "owner_id"],
            catalog_path=CATALOG,
        )
    assert changed_scope.value.error_code == "context_mismatch"

    forged_scope = object.__new__(VerifiedAuthorizationScope)
    object.__setattr__(forged_scope, "value", write_value)
    object.__setattr__(forged_scope, "canonical", canonicalize(write_value))
    object.__setattr__(forged_scope, "digest", "sha256:" + "0" * 64)
    object.__setattr__(forged_scope, "provenance", "context_envelope")
    object.__setattr__(forged_scope, "raw_envelope_digest", verified.raw_envelope_digest)
    with pytest.raises(ContractError) as unregistered:
        validate_action_invocation(
            write_invocation,
            expected_scope=forged_scope,
            effective_action=effective_action(),
            resource_descriptor=resource_descriptor(),
            declared_fields=["title", "owner_id"],
            catalog_path=CATALOG,
        )
    assert unregistered.value.error_code == "invalid_request"


def test_verified_snapshot_prevents_continuation_parent_mutation() -> None:
    parent = validate_envelope(signed_envelope(), encode_payload=False)
    parent_raw_digest = parent.raw_envelope_digest
    parent_scope_digest = parent.scope.digest
    parent_scope = parent.scope.value
    parent_scope["not_after"] = "2024-01-01T00:00:01.000Z"
    parent_actor = parent.actor.value
    parent_actor["principal"]["tenant_id"] = "tenant-forged"
    object.__setattr__(parent, "payload", {"hop": 99})
    object.__setattr__(parent, "raw_envelope_digest", "sha256:" + "0" * 64)

    child_payload = envelope()
    child_payload["hop"] = 1
    child_payload["jti"] = "context-request-immutable-parent"
    child_payload["parent_envelope_digest"] = parent_raw_digest
    child_payload["authorization_scope"]["parent_scope_digest"] = parent_scope_digest
    child = validate_envelope(
        signed_envelope(child_payload),
        encode_payload=False,
        parent_context=parent,
    )
    assert child.payload["parent_envelope_digest"] == parent_raw_digest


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


def test_envelope_jws_rejects_nonactive_session_and_delegation_refs() -> None:
    session_env = envelope()
    session_env["actor"] = end_user_actor(session_state="REVOKED")
    with pytest.raises(ContractError) as session_error:
        validate_envelope(signed_envelope(session_env), encode_payload=False)
    assert session_error.value.error_code == "forbidden"

    delegation_env = envelope()
    delegation_actor = end_user_actor()
    delegation_actor["execution"]["delegation"] = {
        "root_delegation_id": "delegation-root",
        "leaf_delegation_id": "delegation-leaf",
        "leaf_grant_digest": "sha256:" + "6" * 64,
        "remaining_depth": 0,
        "chain_digest": "sha256:" + "7" * 64,
        "chain_refs": [
            {
                "delegation_id": "delegation-leaf",
                "delegation_revision": "1",
                "state": "REVOKED",
            }
        ],
    }
    delegation_actor["execution_context_digest"] = execution_context_digest(
        delegation_actor["execution"], catalog_path=CATALOG
    )
    delegation_env["actor"] = delegation_actor
    with pytest.raises(ContractError) as delegation_error:
        validate_envelope(signed_envelope(delegation_env), encode_payload=False)
    assert delegation_error.value.error_code == "forbidden"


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


def test_context_continuation_compares_assertion_reference_and_delegation_null() -> None:
    parent_payload = envelope()
    parent_actor = end_user_actor()
    first_reference = {
        "actor_issuer": "https://issuer.actor.example.test",
        "actor_issuer_key_thumbprint": "A" * 43,
        "assertion_digest": "sha256:" + "1" * 64,
    }
    parent_actor["execution"]["assertion_reference"] = first_reference
    parent_actor["execution_context_digest"] = execution_context_digest(
        parent_actor["execution"], catalog_path=CATALOG
    )
    parent_payload["actor"] = parent_actor
    parent_payload["assertion_digest"] = first_reference["assertion_digest"]
    parent = validate_envelope(signed_envelope(parent_payload), encode_payload=False)

    ref_child_payload = copy.deepcopy(parent_payload)
    ref_child_payload["hop"] = 1
    ref_child_payload["jti"] = "context-request-ref-child"
    ref_child_payload["parent_envelope_digest"] = parent.raw_envelope_digest
    ref_child_payload["authorization_scope"]["parent_scope_digest"] = parent.scope.digest
    second_reference = {**first_reference, "assertion_digest": "sha256:" + "2" * 64}
    ref_child_payload["actor"]["execution"]["assertion_reference"] = second_reference
    ref_child_payload["actor"]["execution_context_digest"] = execution_context_digest(
        ref_child_payload["actor"]["execution"], catalog_path=CATALOG
    )
    ref_child_payload["assertion_digest"] = second_reference["assertion_digest"]
    with pytest.raises(ContractError, match="assertion reference") as ref_error:
        validate_envelope(
            signed_envelope(ref_child_payload),
            encode_payload=False,
            parent_context=parent,
        )
    assert ref_error.value.error_code == "forbidden"

    null_parent_payload = envelope()
    null_parent_payload["actor"] = end_user_actor()
    null_parent = validate_envelope(signed_envelope(null_parent_payload), encode_payload=False)
    delegation_child_payload = copy.deepcopy(null_parent_payload)
    delegation_child_payload["hop"] = 1
    delegation_child_payload["jti"] = "context-request-delegation-child"
    delegation_child_payload["parent_envelope_digest"] = null_parent.raw_envelope_digest
    delegation_child_payload["authorization_scope"]["parent_scope_digest"] = null_parent.scope.digest
    delegation_child_payload["actor"]["execution"]["delegation"] = {
        "root_delegation_id": "delegation-root",
        "leaf_delegation_id": "delegation-leaf",
        "leaf_grant_digest": "sha256:" + "3" * 64,
        "remaining_depth": 0,
        "chain_digest": "sha256:" + "4" * 64,
        "chain_refs": [{
            "delegation_id": "delegation-leaf",
            "delegation_revision": "1",
            "state": "ACTIVE",
        }],
    }
    delegation_child_payload["actor"]["execution_context_digest"] = execution_context_digest(
        delegation_child_payload["actor"]["execution"], catalog_path=CATALOG
    )
    with pytest.raises(ContractError, match="adds delegation") as delegation_error:
        validate_envelope(
            signed_envelope(delegation_child_payload),
            encode_payload=False,
            parent_context=null_parent,
        )
    assert delegation_error.value.error_code == "forbidden"


def test_first_hop_requires_null_parent_scope_digest() -> None:
    payload = envelope()
    payload["authorization_scope"]["parent_scope_digest"] = "sha256:" + "9" * 64
    with pytest.raises(ContractError, match="parent_scope_digest must be null"):
        validate_envelope(payload)


def test_forged_http_body_digest_is_rejected() -> None:
    raw = b"body-with-forged-digest"
    canonical = HTTPBody.create(raw, content_type="application/octet-stream")
    forged = HTTPBody.create(raw, content_type="application/octet-stream")
    object.__setattr__(forged, "_HTTPBody__raw", b"different-private-body")
    object.__setattr__(forged, "digest", "sha256:" + "0" * 64)
    with pytest.raises(ContractError) as caught:
        build_request_binding(
            method="POST",
            uri="https://api.example.test/v1/documents",
            body=forged,
            semantic_headers={"content-type": ["application/octet-stream"]},
            operation_digest=OPERATION_DIGEST,
            catalog_path=CATALOG,
        )
    assert caught.value.error_code == "integrity_error"
    assert canonical.digest != forged.digest


@pytest.mark.parametrize(
    "secret_value",
    [
        "prefix Bearer abc.def",
        "metadata; cookie=session-secret",
        "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.signature",
        "-----BEGIN PRIVATE KEY----- MIIE",
    ],
)
def test_semantic_header_values_reject_embedded_credentials(secret_value: str) -> None:
    with pytest.raises(ContractError):
        build_request_binding(
            method="GET",
            uri="https://api.example.test/v1/documents",
            body=HTTPBody.create(b""),
            semantic_headers={"accept": [secret_value]},
            operation_digest=OPERATION_DIGEST,
            catalog_path=CATALOG,
        )


@pytest.mark.parametrize(
    "header_name",
    [
        "x-auth-token",
        "x-access-token",
        "x-api-token",
        "x-auth-secret",
        "x-credential",
        "authorization_scope",
        "token_id_digest",
    ],
)
def test_semantic_header_names_reject_authentication_semantics(header_name: str) -> None:
    with pytest.raises(ContractError) as caught:
        build_request_binding(
            method="GET",
            uri="https://api.example.test/v1/documents",
            body=HTTPBody.create(b""),
            semantic_headers={header_name: ["opaque-secret"]},
            operation_digest=OPERATION_DIGEST,
            catalog_path=CATALOG,
        )
    assert caught.value.error_code == "invalid_request"


@pytest.mark.parametrize(
    "field_name",
    ["privateKey", "token", "raw_token", "opaque_token", "accessToken", "refreshToken"],
)
def test_extension_credential_aliases_are_rejected_before_signing(field_name: str) -> None:
    payload = envelope()
    payload["extensions"]["acme.context"] = {field_name: "opaque-secret"}
    with pytest.raises(ContractError) as caught:
        sign_context_envelope(payload, private_key_jwk=PRIVATE_JWK, kid=CONTEXT_KID, catalog_path=CATALOG)
    assert caught.value.error_code == "invalid_request"

    record = async_record()
    record["extensions"]["acme.async"] = {field_name: "opaque-secret"}
    with pytest.raises(ContractError) as record_error:
        async_context_record_digest(record, catalog_path=CATALOG)
    assert record_error.value.error_code == "invalid_request"


def test_structural_authorization_scope_name_is_not_mistaken_for_a_credential() -> None:
    verified = validate_envelope(envelope())
    assert verified.scope.value["schema"] == "omni.foundation.authorization-scope.v1"


@pytest.mark.parametrize("field_name", ["authorization_scope", "token_id_digest"])
def test_structural_credential_names_are_allowed_only_at_real_schema_paths(field_name: str) -> None:
    from foundation_contract.context_envelope import _credential_guard

    _credential_guard(
        {"verification_evidence": {"token_id_digest": "sha256:" + "1" * 64}},
        path=("ActorAssertion",),
    )
    _credential_guard(
        {"token_id_digest": "sha256:" + "1" * 64},
        path=("ActorAssertionVerificationEvidence",),
    )

    payload = envelope()
    payload["extensions"]["acme.context"] = {field_name: "opaque-secret"}
    with pytest.raises(ContractError) as envelope_error:
        sign_context_envelope(
            payload,
            private_key_jwk=PRIVATE_JWK,
            kid=CONTEXT_KID,
            catalog_path=CATALOG,
        )
    assert envelope_error.value.error_code == "invalid_request"

    record = async_record()
    record["extensions"]["acme.async"] = {field_name: "opaque-secret"}
    with pytest.raises(ContractError) as record_error:
        async_context_record_digest(record, catalog_path=CATALOG)
    assert record_error.value.error_code == "invalid_request"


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


def test_schema_valid_numeric_date_overflow_is_a_contract_error() -> None:
    payload = envelope()
    payload["iat"] = 253402300680
    payload["nbf"] = 253402300680
    payload["exp"] = 253402300800
    payload["not_after"] = "9999-12-31T23:59:59.000Z"
    raw = unchecked_compact(
        canonicalize(payload),
        typ="omni-context-envelope+jws",
        domain="omni.foundation.context-envelope.v1",
    )
    with pytest.raises(ContractError) as caught:
        validate_envelope(raw, encode_payload=False, enforce_time=False)
    assert caught.value.error_code == "invalid_request"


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


def test_action_invocation_uses_verified_scope_provenance_and_rejects_attribute_tamper() -> None:
    verified = validate_envelope(envelope())
    arguments = dict(
        expected_scope=verified.scope,
        effective_action=effective_action(),
        resource_descriptor=resource_descriptor(),
        declared_fields=["title", "owner_id"],
        catalog_path=CATALOG,
    )
    assert verified.scope.provenance == "context_envelope"
    assert verified.scope.raw_envelope_digest == verified.raw_envelope_digest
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


def test_action_invocation_rejects_plain_or_forged_scope_seals() -> None:
    arguments = dict(
        effective_action=effective_action(),
        resource_descriptor=resource_descriptor(),
        declared_fields=["title", "owner_id"],
        catalog_path=CATALOG,
    )
    with pytest.raises(TypeError):
        VerifiedAuthorizationScope()
    forged = object.__new__(VerifiedAuthorizationScope)
    for submitted in (scope(), forged):
        with pytest.raises(ContractError) as caught:
            validate_action_invocation(invocation(), expected_scope=submitted, **arguments)
        assert caught.value.error_code == "invalid_request"


def test_verified_read_envelope_cannot_authorize_self_reported_write_invocation() -> None:
    verified_read = validate_envelope(envelope())
    self_reported_write = invocation()
    self_reported_write["action"] = "urn:omni:action:documents:write"
    with pytest.raises(ContractError) as caught:
        validate_action_invocation(
            self_reported_write,
            expected_scope=verified_read.scope,
            effective_action=effective_action(),
            resource_descriptor=resource_descriptor(),
            declared_fields=["title", "owner_id"],
            catalog_path=CATALOG,
        )
    assert caught.value.error_code == "context_mismatch"


def test_scope_attenuation_cannot_change_resource_action_or_widen_fields() -> None:
    from foundation_contract.context_envelope import attenuate_authorization_scope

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
    expanded["field_projection_digest"] = field_projection_digest(expanded["field_projection"], catalog_path=CATALOG)
    with pytest.raises(ContractError, match="widens field"):
        attenuate_authorization_scope(parent, expanded, **arguments)
    extended = copy.deepcopy(child)
    extended["not_after"] = "2024-01-01T00:01:21.000Z"
    with pytest.raises(ContractError, match="extends deadline"):
        attenuate_authorization_scope(parent, extended, **arguments)


def test_scope_attenuation_rejects_every_binding_or_permission_expansion() -> None:
    from foundation_contract.context_envelope import attenuate_authorization_scope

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
    for uri in (
        "https://api.example.test/v1/doc?a=1&a=2",
        "https://api.example.test/v1/doc?a=1&&b=2",
        "https://user@api.example.test/v1/doc",
        "https://api.example.test/v1/a/%2e%2e/doc",
        "https://api.example.test/v1/doc#fragment",
        "https://api.example.test/v1/doc?",
        "https://api.example.test/v1/doc with space",
        "https://api.example.test/v1/doc\twith-tab",
        "https://api.example.test/v1/doc\nwith-newline",
        "https://api.example.test:0/v1/doc",
        "https://api.example.test:/v1/doc",
        "https://api.example.test:65536/v1/doc",
        "https:///v1/doc",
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


def test_request_binding_hashes_raw_body_and_rejects_header_or_body_tamper() -> None:
    body = HTTPBody.create(b'{"n":1}', content_type="application/json")
    headers = {**semantic_headers(), "content-type": ["application/json"]}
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


def test_http_body_repr_never_leaks_raw_bytes() -> None:
    raw = b"RAW_BODY_SECRET_MARKER:do-not-print"
    body = HTTPBody.create(raw, content_type="application/octet-stream")
    rendered = repr(body)
    assert "RAW_BODY_SECRET_MARKER" not in rendered
    assert "do-not-print" not in rendered
    assert body.byte_length == len(raw)
    assert f"byte_length={len(raw)}" in rendered
    assert body.digest in rendered
    assert "content_type='application/octet-stream'" in rendered
    assert not hasattr(body, "raw")
    assert all(not (name == "raw" or (isinstance(member, property) and name == "raw")) for name, member in vars(HTTPBody).items())


def test_http_body_size_boundary_is_enforced() -> None:
    max_size = 16 * 1024 * 1024
    raw = b"x" * max_size
    body = HTTPBody.create(raw, content_type="application/octet-stream")
    assert body.byte_length == max_size
    assert "x" * 64 not in repr(body)

    with pytest.raises(ContractError) as caught:
        HTTPBody.create(raw + b"x", content_type="application/octet-stream")
    assert caught.value.error_code == "invalid_request"
    assert str(max_size) in str(caught.value)


def test_http_body_content_type_machine_limit_and_nonexposing_storage() -> None:
    boundary = "application/" + "a" * (256 - len("application/"))
    assert HTTPBody.create(b"", content_type=boundary).content_type == boundary
    too_long = "application/" + "a" * 1014
    assert len(too_long) == 1026
    with pytest.raises(ContractError) as caught:
        HTTPBody.create(b"x", content_type=too_long)
    assert caught.value.error_code == "invalid_request"
    body = HTTPBody.create(b"RAW_BODY_SECRET_MARKER", content_type="application/octet-stream")
    assert body.byte_length == len(b"RAW_BODY_SECRET_MARKER")
    assert not hasattr(body, "raw")


def test_replay_owner_is_exact_and_local_read_always_consumes() -> None:
    store = InMemoryReplayStore()
    guard = ReplayGuard(store)
    verified = validate_envelope(envelope())
    guard.consume(verified, effective_now=NOW)
    with pytest.raises(ContractError) as caught:
        guard.consume(verified, effective_now=NOW)
    assert caught.value.error_code == "integrity_error"
    other_audience_payload = envelope()
    other_audience_payload["aud"] = [AUDIENCE, "https://other.example.test"]
    other_audience = validate_envelope(
        other_audience_payload,
        expected_audience="https://other.example.test",
    )
    guard.consume(other_audience, effective_now=NOW)
    assert {(record.aud, record.jti) for record in store.records} == {
        (AUDIENCE, "context-request-one"),
        ("https://other.example.test", "context-request-one"),
    }
    unavailable = InMemoryReplayStore(unavailable=True)
    with pytest.raises(ContractError) as closed:
        ReplayGuard(unavailable).consume(verified, effective_now=NOW)
    assert closed.value.error_code == "unavailable"


def test_replay_rejects_same_jti_different_binding_and_persisted_restart_record() -> None:
    first_store = InMemoryReplayStore()
    guard = ReplayGuard(first_store)
    verified = validate_envelope(envelope())
    first_record = guard.consume(verified, effective_now=NOW)
    different_payload = envelope()
    different_payload["request_binding"] = build_request_binding(
        method="GET",
        uri="https://api.example.test/v1/documents?z=1&a=2",
        body=HTTPBody.create(b""),
        semantic_headers={"accept": ["text/plain"]},
        operation_digest=OPERATION_DIGEST,
        catalog_path=CATALOG,
    )
    different_binding = validate_envelope(different_payload)
    with pytest.raises(ContractError) as caught:
        guard.consume(different_binding, effective_now=NOW)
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
    public_effective["action_descriptor_digest"] = effective_action_digest(public_effective, catalog_path=CATALOG)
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
    wrong_typ["record_signatures"] = [
        jws.serialize_compact(
            header,
            canonicalize(body),
            _private_jwk(PRIVATE_JWK),
            registry=JWS_REGISTRY,
        )
    ]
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
        jws.serialize_compact(
            header,
            canonicalize({"not": "the record body"}),
            _private_jwk(PRIVATE_JWK),
            registry=JWS_REGISTRY,
        )
    ]
    with pytest.raises(ContractError) as caught:
        validate_async(value)
    assert caught.value.error_code == "integrity_error"


def test_async_restore_rejects_tenant_and_identity_replacement() -> None:
    with pytest.raises(ContractError) as caught:
        validate_async(async_record(), current_actor=actor_context(tenant_id="tenant-b"))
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
            current["execution"], catalog_path=CATALOG
        )
        with pytest.raises(ContractError) as caught:
            validate_async(record, current_actor=current)
        assert caught.value.error_code == "forbidden"


def test_async_pure_verification_is_separate_from_current_actor_restore() -> None:
    record = async_record(actor=end_user_actor())
    verified = validate_async(record)
    assert verified.record["actor"]["execution"]["session"] is not None
    restored = validate_async(record, current_actor=end_user_actor())
    assert restored.digest == verified.digest
    with pytest.raises(TypeError):
        restore_async_context_record(record)  # type: ignore[call-arg]


def test_async_restore_rejects_changed_session_revision() -> None:
    record = async_record(actor=end_user_actor())
    current = end_user_actor()
    current["execution"]["session"]["session_revision"] = "8"
    current["execution_context_digest"] = execution_context_digest(
        current["execution"], catalog_path=CATALOG
    )
    with pytest.raises(ContractError, match="original session") as caught:
        validate_async(record, current_actor=current)
    assert caught.value.error_code == "forbidden"


def test_async_restore_rejects_null_to_nonnull_delegation_and_assertion() -> None:
    record = async_record(actor=end_user_actor())
    delegation_actor = end_user_actor()
    delegation_actor["execution"]["delegation"] = {
        "root_delegation_id": "delegation-root",
        "leaf_delegation_id": "delegation-leaf",
        "leaf_grant_digest": "sha256:" + "6" * 64,
        "remaining_depth": 0,
        "chain_digest": "sha256:" + "7" * 64,
        "chain_refs": [{
            "delegation_id": "delegation-leaf",
            "delegation_revision": "1",
            "state": "ACTIVE",
        }],
    }
    delegation_actor["execution_context_digest"] = execution_context_digest(
        delegation_actor["execution"], catalog_path=CATALOG
    )
    with pytest.raises(ContractError, match="adds delegation") as delegation_error:
        validate_async(record, current_actor=delegation_actor)
    assert delegation_error.value.error_code == "forbidden"

    assertion_actor = end_user_actor()
    assertion_actor["execution"]["assertion_reference"] = {
        "actor_issuer": "https://issuer.actor.example.test",
        "actor_issuer_key_thumbprint": "A" * 43,
        "assertion_digest": "sha256:" + "8" * 64,
    }
    assertion_actor["execution_context_digest"] = execution_context_digest(
        assertion_actor["execution"], catalog_path=CATALOG
    )
    with pytest.raises(ContractError, match="adds assertion") as assertion_error:
        validate_async(record, current_actor=assertion_actor)
    assert assertion_error.value.error_code == "forbidden"


def test_async_restore_requires_bidirectional_presence() -> None:
    delegation_actor = end_user_actor()
    delegation_actor["execution"]["delegation"] = {
        "root_delegation_id": "delegation-root",
        "leaf_delegation_id": "delegation-leaf",
        "leaf_grant_digest": "sha256:" + "6" * 64,
        "remaining_depth": 0,
        "chain_digest": "sha256:" + "7" * 64,
        "chain_refs": [{
            "delegation_id": "delegation-leaf",
            "delegation_revision": "1",
            "state": "ACTIVE",
        }],
    }
    delegation_actor["execution_context_digest"] = execution_context_digest(
        delegation_actor["execution"], catalog_path=CATALOG
    )
    record = async_record(actor=delegation_actor)
    with pytest.raises(ContractError, match="removed delegation"):
        validate_async(record, current_actor=end_user_actor())

    depth_one_actor = copy.deepcopy(delegation_actor)
    depth_one_actor["execution"]["delegation"]["remaining_depth"] = 1
    depth_one_actor["execution_context_digest"] = execution_context_digest(
        depth_one_actor["execution"], catalog_path=CATALOG
    )
    depth_one_record = async_record(actor=depth_one_actor)
    with pytest.raises(ContractError, match="changes delegation"):
        validate_async(depth_one_record, current_actor=delegation_actor)

    assertion_actor = end_user_actor()
    assertion_actor["execution"]["assertion_reference"] = {
        "actor_issuer": "https://issuer.actor.example.test",
        "actor_issuer_key_thumbprint": "A" * 43,
        "assertion_digest": "sha256:" + "8" * 64,
    }
    assertion_actor["execution_context_digest"] = execution_context_digest(
        assertion_actor["execution"], catalog_path=CATALOG
    )
    assertion_record = async_record(actor=end_user_actor())
    assertion_record["actor"] = assertion_actor
    assertion_record["assertion_digest"] = assertion_actor["execution"]["assertion_reference"]["assertion_digest"]
    assertion_record = resign_async(assertion_record)
    with pytest.raises(ContractError, match="replaces assertion"):
        validate_async(assertion_record, current_actor=end_user_actor())


def test_actor_context_remains_s2_s3_closed() -> None:
    actor = actor_context()
    validate_actor_context(actor, catalog_path=CATALOG)
    duplicate = copy.deepcopy(actor)
    duplicate["principal_id"] = duplicate["principal_digest"]
    with pytest.raises(ContractError, match="validation failed"):
        validate_actor_context(duplicate, catalog_path=CATALOG)
