from __future__ import annotations

import copy
from datetime import datetime, timezone
from pathlib import Path

import pytest

from foundation_contract.errors import ContractError
from foundation_contract.identity_context import (
    actor_assertion_digest,
    execution_context_digest,
    external_subject_digest,
    field_projection_digest,
    principal_context_digest,
    principal_context_material,
    sign_actor_assertion,
    sign_delegation_grant,
    validate_actor_context,
    validate_delegation_chain,
    verify_actor_assertion,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
CATALOG = REPO_ROOT / "contract/generated/catalog.json"
NOW = datetime(2026, 1, 1, 0, 0, 10, tzinfo=timezone.utc)
AUDIENCE = "https://api.example.test/foundation"
PUBLIC_JWK = {
    "kty": "OKP",
    "crv": "Ed25519",
    "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
}
PRIVATE_JWK = {
    **PUBLIC_JWK,
    "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
}
SECOND_PUBLIC_JWK = {
    "kty": "OKP",
    "crv": "Ed25519",
    "x": "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
}
SECOND_PRIVATE_JWK = {
    **SECOND_PUBLIC_JWK,
    "d": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
}


class ActorTrust:
    def get_actor_assertion_key(self, kid: str, *, issuer: str, effective_now: datetime):
        assert kid == "identity-actor-test1"
        assert issuer == "https://issuer.actor.example.test"
        assert effective_now == NOW
        return PUBLIC_JWK


class DelegationTrust:
    def __init__(self, entries: dict[str, tuple[str, dict[str, str], str, str]]):
        self.entries = entries

    def get_delegation_proof_key(self, kid: str, *, issuer: str, effective_now: datetime):
        expected_issuer, public_jwk, signer_principal, signer_workload = self.entries[kid]
        if issuer != expected_issuer:
            raise ContractError("unauthenticated", "delegation issuer is not registered")
        assert effective_now == NOW
        return public_jwk, signer_principal, signer_workload


def principal(*, org_ids: list[str] | None = None) -> dict:
    return {
        "schema": "omni.foundation.principal-context.v1",
        "contract_version": "1.0",
        "tenant_id": "tenant-a",
        "caller_id": "caller-web",
        "actor_kind": "END_USER",
        "client": {"client_id": "client-portal", "mapping_id": "mapping-alice"},
        "end_user": {
            "user_id": "user-alice",
            "membership_id": "membership-alice",
            "org_unit_ids": org_ids if org_ids is not None else ["org-b", "org-a"],
        },
        "extensions": {"acme.identity": {"region": "cn"}},
    }


def execution(principal_digest: str, *, session_id: str = "session-one", extensions: dict | None = None) -> dict:
    return {
        "schema": "omni.foundation.execution-context.v1",
        "contract_version": "1.0",
        "principal_digest": principal_digest,
        "session": {
            "session_id": session_id,
            "session_epoch": "3",
            "session_revision": "7",
            "state": "ACTIVE",
        },
        "delegation": None,
        "assertion_reference": None,
        "identity_revision": "11",
        "identity_epoch": "2",
        "extensions": extensions if extensions is not None else {"acme.execution": {"mode": "web"}},
    }


def assertion_body(principal_value: dict) -> dict:
    principal_hash = principal_context_digest(principal_value, catalog_path=CATALOG)
    facts = {
        "schema": "omni.foundation.assertion-execution-facts.v1",
        "contract_version": "1.0",
        "principal_digest": principal_hash,
        "session": {
            "session_id": "session-one",
            "session_epoch": "3",
            "session_revision": "7",
            "state": "ACTIVE",
        },
        "delegation": None,
        "identity_revision": "11",
        "identity_epoch": "2",
        "extensions": {"acme.execution": {"mode": "web"}},
    }
    subject = external_subject_digest(
        {"issuer": "https://login.example.test", "subject": "alice"},
        catalog_path=CATALOG,
    )
    return {
        "schema": "omni.foundation.actor-assertion.v1",
        "contract_version": "1.0",
        "assertion_id": "assertion-alice",
        "issuer": "https://issuer.actor.example.test",
        "audience": [AUDIENCE],
        "actor": {
            "schema": "omni.foundation.assertion-actor-context.v1",
            "contract_version": "1.0",
            "principal": principal_value,
            "execution_facts": facts,
            "principal_digest": principal_hash,
        },
        "issued_at": "2026-01-01T00:00:00.000Z",
        "not_before": "2026-01-01T00:00:00.000Z",
        "expires_at": "2026-01-01T00:01:00.000Z",
        "verification_evidence": {
            "method": "OIDC_USER",
            "verified_at": "2026-01-01T00:00:05.000Z",
            "issuer": "https://login.example.test",
            "subject_digest": subject,
            "auth_time": "2025-12-31T23:59:00.000Z",
            "key_thumbprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "token_id_digest": "sha256:" + "2" * 64,
            "source_request_id": "0123456789abcdef0123456789abcdef",
            "evidence_extensions": {},
        },
    }


def signed_assertion() -> dict:
    return sign_actor_assertion(
        assertion_body(principal()),
        private_key_jwk=PRIVATE_JWK,
        kid="identity-actor-test1",
        typ="omni-foundation-actor-assertion+jws",
        catalog_path=CATALOG,
    )


def test_principal_is_stable_across_session_and_org_order() -> None:
    first = principal(org_ids=["org-b", "org-a"])
    second = principal(org_ids=["org-a", "org-b"])
    assert principal_context_digest(first, catalog_path=CATALOG) == principal_context_digest(second, catalog_path=CATALOG)
    hash_value = principal_context_digest(first, catalog_path=CATALOG)
    assert execution_context_digest(execution(hash_value, session_id="session-one"), catalog_path=CATALOG) != execution_context_digest(
        execution(hash_value, session_id="session-two"), catalog_path=CATALOG
    )


def test_principal_rejects_actor_kind_and_raw_credentials() -> None:
    invalid = principal()
    invalid["actor_kind"] = "SERVER_SESSION"
    with pytest.raises(ContractError):
        principal_context_digest(invalid, catalog_path=CATALOG)
    invalid = principal()
    invalid["extensions"]["acme.identity"]["access_token"] = "Bearer secret"
    with pytest.raises(ContractError, match="forbidden credential"):
        principal_context_digest(invalid, catalog_path=CATALOG)


def test_extension_array_order_is_opaque_and_preserved() -> None:
    first = copy.deepcopy(principal())
    first["extensions"] = {"acme.identity": {"audience": ["z", "a"], "fields": ["owner", "id"]}}
    second = copy.deepcopy(first)
    second["extensions"]["acme.identity"]["audience"] = ["a", "z"]
    second["extensions"]["acme.identity"]["fields"] = ["id", "owner"]
    first_material = principal_context_material(first, catalog_path=CATALOG)
    assert principal_context_digest(second, catalog_path=CATALOG) != first_material.digest
    assert b'["z","a"]' in first_material.canonical
    assert b'["owner","id"]' in first_material.canonical


def test_actor_context_binds_complete_digests_and_null_rules() -> None:
    p = principal()
    p_hash = principal_context_digest(p, catalog_path=CATALOG)
    e = execution(p_hash)
    actor = {
        "schema": "omni.foundation.actor-context.v1",
        "contract_version": "1.0",
        "principal": p,
        "execution": e,
        "principal_digest": p_hash,
        "execution_context_digest": execution_context_digest(e, catalog_path=CATALOG),
    }
    validate_actor_context(actor, catalog_path=CATALOG)
    broken = copy.deepcopy(actor)
    broken["execution"]["extensions"]["acme.execution"]["mode"] = "changed"
    with pytest.raises(ContractError, match="execution digest"):
        validate_actor_context(broken, catalog_path=CATALOG)
    caller_only = copy.deepcopy(actor)
    caller_only["principal"]["actor_kind"] = "CALLER_ONLY"
    caller_only["principal"]["end_user"] = None
    caller_only["principal_digest"] = principal_context_digest(caller_only["principal"], catalog_path=CATALOG)
    caller_only["execution"]["principal_digest"] = caller_only["principal_digest"]
    caller_only["execution_context_digest"] = execution_context_digest(caller_only["execution"], catalog_path=CATALOG)
    with pytest.raises(ContractError, match="CALLER_ONLY"):
        validate_actor_context(caller_only, catalog_path=CATALOG)
    null_caller = copy.deepcopy(caller_only)
    null_caller["execution"]["session"] = None
    null_caller["execution"]["identity_revision"] = "11"
    null_caller["execution_context_digest"] = execution_context_digest(null_caller["execution"], catalog_path=CATALOG)
    validate_actor_context(null_caller, catalog_path=CATALOG)


def test_actor_assertion_verify_builds_reference_from_actual_key() -> None:
    assertion = signed_assertion()
    result = verify_actor_assertion(
        assertion,
        trust_view=ActorTrust(),
        expected_issuer="https://issuer.actor.example.test",
        expected_audiences=[AUDIENCE],
        effective_now=NOW,
        catalog_path=CATALOG,
    )
    assert result.reference["assertion_digest"] == actor_assertion_digest(assertion, catalog_path=CATALOG)
    assert len(result.reference["actor_issuer_key_thumbprint"]) == 43
    assert result.execution["assertion_reference"] == result.reference
    assert result.actor_context["execution_context_digest"] == result.execution_digest
    assert "assertion_digest" not in assertion
    assert "assertion_reference" not in assertion["actor"]["execution_facts"]


@pytest.mark.parametrize("field", ["issuer", "assertion_id"])
def test_actor_assertion_rejects_payload_or_issuer_substitution(field: str) -> None:
    assertion = signed_assertion()
    assertion[field] = assertion[field] + "-changed"
    with pytest.raises(ContractError):
        verify_actor_assertion(
            assertion,
            trust_view=ActorTrust(),
            expected_issuer="https://issuer.actor.example.test",
            expected_audiences=[AUDIENCE],
            effective_now=NOW,
            catalog_path=CATALOG,
        )


def test_actor_assertion_rejects_duplicate_identity_and_secrets() -> None:
    body = assertion_body(principal())
    body["actor"]["execution_facts"]["assertion_reference"] = body["actor"]["principal_digest"]
    with pytest.raises(ContractError):
        sign_actor_assertion(
            body,
            private_key_jwk=PRIVATE_JWK,
            kid="identity-actor-test1",
            typ="omni-foundation-actor-assertion+jws",
            catalog_path=CATALOG,
        )
    body = assertion_body(principal())
    body["access_token"] = "Bearer raw"
    with pytest.raises(ContractError):
        sign_actor_assertion(
            body,
            private_key_jwk=PRIVATE_JWK,
            kid="identity-actor-test1",
            typ="omni-foundation-actor-assertion+jws",
            catalog_path=CATALOG,
        )


def test_caller_only_actor_assertion_is_rejected_by_both_sign_and_body_digest() -> None:
    caller = principal()
    caller["actor_kind"] = "CALLER_ONLY"
    caller["end_user"] = None
    caller_hash = principal_context_digest(caller, catalog_path=CATALOG)
    body = assertion_body(caller)
    body["actor"]["execution_facts"]["session"] = None
    body["actor"]["execution_facts"]["delegation"] = None
    body["verification_evidence"]["method"] = "WORKLOAD"
    with pytest.raises(ContractError, match="CALLER_ONLY"):
        sign_actor_assertion(
            body,
            private_key_jwk=PRIVATE_JWK,
            kid="identity-actor-test1",
            typ="omni-foundation-actor-assertion+jws",
            catalog_path=CATALOG,
        )
    assert caller_hash == body["actor"]["principal_digest"]
    assert caller_hash == body["actor"]["principal_digest"]
    with pytest.raises(ContractError, match="CALLER_ONLY"):
        actor_assertion_digest({**body, "signatures": ["AA.AA.AA"]}, catalog_path=CATALOG)


def delegation_body(*, delegation_id: str, parent: str | None, grantor: str, delegate_workload: str, delegate: str, fields: list[str] | None) -> dict:
    projection = None if fields is None else {"fields": fields}
    return {
        "schema": "omni.foundation.delegation-grant.v1",
        "contract_version": "1.0",
        "tenant_id": "tenant-a",
        "caller_id": "caller-web",
        "delegation_id": delegation_id,
        "parent_delegation_id": parent,
        "grantor_principal_digest": grantor,
        "issuer": "https://issuer.actor.example.test",
        "delegate_workload_id": delegate_workload,
        "delegate_principal_digest": delegate,
        "audience": [AUDIENCE],
        "allowed_actions": ["urn:omni:action:foundation:read", "urn:omni:action:foundation:list"],
        "allowed_resource_types": ["urn:omni:resource:acme.report:report"],
        "resource_constraints": None,
        "data_scope": None,
        "data_scope_digest": None,
        "field_projection": projection,
        "field_projection_digest": None if projection is None else field_projection_digest(projection, catalog_path=CATALOG),
        "not_before": "2026-01-01T00:00:00.000Z",
        "expires_at": "2026-01-01T00:02:00.000Z",
        "max_remaining_depth": 2 if parent is None else 1,
        "identity_revision": "11",
        "policy_revision": "9",
    }


def delegation_chain() -> tuple[list[dict], dict[str, dict], DelegationTrust]:
    root_principal = principal_context_digest(principal(), catalog_path=CATALOG)
    first_delegate = "sha256:" + "2" * 64
    second_delegate = "sha256:" + "3" * 64
    root = sign_delegation_grant(
        delegation_body(
            delegation_id="delegation-root",
            parent=None,
            grantor=root_principal,
            delegate_workload="workload-audit",
            delegate=first_delegate,
            fields=["id", "title"],
        ),
        private_key_jwk=PRIVATE_JWK,
        kid="delegation-root-test1",
        typ="omni-foundation-delegation-grant+jws",
        catalog_path=CATALOG,
    )
    child_body = delegation_body(
        delegation_id="delegation-leaf",
        parent="delegation-root",
        grantor=first_delegate,
        delegate_workload="workload-worker",
        delegate=second_delegate,
        fields=["id"],
    )
    child_body["allowed_actions"] = ["urn:omni:action:foundation:read"]
    child = sign_delegation_grant(
        child_body,
        private_key_jwk=PRIVATE_JWK,
        kid="delegation-child-test1",
        typ="omni-foundation-delegation-grant+jws",
        catalog_path=CATALOG,
    )
    bindings = {
        root_principal: {"actor_kind": "END_USER", "end_user_binding_digest": "sha256:" + "4" * 64},
        first_delegate: {"actor_kind": "END_USER", "end_user_binding_digest": "sha256:" + "4" * 64},
        second_delegate: {"actor_kind": "END_USER", "end_user_binding_digest": "sha256:" + "4" * 64},
    }
    states = [
        {"delegation_id": "delegation-root", "delegation_revision": "4", "state": "ACTIVE"},
        {"delegation_id": "delegation-leaf", "delegation_revision": "5", "state": "ACTIVE"},
    ]
    trust = DelegationTrust(
        {
            "delegation-root-test1": (
                "https://issuer.actor.example.test",
                PUBLIC_JWK,
                root_principal,
                "workload-root-authority",
            ),
            "delegation-child-test1": (
                "https://issuer.actor.example.test",
                PUBLIC_JWK,
                first_delegate,
                "workload-audit",
            ),
        }
    )
    return [root, child], {"bindings": bindings, "states": states}, trust


def test_delegation_chain_attenuates_and_preserves_state_order() -> None:
    grants, extras, trust = delegation_chain()
    result = validate_delegation_chain(
        grants,
        trust_view=trust,
        expected_audiences=[AUDIENCE],
        current_states=extras["states"],
        principal_bindings=extras["bindings"],
        effective_now=NOW,
        catalog_path=CATALOG,
    )
    assert result.projection["root_delegation_id"] == "delegation-root"
    assert result.projection["leaf_delegation_id"] == "delegation-leaf"
    assert [ref["delegation_id"] for ref in result.projection["chain_refs"]] == ["delegation-root", "delegation-leaf"]
    assert result.projection["remaining_depth"] == 1


@pytest.mark.parametrize(
    ("mutate", "error", "resign"),
    [
        (lambda grants: grants[1].update({"allowed_actions": ["urn:omni:action:foundation:write"]}), "expand actions", True),
        (lambda grants: grants[1].update({"field_projection": None, "field_projection_digest": None}), "remove a parent field projection", True),
        (lambda grants: grants[1].update({"field_projection_digest": "sha256:" + "0" * 64}), "field_projection_digest", False),
        (lambda grants: grants[1].update({"max_remaining_depth": 2}), "strictly decrease", True),
        (lambda grants: grants[1].update({"audience": ["https://other.example.test/foundation"]}), "audience", True),
        (lambda grants: grants[1].update({"tenant_id": "tenant-b"}), "tenant or caller", True),
    ],
)
def test_delegation_rejects_expansion_or_misbinding(mutate, error: str, resign: bool) -> None:
    grants, extras, trust = delegation_chain()
    mutate(grants)
    if resign:
        body = {key: copy.deepcopy(value) for key, value in grants[1].items() if key not in {"grant_digest", "proofs"}}
        grants[1] = sign_delegation_grant(
            body,
            private_key_jwk=PRIVATE_JWK,
            kid="delegation-child-test1",
            typ="omni-foundation-delegation-grant+jws",
            catalog_path=CATALOG,
        )
    with pytest.raises(ContractError, match=error):
        validate_delegation_chain(
            grants,
            trust_view=trust,
            expected_audiences=[AUDIENCE],
            current_states=extras["states"],
            principal_bindings=extras["bindings"],
            effective_now=NOW,
            catalog_path=CATALOG,
        )


def test_delegation_rejects_bad_state_order_and_revocation() -> None:
    grants, extras, trust = delegation_chain()
    with pytest.raises(ContractError, match="root-to-leaf"):
        validate_delegation_chain(
            grants,
            trust_view=trust,
            expected_audiences=[AUDIENCE],
            current_states=list(reversed(extras["states"])),
            principal_bindings=extras["bindings"],
            effective_now=NOW,
            catalog_path=CATALOG,
        )
    with pytest.raises(ContractError, match="revoked or inactive"):
        validate_delegation_chain(
            grants,
            trust_view=trust,
            expected_audiences=[AUDIENCE],
            current_states=extras["states"],
            principal_bindings=extras["bindings"],
            effective_now=NOW,
            revoked_delegation_ids=["delegation-leaf"],
            catalog_path=CATALOG,
        )


def test_delegation_rejects_unregistered_issuer() -> None:
    grants, extras, _ = delegation_chain()
    trust = DelegationTrust(
        {
            "delegation-root-test1": (
                "https://issuer.actor.example.test",
                PUBLIC_JWK,
                principal_context_digest(principal(), catalog_path=CATALOG),
                "workload-root-authority",
            ),
            "delegation-child-test1": (
                "https://issuer.actor.example.test",
                PUBLIC_JWK,
                "sha256:" + "2" * 64,
                "workload-audit",
            ),
        }
    )
    broken = copy.deepcopy(grants)
    body = {key: copy.deepcopy(value) for key, value in broken[1].items() if key not in {"grant_digest", "proofs"}}
    body["issuer"] = "https://unregistered.example.test"
    broken[1] = sign_delegation_grant(
        body,
        private_key_jwk=PRIVATE_JWK,
        kid="delegation-child-test1",
        typ="omni-foundation-delegation-grant+jws",
        catalog_path=CATALOG,
    )
    with pytest.raises(ContractError, match="issuer"):
        validate_delegation_chain(
            broken,
            trust_view=trust,
            expected_audiences=[AUDIENCE],
            current_states=extras["states"],
            principal_bindings=extras["bindings"],
            effective_now=NOW,
            catalog_path=CATALOG,
        )


def test_delegation_binds_child_signer_workload_to_parent_delegate() -> None:
    grants, extras, trust = delegation_chain()
    mismatched = DelegationTrust(
        {
            "delegation-root-test1": trust.entries["delegation-root-test1"],
            "delegation-child-test1": (
                "https://issuer.actor.example.test",
                PUBLIC_JWK,
                "sha256:" + "2" * 64,
                "workload-other",
            ),
        }
    )
    with pytest.raises(ContractError, match="signer workload") as error:
        validate_delegation_chain(
            grants,
            trust_view=mismatched,
            expected_audiences=[AUDIENCE],
            current_states=extras["states"],
            principal_bindings=extras["bindings"],
            effective_now=NOW,
            catalog_path=CATALOG,
        )
    assert error.value.error_code == "integrity_error"

    validated = validate_delegation_chain(
        grants,
        trust_view=trust,
        expected_audiences=[AUDIENCE],
        current_states=extras["states"],
        principal_bindings=extras["bindings"],
        effective_now=NOW,
        catalog_path=CATALOG,
    )
    assert validated.projection["remaining_depth"] == 1


def test_delegation_accepts_same_workload_with_different_registered_key() -> None:
    grants, extras, trust = delegation_chain()
    child_body = {
        key: copy.deepcopy(value)
        for key, value in grants[1].items()
        if key not in {"grant_digest", "proofs"}
    }
    child_body["issuer"] = "https://issuer.audit.example.test"
    grants[1] = sign_delegation_grant(
        child_body,
        private_key_jwk=SECOND_PRIVATE_JWK,
        kid="delegation-child-audit-test1",
        typ="omni-foundation-delegation-grant+jws",
        catalog_path=CATALOG,
    )
    valid_trust = DelegationTrust(
        {
            "delegation-root-test1": trust.entries["delegation-root-test1"],
            "delegation-child-audit-test1": (
                "https://issuer.audit.example.test",
                SECOND_PUBLIC_JWK,
                "sha256:" + "2" * 64,
                "workload-audit",
            ),
        }
    )
    assert validate_delegation_chain(
        grants,
        trust_view=valid_trust,
        expected_audiences=[AUDIENCE],
        current_states=extras["states"],
        principal_bindings=extras["bindings"],
        effective_now=NOW,
        catalog_path=CATALOG,
    ).projection["remaining_depth"] == 1

    wrong_workload = DelegationTrust(
        {
            "delegation-root-test1": trust.entries["delegation-root-test1"],
            "delegation-child-audit-test1": (
                "https://issuer.audit.example.test",
                SECOND_PUBLIC_JWK,
                "sha256:" + "2" * 64,
                "workload-other",
            ),
        }
    )
    with pytest.raises(ContractError, match="signer workload") as error:
        validate_delegation_chain(
            grants,
            trust_view=wrong_workload,
            expected_audiences=[AUDIENCE],
            current_states=extras["states"],
            principal_bindings=extras["bindings"],
            effective_now=NOW,
            catalog_path=CATALOG,
        )
    assert error.value.error_code == "integrity_error"


def test_delegation_requires_all_proof_workloads_to_match_parent_delegate() -> None:
    grants, extras, trust = delegation_chain()
    child_body = {
        key: copy.deepcopy(value)
        for key, value in grants[1].items()
        if key not in {"grant_digest", "proofs"}
    }
    second_signature = sign_delegation_grant(
        child_body,
        private_key_jwk=SECOND_PRIVATE_JWK,
        kid="delegation-child-second-test1",
        typ="omni-foundation-delegation-grant+jws",
        catalog_path=CATALOG,
    )["proofs"][0]
    grants[1]["proofs"].append(second_signature)
    mixed_trust = DelegationTrust(
        {
            "delegation-root-test1": trust.entries["delegation-root-test1"],
            "delegation-child-test1": trust.entries["delegation-child-test1"],
            "delegation-child-second-test1": (
                "https://issuer.actor.example.test",
                SECOND_PUBLIC_JWK,
                "sha256:" + "2" * 64,
                "workload-other",
            ),
        }
    )
    with pytest.raises(ContractError, match="signer workload") as error:
        validate_delegation_chain(
            grants,
            trust_view=mixed_trust,
            expected_audiences=[AUDIENCE],
            current_states=extras["states"],
            principal_bindings=extras["bindings"],
            effective_now=NOW,
            catalog_path=CATALOG,
        )
    assert error.value.error_code == "integrity_error"


def test_delegation_requires_matching_root_end_user_bindings() -> None:
    grants, extras, trust = delegation_chain()
    root_principal = grants[0]["grantor_principal_digest"]
    changed = copy.deepcopy(extras["bindings"])
    changed[root_principal]["end_user_binding_digest"] = "sha256:" + "5" * 64
    with pytest.raises(ContractError, match="end user"):
        validate_delegation_chain(
            grants,
            trust_view=trust,
            expected_audiences=[AUDIENCE],
            current_states=extras["states"],
            principal_bindings=changed,
            effective_now=NOW,
            catalog_path=CATALOG,
        )
    changed[root_principal]["end_user_binding_digest"] = "not-a-digest"
    with pytest.raises(ContractError, match="canonical SHA-256"):
        validate_delegation_chain(
            grants,
            trust_view=trust,
            expected_audiences=[AUDIENCE],
            current_states=extras["states"],
            principal_bindings=changed,
            effective_now=NOW,
            catalog_path=CATALOG,
        )


@pytest.mark.parametrize("audiences", ["not-an-array", [], [""], [1]])
def test_delegation_rejects_invalid_expected_audiences(audiences) -> None:
    grants, extras, trust = delegation_chain()
    with pytest.raises(ContractError, match="audiences"):
        validate_delegation_chain(
            grants,
            trust_view=trust,
            expected_audiences=audiences,
            current_states=extras["states"],
            principal_bindings=extras["bindings"],
            effective_now=NOW,
            catalog_path=CATALOG,
        )


def test_empty_field_projection_and_external_subject_credentials() -> None:
    empty = field_projection_digest({"fields": []}, catalog_path=CATALOG)
    assert empty.startswith("sha256:")
    for subject in (
        "Bearer secret",
        "eyJhbGciOiJ.eyJzdWIiOiIx.AA",
        "COOKIE=secret",
        "-----BEGIN PRIVATE KEY-----",
        "  Authorization: Bearer raw-token",
        "  Authorization: Basic dXNlcjpwYXNz",
        "Authorization: raw",
        "  eyJhbGciOiJ.eyJzdWIiOiIx.AA",
        "  CoOkIe: raw-token",
        " SET-COOKIE: raw-token",
        "x-API-KEY: raw-token",
    ):
        with pytest.raises(ContractError, match="credential|private key|raw JWT"):
            external_subject_digest({"issuer": "https://login.example.test", "subject": subject}, catalog_path=CATALOG)
    for header in (
        " Authorization: Bearer raw-token",
        "cookie: raw-token",
        "Set-Cookie: raw-token",
        "X-API-Key: raw-token",
    ):
        invalid = principal()
        invalid["extensions"] = {"acme.identity": {"value": header}}
        with pytest.raises(ContractError, match="credential"):
            principal_context_digest(invalid, catalog_path=CATALOG)


@pytest.mark.parametrize("field", ["", "a" * 65])
def test_field_projection_rejects_invalid_field_name(field: str) -> None:
    with pytest.raises(ContractError):
        field_projection_digest({"fields": [field]}, catalog_path=CATALOG)
