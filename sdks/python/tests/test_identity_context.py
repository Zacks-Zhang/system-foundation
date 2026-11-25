from __future__ import annotations

import base64
import copy
import subprocess
import sys
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from foundation_sdk import (
    ContractError,
    actor_assertion_digest,
    canonicalize,
    delegation_chain_digest,
    delegation_grant_digest,
    execution_context_digest,
    external_subject_digest,
    field_projection_digest,
    principal_context_digest,
    sign_actor_assertion,
    sign_delegation_grant,
    validate_actor_context,
    validate_delegation_chain,
    verify_actor_assertion,
)


NOW = datetime(2026, 11, 23, 10, 0, 30, tzinfo=timezone.utc)
END_USER_BINDING = "sha256:" + "d" * 64


def _private_jwk() -> dict[str, str]:
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "crv": "Ed25519",
        "d": base64.urlsafe_b64encode(private.private_bytes_raw()).rstrip(b"=").decode("ascii"),
        "kty": "OKP",
        "x": base64.urlsafe_b64encode(public).rstrip(b"=").decode("ascii"),
    }


def _public(jwk: Mapping[str, str]) -> dict[str, str]:
    return {key: jwk[key] for key in ("crv", "kty", "x")}


def _thumbprint(jwk: Mapping[str, str]) -> str:
    canonical = canonicalize({key: jwk[key] for key in ("crv", "kty", "x")})
    return base64.urlsafe_b64encode(__import__("hashlib").sha256(canonical).digest()).rstrip(b"=").decode("ascii")


class ActorTrust:
    def __init__(self, kid: str, issuer: str, jwk: Mapping[str, str]) -> None:
        self.kid = kid
        self.issuer = issuer
        self.jwk = dict(jwk)

    def get_actor_assertion_key(self, kid: str, *, issuer: str, effective_now: datetime) -> Mapping[str, str]:
        assert effective_now.tzinfo is not None
        if kid != self.kid or issuer != self.issuer:
            raise AssertionError("unexpected actor trust lookup")
        return _public(self.jwk)


class DelegationTrust:
    def __init__(self, keys: dict[str, tuple[Mapping[str, str], str, str, str]]) -> None:
        self.keys = keys

    def get_delegation_proof_key(
        self, kid: str, *, issuer: str, effective_now: datetime
    ) -> tuple[Mapping[str, str], str, str]:
        assert effective_now.tzinfo is not None
        jwk, principal, workload, expected_issuer = self.keys[kid]
        if issuer != expected_issuer:
            raise ContractError("unauthenticated", "unexpected delegation issuer")
        return _public(jwk), principal, workload


def principal(*, actor_kind: str = "END_USER") -> dict[str, Any]:
    return {
        "schema": "omni.foundation.principal-context.v1",
        "contract_version": "1.0",
        "tenant_id": "tenant-example",
        "caller_id": "caller_example",
        "actor_kind": actor_kind,
        "client": {"client_id": "client_example", "mapping_id": "mapping_example"},
        "end_user": {
            "user_id": "user_example",
            "membership_id": "membership_example",
            "org_unit_ids": ["org_b", "org_a"],
        } if actor_kind == "END_USER" else None,
        "extensions": {},
    }


def execution(*, session_id: str = "session_example", principal_digest: str | None = None) -> dict[str, Any]:
    return {
        "schema": "omni.foundation.execution-context.v1",
        "contract_version": "1.0",
        "principal_digest": principal_digest or principal_context_digest(principal()),
        "session": {
            "session_id": session_id,
            "session_epoch": "1",
            "session_revision": "2",
            "state": "ACTIVE",
        },
        "delegation": None,
        "assertion_reference": None,
        "identity_revision": "7",
        "identity_epoch": "3",
        "extensions": {},
    }


def actor_context() -> dict[str, Any]:
    current_principal = principal()
    current_execution = execution(principal_digest=principal_context_digest(current_principal))
    return {
        "schema": "omni.foundation.actor-context.v1",
        "contract_version": "1.0",
        "principal": current_principal,
        "execution": current_execution,
        "principal_digest": principal_context_digest(current_principal),
        "execution_context_digest": execution_context_digest(current_execution),
    }


def assertion_body() -> dict[str, Any]:
    current_principal = principal()
    digest = principal_context_digest(current_principal)
    public_jwk = _private_jwk()
    subject = {"issuer": "https://idp.example.com", "subject": "subject_example"}
    return {
        "schema": "omni.foundation.actor-assertion.v1",
        "contract_version": "1.0",
        "assertion_id": "assertion_example",
        "issuer": "https://actor.example.com",
        "audience": ["https://receiver.example.com"],
        "actor": {
            "schema": "omni.foundation.assertion-actor-context.v1",
            "contract_version": "1.0",
            "principal": current_principal,
            "execution_facts": {
                "schema": "omni.foundation.assertion-execution-facts.v1",
                "contract_version": "1.0",
                "principal_digest": digest,
                "session": {
                    "session_id": "session_example",
                    "session_epoch": "1",
                    "session_revision": "2",
                    "state": "ACTIVE",
                },
                "delegation": None,
                "identity_revision": "7",
                "identity_epoch": "3",
                "extensions": {},
            },
            "principal_digest": digest,
        },
        "issued_at": "2026-11-23T10:00:00.000Z",
        "not_before": "2026-11-23T10:00:00.000Z",
        "expires_at": "2026-11-23T10:01:00.000Z",
        "verification_evidence": {
            "method": "OIDC_USER",
            "verified_at": "2026-11-23T10:00:00.000Z",
            "issuer": "https://idp.example.com",
            "subject_digest": external_subject_digest(subject),
            "key_thumbprint": _thumbprint(public_jwk),
            "source_request_id": "request_example",
            "evidence_extensions": {},
        },
    }


def grant_body(
    *,
    issuer: str = "https://issuer.actor.example.test",
    delegation_id: str = "delegation_root",
    parent: str | None = None,
    grantor: str = "sha256:" + "1" * 64,
    delegate: str = "sha256:" + "2" * 64,
    delegate_workload_id: str = "wl_worker",
    depth: int = 2,
    actions: list[str] | None = None,
    projection: dict[str, Any] | None = None,
) -> dict[str, Any]:
    projection_payload = copy.deepcopy(projection)
    projection_digest = None if projection_payload is None else field_projection_digest(projection_payload)
    return {
        "schema": "omni.foundation.delegation-grant.v1",
        "contract_version": "1.0",
        "tenant_id": "tenant-example",
        "caller_id": "caller_example",
        "delegation_id": delegation_id,
        "parent_delegation_id": parent,
        "issuer": issuer,
        "grantor_principal_digest": grantor,
        "delegate_workload_id": delegate_workload_id,
        "delegate_principal_digest": delegate,
        "audience": ["https://receiver.example.com"],
        "allowed_actions": actions or ["urn:omni:action:example.docs:read"],
        "allowed_resource_types": ["urn:omni:resource:example.docs:document"],
        "resource_constraints": None,
        "data_scope": None,
        "data_scope_digest": None,
        "field_projection": projection_payload,
        "field_projection_digest": projection_digest,
        "not_before": "2026-11-23T10:00:00.000Z",
        "expires_at": "2026-11-23T10:05:00.000Z",
        "max_remaining_depth": depth,
        "identity_revision": "7",
        "policy_revision": "8",
    }


def test_principal_stable_while_execution_and_delegation_change() -> None:
    stable = principal()
    first = execution(session_id="session_one", principal_digest=principal_context_digest(stable))
    second = execution(session_id="session_two", principal_digest=principal_context_digest(stable))
    assert principal_context_digest(stable) == principal_context_digest({**stable, "extensions": {}})
    assert execution_context_digest(first) != execution_context_digest(second)
    changed = copy.deepcopy(first)
    changed["assertion_reference"] = {
        "actor_issuer": "https://actor.example.com",
        "actor_issuer_key_thumbprint": "A" * 43,
        "assertion_digest": "sha256:" + "f" * 64,
    }
    assert execution_context_digest(first) != execution_context_digest(changed)
    changed["extensions"] = {"example.foundation": {"sequence": "1"}}
    assert execution_context_digest(changed) != execution_context_digest({**changed, "extensions": {}})

    extension_ordered = principal()
    extension_ordered["extensions"] = {"acme.identity": {"sequence": ["b", "a"]}}
    extension_reordered = copy.deepcopy(extension_ordered)
    extension_reordered["extensions"]["acme.identity"]["sequence"] = ["a", "b"]
    assert principal_context_digest(extension_ordered) != principal_context_digest(extension_reordered)


def test_external_subject_and_empty_field_projection_boundaries() -> None:
    assert external_subject_digest({"issuer": "https://idp.example.com", "subject": "alice"})
    for subject in (
        "Bearer raw-secret",
        "eyJhbGciOiJub25lIn0.e30.",
        "  AuThOrIzAtIoN: Bearer raw-secret",
        " CoOkIe: session=raw",
        "SET-COOKIE: session=raw",
        "  X-Api-Key: raw-key",
    ):
        with pytest.raises(ContractError) as caught:
            external_subject_digest({"issuer": "https://idp.example.com", "subject": subject})
        assert caught.value.error_code == "invalid_request"
    with_extension_header = principal()
    with_extension_header["extensions"] = {
        "acme.identity": {"credential": "  AUTHORIZATION: Bearer raw-secret"}
    }
    with pytest.raises(ContractError):
        principal_context_digest(with_extension_header)
    assert field_projection_digest({"fields": []})
    assert field_projection_digest({"fields": ["a" * 64]})
    for field in ("", "a" * 65):
        with pytest.raises(ContractError) as caught:
            field_projection_digest({"fields": [field]})
        assert caught.value.error_code == "invalid_request"


def test_principal_and_execution_closed_shape_reject_derived_or_duplicate_fields() -> None:
    with pytest.raises(ContractError) as caught:
        principal_context_digest({**principal(), "session": {"session_id": "session_example"}})
    assert caught.value.error_code == "invalid_request"
    duplicated = execution()
    duplicated["execution_context_digest"] = "sha256:" + "0" * 64
    with pytest.raises(ContractError):
        execution_context_digest(duplicated)


def test_actor_context_rejects_digest_mismatch_and_accepts_exact_projection() -> None:
    value = actor_context()
    checked = validate_actor_context(value)
    assert checked.digest == "sha256:" + __import__("hashlib").sha256(
        b"omni.foundation.actor-context.v1\x00" + checked.canonical
    ).hexdigest()
    value["execution_context_digest"] = "sha256:" + "0" * 64
    with pytest.raises(ContractError) as caught:
        validate_actor_context(value)
    assert caught.value.error_code == "integrity_error"


def test_identity_runtime_is_present_in_real_wheel_and_sdist(
    repository_root: Path, tmp_path: Path
) -> None:
    subprocess.run(
        [sys.executable, "-m", "build", "--outdir", str(tmp_path), str(repository_root / "sdks/python")],
        cwd=repository_root,
        check=True,
        capture_output=True,
    )
    wheel = next(tmp_path.glob("*.whl"))
    sdist = next(tmp_path.glob("*.tar.gz"))
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
    assert "foundation_sdk/identity_context.py" in names
    assert "foundation_sdk/context_envelope.py" in names
    assert "foundation_sdk/policy.py" in names
    assert sum(name.startswith("foundation_sdk/_generated/schemas/") for name in names) == 63
    with tarfile.open(sdist) as archive:
        names = archive.getnames()
    assert sum(name.endswith("/src/foundation_sdk/identity_context.py") for name in names) == 1
    assert sum(name.endswith("/src/foundation_sdk/context_envelope.py") for name in names) == 1
    assert sum(name.endswith("/src/foundation_sdk/policy.py") for name in names) == 1
    assert sum("/src/foundation_sdk/_generated/schemas/" in name for name in names) == 63


def test_actor_assertion_signs_then_derives_reference_and_full_context() -> None:
    body = assertion_body()
    private = _private_jwk()
    assertion = sign_actor_assertion(
        body, private_key_jwk=private, kid="actor_key", typ="omni-actor-assertion+jwt"
    )
    verification = verify_actor_assertion(
        assertion,
        trust_view=ActorTrust("actor_key", body["issuer"], private),
        expected_issuer=body["issuer"],
        expected_audiences=["https://receiver.example.com"],
        effective_now=NOW,
    )
    assert verification.reference == {
        "actor_issuer": body["issuer"],
        "actor_issuer_key_thumbprint": _thumbprint(private),
        "assertion_digest": actor_assertion_digest(assertion),
    }
    assert verification.execution["assertion_reference"] == verification.reference
    assert verification.execution_digest == execution_context_digest(verification.execution)
    validate_actor_context(verification.actor_context)
    assert set(assertion) == {
        "schema", "contract_version", "assertion_id", "issuer", "audience", "actor",
        "issued_at", "not_before", "expires_at", "verification_evidence", "signatures",
    }


@pytest.mark.parametrize("mutation", ["issuer", "audience", "raw-token", "duplicate-identity"])
def test_actor_assertion_rejects_unverified_or_duplicate_identity(mutation: str) -> None:
    body = assertion_body()
    private = _private_jwk()
    if mutation == "raw-token":
        body["access_token"] = "eyJhbGciOiJub25lIn0.e30."
    elif mutation == "duplicate-identity":
        body["actor"]["execution_facts"]["assertion_reference"] = {
            "actor_issuer": body["issuer"],
            "actor_issuer_key_thumbprint": "A" * 43,
            "assertion_digest": "sha256:" + "0" * 64,
        }
    else:
        assertion = sign_actor_assertion(
            {**body, "issuer": "https://other.example.com" if mutation == "issuer" else body["issuer"]},
            private_key_jwk=private,
            kid="actor_key",
            typ="omni-actor-assertion+jwt",
        )
        expected_issuer = body["issuer"]
        expected_audience = ["https://other.example.com"] if mutation == "audience" else ["https://receiver.example.com"]
        if mutation == "audience":
            assertion["audience"] = ["https://other.example.com"]
        with pytest.raises(ContractError):
            verify_actor_assertion(
                assertion,
                trust_view=ActorTrust("actor_key", body["issuer"], private),
                expected_issuer=expected_issuer,
                expected_audiences=expected_audience,
                effective_now=NOW,
            )
        return
    with pytest.raises(ContractError):
        sign_actor_assertion(body, private_key_jwk=private, kid="actor_key", typ="omni-actor-assertion+jwt")


def test_caller_only_actor_assertion_is_rejected_at_every_public_entry() -> None:
    private = _private_jwk()
    body = assertion_body()
    caller = principal(actor_kind="CALLER_ONLY")
    digest = principal_context_digest(caller)
    body["actor"]["principal"] = caller
    body["actor"]["principal_digest"] = digest
    body["actor"]["execution_facts"]["principal_digest"] = digest
    body["actor"]["execution_facts"]["session"] = None
    with pytest.raises(ContractError):
        sign_actor_assertion(body, private_key_jwk=private, kid="actor_key", typ="omni-actor-assertion+jwt")

    signed = sign_actor_assertion(
        assertion_body(), private_key_jwk=private, kid="actor_key", typ="omni-actor-assertion+jwt"
    )
    signed["actor"]["principal"] = caller
    signed["actor"]["principal_digest"] = digest
    signed["actor"]["execution_facts"]["principal_digest"] = digest
    signed["actor"]["execution_facts"]["session"] = None
    with pytest.raises(ContractError):
        actor_assertion_digest(signed)
    with pytest.raises(ContractError):
        verify_actor_assertion(
            signed,
            trust_view=ActorTrust("actor_key", signed["issuer"], private),
            expected_issuer=signed["issuer"],
            expected_audiences=["https://receiver.example.com"],
            effective_now=NOW,
        )


def test_delegation_chain_is_ordered_and_can_only_attenuate() -> None:
    root_key = _private_jwk()
    child_key = _private_jwk()
    root = sign_delegation_grant(
        grant_body(), private_key_jwk=root_key, kid="root_key", typ="omni-delegation-grant+jwt"
    )
    root_digest = delegation_grant_digest(root)
    child = sign_delegation_grant(
        grant_body(
            delegation_id="delegation_child",
            parent="delegation_root",
            grantor="sha256:" + "2" * 64,
            delegate="sha256:" + "3" * 64,
            delegate_workload_id="wl_child",
            depth=1,
            projection={"fields": ["document_id"]},
        ),
        private_key_jwk=child_key,
        kid="child_key",
        typ="omni-delegation-grant+jwt",
    )
    child_digest = delegation_grant_digest(child)
    bindings = {
        "sha256:" + "1" * 64: {"actor_kind": "END_USER", "end_user_binding_digest": END_USER_BINDING},
        "sha256:" + "2" * 64: {"actor_kind": "END_USER", "end_user_binding_digest": END_USER_BINDING},
        "sha256:" + "3" * 64: {"actor_kind": "END_USER", "end_user_binding_digest": END_USER_BINDING},
    }
    states = [
        {"delegation_id": "delegation_root", "delegation_revision": "1", "state": "ACTIVE"},
        {"delegation_id": "delegation_child", "delegation_revision": "2", "state": "ACTIVE"},
    ]
    checked = validate_delegation_chain(
        [root, child],
        trust_view=DelegationTrust({
            "root_key": (root_key, "sha256:" + "1" * 64, "wl-root", "https://issuer.actor.example.test"),
            "child_key": (child_key, "sha256:" + "2" * 64, "wl_worker", "https://issuer.actor.example.test"),
        }),
        expected_audiences=["https://receiver.example.com"],
        current_states=states,
        principal_bindings=bindings,
        effective_now=NOW,
    )
    assert checked.digest == delegation_chain_digest([root_digest, child_digest])
    assert checked.projection["chain_refs"] == states
    assert checked.projection["remaining_depth"] == 1
    with pytest.raises(ContractError, match="root-to-leaf"):
        validate_delegation_chain(
            [root, child],
            trust_view=DelegationTrust({
                "root_key": (root_key, "sha256:" + "1" * 64, "wl-root", "https://issuer.actor.example.test"),
                "child_key": (child_key, "sha256:" + "2" * 64, "wl_worker", "https://issuer.actor.example.test"),
            }),
            expected_audiences=["https://receiver.example.com"],
            current_states=list(reversed(states)),
            principal_bindings=bindings,
            effective_now=NOW,
        )


def test_child_proofs_bind_parent_workload_and_all_signer_material() -> None:
    root_key = _private_jwk()
    child_key = _private_jwk()
    alternate_key = _private_jwk()
    root = sign_delegation_grant(
        grant_body(), private_key_jwk=root_key, kid="root_key", typ="omni-delegation-grant+jwt"
    )
    child_body = grant_body(
        issuer="https://issuer.child.example.test",
        delegation_id="delegation_child",
        parent="delegation_root",
        grantor="sha256:" + "2" * 64,
        delegate="sha256:" + "3" * 64,
        delegate_workload_id="wl_child",
        depth=1,
        projection={"fields": ["document_id"]},
    )
    child = sign_delegation_grant(
        child_body,
        private_key_jwk=child_key,
        kid="child_key",
        typ="omni-delegation-grant+jwt",
    )
    alternate = sign_delegation_grant(
        child_body,
        private_key_jwk=alternate_key,
        kid="alternate_key",
        typ="omni-delegation-grant+jwt",
    )
    bindings = {
        "sha256:" + "1" * 64: {"actor_kind": "END_USER", "end_user_binding_digest": END_USER_BINDING},
        "sha256:" + "2" * 64: {"actor_kind": "END_USER", "end_user_binding_digest": END_USER_BINDING},
        "sha256:" + "3" * 64: {"actor_kind": "END_USER", "end_user_binding_digest": END_USER_BINDING},
    }
    states = [
        {"delegation_id": "delegation_root", "delegation_revision": "1", "state": "ACTIVE"},
        {"delegation_id": "delegation_child", "delegation_revision": "2", "state": "ACTIVE"},
    ]
    root_trust = (root_key, "sha256:" + "1" * 64, "wl-root", "https://issuer.actor.example.test")
    positive = DelegationTrust({
        "root_key": root_trust,
        "child_key": (child_key, "sha256:" + "2" * 64, "wl_worker", "https://issuer.child.example.test"),
    })
    checked = validate_delegation_chain(
        [root, child],
        trust_view=positive,
        expected_audiences=["https://receiver.example.com"],
        current_states=states,
        principal_bindings=bindings,
        effective_now=NOW,
    )
    assert checked.projection["chain_refs"] == states

    wrong_workload = DelegationTrust({
        "root_key": root_trust,
        "child_key": (child_key, "sha256:" + "2" * 64, "wl-imposter", "https://issuer.child.example.test"),
    })
    with pytest.raises(ContractError) as caught:
        validate_delegation_chain(
            [root, child],
            trust_view=wrong_workload,
            expected_audiences=["https://receiver.example.com"],
            current_states=states,
            principal_bindings=bindings,
            effective_now=NOW,
        )
    assert caught.value.error_code == "integrity_error"

    wrong_key = DelegationTrust({
        "root_key": root_trust,
        "child_key": (root_key, "sha256:" + "2" * 64, "wl_worker", "https://issuer.child.example.test"),
    })
    with pytest.raises(ContractError) as caught:
        validate_delegation_chain(
            [root, child],
            trust_view=wrong_key,
            expected_audiences=["https://receiver.example.com"],
            current_states=states,
            principal_bindings=bindings,
            effective_now=NOW,
        )
    assert caught.value.error_code == "integrity_error"

    wrong_issuer = DelegationTrust({
        "root_key": root_trust,
        "child_key": (child_key, "sha256:" + "2" * 64, "wl_worker", "https://wrong.example.test"),
    })
    with pytest.raises(ContractError) as caught:
        validate_delegation_chain(
            [root, child],
            trust_view=wrong_issuer,
            expected_audiences=["https://receiver.example.com"],
            current_states=states,
            principal_bindings=bindings,
            effective_now=NOW,
        )
    assert caught.value.error_code == "unauthenticated"

    multi_proof = {**child, "proofs": [*child["proofs"], *alternate["proofs"]]}
    mixed_workload = DelegationTrust({
        "root_key": root_trust,
        "child_key": (child_key, "sha256:" + "2" * 64, "wl_worker", "https://issuer.child.example.test"),
        "alternate_key": (
            alternate_key,
            "sha256:" + "2" * 64,
            "wl-imposter",
            "https://issuer.child.example.test",
        ),
    })
    with pytest.raises(ContractError) as caught:
        validate_delegation_chain(
            [root, multi_proof],
            trust_view=mixed_workload,
            expected_audiences=["https://receiver.example.com"],
            current_states=states,
            principal_bindings=bindings,
            effective_now=NOW,
        )
    assert caught.value.error_code == "integrity_error"

    expanded = sign_delegation_grant(
        grant_body(
            delegation_id="delegation_child",
            parent="delegation_root",
            grantor="sha256:" + "2" * 64,
            delegate="sha256:" + "3" * 64,
            delegate_workload_id="wl_child",
            depth=1,
            actions=["urn:omni:action:example.docs:read", "urn:omni:action:example.docs:delete"],
        ),
        private_key_jwk=child_key,
        kid="child_key",
        typ="omni-delegation-grant+jwt",
    )
    with pytest.raises(ContractError):
        validate_delegation_chain(
            [root, expanded],
            trust_view=DelegationTrust({
                "root_key": (root_key, "sha256:" + "1" * 64, "wl-root", "https://issuer.actor.example.test"),
                "child_key": (child_key, "sha256:" + "2" * 64, "wl_worker", "https://issuer.actor.example.test"),
            }),
            expected_audiences=["https://receiver.example.com"],
            current_states=states,
            principal_bindings=bindings,
            effective_now=NOW,
        )


def test_delegation_rejects_bad_projection_digest_revocation_and_unordered_state() -> None:
    key = _private_jwk()
    projection = {"fields": ["document_id"]}
    value = sign_delegation_grant(
        grant_body(projection=projection), private_key_jwk=key, kid="root_key", typ="omni-delegation-grant+jwt"
    )
    value["field_projection_digest"] = "sha256:" + "0" * 64
    with pytest.raises(ContractError) as caught:
        delegation_grant_digest(value)
    assert caught.value.error_code == "integrity_error"

    root = sign_delegation_grant(
        grant_body(), private_key_jwk=key, kid="root_key", typ="omni-delegation-grant+jwt"
    )
    with pytest.raises(ContractError) as caught:
        validate_delegation_chain(
            [root],
            trust_view=DelegationTrust({
                "root_key": (key, "sha256:" + "1" * 64, "wl-root", "https://issuer.actor.example.test")
            }),
            expected_audiences=["https://receiver.example.com"],
            current_states=[{"delegation_id": "delegation_root", "delegation_revision": "1", "state": "REVOKED"}],
            principal_bindings={
                "sha256:" + "1" * 64: {"actor_kind": "END_USER", "end_user_binding_digest": END_USER_BINDING},
                "sha256:" + "2" * 64: {"actor_kind": "END_USER", "end_user_binding_digest": END_USER_BINDING}
            },
            effective_now=NOW,
        )
    assert caught.value.error_code == "forbidden"


def test_delegation_root_requires_matching_grantor_and_delegate_bindings() -> None:
    key = _private_jwk()
    root = sign_delegation_grant(
        grant_body(projection={"fields": []}),
        private_key_jwk=key,
        kid="root_key",
        typ="omni-delegation-grant+jwt",
    )
    trust = DelegationTrust({
        "root_key": (key, "sha256:" + "1" * 64, "wl-root", "https://issuer.actor.example.test")
    })
    states = [{"delegation_id": "delegation_root", "delegation_revision": "1", "state": "ACTIVE"}]
    delegate = {"actor_kind": "END_USER", "end_user_binding_digest": END_USER_BINDING}
    grantor = {"actor_kind": "END_USER", "end_user_binding_digest": END_USER_BINDING}
    checked = validate_delegation_chain(
        [root],
        trust_view=trust,
        expected_audiences=["https://receiver.example.com"],
        current_states=states,
        principal_bindings={"sha256:" + "1" * 64: grantor, "sha256:" + "2" * 64: delegate},
        effective_now=NOW,
    )
    assert checked.projection["remaining_depth"] == 2
    with pytest.raises(ContractError, match="principal endpoint"):
        validate_delegation_chain(
            [root],
            trust_view=trust,
            expected_audiences=["https://receiver.example.com"],
            current_states=states,
            principal_bindings={"sha256:" + "2" * 64: delegate},
            effective_now=NOW,
        )
    with pytest.raises(ContractError, match="add or replace"):
        validate_delegation_chain(
            [root],
            trust_view=trust,
            expected_audiences=["https://receiver.example.com"],
            current_states=states,
            principal_bindings={
                "sha256:" + "1" * 64: {
                    "actor_kind": "CALLER_ONLY", "end_user_binding_digest": None,
                },
                "sha256:" + "2" * 64: delegate,
            },
            effective_now=NOW,
        )
    with pytest.raises(ContractError, match="non-empty strings"):
        validate_delegation_chain(
            [root],
            trust_view=trust,
            expected_audiences=[123],
            current_states=states,
            principal_bindings={"sha256:" + "1" * 64: grantor, "sha256:" + "2" * 64: delegate},
            effective_now=NOW,
        )
