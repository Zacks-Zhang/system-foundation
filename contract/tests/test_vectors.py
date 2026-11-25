from __future__ import annotations

import base64
import copy
import hashlib
import json

import pytest

from foundation_contract.context_envelope import (
    HTTPBody,
    InMemoryNonceStore,
    InMemoryReplayStore,
    ReplayGuard,
    attenuate_authorization_scope,
    build_request_binding,
    normalize_semantic_headers,
    semantic_headers_digest,
    validate_action_invocation,
    verify_async_context_record,
    validate_authorization_scope,
    verify_context_envelope,
    validate_resource_facts,
    verify_request_binding,
    raw_envelope_digest,
    restore_async_context_record,
)
from foundation_contract.errors import ContractError
from foundation_contract.generator import FORBIDDEN_SIDE_EFFECTS
from foundation_contract.identity_context import (
    actor_assertion_material,
    delegation_chain_digest,
    execution_context_material,
    external_subject_material,
    field_projection_material,
    parse_time,
    principal_context_material,
    validate_actor_context,
    validate_delegation_chain,
    verify_actor_assertion,
)
from foundation_contract.jsonio import canonicalize, canonicalize_json
from foundation_contract.policy import (
    PolicyMaterial,
    compile_data_scope,
    compile_policy_bundle,
    compile_policy_fragment,
    data_scope_digest,
    evaluate_policy_bundle,
    normalize_policy_expr,
    policy_composition_material,
    policy_rbac_inputs_material,
    policy_source_material,
    validate_data_scope,
    validate_delegation_constraints,
    validate_hook_expression,
    validate_policy_bundle,
    validate_policy_expr,
    validate_policy_head,
    validate_policy_scope,
    run_policy_operation,
)
from foundation_contract.manifest import (
    check_manifest_submission,
    derive_approval_request,
    validate_effective_action,
    validate_manifest,
    validate_manifest_set,
    validate_namespace_ownership,
    validate_urn,
)
from foundation_contract.semantics import (
    PREIMAGE_FIELDS,
    check_compatibility,
    descriptor_digest,
    domain_separated_digest,
    problem_details,
    validate_descriptor,
    validate_registration_facts,
)
from foundation_contract.workload_jws import (
    sign_workload_registration_descriptor,
    verify_workload_registration_descriptor,
)
from conftest import GENERATED
from test_only_trust import TestOnlyTrustView, parse_test_time


class VectorContextTrust:
    def __init__(self, value: dict) -> None:
        self.value = value

    def get_context_envelope_key(self, kid, *, issuer, workload_id, effective_now):
        assert self.value["test_only"] is True
        if issuer != self.value["issuer"] or workload_id != self.value["workload_id"]:
            raise ContractError("unauthenticated", "context workload owner mismatch")
        try:
            return self.value["keys"][kid]
        except KeyError as error:
            raise ContractError("unauthenticated", "context key is not registered") from error


class VectorAsyncTrust:
    def __init__(self, value: dict) -> None:
        self.value = value

    def get_async_context_record_key(self, kid, *, workload_id, effective_now):
        assert self.value["test_only"] is True
        if workload_id != self.value["workload_id"]:
            raise ContractError("unauthenticated", "async workload owner mismatch")
        try:
            return self.value["keys"][kid]
        except KeyError as error:
            raise ContractError("unauthenticated", "async key is not registered") from error


def _value(vector: dict):
    if "value" in vector["input"]:
        return vector["input"]["value"]
    return base64.b64decode(vector["input"]["raw_base64"])


def _expect_rejection(vector: dict, function) -> None:
    with pytest.raises(ContractError) as caught:
        function()
    assert caught.value.error_code == vector["expected"]["error_code"]


def from_context_request_binding_digest(value: dict) -> str:
    from foundation_contract.context_envelope import request_binding_digest
    return request_binding_digest(value)


def _policy_vector(vector: dict) -> PolicyMaterial:
    operation = vector["operation"]
    value = vector["input"]["value"]
    if operation in {"data_scope_compile", "policy_rbac_compile"} and not value:
        result = run_policy_operation(operation, value)
        raise ContractError(result["error_code"] or "invalid_request", "policy vector rejected")
    if operation == "policy_scope_validate":
        parsed = validate_policy_scope(value)
        return PolicyMaterial(parsed, canonicalize(parsed), "")
    if operation == "policy_expr_validate":
        parsed = validate_policy_expr(value)
        return PolicyMaterial(parsed, canonicalize(parsed), "")
    if operation == "hook_expression_validate":
        parsed = validate_hook_expression(value)
        return PolicyMaterial(parsed, canonicalize(parsed), "")
    if operation == "data_scope_validate":
        parsed = validate_data_scope(value)
        return PolicyMaterial(parsed, canonicalize(parsed), parsed["scope_digest"])
    if operation == "data_scope_digest":
        parsed = validate_data_scope(value)
        return PolicyMaterial(parsed, canonicalize(parsed), data_scope_digest(value))
    if operation == "data_scope_compile":
        return compile_data_scope(**value)
    if operation == "policy_source_digest":
        return policy_source_material(**value)
    if operation == "policy_fragment_digest":
        result = run_policy_operation(operation, value)
        if not result["accepted"]:
            raise ContractError(result["error_code"] or "invalid_request", "policy vector rejected")
        return PolicyMaterial(
            {},
            bytes.fromhex(result["canonical_hex"]),
            result["digest"],
        )
    if operation == "policy_composition_digest":
        return policy_composition_material(**value)
    if operation == "policy_rbac_inputs_digest":
        return policy_rbac_inputs_material(**value)
    if operation == "policy_rbac_compile":
        return compile_policy_fragment(**value)
    if operation == "policy_bundle_compile":
        return compile_policy_bundle(value)
    if operation == "policy_bundle_validate":
        return validate_policy_bundle(**value)
    if operation == "policy_decision":
        decision = evaluate_policy_bundle(**value)
        return PolicyMaterial(decision.output, decision.canonical, decision.digest)
    if operation == "policy_head_validate":
        return validate_policy_head(**value)
    if operation == "delegation_constraints_validate":
        constraints, scope = validate_delegation_constraints(**value)
        parsed = {"resource_constraints": constraints, "data_scope": scope}
        return PolicyMaterial(parsed, canonicalize(parsed), "")
    if operation == "authorization_data_scope_validate":
        from foundation_contract.context_envelope import validate_authorization_scope

        material = validate_authorization_scope(**value)
        return PolicyMaterial(material.value, material.canonical, material.digest)
    raise AssertionError(f"unsupported policy vector operation: {operation}")


def _run_vector(vector: dict, vectors: dict) -> None:
    assert vector["forbidden_side_effects"] == FORBIDDEN_SIDE_EFFECTS
    operation = vector["operation"]
    expected = vector["expected"]
    if operation.startswith(("policy_", "data_scope_", "hook_expression_", "delegation_constraints_", "authorization_data_scope_")):
        run = lambda: _policy_vector(vector)
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        material = run()
        assert material.canonical.hex() == expected["canonical_hex"]
        if "digest" in expected:
            assert material.digest == expected["digest"]
        return
    identity_materials = {
        "principal_context_digest": (principal_context_material, "PrincipalContext"),
        "execution_context_digest": (execution_context_material, "ExecutionContext"),
        "external_subject_digest": (external_subject_material, "ExternalSubject"),
        "field_projection_digest": (field_projection_material, "FieldProjection"),
        "actor_assertion_digest": (actor_assertion_material, "ActorAssertion"),
    }
    if operation in identity_materials:
        function, _ = identity_materials[operation]
        run = lambda: function(_value(vector))
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        material = run()
        assert material.canonical.hex() == expected["canonical_hex"]
        assert material.digest == expected["digest"]
    elif operation == "actor_context_validate":
        run = lambda: validate_actor_context(_value(vector))
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        material = run()
        assert material.canonical.hex() == expected["canonical_hex"]
        assert material.digest == expected["digest"]
    elif operation == "actor_assertion_verify":
        inputs = vector["input"]

        class ActorTrust:
            def get_actor_assertion_key(self, kid, *, issuer, effective_now):
                trust = inputs["test_only_trust"]
                assert trust["test_only"] is True
                assert trust["kid"] == kid
                assert trust["issuer"] == issuer
                return trust["public_key_jwk"]

        def run():
            return verify_actor_assertion(
                inputs["value"],
                trust_view=ActorTrust(),
                expected_issuer=inputs["expected_issuer"],
                expected_audiences=inputs["expected_audiences"],
                effective_now=parse_time(inputs["effective_now"]),
            )

        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.assertion_digest == expected["digest"]
        assert result.execution_digest == expected["execution_digest"]
        assert result.actor_context_digest == expected["actor_context_digest"]
        assert result.reference == expected["actor_assertion_reference"]
        assert result.verified_kid == expected["verified_kid"]
    elif operation == "delegation_validate":
        inputs = vector["input"]

        class DelegationTrust:
            def get_delegation_proof_key(self, kid, *, issuer, effective_now):
                trust = inputs["test_only_proof_trust"]
                assert trust["test_only"] is True
                entry = trust["keys"][kid]
                if entry["issuer"] != issuer:
                    raise ContractError("unauthenticated", "delegation issuer is not registered")
                return (
                    entry["public_key_jwk"],
                    entry["signer_principal_digest"],
                    entry["signer_workload_id"],
                )

        def run():
            return validate_delegation_chain(
                inputs["grants"],
                trust_view=DelegationTrust(),
                expected_audiences=inputs["expected_audiences"],
                current_states=inputs["current_states"],
                principal_bindings=inputs["principal_bindings"],
                effective_now=parse_time(inputs["effective_now"]),
                revoked_delegation_ids=inputs.get("revoked_delegation_ids", []),
            )

        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.digest == expected["digest"]
        assert result.digest == expected["chain_digest"]
        assert result.digest == delegation_chain_digest([grant["grant_digest"] for grant in result.grants])
        assert result.canonical.hex() == expected["canonical_hex"]
        assert result.projection["chain_digest"] == expected["chain_digest"]
        assert result.projection["chain_refs"] == expected["chain_refs"]
        assert result.projection["remaining_depth"] == expected["remaining_depth"]
    elif operation == "jcs":
        run = lambda: canonicalize(_value(vector)) if "value" in vector["input"] else canonicalize_json(_value(vector))
        if not expected["accepted"]:
            _expect_rejection(vector, run)
        else:
            assert run().hex() == expected["canonical_hex"]
    elif operation == "descriptor":
        full = vector["form"] == "full"
        run = lambda: validate_descriptor(_value(vector), full=full)
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        validated = run()
        preimage = {field: validated[field] for field in PREIMAGE_FIELDS}
        if "canonical_hex" in expected:
            assert canonicalize(preimage).hex() == expected["canonical_hex"]
        if "digest" in expected:
            assert descriptor_digest(preimage) == expected["digest"]
    elif operation == "digest":
        run = lambda: descriptor_digest(_value(vector), domain=vector.get("domain"))
        if not expected["accepted"]:
            _expect_rejection(vector, run)
        else:
            actual = run()
            if "digest" in expected:
                assert actual == expected["digest"]
            if "digest_not_equal" in expected:
                assert actual != expected["digest_not_equal"]
            if "canonical_hex" in expected:
                assert canonicalize(_value(vector)).hex() == expected["canonical_hex"]
    elif operation == "digest_without_separator":
        value = _value(vector)
        wrong = "sha256:" + hashlib.sha256(b"omni.foundation.workload-registration.v1" + canonicalize(value)).hexdigest()
        assert wrong != expected["digest_not_equal"]
    elif operation == "workload_jws_sign":
        inputs = vector["input"]
        run = lambda: sign_workload_registration_descriptor(
            inputs["value"],
            private_key_jwk=inputs["test_only_private_jwk"],
            kid=inputs["kid"],
            typ=inputs["typ"],
        )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        descriptor = run()
        preimage = {field: descriptor[field] for field in PREIMAGE_FIELDS}
        assert canonicalize(preimage).hex() == expected["canonical_hex"]
        assert descriptor["descriptor_digest"] == expected["digest"]
        assert descriptor["signatures"] == expected["jws"]
    elif operation == "workload_jws_verify":
        inputs = vector["input"]

        def run():
            return verify_workload_registration_descriptor(
                inputs["value"],
                trust_view=TestOnlyTrustView(inputs["test_only_trust"]),
                issuer=inputs["issuer"],
                effective_now=parse_test_time(inputs["effective_now"]),
            )

        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.payload.hex() == expected["canonical_hex"]
        assert result.descriptor_digest == expected["digest"]
        assert result.descriptor["signatures"] == expected["jws"]
        assert list(result.verified_kids) == expected["verified_kids"]
    elif operation == "compatibility":
        run = lambda: check_compatibility(**vector["input"])
        if not expected["accepted"] and "reason" not in expected:
            _expect_rejection(vector, run)
        else:
            result = run()
            assert result.accepted == expected["accepted"]
            assert result.error_code == expected["error_code"]
            assert result.reason == expected.get("reason")
    elif operation in {"registration_facts_read", "registration_facts_execute"}:
        inputs = vector["input"]
        run = lambda: validate_registration_facts(
            inputs["value"],
            expected_manifest_digest=inputs["expected_manifest_digest"],
            expected_workload_id=inputs["expected_workload_id"],
            registration_facts_digest=inputs["registration_facts_digest"],
            execute=operation == "registration_facts_execute",
        )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.canonical.hex() == expected["canonical_hex"]
        assert result.digest == expected["digest"]
        assert result.value == inputs["value"]
    elif operation == "manifest_validate":
        inputs = vector["input"]
        run = lambda: validate_manifest(
            inputs["value"],
            registered_extension_namespaces=inputs.get("registered_extension_namespaces", []),
            namespace_ownerships=inputs.get("namespace_ownerships", []),
            effective_now=inputs.get("effective_now"),
        )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.canonical.hex() == expected["canonical_hex"]
        assert result.digest == expected["digest"]
    elif operation == "manifest_submission":
        run = lambda: check_manifest_submission(vector["input"]["value"], vector["input"]["existing"])
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.status == expected["status"]
    elif operation == "manifest_set_validate":
        run = lambda: validate_manifest_set(vector["input"]["value"])
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.canonical.hex() == expected["canonical_hex"]
        assert result.digest == expected["digest"]
    elif operation == "effective_action_validate":
        inputs = vector["input"]
        run = lambda: validate_effective_action(
            inputs["value"],
            manifest=inputs["manifest"],
            policy_approval_required=inputs["policy_approval_required"],
            hook_approval_required=inputs["hook_approval_required"],
            approval_request_effective=inputs.get("approval_request_effective"),
        )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.canonical.hex() == expected["canonical_hex"]
        assert result.digest == expected["digest"]
    elif operation == "approval_request_derive":
        run = lambda: derive_approval_request(**vector["input"])
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.operation_canonical.hex() == expected["canonical_hex"]
        assert result.operation_digest == expected["digest"] == expected["operation_digest"]
        assert result.payload_digest == expected["payload_digest"]
    elif operation == "urn_validate":
        inputs = vector["input"]
        run = lambda: validate_urn(inputs["kind"], inputs["value"])
        if not expected["accepted"]:
            _expect_rejection(vector, run)
    elif operation == "namespace_validate":
        inputs = vector["input"]
        run = lambda: validate_namespace_ownership(
            inputs["ownership"],
            kind=inputs["kind"],
            value=inputs["value"],
            effective_now=inputs["effective_now"],
        )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
    elif operation == "semantic_headers_digest":
        headers = vector["input"]["headers"]
        run = lambda: (normalize_semantic_headers(headers), semantic_headers_digest(headers))
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        normalized, digest = run()
        assert canonicalize(normalized).hex() == expected["canonical_hex"]
        assert digest == expected["digest"]
    elif operation == "raw_envelope_digest":
        run = lambda: raw_envelope_digest(vector["input"]["jws"])
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        assert run() == expected["digest"]
    elif operation == "http_body_digest":
        inputs = vector["input"]
        raw = base64.b64decode(inputs["raw_base64"])
        run = lambda: HTTPBody.create(raw, content_type=inputs.get("content_type"))
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        assert run().digest == expected["digest"]
    elif operation in {"request_binding_build", "request_binding_validate"}:
        inputs = vector["input"]
        raw = base64.b64decode(inputs["raw_base64"])
        body = lambda: HTTPBody.create(raw, content_type=inputs.get("content_type"))
        if operation == "request_binding_build":
            run = lambda: build_request_binding(
                method=inputs["method"],
                uri=inputs["uri"],
                body=body(),
                semantic_headers=inputs["semantic_headers"],
                operation_digest=inputs["operation_digest"],
            )
        else:
            run = lambda: verify_request_binding(
                inputs["value"],
                method=inputs["method"],
                uri=inputs["uri"],
                body=body(),
                semantic_headers=inputs["semantic_headers"],
                operation_digest=inputs["operation_digest"],
            )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        if operation == "request_binding_build":
            assert canonicalize(result).hex() == expected["canonical_hex"]
            assert from_context_request_binding_digest(result) == expected["digest"]
        else:
            assert result == expected["digest"]
    elif operation == "resource_facts_validate":
        inputs = vector["input"]
        run = lambda: validate_resource_facts(
            inputs["value"], resource_descriptor=inputs["resource_descriptor"]
        )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.canonical.hex() == expected["canonical_hex"]
        assert result.digest == expected["digest"]
    elif operation == "authorization_scope_validate":
        inputs = vector["input"]
        run = lambda: validate_authorization_scope(
            inputs["value"],
            effective_action=inputs["effective_action"],
            resource_descriptor=inputs["resource_descriptor"],
            declared_fields=inputs["declared_fields"],
            expected_resource_instance_digest=inputs.get("expected_resource_instance_digest"),
        )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.canonical.hex() == expected["canonical_hex"]
        assert result.digest == expected["digest"]
    elif operation == "action_invocation_validate":
        inputs = vector["input"]
        verified = verify_context_envelope(
            inputs["jws"],
            trust_view=VectorContextTrust(inputs["test_only_trust"]),
            effective_action=inputs["effective_action"],
            resource_descriptor=inputs["resource_descriptor"],
            declared_fields=inputs["declared_fields"],
            expected_issuer=inputs["expected_issuer"],
            expected_workload_id=inputs["expected_workload_id"],
            expected_audience=inputs["expected_audience"],
            effective_now=parse_time(inputs["effective_now"]),
            expected_resource_instance_digest=inputs.get("expected_resource_instance_digest"),
        )
        expected_scope = verified.scope
        run = lambda: validate_action_invocation(
            inputs["value"],
            expected_scope=expected_scope,
            effective_action=inputs["effective_action"],
            resource_descriptor=inputs["resource_descriptor"],
            declared_fields=inputs["declared_fields"],
        )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert expected_scope.canonical.hex() == expected["canonical_hex"]
        assert result.scope_digest == expected["digest"]
    elif operation == "context_envelope_validate":
        inputs = vector["input"]
        def run():
            return verify_context_envelope(
                inputs["jws"],
                trust_view=VectorContextTrust(inputs["test_only_trust"]),
                effective_action=inputs["effective_action"],
                resource_descriptor=inputs["resource_descriptor"],
                declared_fields=inputs["declared_fields"],
                expected_issuer=inputs["expected_issuer"],
                expected_workload_id=inputs["expected_workload_id"],
                expected_audience=inputs["expected_audience"],
                effective_now=parse_time(inputs["effective_now"]),
                expected_resource_instance_digest=inputs.get("expected_resource_instance_digest"),
                enforce_time=inputs.get("enforce_time", True),
            )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.scope.digest == expected["scope_digest"]
        assert result.request_binding_digest == expected["request_binding_digest"]
        assert result.payload["jti"] == expected["jti"]
        assert result.verified_kid == expected["verified_kid"]
        assert result.raw_envelope_digest == expected["raw_envelope_digest"]
    elif operation == "scope_attenuate":
        inputs = vector["input"]
        run = lambda: attenuate_authorization_scope(
            inputs["parent"],
            inputs["child"],
            effective_action=inputs["effective_action"],
            resource_descriptor=inputs["resource_descriptor"],
            declared_fields=inputs["declared_fields"],
            expected_resource_instance_digest=inputs.get("expected_resource_instance_digest"),
        )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.canonical.hex() == expected["canonical_hex"]
        assert result.digest == expected["digest"]
    elif operation == "replay_consume":
        inputs = vector["input"]
        verified = verify_context_envelope(
            inputs["jws"],
            trust_view=VectorContextTrust(inputs["test_only_trust"]),
            effective_action=inputs["effective_action"],
            resource_descriptor=inputs["resource_descriptor"],
            declared_fields=inputs["declared_fields"],
            expected_issuer=inputs["expected_issuer"],
            expected_workload_id=inputs["expected_workload_id"],
            expected_audience=inputs["expected_audience"],
            effective_now=parse_time(inputs["effective_now"]),
            expected_resource_instance_digest=inputs.get("expected_resource_instance_digest"),
        )
        store = InMemoryReplayStore(initial_records=inputs["records"], unavailable=inputs.get("store_unavailable", False))
        run = lambda: ReplayGuard(store).consume(
            verified,
            effective_now=parse_time(inputs["effective_now"]),
        )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        if "jti" in expected and result is not None:
            assert result.jti == expected["jti"]
    elif operation == "nonce_consume":
        inputs = vector["input"]
        store = InMemoryNonceStore(initial_records=inputs["records"], unavailable=inputs.get("store_unavailable", False))
        run = lambda: store.consume(
            purpose=inputs["purpose"],
            nonce=inputs["nonce"],
            valid_until=parse_time(inputs["valid_until"]),
            effective_now=parse_time(inputs["effective_now"]),
        )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        run()
    elif operation in {"async_context_validate", "async_context_restore"}:
        inputs = vector["input"]
        verify = verify_async_context_record if operation == "async_context_validate" else restore_async_context_record
        run = lambda: verify(
            inputs["value"],
            trust_view=VectorAsyncTrust(inputs["test_only_trust"]),
            effective_action=inputs["effective_action"],
            resource_descriptor=inputs["resource_descriptor"],
            declared_fields=inputs["declared_fields"],
            expected_original_workload_id=inputs["expected_original_workload_id"],
            effective_now=parse_time(inputs["effective_now"]),
            **({"current_actor": inputs["current_actor"]} if operation == "async_context_restore" else {}),
            expected_resource_instance_digest=inputs.get("expected_resource_instance_digest"),
        )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        result = run()
        assert result.canonical.hex() == expected["canonical_hex"]
        assert result.digest == expected["digest"]
        assert result.digest == expected["record_digest"]
        assert result.verified_kids == (expected["verified_kid"],)
    elif operation == "problem":
        inputs = vector["input"]
        run = lambda: problem_details(
            inputs["cause"],
            request_id=inputs["request_id"],
            instance=inputs["instance"],
            object_level=inputs["object_level"],
            idempotent=inputs["idempotent"],
        )
        if not expected["accepted"]:
            _expect_rejection(vector, run)
            return
        response = run()
        assert response["body"]["status"] == expected["status"]
        if "equivalent_to" in expected:
            other = vectors[expected["equivalent_to"]]["input"]
            baseline = problem_details(
                other["cause"],
                request_id=other["request_id"],
                instance=other["instance"],
                object_level=other["object_level"],
                idempotent=other["idempotent"],
            )
            assert response == baseline
    else:
        raise AssertionError(f"untested vector operation: {operation}")


def test_generated_vectors(vectors: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    import socket
    from pathlib import Path

    from requests.sessions import Session

    effects = []

    def forbidden_effect(*args, **kwargs):
        effects.append((args, kwargs))
        raise AssertionError("a vector attempted a file, process, audit or network side effect")

    for target, attribute in (
        (Path, "write_bytes"),
        (Path, "write_text"),
        (Path, "unlink"),
        (Path, "mkdir"),
        (os, "write"),
        (os, "replace"),
        (os, "remove"),
        (os, "unlink"),
        (socket.socket, "send"),
        (socket.socket, "sendall"),
        (socket.socket, "sendto"),
        (Session, "send"),
    ):
        monkeypatch.setattr(target, attribute, forbidden_effect)
    monkeypatch.setattr("urllib.request.urlopen", forbidden_effect)
    assert len(vectors) >= 45
    for vector_id, vector in vectors.items():
        try:
            _run_vector(vector, vectors)
        except AssertionError as error:
            raise AssertionError(f"vector failed: {vector_id}") from error
    assert effects == []


def test_legacy_70_vectors_retain_exact_canonical_bytes(vectors: dict) -> None:
    legacy = {
        key: value
        for key, value in vectors.items()
        if not key.startswith(
            (
                "workload.jws.",
                "registration.",
                "manifest.",
                "manifest-set.",
                "effective-action.",
                "approval-request.",
                "microfrontend.",
                "urn.",
                "namespace.",
                "identity.",
                "context.",
                "policy.",
                "hook.",
            )
        )
    }
    assert len(legacy) == 70
    stream = b"\n".join(canonicalize(legacy[key]) for key in sorted(legacy))
    assert len(stream) == 73239
    assert hashlib.sha256(stream).hexdigest() == "6f46df642213d209fd76dc9a47c8b2cf56faae05bcfe2b93109fabf413ae8022"


def test_registration_facts_vector_suite_is_complete(vectors: dict) -> None:
    selected = [vector for key, vector in vectors.items() if key.startswith("registration.")]
    assert len(selected) == 25
    assert sum(vector["expected"]["accepted"] for vector in selected) == 7
    assert {vector["expected"]["error_code"] for vector in selected if not vector["expected"]["accepted"]} == {
        "invalid_request",
        "integrity_error",
        "forbidden",
    }
    for vector in selected:
        expected = vector["expected"]
        if expected["accepted"]:
            assert set(expected) == {"accepted", "error_code", "canonical_hex", "digest"}
        else:
            assert set(expected) == {"accepted", "error_code"}


def test_t01_170_vectors_are_preserved(vectors: dict) -> None:
    historical = {
        key: value
        for key, value in vectors.items()
        if not key.startswith(
            (
                "manifest.",
                "manifest-set.",
                "effective-action.",
                "approval-request.",
                "microfrontend.",
                "urn.",
                "namespace.",
                "identity.",
                "context.",
                "policy.",
                "hook.",
            )
        )
    }
    assert len(historical) == 170
    assert sum(vector["expected"]["accepted"] for vector in historical.values()) == 41
    assert sum(not vector["expected"]["accepted"] for vector in historical.values()) == 129


def test_t01_170_vector_arrays_are_byte_exact() -> None:
    block_names = (
        "compatibility",
        "jcs",
        "problem",
        "registration-facts",
        "workload-registration",
        "workload-registration-jws",
    )
    streams = [
        canonicalize(json.loads((GENERATED / "vectors" / f"{name}.json").read_bytes())["vectors"])
        for name in block_names
    ]
    assert hashlib.sha256(b"\n".join(streams)).hexdigest() == (
        "73dc82e9afc2a9c1693db3b4bbbc3574b3e3c0f217c5b67ca5dcfd616d98393e"
    )


def test_manifest_vector_suite_is_complete(vectors: dict) -> None:
    selected = [
        vector
        for key, vector in vectors.items()
        if key.startswith(
            (
                "manifest.",
                "manifest-set.",
                "effective-action.",
                "approval-request.",
                "microfrontend.",
                "urn.",
                "namespace.",
            )
        )
    ]
    assert len(selected) == 103
    assert sum(vector["expected"]["accepted"] for vector in selected) == 27
    assert sum(not vector["expected"]["accepted"] for vector in selected) == 76
    assert {
        vector["operation"] for vector in selected
    } == {
        "approval_request_derive",
        "effective_action_validate",
        "manifest_set_validate",
        "manifest_submission",
        "manifest_validate",
        "namespace_validate",
        "urn_validate",
    }


def test_context_vector_suite_is_complete(vectors: dict) -> None:
    selected = [vector for key, vector in vectors.items() if key.startswith("context.")]
    assert len(selected) == 58
    assert sum(vector["expected"]["accepted"] for vector in selected) == 16
    assert sum(not vector["expected"]["accepted"] for vector in selected) == 42
    assert {
        vector["operation"] for vector in selected
    } == {
        "action_invocation_validate",
        "async_context_restore",
        "async_context_validate",
        "authorization_scope_validate",
        "context_envelope_validate",
        "http_body_digest",
        "nonce_consume",
        "replay_consume",
        "request_binding_build",
        "raw_envelope_digest",
        "request_binding_validate",
        "resource_facts_validate",
        "scope_attenuate",
        "semantic_headers_digest",
    }
    assert {
        vector["expected"]["error_code"]
        for vector in selected
        if not vector["expected"]["accepted"]
    } == {"invalid_request", "integrity_error", "forbidden", "context_mismatch", "unavailable", "unauthenticated"}
    assert {
        "context.action-invocation.reject-self-reported-write",
        "context.async-context.reject-add-assertion",
        "context.async-context.reject-add-delegation",
        "context.async-context.reject-delegation-depth-change",
        "context.async-context.reject-session-revision-change",
        "context.async-context.verify.accept",
        "context.envelope.reject-camel-private-key",
        "context.envelope.reject-extension-structural-credential-key",
        "context.envelope.reject-numericdate-overflow",
        "context.http-body.reject-content-type-over-256",
        "context.semantic-headers.reject-auth-token-name",
        "context.semantic-headers.reject-structural-credential-name",
    }.issubset(vectors)
    for vector in selected:
        if vector["operation"] in {"action_invocation_validate", "async_context_restore"}:
            assert "expected_scope" not in vector["input"]


def test_string_set_vector_normalization_uses_jcs_element_order() -> None:
    policy = json.loads((GENERATED / "vectors/policy.json").read_bytes())
    vector = next(item for item in policy["vectors"] if item["vector_id"] == "policy.ds.accept.digest")
    scope = copy.deepcopy(vector["input"]["value"])
    scope["expression"] = {
        "op": "IN",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING_SET", "value": ["Z", "\n"]},
        ],
    }
    scope["required_features"] = []
    scope.pop("scope_digest")
    scope["scope_digest"] = domain_separated_digest("omni.foundation.data-scope.v1", scope)
    assert validate_data_scope(scope) == scope
    reordered = copy.deepcopy(scope)
    reordered["expression"]["args"][1]["value"] = ["\n", "Z"]
    assert canonicalize(validate_data_scope(reordered, enforce_canonical=False)) == canonicalize(scope)


def test_data_scope_vector_rejects_feature_unrelated_to_expression() -> None:
    policy = json.loads((GENERATED / "vectors/policy.json").read_bytes())
    vector = next(item for item in policy["vectors"] if item["vector_id"] == "policy.ds.compile.accept")
    value = copy.deepcopy(vector["input"]["value"])
    value["value"]["required_features"] = ["approval-grant-v1"]
    value["available_features"] = ["approval-grant-v1"]
    value["value"].pop("scope_digest")
    value["value"]["scope_digest"] = domain_separated_digest(
        "omni.foundation.data-scope.v1", value["value"]
    )
    with pytest.raises(ContractError) as caught:
        compile_data_scope(**value)
    assert caught.value.error_code == "integrity_error"
