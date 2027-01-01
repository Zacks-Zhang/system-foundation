from __future__ import annotations

import copy
from typing import Any

import pytest

from foundation_contract import execute_policy_operation
from foundation_contract.jsonio import canonicalize
from foundation_contract.semantics import domain_separated_digest

from foundation_core.policy.compiler import (
    build_policy_head,
    catalog_features,
    checkpoint_digest,
    checkpoint_projection,
    policy_head_digest,
    rebuild_and_validate_provenance,
    validate_head_transition,
    validate_provenance_context,
)
from foundation_core.policy.errors import PolicyError
from foundation_core.policy.models import (
    RBAC_INPUT_DOMAIN,
    caller_scope,
    global_scope,
    tenant_scope,
    without,
)
from foundation_core.policy.service import PolicyService
from foundation_core.policy.signing import FilePolicyAttestationSigner

from policy_support import (
    ACTION_READ,
    COMPILER_OWNER,
    COMPILER_REVISION,
    COMPILER_VERSION,
    POLICY_NOW,
    POLICY_NOW_DT,
    PolicyStack,
    RESOURCE_TYPE,
    TENANT_ACME,
    TENANT_GLOBEX,
    build_manifest,
    compile_spec,
    effective_action_for,
    layer,
    policy_config,
    policy_stack,
    rbac_input,
    role_binding,
    role_definition,
    tamper_jws,
)


def _caller_spec(
    manifest: dict[str, Any],
    descriptor: dict[str, Any],
    *,
    tenant_id: str = TENANT_ACME,
    caller_id: str = "portal",
    policy_revision: str = "1",
    bundle_id: str | None = None,
    global_direct_rules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    target = caller_scope(tenant_id, caller_id)
    g, t = global_scope(), tenant_scope(tenant_id)
    return compile_spec(
        target_scope=target,
        layers=[
            layer(
                scope=g,
                policy_revision=policy_revision,
                effective_actions=[descriptor],
                direct_rules=global_direct_rules,
            ),
            layer(scope=t, policy_revision=policy_revision, effective_actions=[descriptor]),
            layer(scope=target, policy_revision=policy_revision, effective_actions=[descriptor]),
        ],
        manifests=[manifest],
        bundle_id=bundle_id or "bundle-1",
        policy_revision=policy_revision,
    )


def _context(compiled: Any) -> dict[str, Any]:
    return {
        "schema": "omni.foundation.policy-bundle-validation-context.v1",
        "contract_version": "1.0",
        "bundle": copy.deepcopy(compiled.bundle),
        "fragments": [copy.deepcopy(fragment.document) for fragment in compiled.fragments],
        "rbac_inputs": [copy.deepcopy(item.document) for item in compiled.rbac_inputs],
        "input_windows": copy.deepcopy(compiled.input_windows),
        "manifest_actions": copy.deepcopy(compiled.manifest_actions),
        "resource_attribute_types": copy.deepcopy(compiled.resource_attribute_types),
        "resource_attribute_type_map": copy.deepcopy(compiled.resource_attribute_type_map),
        "available_features": copy.deepcopy(compiled.available_features),
        "effective_now": POLICY_NOW,
    }


def _build_head_doc(
    *,
    scope: dict[str, Any],
    head_revision: str,
    policy_revision: str,
    content_digest: str,
    dependencies: list[dict[str, Any]],
    revocation_cursor: str,
    updated_at: str,
    compiler_owner: str = COMPILER_OWNER,
    compiler_version: str = COMPILER_VERSION,
    compiler_revision: str = str(COMPILER_REVISION),
) -> dict[str, Any]:
    composition = execute_policy_operation(
        canonicalize(
            {
                "operation": "policy_composition_digest",
                "scope": scope,
                "policy_dependencies": dependencies,
                "rbac_compiler_owner": compiler_owner,
                "rbac_compiler_version": compiler_version,
                "rbac_compiler_revision": compiler_revision,
            }
        )
    )
    assert composition["accepted"] is True
    document = {
        "schema": "omni.foundation.policy-head.v1",
        "contract_version": "1.0",
        "scope": copy.deepcopy(scope),
        "head_revision": head_revision,
        "policy_revision": policy_revision,
        "content_digest": content_digest,
        "rbac_compiler_owner": compiler_owner,
        "rbac_compiler_version": compiler_version,
        "rbac_compiler_revision": compiler_revision,
        "composition_digest": composition["digest"],
        "policy_dependencies": copy.deepcopy(dependencies),
        "revocation_cursor": revocation_cursor,
        "updated_at": updated_at,
        "head_digest": "",
        "head_signatures": ["AA.AA.AA"],
    }
    document["head_digest"] = policy_head_digest(document)
    return document


def test_compiled_rules_match_frozen_source_composition_and_input_digests(
    policy_stack: PolicyStack,
) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    deny_rule = {
        "rule_id": "global-deny-read",
        "rule_revision": "1",
        "effect": "DENY",
        "principal_selector": {"kind": "USER_ID", "value": "u1"},
        "actions": [ACTION_READ],
        "resource_types": [RESOURCE_TYPE],
        "conditions": None,
        "data_scope": None,
        "field_projection": None,
        "required_features": [],
    }
    compiled = policy_stack.service.compile(
        _caller_spec(manifest, descriptor, global_direct_rules=[deny_rule])
    )
    inputs_by_scope = {
        item.scope["scope_key"]: item.document for item in compiled.rbac_inputs
    }
    for rule in compiled.bundle["rules"]:
        scope = rule["source_scope"]
        if rule["rule_origin"] == "DIRECT":
            result = execute_policy_operation(
                canonicalize(
                    {
                        "operation": "policy_source_digest",
                        "source_kind": "DIRECT",
                        "scope": scope,
                        "role_definition": None,
                        "role_binding": None,
                        "permission": None,
                        "direct_rule": rule,
                        "resource_attribute_type_map": {},
                    }
                )
            )
            assert result["accepted"] is True
            assert result["digest"] == rule["source_digest"]
            continue
        document = inputs_by_scope[scope["scope_key"]]
        binding = next(
            item
            for item in document["role_bindings"]
            if item["role_binding_id"] == rule["source_role_binding_id"]
        )
        role = next(
            item
            for item in document["role_definitions"]
            if item["role_id"] == binding["role_id"]
            and item["role_revision"] == rule["source_role_definition_revision"]
        )
        permission = next(
            item
            for item in role["permissions"]
            if item["permission_id"] == rule["source_permission_id"]
        )
        result = execute_policy_operation(
            canonicalize(
                {
                    "operation": "policy_source_digest",
                    "source_kind": "ROLE_BINDING",
                    "scope": scope,
                    "role_definition": role,
                    "role_binding": binding,
                    "permission": permission,
                    "direct_rule": None,
                    "resource_attribute_type_map": {},
                }
            )
        )
        assert result["accepted"] is True
        assert result["digest"] == rule["source_digest"]

    for dependency in compiled.bundle["policy_dependencies"]:
        scope_key = dependency["scope"]["scope_key"]
        document = inputs_by_scope[scope_key]
        result = execute_policy_operation(
            canonicalize(
                {
                    "operation": "policy_rbac_inputs_digest",
                    "inputs": [
                        {
                            "scope": dependency["scope"],
                            "role_definitions": document["role_definitions"],
                            "role_bindings": document["role_bindings"],
                        }
                    ],
                    "resource_attribute_type_map": {},
                }
            )
        )
        assert result["accepted"] is True
        normalized = __import__("json").loads(bytes.fromhex(result["canonical_hex"]))[0]
        per_scope = domain_separated_digest(
            RBAC_INPUT_DOMAIN,
            {
                "role_bindings": normalized["role_bindings"],
                "role_definitions": normalized["role_definitions"],
            },
        )
        assert per_scope == dependency["rbac_input_digest"]

    combined = execute_policy_operation(
        canonicalize(
            {
                "operation": "policy_rbac_inputs_digest",
                "inputs": [
                    {
                        "scope": dependency["scope"],
                        "role_definitions": inputs_by_scope[
                            dependency["scope"]["scope_key"]
                        ]["role_definitions"],
                        "role_bindings": inputs_by_scope[
                            dependency["scope"]["scope_key"]
                        ]["role_bindings"],
                    }
                    for dependency in compiled.bundle["policy_dependencies"]
                ],
                "resource_attribute_type_map": {},
            }
        )
    )
    assert combined["accepted"] is True
    assert combined["digest"] == compiled.bundle["rbac_input_digest"]

    composition = execute_policy_operation(
        canonicalize(
            {
                "operation": "policy_composition_digest",
                "scope": compiled.bundle["scope"],
                "policy_dependencies": compiled.bundle["policy_dependencies"],
                "rbac_compiler_owner": COMPILER_OWNER,
                "rbac_compiler_version": COMPILER_VERSION,
                "rbac_compiler_revision": str(COMPILER_REVISION),
            }
        )
    )
    assert composition["accepted"] is True
    assert composition["digest"] == compiled.bundle["composition_digest"]

    for fragment, dependency in zip(
        compiled.fragments, compiled.bundle["policy_dependencies"]
    ):
        digest_result = execute_policy_operation(
            canonicalize(
                {
                    "operation": "policy_fragment_digest",
                    "value": fragment.document,
                }
            )
        )
        assert digest_result["accepted"] is True
        assert digest_result["digest"] == fragment.fragment_digest
        assert fragment.fragment_digest == dependency["digest"]

    rebuilt = rebuild_and_validate_provenance(
        bundle=compiled.bundle,
        fragments=[fragment.document for fragment in compiled.fragments],
        rbac_inputs=[item.document for item in compiled.rbac_inputs],
        input_windows=compiled.input_windows,
        manifest_actions=compiled.manifest_actions,
        resource_attribute_types=compiled.resource_attribute_types,
        resource_attribute_type_map=compiled.resource_attribute_type_map,
        available_features=compiled.available_features,
        effective_now=POLICY_NOW,
    )
    assert rebuilt["provenance_proof_digest"] == compiled.provenance_proof_digest
    assert canonicalize(rebuilt["provenance_proof"]) == canonicalize(compiled.provenance_proof)
    assert list(catalog_features()) == compiled.available_features


def test_policy_head_binding_and_monotonic_validation(policy_stack: PolicyStack) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    compiled = policy_stack.service.compile(_caller_spec(manifest, descriptor))
    scope = compiled.bundle["scope"]
    dependencies = compiled.bundle["policy_dependencies"]
    cursor = f"rev:{scope['scope_key']}:0"
    head = _build_head_doc(
        scope=scope,
        head_revision="1",
        policy_revision="1",
        content_digest=compiled.content_digest,
        dependencies=dependencies,
        revocation_cursor=cursor,
        updated_at=POLICY_NOW,
    )
    validate_head_transition(head=head, bundle=compiled.bundle)

    tampered = copy.deepcopy(head)
    tampered["content_digest"] = "sha256:" + "9" * 64
    tampered["head_digest"] = policy_head_digest(tampered)
    with pytest.raises(PolicyError) as error:
        validate_head_transition(head=tampered, bundle=compiled.bundle)
    assert error.value.code == "integrity_error"

    tampered = copy.deepcopy(head)
    tampered["head_digest"] = "sha256:" + "9" * 64
    with pytest.raises(PolicyError) as error:
        validate_head_transition(head=tampered, bundle=compiled.bundle)
    assert error.value.code == "integrity_error"

    tampered = copy.deepcopy(head)
    tampered["composition_digest"] = "sha256:" + "9" * 64
    tampered["head_digest"] = policy_head_digest(tampered)
    with pytest.raises(PolicyError) as error:
        validate_head_transition(head=tampered, bundle=compiled.bundle)
    assert error.value.code == "integrity_error"

    tampered = copy.deepcopy(head)
    tampered["rbac_compiler_revision"] = "2"
    tampered["composition_digest"] = execute_policy_operation(
        canonicalize(
            {
                "operation": "policy_composition_digest",
                "scope": scope,
                "policy_dependencies": dependencies,
                "rbac_compiler_owner": COMPILER_OWNER,
                "rbac_compiler_version": COMPILER_VERSION,
                "rbac_compiler_revision": "2",
            }
        )
    )["digest"]
    tampered["head_digest"] = policy_head_digest(tampered)
    with pytest.raises(PolicyError) as error:
        validate_head_transition(head=tampered, bundle=compiled.bundle)
    assert error.value.code == "integrity_error"

    tampered = copy.deepcopy(head)
    tampered["revocation_cursor"] = "rev:tenant:acme:0"
    tampered["head_digest"] = policy_head_digest(tampered)
    with pytest.raises(PolicyError) as error:
        validate_head_transition(head=tampered, bundle=compiled.bundle)
    assert error.value.code == "integrity_error"

    tampered = copy.deepcopy(head)
    tampered["policy_dependencies"] = dependencies[:1]
    tampered["composition_digest"] = execute_policy_operation(
        canonicalize(
            {
                "operation": "policy_composition_digest",
                "scope": scope,
                "policy_dependencies": dependencies[:1],
                "rbac_compiler_owner": COMPILER_OWNER,
                "rbac_compiler_version": COMPILER_VERSION,
                "rbac_compiler_revision": str(COMPILER_REVISION),
            }
        )
    )["digest"]
    tampered["head_digest"] = policy_head_digest(tampered)
    with pytest.raises(PolicyError) as error:
        validate_head_transition(head=tampered, bundle=compiled.bundle)
    assert error.value.code == "integrity_error"

    later = "2026-12-30T12:00:01.000Z"
    valid_next = _build_head_doc(
        scope=scope,
        head_revision="2",
        policy_revision="2",
        content_digest="sha256:" + "8" * 64,
        dependencies=dependencies,
        revocation_cursor=cursor,
        updated_at=later,
    )
    validate_head_transition(head=valid_next, previous=head)

    valid_tombstone = _build_head_doc(
        scope=scope,
        head_revision="2",
        policy_revision="1",
        content_digest=compiled.content_digest,
        dependencies=dependencies,
        revocation_cursor=cursor,
        updated_at=POLICY_NOW,
    )
    validate_head_transition(head=valid_tombstone, previous=head)

    conflict_cases = [
        _build_head_doc(
            scope=scope,
            head_revision="1",
            policy_revision="2",
            content_digest="sha256:" + "8" * 64,
            dependencies=dependencies,
            revocation_cursor=cursor,
            updated_at=later,
        ),
        _build_head_doc(
            scope=scope,
            head_revision="3",
            policy_revision="2",
            content_digest="sha256:" + "8" * 64,
            dependencies=dependencies,
            revocation_cursor=cursor,
            updated_at=later,
        ),
        _build_head_doc(
            scope=scope,
            head_revision="2",
            policy_revision="0",
            content_digest="sha256:" + "8" * 64,
            dependencies=dependencies,
            revocation_cursor=cursor,
            updated_at=later,
        ),
        _build_head_doc(
            scope=scope,
            head_revision="2",
            policy_revision="1",
            content_digest="sha256:" + "8" * 64,
            dependencies=dependencies,
            revocation_cursor=cursor,
            updated_at=later,
        ),
        _build_head_doc(
            scope=scope,
            head_revision="2",
            policy_revision="2",
            content_digest="sha256:" + "8" * 64,
            dependencies=dependencies,
            revocation_cursor=cursor,
            updated_at=later,
            compiler_revision="0",
        ),
        _build_head_doc(
            scope=scope,
            head_revision="2",
            policy_revision="2",
            content_digest="sha256:" + "8" * 64,
            dependencies=dependencies,
            revocation_cursor=cursor,
            updated_at="2026-12-30T11:59:59.000Z",
        ),
    ]
    for candidate in conflict_cases:
        with pytest.raises(PolicyError) as error:
            validate_head_transition(head=candidate, previous=head)
        assert error.value.code in {"revision_conflict", "integrity_error"}

    head_with_cursor = _build_head_doc(
        scope=scope,
        head_revision="1",
        policy_revision="1",
        content_digest=compiled.content_digest,
        dependencies=dependencies,
        revocation_cursor=f"rev:{scope['scope_key']}:5",
        updated_at=POLICY_NOW,
    )
    regressed_cursor = _build_head_doc(
        scope=scope,
        head_revision="2",
        policy_revision="2",
        content_digest="sha256:" + "8" * 64,
        dependencies=dependencies,
        revocation_cursor=f"rev:{scope['scope_key']}:4",
        updated_at=later,
    )
    with pytest.raises(PolicyError) as error:
        validate_head_transition(head=regressed_cursor, previous=head_with_cursor)
    assert error.value.code == "revision_conflict"


def test_provenance_validate_rejects_injected_cross_tenant_and_tampering(
    policy_stack: PolicyStack,
) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    compiled = policy_stack.service.compile(_caller_spec(manifest, descriptor))
    context = _context(compiled)
    validated = validate_provenance_context(context)
    assert validated["provenance_proof_digest"] == compiled.provenance_proof_digest
    service_result = policy_stack.service.provenance_validate(
        context,
        trust_bundle=policy_stack.trust_bundle,
        effective_now=POLICY_NOW_DT,
    )
    assert service_result["verified_kid"] == "policy-content-1"
    assert service_result["scope_key"] == "caller:acme:portal"

    globex = policy_stack.service.compile(
        _caller_spec(manifest, descriptor, tenant_id=TENANT_GLOBEX, caller_id="portal")
    )
    globex_rule = copy.deepcopy(globex.bundle["rules"][0])
    globex_caller_rule = copy.deepcopy(globex.fragments[2].document["rules"][0])
    globex_input = copy.deepcopy(globex.rbac_inputs[0].document)
    globex_fragment = copy.deepcopy(globex.fragments[0].document)

    mutations: list[tuple[str, dict[str, Any], set[str]]] = []

    mutated = copy.deepcopy(context)
    mutated["fragments"][2]["rules"][0]["actions"] = [ACTION_READ]
    mutated["fragments"][2]["rules"][0]["rule_id"] = "rb-mutated"
    mutations.append(("fragment-rule-mutation", mutated, {"integrity_error"}))

    mutated = copy.deepcopy(context)
    mutated["bundle"]["content_digest"] = "sha256:" + "9" * 64
    mutations.append(("bundle-digest", mutated, {"integrity_error"}))

    mutated = copy.deepcopy(context)
    mutated["fragments"] = mutated["fragments"][:2]
    mutated["bundle"]["policy_dependencies"] = mutated["bundle"]["policy_dependencies"][:2]
    mutations.append(("dropped-dependency", mutated, {"integrity_error"}))

    mutated = copy.deepcopy(context)
    mutated["fragments"][1]["rules"].append(globex_rule)
    mutations.append(("injected-foreign-rule", mutated, {"integrity_error"}))

    mutated = copy.deepcopy(context)
    mutated["rbac_inputs"][1] = globex_input
    mutations.append(("injected-foreign-input", mutated, {"integrity_error"}))

    mutated = copy.deepcopy(context)
    mutated["fragments"][1] = globex_fragment
    mutated["rbac_inputs"][1] = globex_input
    mutations.append(("injected-foreign-fragment", mutated, {"integrity_error"}))

    mutated = copy.deepcopy(context)
    mutated["rbac_inputs"][1]["role_definitions"][0]["permissions"][0]["actions"] = [
        ACTION_READ,
        "urn:omni:action:acme.docs:create",
    ]
    mutations.append(("rbac-input-mutation", mutated, {"integrity_error"}))

    mutated = copy.deepcopy(context)
    mutated["manifest_actions"]["urn:omni:action:acme.docs:create"] = (
        "sha256:" + "2" * 64
    )
    mutations.append(("manifest-actions-extra", mutated, {"integrity_error"}))

    mutated = copy.deepcopy(context)
    mutated["available_features"] = [
        feature for feature in mutated["available_features"] if feature != "policy-rbac-v1"
    ]
    mutations.append(("missing-feature", mutated, {"invalid_request"}))

    mutated = copy.deepcopy(context)
    mutated["resource_attribute_type_map"] = {"unused_attr": "STRING"}
    mutations.append(("unused-attribute-type", mutated, {"integrity_error"}))

    mutated = copy.deepcopy(context)
    mutated["input_windows"][0]["valid_until"] = "2026-12-30T23:00:00.000Z"
    mutations.append(("window-mismatch", mutated, {"integrity_error"}))

    mutated = copy.deepcopy(context)
    mutated["effective_now"] = "2026-12-01T00:00:00.000Z"
    mutations.append(("stale-effective-now", mutated, {"snapshot_stale"}))

    mutated = copy.deepcopy(context)
    mutated["fragments"][0]["scope"] = global_scope()
    mutated["fragments"][0]["rules"] = [copy.deepcopy(globex_caller_rule)]
    mutations.append(("foreign-scope-rule", mutated, {"integrity_error"}))

    for label, mutated_context, expected_codes in mutations:
        with pytest.raises(PolicyError) as error:
            validate_provenance_context(mutated_context)
        assert error.value.code in expected_codes, label

    signed_tampered = copy.deepcopy(context)
    signed_tampered["bundle"]["content_signatures"] = [
        tamper_jws(compiled.bundle["content_signatures"][0])
    ]
    with pytest.raises(PolicyError) as error:
        policy_stack.service.provenance_validate(
            signed_tampered,
            trust_bundle=policy_stack.trust_bundle,
            effective_now=POLICY_NOW_DT,
        )
    assert error.value.code == "unauthenticated"


def test_compiler_revision_changes_signed_material_and_head_checkpoint(
    policy_stack: PolicyStack,
) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    first_spec = _caller_spec(manifest, descriptor)
    first_compiled = policy_stack.service.compile(first_spec)
    first_outcome = policy_stack.service.publish(first_spec)
    assert first_outcome.head_revision == 1

    second_config = policy_config(
        policy_stack.real_database,
        content_key=policy_stack.content_key,
        attestation_key=policy_stack.attestation_key,
        compiler_revision=2,
    )
    second_service = PolicyService(second_config)
    second_spec = _caller_spec(
        manifest,
        descriptor,
        policy_revision="2",
        bundle_id="bundle-2",
    )
    second_compiled = second_service.compile(second_spec)
    assert second_compiled.content_digest != first_compiled.content_digest
    assert (
        second_compiled.bundle["content_signatures"]
        != first_compiled.bundle["content_signatures"]
    )
    assert second_compiled.bundle["rbac_compiler_revision"] == "2"
    assert second_compiled.bundle["composition_digest"] != first_compiled.bundle["composition_digest"]
    second_outcome = second_service.publish(second_spec, expected_head_revision=1)
    assert second_outcome.head_revision == 2
    assert second_outcome.policy_revision == 2
    assert second_outcome.checkpoint_revision == 2

    scope = first_compiled.bundle["scope"]
    head_record = second_service.get_head(scope, effective_now=POLICY_NOW_DT)
    assert head_record is not None
    assert head_record.document["rbac_compiler_revision"] == "2"
    assert head_record.document["policy_revision"] == "2"
    recovery = second_service.verify_recovery(scope, effective_now=POLICY_NOW_DT)
    assert recovery.head_revision == 2
    assert recovery.policy_revision == 2
    assert recovery.checkpoint_revision == 2
    assert recovery.provenance_proof_digest == second_compiled.provenance_proof_digest

    admin = policy_stack.real_database.admin_connection(policy_stack.real_database.db_name)
    try:
        rows = admin.execute(
            """
            SELECT compiler_revision::text, definition_digest, canonical_bytes
            FROM foundation_policy.rbac_compiler_revisions
            WHERE compiler_owner = %s AND compiler_version = %s
            ORDER BY compiler_revision
            """,
            (COMPILER_OWNER, COMPILER_VERSION),
        ).fetchall()
        assert [row[0] for row in rows] == ["1", "2"]
        assert rows[0][1] != rows[1][1]
        checkpoints = admin.execute(
            """
            SELECT checkpoint_revision::text, policy_head_revision::text,
                   rbac_compiler_revision::text
            FROM foundation_policy.policy_recovery_checkpoints
            WHERE scope_key = %s
            ORDER BY checkpoint_revision
            """,
            (scope["scope_key"],),
        ).fetchall()
        assert checkpoints == [("1", "1", "1"), ("2", "2", "2")]
        head_row = admin.execute(
            "SELECT rbac_compiler_revision::text FROM foundation_policy.policy_heads WHERE scope_key = %s",
            (scope["scope_key"],),
        ).fetchone()
        assert head_row == ("2",)
        revisions = admin.execute(
            "SELECT policy_revision::text, rbac_compiler_revision::text FROM foundation_policy.policy_revisions WHERE scope_key = %s ORDER BY policy_revision",
            (scope["scope_key"],),
        ).fetchall()
        assert revisions == [("1", "1"), ("2", "2")]
    finally:
        admin.close()


def test_checkpoint_binding_and_digest_are_enforced_by_frozen_head_validate(
    policy_stack: PolicyStack,
) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    compiled = policy_stack.service.compile(_caller_spec(manifest, descriptor))
    scope = compiled.bundle["scope"]
    attestation_signer = FilePolicyAttestationSigner(
        policy_stack.attestation_key.path,
        kid="policy-attestation-1",
        profile="isolated-local",
    )
    head = build_policy_head(
        scope=scope,
        head_revision=1,
        policy_revision=1,
        content_digest=compiled.content_digest,
        compiler=policy_stack.config.compiler,
        composition_digest=compiled.composition_digest,
        policy_dependencies=compiled.dependencies,
        revocation_cursor=f"rev:{scope['scope_key']}:0",
        updated_at=POLICY_NOW,
        trust_bundle=policy_stack.trust_bundle,
        signers=[attestation_signer],
        effective_now_dt=POLICY_NOW_DT,
    )
    checkpoint = copy.deepcopy(head)
    checkpoint["checkpoint_revision"] = "1"
    checkpoint["policy_head_revision"] = "1"
    checkpoint["created_at"] = head["updated_at"]
    checkpoint["digest"] = checkpoint_digest(checkpoint)
    checkpoint["signatures"] = ["AA.AA.AA"]
    validate_head_transition(head=head, checkpoint=checkpoint, bundle=compiled.bundle)
    projection = checkpoint_projection(checkpoint)
    assert set(projection) == {
        "scope",
        "policy_revision",
        "content_digest",
        "rbac_compiler_owner",
        "rbac_compiler_version",
        "rbac_compiler_revision",
        "composition_digest",
        "policy_dependencies",
    }
    tampered = copy.deepcopy(checkpoint)
    tampered["content_digest"] = "sha256:" + "9" * 64
    with pytest.raises(PolicyError) as error:
        validate_head_transition(head=head, checkpoint=tampered, bundle=compiled.bundle)
    assert error.value.code == "integrity_error"
    tampered = copy.deepcopy(checkpoint)
    tampered["rbac_compiler_revision"] = "2"
    with pytest.raises(PolicyError) as error:
        validate_head_transition(head=head, checkpoint=tampered, bundle=compiled.bundle)
    assert error.value.code == "integrity_error"
    tampered = copy.deepcopy(checkpoint)
    tampered["policy_dependencies"] = compiled.dependencies[:1]
    with pytest.raises(PolicyError) as error:
        validate_head_transition(head=head, checkpoint=tampered, bundle=compiled.bundle)
    assert error.value.code == "integrity_error"
