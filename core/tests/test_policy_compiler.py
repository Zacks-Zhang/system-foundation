from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest

from foundation_contract import execute_policy_operation
from foundation_contract.jsonio import canonicalize, parse_json
from foundation_contract.manifest import effective_action_digest

from foundation_core.policy.cli import _read_json_file
from foundation_core.policy.config import PolicyLimits
from foundation_core.policy.errors import PolicyError
from foundation_core.policy.models import (
    CompilerIdentity,
    caller_scope,
    global_scope,
    tenant_scope,
)
from foundation_core.policy.service import PolicyService

from policy_support import (
    ACTION_APPROVAL,
    ACTION_CREATE,
    ACTION_READ,
    COMPILER_OWNER,
    COMPILER_REVISION,
    COMPILER_VERSION,
    CREATED_AT,
    NOT_BEFORE,
    OA_CAPABILITY,
    POLICY_NOW,
    PolicyStack,
    RESOURCE_TYPE,
    TENANT_ACME,
    TENANT_GLOBEX,
    VALID_UNTIL,
    action_descriptor,
    approval_hook,
    build_manifest,
    compile_spec,
    effective_action_for,
    input_window,
    layer,
    policy_config,
    policy_stack,
    rbac_input,
    role_binding,
    role_definition,
)


def _permission(
    permission_id: str,
    action: str,
    *,
    actions: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "permission_id": permission_id,
        "actions": actions if actions is not None else [action],
        "resource_types": [RESOURCE_TYPE],
        "conditions": None,
        "data_scope": None,
        "field_projection": None,
    }


def _caller_layers(
    *,
    policy_revision: str = "1",
    descriptor: dict[str, Any] | None = None,
    global_rbac: dict[str, Any] | None = None,
    tenant_rbac: dict[str, Any] | None = None,
    caller_rbac: dict[str, Any] | None = None,
    global_actions: list[dict[str, Any]] | None = None,
    tenant_actions: list[dict[str, Any]] | None = None,
    caller_actions: list[dict[str, Any]] | None = None,
    global_direct_rules: list[dict[str, Any]] | None = None,
    tenant_id: str = TENANT_ACME,
    caller_id: str = "portal",
) -> list[dict[str, Any]]:
    target = caller_scope(tenant_id, caller_id)
    g, t, c = global_scope(), tenant_scope(tenant_id), target
    actions = [descriptor] if descriptor is not None else []
    return [
        layer(
            scope=g,
            policy_revision=policy_revision,
            rbac=global_rbac if global_rbac is not None else rbac_input(scope=g),
            effective_actions=global_actions if global_actions is not None else actions,
            direct_rules=global_direct_rules,
        ),
        layer(
            scope=t,
            policy_revision=policy_revision,
            rbac=tenant_rbac if tenant_rbac is not None else rbac_input(scope=t),
            effective_actions=tenant_actions if tenant_actions is not None else actions,
        ),
        layer(
            scope=c,
            policy_revision=policy_revision,
            rbac=caller_rbac if caller_rbac is not None else rbac_input(scope=c),
            effective_actions=caller_actions if caller_actions is not None else actions,
        ),
    ]


def _caller_spec(
    manifest: dict[str, Any],
    descriptor: dict[str, Any] | None = None,
    *,
    payload: dict[str, Any] | None = None,
    tenant_id: str = TENANT_ACME,
    caller_id: str = "portal",
    **kwargs: Any,
) -> dict[str, Any]:
    target = caller_scope(tenant_id, caller_id)
    layers = _caller_layers(
        descriptor=descriptor,
        tenant_id=tenant_id,
        caller_id=caller_id,
        **kwargs,
    )
    return compile_spec(
        target_scope=target,
        layers=layers,
        manifests=[manifest],
        **(payload or {}),
    )


def _with_digest(descriptor: dict[str, Any]) -> dict[str, Any]:
    candidate = copy.deepcopy(descriptor)
    candidate["action_descriptor_digest"] = "sha256:" + "0" * 64
    candidate["action_descriptor_digest"] = effective_action_digest(candidate)
    return candidate


def _policy_table_counts(real_database: Any) -> dict[str, int]:
    admin = real_database.admin_connection(real_database.db_name)
    try:
        return {
            table: int(admin.execute(f"SELECT count(*) FROM foundation_policy.{table}").fetchone()[0])
            for table in (
                "rbac_compiler_revisions",
                "policy_rbac_inputs",
                "policy_fragments",
                "policy_revisions",
                "policy_heads",
                "policy_recovery_checkpoints",
            )
        }
    finally:
        admin.close()


def test_compile_caller_bundle_is_complete_and_matches_frozen_ops(
    policy_stack: PolicyStack,
) -> None:
    manifest_all = build_manifest(
        actions=[
            action_descriptor(
                ACTION_READ,
                declared_category="LOCAL_READ",
                max_stale_ms=300_000,
            ),
            action_descriptor(
                ACTION_CREATE,
                declared_category="LOCAL_WRITE",
                max_stale_ms=60_000,
                side_effect=True,
                idempotency_required=True,
                request_schema="sha256:" + "2" * 64,
            ),
        ]
    )
    descriptor_read = effective_action_for(manifest_all, ACTION_READ)
    descriptor_tight = effective_action_for(manifest_all, ACTION_READ, effective_max_stale_ms=60_000)
    descriptor_create = effective_action_for(manifest_all, ACTION_CREATE)
    global_scope_value = global_scope()
    tenant_scope_value = tenant_scope(TENANT_ACME)
    caller_scope_value = caller_scope(TENANT_ACME, "portal")
    global_rbac = rbac_input(
        scope=global_scope_value,
        role_definitions=[
            role_definition(
                scope=global_scope_value,
                permissions=[_permission("read", ACTION_READ)],
            )
        ],
    )
    tenant_rbac = rbac_input(
        scope=tenant_scope_value,
        role_definitions=[
            role_definition(
                scope=tenant_scope_value,
                permissions=[_permission("create", ACTION_CREATE)],
            )
        ],
    )
    caller_rbac = rbac_input(
        scope=caller_scope_value,
        role_definitions=[
            role_definition(
                scope=caller_scope_value,
                permissions=[_permission("read", ACTION_READ)],
            )
        ],
    )
    spec = compile_spec(
        target_scope=caller_scope_value,
        layers=[
            layer(
                scope=global_scope_value,
                rbac=global_rbac,
                effective_actions=[descriptor_read],
            ),
            layer(
                scope=tenant_scope_value,
                rbac=tenant_rbac,
                effective_actions=[descriptor_create, descriptor_tight],
            ),
            layer(
                scope=caller_scope_value,
                rbac=caller_rbac,
                effective_actions=[descriptor_read],
            ),
        ],
        manifests=[manifest_all],
    )
    compiled = policy_stack.service.compile(spec)
    bundle = compiled.bundle
    assert bundle["scope"] == caller_scope_value
    assert bundle["policy_revision"] == "1"
    assert bundle["default_effect"] == "DENY"
    assert bundle["rbac_compiler_owner"] == COMPILER_OWNER
    assert bundle["rbac_compiler_version"] == COMPILER_VERSION
    assert bundle["rbac_compiler_revision"] == str(COMPILER_REVISION)
    assert [
        (dependency["scope"]["scope_key"], dependency["revision"])
        for dependency in bundle["policy_dependencies"]
    ] == [("global", "1"), ("tenant:acme", "1"), ("caller:acme:portal", "1")]
    assert sorted(rule["source_scope"]["scope_key"] for rule in bundle["rules"]) == [
        "caller:acme:portal",
        "global",
        "tenant:acme",
    ]
    assert len(bundle["effective_actions"]) == 2
    actions = {action["action"]: action for action in bundle["effective_actions"]}
    assert actions[ACTION_READ]["effective_category"] == "LOCAL_READ"
    assert actions[ACTION_READ]["effective_max_stale_ms"] == 60_000
    assert actions[ACTION_CREATE]["effective_category"] == "LOCAL_WRITE"
    assert bundle["required_features"] == ["policy-rbac-v1"]
    assert compiled.verified_kid == "policy-content-1"
    assert compiled.content_digest == bundle["content_digest"]
    assert compiled.provenance_proof["scope"] == caller_scope_value
    assert compiled.provenance_proof["composition_digest"] == bundle["composition_digest"]
    assert compiled.provenance_proof["rbac_inputs_digest"] == bundle["rbac_input_digest"]
    assert compiled.provenance_proof["manifest_set_digest"] == bundle["manifest_set_digest"]
    frozen_self = execute_policy_operation(
        canonicalize({"operation": "policy_bundle_self_validate", "value": bundle})
    )
    assert frozen_self["accepted"] is True
    assert frozen_self["digest"] == compiled.content_digest
    frozen_composition = execute_policy_operation(
        canonicalize(
            {
                "operation": "policy_composition_digest",
                "scope": caller_scope_value,
                "policy_dependencies": bundle["policy_dependencies"],
                "rbac_compiler_owner": COMPILER_OWNER,
                "rbac_compiler_version": COMPILER_VERSION,
                "rbac_compiler_revision": str(COMPILER_REVISION),
            }
        )
    )
    assert frozen_composition["accepted"] is True
    assert frozen_composition["digest"] == bundle["composition_digest"]
    frozen_inputs = execute_policy_operation(
        canonicalize(
            {
                "operation": "policy_rbac_inputs_digest",
                "inputs": [
                    input_value
                    for input_value in (
                        {"scope": item.scope, **{k: item.document[k] for k in ("role_definitions", "role_bindings")}}
                        for item in compiled.rbac_inputs
                    )
                ],
                "resource_attribute_type_map": {},
            }
        )
    )
    assert frozen_inputs["accepted"] is True
    assert frozen_inputs["digest"] == bundle["rbac_input_digest"]


def test_compile_is_deterministic_under_declaration_order(policy_stack: PolicyStack) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    g, t, c = global_scope(), tenant_scope(TENANT_ACME), caller_scope(TENANT_ACME, "portal")
    role_g = role_definition(
        scope=g,
        permissions=[_permission("p1", ACTION_READ)],
    )
    role_t_a = role_definition(
        role_id="tenant-a",
        scope=t,
        permissions=[_permission("p1", ACTION_READ)],
    )
    role_t_b = role_definition(
        role_id="tenant-b",
        scope=t,
        permissions=[_permission("p1", ACTION_READ)],
    )
    binding_t_a = role_binding(scope=t, binding_id="bind-t-a", role_id="tenant-a")
    binding_t_b = role_binding(scope=t, binding_id="bind-t-b", role_id="tenant-b")
    role_c = role_definition(
        scope=c,
        permissions=[_permission("p1", ACTION_READ)],
    )

    def build(reverse: bool) -> dict[str, Any]:
        def ordered(items: list[Any]) -> list[Any]:
            return list(reversed(items)) if reverse else list(items)

        layers = [
            layer(
                scope=g,
                rbac=rbac_input(
                    scope=g,
                    role_definitions=[role_g],
                    role_bindings=[role_binding(scope=g)],
                ),
                effective_actions=[descriptor],
            ),
            layer(
                scope=t,
                rbac=rbac_input(
                    scope=t,
                    role_definitions=ordered([role_t_a, role_t_b]),
                    role_bindings=ordered([binding_t_a, binding_t_b]),
                ),
                effective_actions=[descriptor],
            ),
            layer(
                scope=c,
                rbac=rbac_input(scope=c, role_definitions=[role_c], role_bindings=[role_binding(scope=c)]),
                effective_actions=ordered([descriptor]),
            ),
        ]
        return compile_spec(
            target_scope=c,
            layers=layers,
            manifests=[manifest],
        )

    first = policy_stack.service.compile(build(False))
    second = policy_stack.service.compile(build(True))
    assert canonicalize(first.bundle) == canonicalize(second.bundle)
    assert first.content_digest == second.content_digest
    assert first.composition_digest == second.composition_digest
    assert first.rbac_input_digest == second.rbac_input_digest
    assert first.manifest_set_digest == second.manifest_set_digest
    assert first.provenance_proof_digest == second.provenance_proof_digest


def test_global_deny_overrides_caller_allow_via_frozen_decision(
    policy_stack: PolicyStack,
) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    deny_rule = {
        "rule_id": "global-deny-read",
        "rule_revision": "1",
        "effect": "DENY",
        "principal_selector": {"kind": "USER_ID", "value": "u2"},
        "actions": [ACTION_READ],
        "resource_types": [RESOURCE_TYPE],
        "conditions": None,
        "data_scope": None,
        "field_projection": None,
        "required_features": [],
    }
    spec = _caller_spec(
        manifest,
        descriptor,
        global_direct_rules=[deny_rule],
    )
    compiled = policy_stack.service.compile(spec)
    effects = {rule["rule_id"]: rule["effect"] for rule in compiled.bundle["rules"]}
    assert effects["global-deny-read"] == "DENY"
    assert sum(1 for value in effects.values() if value == "ALLOW") == 3

    def decide(user_id: str) -> dict[str, Any]:
        result = execute_policy_operation(
            canonicalize(
                {
                    "operation": "policy_decision",
                    "value": compiled.bundle,
                    "effective_now": POLICY_NOW,
                    "max_duration_ms": 10,
                    "max_instructions": 4096,
                    "resource_attribute_type_map": {},
                    "environment": {
                        "actor": {"membership_active": True, "user_id": user_id},
                        "caller": {"caller_id": "portal"},
                        "tenant": {"tenant_id": TENANT_ACME},
                        "request": {"action": ACTION_READ, "resource_type": RESOURCE_TYPE},
                    },
                }
            )
        )
        assert result["accepted"] is True
        return result

    denied = decide("u2")
    assert denied["decision"] == "DENY"
    assert "global-deny-read" in denied["matched_rule_ids"]
    allowed = decide("u1")
    assert allowed["decision"] == "ALLOW"
    assert "global-deny-read" not in allowed["matched_rule_ids"]


def test_compile_rejects_missing_extra_or_cross_tenant_inputs(policy_stack: PolicyStack) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    g, t, c = global_scope(), tenant_scope(TENANT_ACME), caller_scope(TENANT_ACME, "portal")
    good_layers = _caller_layers(descriptor=descriptor)

    missing = compile_spec(
        target_scope=c,
        layers=[good_layers[0], good_layers[2]],
        manifests=[manifest],
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(missing)
    assert error.value.code == "integrity_error"

    tenant_target = compile_spec(
        target_scope=t,
        layers=[good_layers[0], good_layers[1], good_layers[2]],
        manifests=[manifest],
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(tenant_target)
    assert error.value.code == "integrity_error"

    reordered = compile_spec(
        target_scope=c,
        layers=[good_layers[1], good_layers[0], good_layers[2]],
        manifests=[manifest],
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(reordered)
    assert error.value.code == "integrity_error"

    globex_layers = _caller_layers(descriptor=descriptor, tenant_id=TENANT_GLOBEX)
    cross_tenant = compile_spec(
        target_scope=c,
        layers=[globex_layers[0], globex_layers[1], globex_layers[2]],
        manifests=[manifest],
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(cross_tenant)
    assert error.value.code == "integrity_error"

    foreign_role = role_definition(scope=tenant_scope(TENANT_GLOBEX))
    injected = copy.deepcopy(good_layers)
    injected[1]["rbac_input"] = rbac_input(
        scope=t,
        role_definitions=[foreign_role],
        role_bindings=[role_binding(scope=t)],
    )
    injected_spec = compile_spec(target_scope=c, layers=injected, manifests=[manifest])
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(injected_spec)
    assert error.value.code == "integrity_error"

    mismatched_revision = copy.deepcopy(good_layers)
    mismatched_revision[2]["policy_revision"] = "2"
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(
            compile_spec(target_scope=c, layers=mismatched_revision, manifests=[manifest])
        )
    assert error.value.code == "integrity_error"

    missing_revision = copy.deepcopy(good_layers)
    missing_revision[1].pop("rbac_input")
    missing_revision[1]["rbac_input_revision"] = "9"
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(
            compile_spec(target_scope=c, layers=missing_revision, manifests=[manifest])
        )
    assert error.value.code == "integrity_error"

    wrong_rbac_scope = copy.deepcopy(good_layers)
    wrong_rbac_scope[1]["rbac_input"]["scope"] = global_scope()
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(
            compile_spec(target_scope=c, layers=wrong_rbac_scope, manifests=[manifest])
        )
    assert error.value.code == "integrity_error"


def test_cross_tenant_isolation_and_independent_digests(policy_stack: PolicyStack) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    acme_spec = _caller_spec(manifest, descriptor, tenant_id=TENANT_ACME, caller_id="portal")
    globex_spec = _caller_spec(manifest, descriptor, tenant_id=TENANT_GLOBEX, caller_id="portal")
    acme_first = policy_stack.service.compile(acme_spec)
    globex_first = policy_stack.service.compile(globex_spec)
    assert acme_first.bundle["scope"]["scope_key"] == "caller:acme:portal"
    assert globex_first.bundle["scope"]["scope_key"] == "caller:globex:portal"
    assert acme_first.content_digest != globex_first.content_digest
    assert acme_first.rbac_input_digest != globex_first.rbac_input_digest
    encoded_acme = canonicalize(acme_first.bundle).decode("utf-8")
    assert "globex" not in encoded_acme
    assert "caller:globex:portal" not in encoded_acme

    changed_globex = copy.deepcopy(globex_spec)
    changed_globex["inputs"][2]["rbac_input"]["role_bindings"][0]["role_binding_revision"] = "2"
    changed_globex["inputs"][2]["rbac_input"]["role_bindings"][0]["state"] = "DISABLED"
    globex_second = policy_stack.service.compile(changed_globex)
    assert globex_second.content_digest != globex_first.content_digest
    acme_second = policy_stack.service.compile(acme_spec)
    assert acme_second.content_digest == acme_first.content_digest
    assert acme_second.rbac_input_digest == acme_first.rbac_input_digest
    assert acme_second.composition_digest == acme_first.composition_digest
    assert canonicalize(acme_second.bundle) == canonicalize(acme_first.bundle)


def test_approval_escalation_is_rejected_atomically(policy_stack: PolicyStack) -> None:
    g = global_scope()
    hook_manifest = build_manifest(
        hooks=[approval_hook()],
        required_features=["approval-grant-v1"],
        required_capabilities=[OA_CAPABILITY],
    )
    base_manifest = build_manifest()
    descriptor = effective_action_for(base_manifest)
    hook_descriptor = _with_digest(
        {
            **descriptor,
            "manifest_digest": hook_manifest["manifest_digest"],
        }
    )
    spec = compile_spec(
        target_scope=g,
        layers=[layer(scope=g, effective_actions=[hook_descriptor])],
        manifests=[hook_manifest],
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(spec)
    assert error.value.code == "forbidden"
    with pytest.raises(PolicyError) as error:
        policy_stack.service.publish(spec)
    assert error.value.code == "forbidden"
    assert _policy_table_counts(policy_stack.real_database) == {
        "rbac_compiler_revisions": 0,
        "policy_rbac_inputs": 0,
        "policy_fragments": 0,
        "policy_revisions": 0,
        "policy_heads": 0,
        "policy_recovery_checkpoints": 0,
    }

    critical_manifest = build_manifest(
        actions=[
            action_descriptor(
                ACTION_READ,
                declared_category="CRITICAL_APPROVAL",
                max_stale_ms=0,
                approval_template_id="approval-template",
                approval_template_revision="1",
            )
        ],
        required_features=["approval-grant-v1"],
        required_capabilities=[OA_CAPABILITY],
    )
    with pytest.raises(PolicyError) as error:
        effective_action_for(critical_manifest)
    assert error.value.code == "forbidden"
    critical_descriptor = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": ACTION_READ,
        "resource_type": RESOURCE_TYPE,
        "declared_category": "CRITICAL_APPROVAL",
        "effective_category": "CRITICAL_APPROVAL",
        "effective_max_stale_ms": 0,
        "effective_revision": "1",
        "approval_template_id": "approval-template",
        "approval_template_revision": "1",
        "oa_capability": OA_CAPABILITY,
        "approval_request_action": ACTION_APPROVAL,
        "approval_request_field_projection": {"fields": ["document_id"]},
        "manifest_digest": critical_manifest["manifest_digest"],
        "action_descriptor_digest": "sha256:" + "0" * 64,
    }
    critical_descriptor = _with_digest(critical_descriptor)
    critical_spec = compile_spec(
        target_scope=g,
        layers=[layer(scope=g, effective_actions=[critical_descriptor])],
        manifests=[critical_manifest],
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(critical_spec)
    assert error.value.code == "forbidden"

    approval_rule = {
        "rule_id": "approval-rule",
        "rule_revision": "1",
        "effect": "APPROVAL_REQUIRED",
        "principal_selector": {"kind": "USER_ID", "value": "u1"},
        "actions": [ACTION_READ],
        "resource_types": [RESOURCE_TYPE],
        "conditions": None,
        "data_scope": None,
        "field_projection": None,
        "approval_template_id": "approval-template",
        "approval_template_revision": "1",
        "required_features": ["approval-grant-v1"],
    }
    rule_spec = compile_spec(
        target_scope=g,
        layers=[
            layer(
                scope=g,
                effective_actions=[descriptor],
                direct_rules=[approval_rule],
            )
        ],
        manifests=[build_manifest()],
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(rule_spec)
    assert error.value.code == "forbidden"

    downgraded = _with_digest(
        {
            **descriptor,
            "effective_category": "PUBLIC_NONSECURITY",
        }
    )
    downgrade_spec = compile_spec(
        target_scope=g,
        layers=[layer(scope=g, effective_actions=[downgraded])],
        manifests=[build_manifest()],
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(downgrade_spec)
    assert error.value.code == "invalid_request"

    create_manifest = build_manifest(
        actions=[
            action_descriptor(
                ACTION_CREATE,
                declared_category="LOCAL_WRITE",
                max_stale_ms=60_000,
                side_effect=True,
                idempotency_required=True,
            )
        ]
    )
    create_descriptor = effective_action_for(create_manifest, ACTION_CREATE)
    stale_write = _with_digest({**create_descriptor, "effective_max_stale_ms": 60_001})
    stale_write_spec = compile_spec(
        target_scope=g,
        layers=[layer(scope=g, effective_actions=[stale_write])],
        manifests=[create_manifest],
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(stale_write_spec)
    assert error.value.code == "invalid_request"

    narrow_manifest = build_manifest(
        actions=[
            action_descriptor(
                ACTION_READ,
                declared_category="LOCAL_READ",
                max_stale_ms=200_000,
            )
        ]
    )
    narrow_descriptor = effective_action_for(narrow_manifest)
    widened = _with_digest({**narrow_descriptor, "effective_max_stale_ms": 250_000})
    widened_spec = compile_spec(
        target_scope=g,
        layers=[layer(scope=g, effective_actions=[widened])],
        manifests=[narrow_manifest],
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(widened_spec)
    assert error.value.code == "invalid_request"


def test_empty_bundle_is_rejected_fail_closed(policy_stack: PolicyStack) -> None:
    g = global_scope()
    disabled_rbac = rbac_input(
        scope=g,
        role_definitions=[role_definition(scope=g, state="DISABLED")],
    )
    spec = compile_spec(
        target_scope=g,
        layers=[layer(scope=g, rbac=disabled_rbac, effective_actions=[])],
        manifests=[],
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(spec)
    assert error.value.code == "invalid_request"
    frozen = execute_policy_operation(
        canonicalize(
            {
                "operation": "policy_bundle_compile",
                "value": {
                    "schema": "omni.foundation.policy-compile-input.v1",
                    "contract_version": "1.0",
                    "bundle_id": "bundle-empty",
                    "scope": g,
                    "policy_revision": "1",
                    "created_at": CREATED_AT,
                    "not_before": NOT_BEFORE,
                    "valid_until": VALID_UNTIL,
                    "max_stale_ms": 300_000,
                    "rbac_compiler_owner": COMPILER_OWNER,
                    "rbac_compiler_version": COMPILER_VERSION,
                    "rbac_compiler_revision": str(COMPILER_REVISION),
                    "fragments": [
                        {
                            "scope": g,
                            "policy_revision": "1",
                            "rules": [],
                            "effective_actions": [],
                        }
                    ],
                    "policy_dependencies": [
                        {
                            "scope": g,
                            "revision": "1",
                            "digest": "sha256:" + "0" * 64,
                            "rbac_input_digest": "sha256:" + "0" * 64,
                        }
                    ],
                    "rbac_inputs": [{"scope": g, "role_definitions": [], "role_bindings": []}],
                    "input_windows": [input_window()],
                    "manifest_actions": {},
                    "resource_attribute_types": [],
                    "resource_attribute_type_map": {},
                    "content_signatures": ["AA.AA.AA"],
                    "effective_now": POLICY_NOW,
                },
            }
        )
    )
    assert frozen["accepted"] is False
    assert frozen["error_code"] == "invalid_request"


def test_malformed_inputs_fail_closed(policy_stack: PolicyStack, tmp_path: Path) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    g = global_scope()
    base_layer = layer(scope=g, effective_actions=[descriptor])

    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"a": 1, "a": 2}', encoding="utf-8")
    with pytest.raises(PolicyError) as error:
        _read_json_file(duplicate)
    assert error.value.code == "invalid_request"
    invalid_utf8 = tmp_path / "invalid.json"
    invalid_utf8.write_bytes(b'{"a": "\xff"}')
    with pytest.raises(PolicyError) as error:
        _read_json_file(invalid_utf8)
    assert error.value.code == "invalid_request"

    unknown_feature_rule = {
        "rule_id": "unknown-feature",
        "rule_revision": "1",
        "effect": "ALLOW",
        "principal_selector": None,
        "actions": [ACTION_READ],
        "resource_types": [RESOURCE_TYPE],
        "conditions": None,
        "data_scope": None,
        "field_projection": None,
        "required_features": ["not-a-feature"],
    }
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(
            compile_spec(
                target_scope=g,
                layers=[
                    layer(
                        scope=g,
                        effective_actions=[descriptor],
                        direct_rules=[unknown_feature_rule],
                    )
                ],
                manifests=[manifest],
            )
        )
    assert error.value.code == "invalid_request"

    unknown_operator_rule = {
        **unknown_feature_rule,
        "rule_id": "unknown-operator",
        "required_features": [],
        "conditions": {
            "op": "BOGUS",
            "args": [
                {"kind": "LITERAL", "type": "STRING", "value": "x"},
                {"kind": "LITERAL", "type": "STRING", "value": "y"},
            ],
        },
    }
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(
            compile_spec(
                target_scope=g,
                layers=[
                    layer(
                        scope=g,
                        effective_actions=[descriptor],
                        direct_rules=[unknown_operator_rule],
                    )
                ],
                manifests=[manifest],
            )
        )
    assert error.value.code == "invalid_request"

    huge_rule = {
        "rule_id": "huge-rule",
        "rule_revision": "1",
        "effect": "ALLOW",
        "principal_selector": None,
        "actions": [ACTION_READ],
        "resource_types": [RESOURCE_TYPE],
        "conditions": {
            "op": "OR",
            "args": [
                {"kind": "LITERAL", "type": "BOOLEAN", "value": True}
                for _ in range(4100)
            ],
        },
        "data_scope": None,
        "field_projection": None,
        "required_features": [],
    }
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(
            compile_spec(
                target_scope=g,
                layers=[
                    layer(
                        scope=g,
                        effective_actions=[descriptor],
                        direct_rules=[huge_rule],
                    )
                ],
                manifests=[manifest],
            )
        )
    assert error.value.code == "invalid_request"

    base_spec = compile_spec(
        target_scope=g,
        layers=[base_layer],
        manifests=[manifest],
    )
    unknown_field = copy.deepcopy(base_spec)
    unknown_field["unexpected"] = True
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(unknown_field)
    assert error.value.code == "invalid_request"

    bad_scope = copy.deepcopy(base_spec)
    bad_scope["target_scope"] = {**g, "scope_key": "tenant:acme"}
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(bad_scope)
    assert error.value.code == "invalid_request"

    wrong_window = copy.deepcopy(base_spec)
    wrong_window["not_before"] = "2026-12-30T01:00:00.000Z"
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(wrong_window)
    assert error.value.code == "invalid_request"

    tight = compile_spec(
        target_scope=g,
        layers=[base_layer],
        manifests=[manifest],
        max_stale_ms=300_001,
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.compile(tight)
    assert error.value.code == "invalid_request"

    small_limits = policy_config(
        policy_stack.real_database,
        content_key=policy_stack.content_key,
        attestation_key=policy_stack.attestation_key,
        limits=PolicyLimits(max_window_ms=60_000),
    )
    limited_service = PolicyService(small_limits)
    with pytest.raises(PolicyError) as error:
        limited_service.compile(base_spec)
    assert error.value.code == "invalid_request"

    tiny_rules = policy_config(
        policy_stack.real_database,
        content_key=policy_stack.content_key,
        attestation_key=policy_stack.attestation_key,
        limits=PolicyLimits(max_rules=0),
    )
    with pytest.raises(PolicyError) as error:
        PolicyService(tiny_rules).compile(base_spec)
    assert error.value.code == "invalid_request"


def test_frozen_operation_retries_only_on_local_deadline_jitter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import time

    import foundation_core.policy.compiler as compiler

    real_execute = compiler.execute_policy_operation
    calls = {"count": 0}

    def flaky(raw: bytes) -> dict[str, Any]:
        calls["count"] += 1
        if calls["count"] == 1:
            time.sleep(0.06)
            return {
                "accepted": False,
                "error_code": "invalid_request",
                "operation": "policy_scope_validate",
            }
        return real_execute(raw)

    monkeypatch.setattr(compiler, "execute_policy_operation", flaky)
    scope = compiler.validate_scope(global_scope())
    assert scope["scope_key"] == "global"
    assert calls["count"] == 2

    calls["count"] = 0

    def deterministic_reject(raw: bytes) -> dict[str, Any]:
        calls["count"] += 1
        return {
            "accepted": False,
            "error_code": "invalid_request",
            "operation": "policy_scope_validate",
        }

    monkeypatch.setattr(compiler, "execute_policy_operation", deterministic_reject)
    with pytest.raises(PolicyError) as error:
        compiler.validate_scope(global_scope())
    assert error.value.code == "invalid_request"
    assert calls["count"] == 1
