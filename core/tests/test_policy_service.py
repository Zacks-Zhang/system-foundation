from __future__ import annotations

import copy
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from psycopg.types.json import Jsonb

from foundation_contract.jsonio import canonicalize, parse_json

from foundation_core.policy.cli import main as cli_main
from foundation_core.policy.errors import PolicyError
from foundation_core.policy.compiler import policy_head_digest
from foundation_core.policy.models import (
    caller_scope,
    global_scope,
    tenant_scope,
)
from foundation_core.policy.service import PolicyService

from policy_support import (
    ACTION_CREATE,
    ACTION_READ,
    ATTESTATION_KID,
    CONTENT_KID,
    POLICY_NOW,
    POLICY_NOW_DT,
    PolicyStack,
    RESOURCE_TYPE,
    TENANT_ACME,
    TENANT_GLOBEX,
    action_descriptor,
    build_manifest,
    compile_spec,
    effective_action_for,
    layer,
    policy_env,
    policy_stack,
    rbac_input,
    role_binding,
    role_definition,
    tamper_jws,
)


def _permission(permission_id: str, action: str) -> dict[str, Any]:
    return {
        "permission_id": permission_id,
        "actions": [action],
        "resource_types": [RESOURCE_TYPE],
        "conditions": None,
        "data_scope": None,
        "field_projection": None,
    }


def _manifest_two_actions() -> dict[str, Any]:
    return build_manifest(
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


def _caller_spec(
    manifest: dict[str, Any],
    descriptor: dict[str, Any],
    *,
    tenant_id: str = TENANT_ACME,
    caller_id: str = "portal",
    policy_revision: str = "1",
    bundle_id: str | None = None,
    global_overrides: dict[str, Any] | None = None,
    global_revision: str | None = None,
    tenant_revision: str | None = None,
) -> dict[str, Any]:
    target = caller_scope(tenant_id, caller_id)
    g, t = global_scope(), tenant_scope(tenant_id)
    return compile_spec(
        target_scope=target,
        layers=[
            layer(
                scope=g,
                policy_revision=global_revision or policy_revision,
                rbac=global_overrides if global_overrides is not None else rbac_input(scope=g),
                effective_actions=[descriptor],
            ),
            layer(
                scope=t,
                policy_revision=tenant_revision or policy_revision,
                effective_actions=[descriptor],
            ),
            layer(
                scope=target,
                policy_revision=policy_revision,
                effective_actions=[descriptor],
            ),
        ],
        manifests=[manifest],
        bundle_id=bundle_id or "bundle-1",
        policy_revision=policy_revision,
    )


def _counts(real_database: Any) -> dict[str, int]:
    admin = real_database.admin_connection(real_database.db_name)
    try:
        return {
            table: int(
                admin.execute(f"SELECT count(*) FROM foundation_policy.{table}").fetchone()[0]
            )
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


def test_rbac_put_revisions_idempotency_and_conflicts(policy_stack: PolicyStack) -> None:
    scope = global_scope()
    spec = {
        "scope": scope,
        "role_definitions": rbac_input(scope=scope)["role_definitions"],
        "role_bindings": rbac_input(scope=scope)["role_bindings"],
        "resource_attribute_type_map": {},
    }
    first = policy_stack.service.put_rbac_input(spec, expected_input_revision=0)
    assert first.input_revision == 1
    assert first.replayed is False
    assert first.scope_key == "global"
    replay = policy_stack.service.put_rbac_input(spec)
    assert replay.input_revision == 1
    assert replay.replayed is True
    assert replay.rbac_input_digest == first.rbac_input_digest

    changed = copy.deepcopy(spec)
    changed["role_definitions"][0]["role_revision"] = "2"
    changed["role_bindings"][0]["role_definition_revision"] = "2"
    changed["role_bindings"][0]["role_binding_revision"] = "2"
    second = policy_stack.service.put_rbac_input(changed, expected_input_revision=1)
    assert second.input_revision == 2
    assert second.replayed is False
    assert second.rbac_input_digest != first.rbac_input_digest

    with pytest.raises(PolicyError) as error:
        policy_stack.service.put_rbac_input(changed, expected_input_revision=1)
    assert error.value.code == "revision_conflict"

    cross_scope = copy.deepcopy(spec)
    cross_scope["role_definitions"][0]["scope"] = tenant_scope(TENANT_ACME)
    with pytest.raises(PolicyError) as error:
        policy_stack.service.put_rbac_input(cross_scope)
    assert error.value.code == "integrity_error"

    extra = {**spec, "unexpected": True}
    with pytest.raises(PolicyError) as error:
        policy_stack.service.put_rbac_input(extra)
    assert error.value.code == "invalid_request"

    invalid = copy.deepcopy(spec)
    invalid["role_definitions"][0]["permissions"][0]["actions"] = ["not-an-action"]
    with pytest.raises(PolicyError) as error:
        policy_stack.service.put_rbac_input(invalid)
    assert error.value.code == "invalid_request"


def test_publish_first_revision_head_checkpoint_and_readback(policy_stack: PolicyStack) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    spec = _caller_spec(manifest, descriptor)
    outcome = policy_stack.service.publish(spec, expected_head_revision=0)
    assert outcome.head_revision == 1
    assert outcome.policy_revision == 1
    assert outcome.checkpoint_revision == 1
    assert outcome.head_changed is True
    assert outcome.replayed is False
    assert outcome.verified_content_kid == CONTENT_KID
    assert outcome.verified_head_kid == ATTESTATION_KID
    assert _counts(policy_stack.real_database) == {
        "rbac_compiler_revisions": 1,
        "policy_rbac_inputs": 3,
        "policy_fragments": 3,
        "policy_revisions": 1,
        "policy_heads": 1,
        "policy_recovery_checkpoints": 1,
    }
    target = caller_scope(TENANT_ACME, "portal")
    record = policy_stack.service.get_head(target, effective_now=POLICY_NOW_DT)
    assert record is not None
    assert record.verified_kid == ATTESTATION_KID
    assert record.document["head_revision"] == "1"
    assert record.document["policy_revision"] == "1"
    assert record.document["content_digest"] == outcome.content_digest
    assert record.document["head_digest"] == outcome.head_digest
    assert record.document["revocation_cursor"] == "rev:caller:acme:portal:0"
    assert policy_stack.service.get_head(
        tenant_scope(TENANT_GLOBEX), effective_now=POLICY_NOW_DT
    ) is None
    recovery = policy_stack.service.verify_recovery(target, effective_now=POLICY_NOW_DT)
    assert recovery.head_revision == 1
    assert recovery.policy_revision == 1
    assert recovery.checkpoint_revision == 1
    assert recovery.content_digest == outcome.content_digest
    assert recovery.head_digest == outcome.head_digest
    assert recovery.verified_content_kid == CONTENT_KID
    assert recovery.verified_head_kid == ATTESTATION_KID
    assert recovery.verified_checkpoint_kid == CONTENT_KID


def test_publish_second_revision_advances_head_and_keeps_history(
    policy_stack: PolicyStack,
) -> None:
    manifest = _manifest_two_actions()
    descriptor_read = effective_action_for(manifest, ACTION_READ)
    target = caller_scope(TENANT_ACME, "portal")
    g, t = global_scope(), tenant_scope(TENANT_ACME)
    global_rbac_v1 = rbac_input(
        scope=g,
        role_definitions=[
            role_definition(scope=g, permissions=[_permission("read", ACTION_READ)])
        ],
    )
    first_spec = compile_spec(
        target_scope=target,
        layers=[
            layer(scope=g, rbac=global_rbac_v1, effective_actions=[descriptor_read]),
            layer(scope=t, effective_actions=[descriptor_read]),
            layer(scope=target, effective_actions=[descriptor_read]),
        ],
        manifests=[manifest],
        bundle_id="bundle-1",
    )
    first = policy_stack.service.publish(first_spec)
    assert first.head_revision == 1

    global_rbac_v2 = rbac_input(
        scope=g,
        role_definitions=[
            role_definition(
                scope=g,
                revision="2",
                permissions=[
                    _permission("read", ACTION_READ),
                    _permission("create", ACTION_CREATE),
                ],
            )
        ],
        role_bindings=[
            role_binding(
                scope=g,
                revision="2",
                role_definition_revision="2",
            )
        ],
    )
    descriptor_create = effective_action_for(manifest, ACTION_CREATE)
    second_spec = compile_spec(
        target_scope=target,
        layers=[
            layer(
                scope=g,
                policy_revision="2",
                rbac=global_rbac_v2,
                effective_actions=[descriptor_read, descriptor_create],
            ),
            layer(scope=t, policy_revision="1", effective_actions=[descriptor_read]),
            layer(
                scope=target,
                policy_revision="2",
                effective_actions=[descriptor_read],
            ),
        ],
        manifests=[manifest],
        bundle_id="bundle-2",
        policy_revision="2",
    )
    second = policy_stack.service.publish(second_spec, expected_head_revision=1)
    assert second.head_revision == 2
    assert second.policy_revision == 2
    assert second.checkpoint_revision == 2
    assert second.content_digest != first.content_digest

    record = policy_stack.service.get_head(target, effective_now=POLICY_NOW_DT)
    assert record is not None
    assert record.document["head_revision"] == "2"
    assert record.document["policy_revision"] == "2"
    assert record.document["content_digest"] == second.content_digest
    recovery = policy_stack.service.verify_recovery(target, effective_now=POLICY_NOW_DT)
    assert recovery.head_revision == 2
    assert recovery.policy_revision == 2
    assert recovery.checkpoint_revision == 2

    admin = policy_stack.real_database.admin_connection(policy_stack.real_database.db_name)
    try:
        revisions = admin.execute(
            "SELECT policy_revision::text FROM foundation_policy.policy_revisions WHERE scope_key=%s ORDER BY policy_revision",
            (target["scope_key"],),
        ).fetchall()
        assert revisions == [("1",), ("2",)]
        checkpoints = admin.execute(
            "SELECT checkpoint_revision::text, policy_head_revision::text FROM foundation_policy.policy_recovery_checkpoints WHERE scope_key=%s ORDER BY checkpoint_revision",
            (target["scope_key"],),
        ).fetchall()
        assert checkpoints == [("1", "1"), ("2", "2")]
        fragments = admin.execute(
            "SELECT scope_key, policy_revision::text FROM foundation_policy.policy_fragments ORDER BY scope_key, policy_revision"
        ).fetchall()
        assert fragments == [
            ("caller:acme:portal", "1"),
            ("caller:acme:portal", "2"),
            ("global", "1"),
            ("global", "2"),
            ("tenant:acme", "1"),
        ]
        inputs = admin.execute(
            "SELECT scope_key, input_revision::text FROM foundation_policy.policy_rbac_inputs ORDER BY scope_key, input_revision"
        ).fetchall()
        assert inputs == [
            ("caller:acme:portal", "1"),
            ("global", "1"),
            ("global", "2"),
            ("tenant:acme", "1"),
        ]
    finally:
        admin.close()


def test_publish_replay_and_conflict_paths(policy_stack: PolicyStack) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    spec = _caller_spec(manifest, descriptor)
    first = policy_stack.service.publish(spec, expected_head_revision=0)
    counts_after_first = _counts(policy_stack.real_database)
    replay = policy_stack.service.publish(spec, expected_head_revision=0)
    assert replay.replayed is True
    assert replay.head_changed is False
    assert replay.head_revision == 1
    assert replay.policy_revision == 1
    assert replay.checkpoint_revision == 1
    assert replay.head_digest == first.head_digest
    assert replay.verified_content_kid == CONTENT_KID
    assert replay.verified_head_kid == ATTESTATION_KID
    assert _counts(policy_stack.real_database) == counts_after_first
    replay_again = policy_stack.service.publish(spec)
    assert replay_again.replayed is True

    same_revision_spec = _caller_spec(
        manifest,
        descriptor,
        bundle_id="bundle-other",
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.publish(same_revision_spec, expected_head_revision=1)
    assert error.value.code == "revision_conflict"
    assert _counts(policy_stack.real_database) == counts_after_first

    changed_revision_spec = _caller_spec(
        manifest,
        descriptor,
        policy_revision="2",
        bundle_id="bundle-2",
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.publish(changed_revision_spec, expected_head_revision=0)
    assert error.value.code == "revision_conflict"
    assert _counts(policy_stack.real_database) == counts_after_first

    skipped_spec = _caller_spec(
        manifest,
        descriptor,
        policy_revision="3",
        bundle_id="bundle-3",
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.publish(skipped_spec, expected_head_revision=1)
    assert error.value.code == "revision_conflict"
    assert _counts(policy_stack.real_database) == counts_after_first

    globex = caller_scope(TENANT_GLOBEX, "portal")
    wrong_initial = compile_spec(
        target_scope=globex,
        layers=[
            layer(scope=scope, policy_revision="2", effective_actions=[descriptor])
            for scope in (global_scope(), tenant_scope(TENANT_GLOBEX), globex)
        ],
        manifests=[manifest],
        bundle_id="bundle-g2",
        policy_revision="2",
    )
    with pytest.raises(PolicyError) as error:
        policy_stack.service.publish(wrong_initial)
    assert error.value.code == "revision_conflict"

    zero_initial = copy.deepcopy(wrong_initial)
    zero_initial["bundle"]["policy_revision"] = "0"
    for item in zero_initial["inputs"]:
        item["policy_revision"] = "0"
    with pytest.raises(PolicyError) as error:
        policy_stack.service.publish(zero_initial)
    assert error.value.code == "revision_conflict"

    valid_globex = _caller_spec(
        manifest,
        descriptor,
        tenant_id=TENANT_GLOBEX,
        caller_id="portal",
        bundle_id="bundle-globex",
    )
    globex_outcome = policy_stack.service.publish(valid_globex, expected_head_revision=0)
    assert globex_outcome.head_revision == 1


def test_concurrent_publish_single_winner_and_identical_replay(
    policy_stack: PolicyStack,
) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    initial_spec = _caller_spec(manifest, descriptor)
    policy_stack.service.publish(initial_spec, expected_head_revision=0)
    target = caller_scope(TENANT_ACME, "portal")

    spec_a = _caller_spec(
        manifest, descriptor, policy_revision="2", bundle_id="bundle-a"
    )
    spec_b = _caller_spec(
        manifest, descriptor, policy_revision="2", bundle_id="bundle-b"
    )
    barrier = threading.Barrier(2)

    def publish(spec: dict[str, Any]) -> Any:
        service = PolicyService(policy_stack.config)
        barrier.wait(timeout=10)
        try:
            return service.publish(spec, expected_head_revision=1)
        except PolicyError as error:
            return error

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = [
            future.result(timeout=60)
            for future in (
                executor.submit(publish, spec_a),
                executor.submit(publish, spec_b),
            )
        ]
    outcomes = [item for item in results if not isinstance(item, PolicyError)]
    errors = [item for item in results if isinstance(item, PolicyError)]
    assert len(outcomes) == 1
    assert len(errors) == 1
    assert errors[0].code == "revision_conflict"
    assert outcomes[0].head_revision == 2
    recovery = policy_stack.service.verify_recovery(target, effective_now=POLICY_NOW_DT)
    assert recovery.head_revision == 2
    assert recovery.checkpoint_revision == 2
    admin = policy_stack.real_database.admin_connection(policy_stack.real_database.db_name)
    try:
        assert admin.execute(
            "SELECT count(*) FROM foundation_policy.policy_revisions WHERE scope_key=%s AND policy_revision=2",
            (target["scope_key"],),
        ).fetchone() == (1,)
        assert admin.execute(
            "SELECT count(*) FROM foundation_policy.policy_recovery_checkpoints WHERE scope_key=%s AND checkpoint_revision=2",
            (target["scope_key"],),
        ).fetchone() == (1,)
    finally:
        admin.close()

    identical = _caller_spec(
        manifest,
        descriptor,
        tenant_id=TENANT_GLOBEX,
        caller_id="portal",
        policy_revision="2",
        bundle_id="bundle-identical",
    )
    globex = caller_scope(TENANT_GLOBEX, "portal")
    first_globex = _caller_spec(
        manifest,
        descriptor,
        tenant_id=TENANT_GLOBEX,
        caller_id="portal",
        bundle_id="bundle-globex-initial",
    )
    policy_stack.service.publish(first_globex, expected_head_revision=0)
    barrier = threading.Barrier(2)

    def publish_identical() -> Any:
        service = PolicyService(policy_stack.config)
        barrier.wait(timeout=10)
        return service.publish(identical, expected_head_revision=1)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = [
            future.result(timeout=60)
            for future in (
                executor.submit(publish_identical),
                executor.submit(publish_identical),
            )
        ]
    assert sorted(item.replayed for item in results) == [False, True]
    assert all(item.head_revision == 2 for item in results)
    recovery = policy_stack.service.verify_recovery(globex, effective_now=POLICY_NOW_DT)
    assert recovery.head_revision == 2


def _publish_for_tamper(stack: PolicyStack) -> tuple[Any, dict[str, Any]]:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    spec1 = _caller_spec(manifest, descriptor, bundle_id="bundle-1")
    spec2 = _caller_spec(
        manifest,
        descriptor,
        policy_revision="2",
        bundle_id="bundle-2",
    )
    stack.service.publish(spec1, expected_head_revision=0)
    stack.service.publish(spec2, expected_head_revision=1)
    target = caller_scope(TENANT_ACME, "portal")
    return target, stack.service.get_head(target, effective_now=POLICY_NOW_DT).document


def _admin_update(stack: PolicyStack, table: str, trigger: str, sql: str, params: tuple[Any, ...]) -> None:
    admin = stack.real_database.admin_connection(stack.real_database.db_name)
    try:
        admin.execute(f"ALTER TABLE foundation_policy.{table} DISABLE TRIGGER {trigger}")
        admin.execute(sql, params)
    finally:
        admin.close()


def _tamper_head_canonical(stack: PolicyStack) -> None:
    _admin_update(
        stack,
        "policy_heads",
        "policy_heads_update_guard",
        "UPDATE foundation_policy.policy_heads SET canonical_bytes = %s WHERE scope_key = 'caller:acme:portal'",
        (b'{"tampered": true}',),
    )


def _tamper_checkpoint_signature(stack: PolicyStack) -> None:
    admin = stack.real_database.admin_connection(stack.real_database.db_name)
    try:
        canonical_bytes, signatures = admin.execute(
            "SELECT canonical_bytes, signatures FROM foundation_policy.policy_recovery_checkpoints WHERE scope_key='caller:acme:portal' AND checkpoint_revision=2"
        ).fetchone()
    finally:
        admin.close()
    document = parse_json(bytes(canonical_bytes))
    document["signatures"] = [tamper_jws(document["signatures"][0])]
    _admin_update(
        stack,
        "policy_recovery_checkpoints",
        "policy_recovery_checkpoints_append_only",
        "UPDATE foundation_policy.policy_recovery_checkpoints SET signatures = %s, canonical_bytes = %s "
        "WHERE scope_key='caller:acme:portal' AND checkpoint_revision=2",
        (Jsonb(document["signatures"]), canonicalize(document)),
    )


def _tamper_checkpoint_digest(stack: PolicyStack) -> None:
    admin = stack.real_database.admin_connection(stack.real_database.db_name)
    try:
        canonical_bytes, = admin.execute(
            "SELECT canonical_bytes FROM foundation_policy.policy_recovery_checkpoints WHERE scope_key='caller:acme:portal' AND checkpoint_revision=2"
        ).fetchone()
    finally:
        admin.close()
    document = parse_json(bytes(canonical_bytes))
    document["content_digest"] = "sha256:" + "9" * 64
    admin = stack.real_database.admin_connection(stack.real_database.db_name)
    try:
        admin.execute(
            "ALTER TABLE foundation_policy.policy_recovery_checkpoints DISABLE TRIGGER policy_recovery_checkpoints_append_only"
        )
        admin.execute(
            "UPDATE foundation_policy.policy_recovery_checkpoints SET content_digest = %s, canonical_bytes = %s "
            "WHERE scope_key='caller:acme:portal' AND checkpoint_revision=2",
            (document["content_digest"], canonicalize(document)),
        )
    finally:
        admin.close()


def _tamper_revision_proof(stack: PolicyStack) -> None:
    admin = stack.real_database.admin_connection(stack.real_database.db_name)
    try:
        proof, = admin.execute(
            "SELECT provenance_proof FROM foundation_policy.policy_revisions WHERE scope_key='caller:acme:portal' AND policy_revision=2"
        ).fetchone()
        proof = dict(proof)
        proof["available_features"] = ["policy-rbac-v1"]
        admin.execute(
            "ALTER TABLE foundation_policy.policy_revisions DISABLE TRIGGER policy_revisions_append_only"
        )
        admin.execute(
            "UPDATE foundation_policy.policy_revisions SET provenance_proof = %s "
            "WHERE scope_key='caller:acme:portal' AND policy_revision=2",
            (Jsonb(proof),),
        )
    finally:
        admin.close()


def _tamper_revision_bundle(stack: PolicyStack) -> None:
    admin = stack.real_database.admin_connection(stack.real_database.db_name)
    try:
        canonical_bytes, = admin.execute(
            "SELECT canonical_bytes FROM foundation_policy.policy_revisions WHERE scope_key='caller:acme:portal' AND policy_revision=2"
        ).fetchone()
        document = parse_json(bytes(canonical_bytes))
        document["bundle_id"] = "bundle-tampered"
        admin.execute(
            "ALTER TABLE foundation_policy.policy_revisions DISABLE TRIGGER policy_revisions_append_only"
        )
        admin.execute(
            "UPDATE foundation_policy.policy_revisions SET canonical_bytes = %s "
            "WHERE scope_key='caller:acme:portal' AND policy_revision=2",
            (canonicalize(document),),
        )
    finally:
        admin.close()


def _tamper_fragment_bytes(stack: PolicyStack) -> None:
    admin = stack.real_database.admin_connection(stack.real_database.db_name)
    try:
        canonical_bytes, = admin.execute(
            "SELECT canonical_bytes FROM foundation_policy.policy_fragments WHERE scope_key='caller:acme:portal' AND policy_revision=2"
        ).fetchone()
        document = parse_json(bytes(canonical_bytes))
        document["policy_revision"] = "9"
        admin.execute(
            "ALTER TABLE foundation_policy.policy_fragments DISABLE TRIGGER policy_fragments_append_only"
        )
        admin.execute(
            "UPDATE foundation_policy.policy_fragments SET canonical_bytes = %s "
            "WHERE scope_key='caller:acme:portal' AND policy_revision=2",
            (canonicalize(document),),
        )
    finally:
        admin.close()


def _tamper_rbac_input_bytes(stack: PolicyStack) -> None:
    admin = stack.real_database.admin_connection(stack.real_database.db_name)
    try:
        canonical_bytes, = admin.execute(
            "SELECT canonical_bytes FROM foundation_policy.policy_rbac_inputs WHERE scope_key='caller:acme:portal' AND input_revision=1"
        ).fetchone()
        document = parse_json(bytes(canonical_bytes))
        document["role_bindings"][0]["state"] = "DISABLED"
        admin.execute(
            "ALTER TABLE foundation_policy.policy_rbac_inputs DISABLE TRIGGER policy_rbac_inputs_append_only"
        )
        admin.execute(
            "UPDATE foundation_policy.policy_rbac_inputs SET canonical_bytes = %s "
            "WHERE scope_key='caller:acme:portal' AND input_revision=1",
            (canonicalize(document),),
        )
    finally:
        admin.close()


def _tamper_head_deleted(stack: PolicyStack) -> None:
    admin = stack.real_database.admin_connection(stack.real_database.db_name)
    try:
        admin.execute(
            "ALTER TABLE foundation_policy.policy_heads DISABLE TRIGGER policy_heads_delete_guard"
        )
        admin.execute(
            "DELETE FROM foundation_policy.policy_heads WHERE scope_key='caller:acme:portal'"
        )
    finally:
        admin.close()


def _tamper_checkpoint_deleted(stack: PolicyStack) -> None:
    admin = stack.real_database.admin_connection(stack.real_database.db_name)
    try:
        admin.execute(
            "ALTER TABLE foundation_policy.policy_recovery_checkpoints DISABLE TRIGGER policy_recovery_checkpoints_append_only"
        )
        admin.execute(
            "DELETE FROM foundation_policy.policy_recovery_checkpoints WHERE scope_key='caller:acme:portal' AND checkpoint_revision=2"
        )
    finally:
        admin.close()


def _tamper_head_rollback(stack: PolicyStack) -> None:
    admin = stack.real_database.admin_connection(stack.real_database.db_name)
    try:
        canonical_bytes, = admin.execute(
            "SELECT canonical_bytes FROM foundation_policy.policy_heads WHERE scope_key='caller:acme:portal'"
        ).fetchone()
        document = parse_json(bytes(canonical_bytes))
        old_digest, = admin.execute(
            "SELECT content_digest FROM foundation_policy.policy_revisions WHERE scope_key='caller:acme:portal' AND policy_revision=1"
        ).fetchone()
        document["head_revision"] = "1"
        document["policy_revision"] = "1"
        document["content_digest"] = old_digest
        document["head_digest"] = policy_head_digest(document)
        admin.execute(
            "ALTER TABLE foundation_policy.policy_heads DISABLE TRIGGER policy_heads_update_guard"
        )
        admin.execute(
            """
            UPDATE foundation_policy.policy_heads
            SET head_revision=1, policy_revision=1, content_digest=%s,
                head_digest=%s, canonical_bytes=%s
            WHERE scope_key='caller:acme:portal'
            """,
            (old_digest, document["head_digest"], canonicalize(document)),
        )
    finally:
        admin.close()


TAMPER_CASES = [
    ("head-canonical-bytes", _tamper_head_canonical, {"integrity_error"}, "raise"),
    ("checkpoint-signature", _tamper_checkpoint_signature, {"unauthenticated"}, "ok"),
    ("checkpoint-digest", _tamper_checkpoint_digest, {"integrity_error"}, "ok"),
    ("revision-proof", _tamper_revision_proof, {"integrity_error"}, "ok"),
    ("revision-bundle", _tamper_revision_bundle, {"integrity_error"}, "raise"),
    ("fragment-bytes", _tamper_fragment_bytes, {"integrity_error"}, "ok"),
    ("rbac-input-bytes", _tamper_rbac_input_bytes, {"integrity_error"}, "ok"),
    ("head-deleted", _tamper_head_deleted, {"integrity_error"}, "none"),
    ("checkpoint-deleted", _tamper_checkpoint_deleted, {"integrity_error"}, "ok"),
    ("head-rollback", _tamper_head_rollback, {"integrity_error", "unauthenticated"}, "raise"),
]


@pytest.mark.parametrize(
    ("label", "tamper", "expected_codes", "head_behavior"),
    TAMPER_CASES,
    ids=[case[0] for case in TAMPER_CASES],
)
def test_checkpoint_and_head_tampering_are_rejected(
    policy_stack: PolicyStack,
    label: str,
    tamper: Any,
    expected_codes: set[str],
    head_behavior: str,
) -> None:
    target, _ = _publish_for_tamper(policy_stack)
    policy_stack.service.verify_recovery(target, effective_now=POLICY_NOW_DT)
    tamper(policy_stack)
    with pytest.raises(PolicyError) as error:
        policy_stack.service.verify_recovery(target, effective_now=POLICY_NOW_DT)
    assert error.value.code in expected_codes, label
    if head_behavior == "raise":
        with pytest.raises(PolicyError) as error:
            policy_stack.service.get_head(target, effective_now=POLICY_NOW_DT)
        assert error.value.code in expected_codes | {"integrity_error"}, label
    elif head_behavior == "none":
        assert policy_stack.service.get_head(target, effective_now=POLICY_NOW_DT) is None
    else:
        record = policy_stack.service.get_head(target, effective_now=POLICY_NOW_DT)
        assert record is not None


def test_tenant_scoped_publish_and_rls_isolation(policy_stack: PolicyStack) -> None:
    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    scopes = [
        global_scope(),
        tenant_scope(TENANT_ACME),
        tenant_scope(TENANT_GLOBEX),
        caller_scope(TENANT_ACME, "portal"),
    ]
    for index, target in enumerate(scopes):
        if target["scope_type"] == "GLOBAL":
            layers = [layer(scope=target, effective_actions=[descriptor])]
        elif target["scope_type"] == "TENANT":
            layers = [
                layer(scope=global_scope(), effective_actions=[descriptor]),
                layer(scope=target, effective_actions=[descriptor]),
            ]
        else:
            layers = [
                layer(scope=global_scope(), effective_actions=[descriptor]),
                layer(scope=tenant_scope(TENANT_ACME), effective_actions=[descriptor]),
                layer(scope=target, effective_actions=[descriptor]),
            ]
        spec = compile_spec(
            target_scope=target,
            layers=layers,
            manifests=[manifest],
            bundle_id=f"bundle-{index}",
            policy_revision="1",
        )
        outcome = policy_stack.service.publish(spec, expected_head_revision=0)
        assert outcome.head_revision == 1
        recovery = policy_stack.service.verify_recovery(target, effective_now=POLICY_NOW_DT)
        assert recovery.head_revision == 1
        assert recovery.verified_head_kid == ATTESTATION_KID

    with policy_stack.real_database.connect_app() as app:
        with app.transaction():
            visible = app.execute(
                "SELECT scope_key FROM foundation_policy.policy_heads ORDER BY scope_key"
            ).fetchall()
            assert [row[0] for row in visible] == ["global"]
        with app.transaction():
            app.execute("SELECT set_config('foundation.tenant_id', 'acme', true)")
            visible = app.execute(
                "SELECT scope_key FROM foundation_policy.policy_heads ORDER BY scope_key"
            ).fetchall()
            assert [row[0] for row in visible] == [
                "caller:acme:portal",
                "global",
                "tenant:acme",
            ]
        with app.transaction():
            app.execute("SELECT set_config('foundation.tenant_id', 'globex', true)")
            visible = app.execute(
                "SELECT scope_key FROM foundation_policy.policy_heads ORDER BY scope_key"
            ).fetchall()
            assert [row[0] for row in visible] == ["global", "tenant:globex"]
            hidden = app.execute(
                "SELECT count(*) FROM foundation_policy.policy_revisions WHERE scope_key='caller:acme:portal'"
            ).fetchone()
            assert hidden == (0,)


def test_cli_commands_end_to_end(
    policy_stack: PolicyStack,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    env = policy_env(
        policy_stack.real_database,
        content_key=policy_stack.content_key,
        attestation_key=policy_stack.attestation_key,
    )
    for name, value in env.items():
        monkeypatch.setenv(name, value)

    def run(*argv: str) -> tuple[int, dict[str, Any], dict[str, Any]]:
        code = cli_main(list(argv))
        captured = capsys.readouterr()
        out = json.loads(captured.out) if captured.out.strip() else {}
        err = json.loads(captured.err) if captured.err.strip() else {}
        return code, out, err

    scope = global_scope()
    rbac_file = tmp_path / "rbac.json"
    rbac_file.write_text(
        json.dumps(
            {
                "scope": scope,
                "role_definitions": rbac_input(scope=scope)["role_definitions"],
                "role_bindings": rbac_input(scope=scope)["role_bindings"],
                "resource_attribute_type_map": {},
            }
        ),
        encoding="utf-8",
    )
    code, out, err = run(
        "rbac", "put", "--input", str(rbac_file), "--expected-input-revision", "0"
    )
    assert code == 0, err
    assert out["operation"] == "rbac put"
    assert out["input_revision"] == "1"
    assert out["replayed"] is False
    code, out, _ = run("rbac", "put", "--input", str(rbac_file))
    assert code == 0
    assert out["replayed"] is True

    manifest = build_manifest()
    descriptor = effective_action_for(manifest)
    spec = _caller_spec(manifest, descriptor)
    spec_file = tmp_path / "spec.json"
    spec_file.write_text(json.dumps(spec), encoding="utf-8")
    code, out, err = run("compile", "--input", str(spec_file))
    assert code == 0, err
    assert out["status"] == "ok"
    assert out["bundle"]["scope"]["scope_key"] == "caller:acme:portal"
    assert out["verified_kid"] == CONTENT_KID
    compiled = policy_stack.service.compile(spec)
    assert out["content_digest"] == compiled.content_digest

    code, out, err = run(
        "publish", "--input", str(spec_file), "--expected-head-revision", "0"
    )
    assert code == 0, err
    assert out["head_revision"] == "1"
    assert out["checkpoint_revision"] == "1"
    assert out["verified_head_kid"] == ATTESTATION_KID

    code, out, err = run(
        "head",
        "--scope-type",
        "CALLER",
        "--tenant-id",
        TENANT_ACME,
        "--caller-id",
        "portal",
        "--now",
        POLICY_NOW,
    )
    assert code == 0, err
    assert out["head"]["head_revision"] == "1"
    assert out["verified_kid"] == ATTESTATION_KID

    code, _, err = run(
        "checkpoint",
        "verify",
        "--scope-type",
        "CALLER",
        "--tenant-id",
        TENANT_ACME,
        "--caller-id",
        "portal",
        "--now",
        POLICY_NOW,
    )
    assert code == 0, err

    code, out, err = run(
        "checkpoint", "verify", "--scope-type", "GLOBAL", "--now", POLICY_NOW
    )
    assert code == 1
    assert err["error"] == "integrity_error"

    context = {
        "schema": "omni.foundation.policy-bundle-validation-context.v1",
        "contract_version": "1.0",
        "bundle": compiled.bundle,
        "fragments": [fragment.document for fragment in compiled.fragments],
        "rbac_inputs": [item.document for item in compiled.rbac_inputs],
        "input_windows": compiled.input_windows,
        "manifest_actions": compiled.manifest_actions,
        "resource_attribute_types": compiled.resource_attribute_types,
        "resource_attribute_type_map": compiled.resource_attribute_type_map,
        "available_features": compiled.available_features,
        "effective_now": POLICY_NOW,
    }
    context_file = tmp_path / "context.json"
    context_file.write_text(json.dumps(context), encoding="utf-8")
    trust_file = tmp_path / "trust.json"
    trust_file.write_text(json.dumps(policy_stack.trust_bundle), encoding="utf-8")
    code, out, err = run(
        "provenance",
        "validate",
        "--input",
        str(context_file),
        "--trust-bundle",
        str(trust_file),
        "--now",
        POLICY_NOW,
    )
    assert code == 0, err
    assert out["verified_kid"] == CONTENT_KID
    assert out["provenance_proof_digest"] == compiled.provenance_proof_digest

    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"target_scope": {}, "target_scope": {}}', encoding="utf-8")
    code, _, err = run("compile", "--input", str(duplicate))
    assert code == 1
    assert err["error"] == "invalid_request"

    second_spec = _caller_spec(
        manifest,
        descriptor,
        policy_revision="2",
        bundle_id="bundle-2",
    )
    second_file = tmp_path / "spec2.json"
    second_file.write_text(json.dumps(second_spec), encoding="utf-8")
    code, _, err = run(
        "publish",
        "--input",
        str(second_file),
        "--expected-head-revision",
        "0",
    )
    assert code == 1
    assert err["error"] == "revision_conflict"

    code, _, err = run("head", "--scope-type", "GLOBAL", "--tenant-id", TENANT_ACME)
    assert code == 2
    assert err["error"] == "configuration_error"

    monkeypatch.delenv("FOUNDATION_POLICY_PROFILE")
    code, _, err = run("head", "--scope-type", "GLOBAL")
    assert code == 2
    assert err["error"] == "configuration_error"
