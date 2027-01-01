#!/usr/bin/env python3
"""Deterministic generator for the FS-03 LocalPep language-neutral vector suites.

Everything here is test-only material built from fixed test seeds; no production
keys, trust bundles or Foundation interoperability are implied (UNCOVERED).

- ``vectors/decisions.json`` embeds complete, self-contained language-neutral
  LocalPep evaluator inputs and expected decision projections / error codes.
  Python SDK, sdk-core (TypeScript) and Node SDK consume the very same file.
- ``vectors/snapshots.json`` holds language-neutral acceptance/refresh scenario
  recipes. Each language's deterministic test-only fixture builder (same fixed
  seeds, same canonical bytes) materializes the derived snapshot material and
  asserts the recorded outcome/error code.

Run: ``python3 conformance/local_pep/generate_vectors.py --check`` verifies the
committed files are byte-identical to a fresh generation; without ``--check``
it rewrites them.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

REPOSITORY = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPOSITORY / "sdks" / "python" / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from foundation_sdk import canonicalize  # noqa: E402
from foundation_sdk import policy as policy_module  # noqa: E402
from foundation_sdk.policy import (  # noqa: E402
    _bundle_features,
    _canonical_sorted,
    _composition_digest,
    _derived_rule_features,
    _manifest_set_digest,
)
from foundation_sdk.runtime.local_pep import evaluate_local_pep_decision  # noqa: E402
from foundation_sdk.snapshot import domain_separated_digest  # noqa: E402

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"
DECISIONS_PATH = VECTOR_DIR / "decisions.json"
SNAPSHOTS_PATH = VECTOR_DIR / "snapshots.json"

NOW = "2026-12-31T12:00:00.000Z"
NOT_BEFORE = "2026-12-31T11:00:00.000Z"
VALID_UNTIL = "2026-12-31T12:02:00.000Z"
ISSUED_AT = "2026-12-31T11:59:30.000Z"
MAX_STALE = 300_000
TENANT_ID = "acme"
CALLER_ID = "portal"
USER_ID = "user_a"
MEMBERSHIP_ID = "mem_a"
ORG_UNIT_ID = "unit_a"
ORG_UNIT_ID_2 = "unit_b"
PRINCIPAL_DIGEST = "sha256:" + "a1" * 32
SCOPE = {
    "scope_type": "CALLER",
    "tenant_id": TENANT_ID,
    "caller_id": CALLER_ID,
    "scope_key": f"caller:{TENANT_ID}:{CALLER_ID}",
}
GLOBAL_SCOPE = {"scope_type": "GLOBAL", "tenant_id": None, "caller_id": None, "scope_key": "global"}
TENANT_SCOPE = {
    "scope_type": "TENANT",
    "tenant_id": TENANT_ID,
    "caller_id": None,
    "scope_key": f"tenant:{TENANT_ID}",
}
READ_ACTION = "urn:omni:action:acme.docs:read"
WRITE_ACTION = "urn:omni:action:acme.docs:write"
FRESH_ACTION = "urn:omni:action:acme.docs:fresh"
APPROVE_ACTION = "urn:omni:action:acme.docs:approve"
REQUEST_APPROVAL_ACTION = "urn:omni:action:acme.docs:request-approval"
PUBLIC_ACTION = "urn:omni:action:acme.docs:public-read"
FOLDER_ACTION = "urn:omni:action:acme.docs:list-folders"
RESOURCE_TYPE = "urn:omni:resource:acme.docs:document"
FOLDER_RESOURCE_TYPE = "urn:omni:resource:acme.docs:folder"
MANIFEST_DIGEST = "sha256:" + "e" * 64
OA_CAPABILITY = "urn:omni:capability:foundation:approval.grant"
APPROVAL_TEMPLATE_ID = "approval-template-1"
APPROVAL_TEMPLATE_REVISION = "1"
WORKLOAD_ID = "wl_docs"
MODULE_ID = "docs"
DIGEST_ONE = "sha256:" + "1" * 64
DIGEST_TWO = "sha256:" + "2" * 64
OPERATION_DIGEST = "sha256:" + "3" * 64
PAYLOAD_DIGEST = "sha256:" + "4" * 64
RESOURCE_FACTS_ATTRIBUTES = {
    "document_id": "doc_1",
    "owner_id": USER_ID,
    "tags": ["alpha", "beta"],
    "risk_score": 1,
}
FOLDER_RESOURCE_FACTS_ATTRIBUTES = {"folder_id": "folder_1", "owner_id": USER_ID}
TYPE_MAP = {
    "document_id": "STRING",
    "owner_id": "STRING",
    "tags": "STRING_SET",
    "risk_score": "NUMBER",
}
MULTI_RESOURCE_TYPE_MAP = {**TYPE_MAP, "folder_id": "STRING"}
_CONTENT_KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"fs03-vector-content-key-v1").digest())


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _jws(payload: bytes, *, domain: str = "omni.foundation.policy-bundle.v1", typ: str = "omni-policy-bundle+jws") -> str:
    header = {
        "alg": "EdDSA",
        "kid": "content-key-1",
        "typ": typ,
        "contract_version": "1.0",
        "digest_domain": domain,
    }
    header_segment = _b64u(canonicalize(header))
    payload_segment = _b64u(payload)
    signature = _CONTENT_KEY.sign(f"{header_segment}.{payload_segment}".encode("ascii"))
    return f"{header_segment}.{payload_segment}.{_b64u(signature)}"


def _domain_digest(domain: str, value: Any) -> str:
    return domain_separated_digest(domain, value)


def attr(source: str, name: str) -> dict[str, Any]:
    return {"kind": "ATTR", "source": source, "name": name}


def lit(type_name: str, value: Any) -> dict[str, Any]:
    return {"kind": "LITERAL", "type": type_name, "value": value}


def expr(operator: str, *args: Mapping[str, Any]) -> dict[str, Any]:
    items = [copy.deepcopy(dict(item)) for item in args]
    if operator in {"AND", "OR"}:
        items = sorted(items, key=canonicalize)
    return {"op": operator, "args": items}


def build_data_scope(
    expression: Mapping[str, Any],
    *,
    scope_id: str = "ds_1",
    policy_revision: str = "1",
) -> dict[str, Any]:
    normalized = policy_module._normalize_expr(copy.deepcopy(dict(expression)), None, data_scope=True)
    features = _canonical_sorted(policy_module._source_features(normalized))
    body = {
        "scope_id": scope_id,
        "resource_type": RESOURCE_TYPE,
        "expression": normalized,
        "required_features": features,
        "attribute_schema_digest": DIGEST_TWO,
        "policy_revision": policy_revision,
    }
    body["scope_digest"] = _domain_digest("omni.foundation.data-scope.v1", body)
    return body


def build_descriptor(
    action: str,
    *,
    declared_category: str,
    effective_category: str | None = None,
    effective_max_stale_ms: int,
    approval_template_id: str | None = None,
    approval_template_revision: str | None = None,
    oa_capability: str | None = None,
    approval_request_action: str | None = None,
    approval_request_field_projection: Mapping[str, Any] | None = None,
    resource_type: str = RESOURCE_TYPE,
) -> dict[str, Any]:
    body = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": action,
        "resource_type": resource_type,
        "declared_category": declared_category,
        "effective_category": effective_category or declared_category,
        "effective_max_stale_ms": effective_max_stale_ms,
        "approval_template_id": approval_template_id,
        "approval_template_revision": approval_template_revision,
        "oa_capability": oa_capability,
        "approval_request_action": approval_request_action,
        "approval_request_field_projection": (
            None
            if approval_request_field_projection is None
            else {"fields": _canonical_sorted(approval_request_field_projection["fields"])}
        ),
        "manifest_digest": MANIFEST_DIGEST,
        "effective_revision": "1",
        "action_descriptor_digest": "sha256:" + "0" * 64,
    }
    from foundation_sdk.manifest import effective_action_digest

    body["action_descriptor_digest"] = effective_action_digest(body)
    return body


def default_descriptors() -> list[dict[str, Any]]:
    return [
        build_descriptor(READ_ACTION, declared_category="LOCAL_READ", effective_max_stale_ms=300_000),
        build_descriptor(WRITE_ACTION, declared_category="LOCAL_WRITE", effective_max_stale_ms=60_000),
        build_descriptor(FRESH_ACTION, declared_category="FRESH_SENSITIVE", effective_max_stale_ms=0),
        build_descriptor(
            APPROVE_ACTION,
            declared_category="CRITICAL_APPROVAL",
            effective_max_stale_ms=0,
            approval_template_id=APPROVAL_TEMPLATE_ID,
            approval_template_revision=APPROVAL_TEMPLATE_REVISION,
            oa_capability=OA_CAPABILITY,
            approval_request_action=REQUEST_APPROVAL_ACTION,
            approval_request_field_projection={"fields": ["document_id", "owner_id"]},
        ),
        build_descriptor(
            REQUEST_APPROVAL_ACTION, declared_category="FRESH_SENSITIVE", effective_max_stale_ms=0
        ),
        build_descriptor(PUBLIC_ACTION, declared_category="PUBLIC_NONSECURITY", effective_max_stale_ms=0),
    ]


def build_rule(
    rule_id: str,
    *,
    effect: str = "ALLOW",
    actions: Sequence[str],
    resource_types: Sequence[str] | None = None,
    principal_selector: Mapping[str, Any] | None = None,
    conditions: Mapping[str, Any] | None = None,
    data_scope: Mapping[str, Any] | None = None,
    field_projection: Mapping[str, Any] | None = None,
    module_ids: Sequence[str] = (),
    source_scope: Mapping[str, Any] = SCOPE,
    not_before: str | None = None,
    expires_at: str | None = None,
) -> dict[str, Any]:
    rule = {
        "rule_id": rule_id,
        "rule_revision": "1",
        "rule_origin": "DIRECT",
        "effect": effect,
        "principal_selector": copy.deepcopy(dict(principal_selector)) if principal_selector else None,
        "actions": list(actions),
        "resource_types": list(resource_types) if resource_types is not None else [RESOURCE_TYPE],
        "conditions": copy.deepcopy(dict(conditions)) if conditions else None,
        "data_scope": copy.deepcopy(dict(data_scope)) if data_scope else None,
        "field_projection": copy.deepcopy(dict(field_projection)) if field_projection else None,
        "module_ids": list(module_ids),
        "approval_template_id": None,
        "approval_template_revision": None,
        "source_role_binding_id": None,
        "source_role_binding_revision": None,
        "source_role_definition_revision": None,
        "source_permission_id": None,
        "source_scope": copy.deepcopy(dict(source_scope)),
        "source_revision": "1",
        "source_digest": _domain_digest("omni.foundation.policy-source.v1", {"rule_id": rule_id}),
        "not_before": not_before,
        "expires_at": expires_at,
        "required_features": [],
    }
    rule["required_features"] = _canonical_sorted(_derived_rule_features(rule))
    return rule


def default_dependencies() -> list[dict[str, Any]]:
    choices = {"GLOBAL": GLOBAL_SCOPE, "TENANT": TENANT_SCOPE, "CALLER": SCOPE}
    dependencies = []
    for layer in ("GLOBAL", "TENANT", "CALLER"):
        base = f"fs03-dep-{layer.lower()}-v1"
        dependencies.append(
            {
                "scope": copy.deepcopy(choices[layer]),
                "revision": "7" if layer == "CALLER" else "1",
                "digest": "sha256:" + hashlib.sha256((base + "-digest").encode()).hexdigest(),
                "rbac_input_digest": "sha256:" + hashlib.sha256((base + "-rbac").encode()).hexdigest(),
            }
        )
    return dependencies


def build_bundle(
    *,
    rules: Sequence[Mapping[str, Any]] | None = None,
    descriptors: Sequence[Mapping[str, Any]] | None = None,
    dependencies: Sequence[Mapping[str, Any]] | None = None,
    policy_revision: str = "1",
) -> dict[str, Any]:
    if rules is None:
        rules = [build_rule("rule_read", effect="ALLOW", actions=[READ_ACTION])]
    if descriptors is None:
        descriptors = default_descriptors()
    if dependencies is None:
        dependencies = default_dependencies()
    normalized_rules = _canonical_sorted(
        [policy_module._normalize_rule(copy.deepcopy(dict(rule)), None, clock=lambda: 0.0) for rule in rules]
    )
    normalized_descriptors = _canonical_sorted(
        [policy_module._normalize_effective_action(copy.deepcopy(dict(item))) for item in descriptors]
    )
    compiler = {
        "rbac_compiler_owner": "rbac_fs03",
        "rbac_compiler_version": "rbac-to-policy.v1",
        "rbac_compiler_revision": "2",
    }
    body: dict[str, Any] = {
        "schema": "omni.foundation.policy-bundle.v1",
        "contract_version": "1.0",
        "bundle_id": "bundle-fs03-vector",
        "scope": copy.deepcopy(SCOPE),
        "policy_revision": policy_revision,
        "created_at": ISSUED_AT,
        "not_before": NOT_BEFORE,
        "valid_until": VALID_UNTIL,
        "max_stale_ms": MAX_STALE,
        "default_effect": "DENY",
        "rbac_compiler_owner": "rbac_fs03",
        "rbac_compiler_version": "rbac-to-policy.v1",
        "rbac_compiler_revision": "2",
        "rbac_input_digest": "sha256:" + "a" * 64,
        "policy_dependencies": copy.deepcopy(list(dependencies)),
        "composition_digest": _composition_digest(list(dependencies), compiler, copy.deepcopy(SCOPE)),
        "rules": normalized_rules,
        "effective_actions": normalized_descriptors,
        "required_features": _bundle_features(normalized_rules, normalized_descriptors),
        "manifest_set_digest": _manifest_set_digest(normalized_rules, normalized_descriptors, None),
    }
    body["content_digest"] = _domain_digest("omni.foundation.policy-bundle.v1", body)
    # Test-only convention: the vector bundle JWS payload is the content_digest string
    # so the language-neutral vector file stays compact and deterministic.
    body["content_signatures"] = [_jws(body["content_digest"].encode("ascii"))]
    return body


def default_registration(
    *,
    manifest_state: str = "ACTIVE",
    workload_state: str = "ACTIVE",
    view_state: str = "ACTIVE",
    module_id: str | None = MODULE_ID,
    include_workload: bool = True,
    include_manifest: bool = True,
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    if include_manifest:
        entries.append(
            {
                "subject_type": "MANIFEST",
                "subject_id": "manifest-" + MANIFEST_DIGEST[7:],
                "subject_digest": MANIFEST_DIGEST,
                "state": manifest_state,
                "revision": "7",
                "not_before": NOT_BEFORE,
                "valid_until": VALID_UNTIL,
                "descriptor": {"module_id": module_id, "manifest_digest": MANIFEST_DIGEST},
            }
        )
    if include_workload:
        entries.append(
            {
                "subject_type": "WORKLOAD",
                "subject_id": WORKLOAD_ID,
                "subject_digest": "sha256:" + "f" * 64,
                "state": workload_state,
                "revision": "4",
                "not_before": NOT_BEFORE,
                "valid_until": VALID_UNTIL,
                "descriptor": {"workload_id": WORKLOAD_ID},
            }
        )
    entries.append(
        {
            "subject_type": "MICROFRONTEND",
            "subject_id": "view-" + "6" * 64,
            "subject_digest": "sha256:" + "6" * 64,
            "state": view_state,
            "revision": "1",
            "not_before": NOT_BEFORE,
            "valid_until": VALID_UNTIL,
            "descriptor": {"artifact_digest": "sha256:" + "6" * 64},
        }
    )
    return {
        "schema": "omni.foundation.registration-snapshot.v1",
        "contract_version": "1.0",
        "scope": copy.deepcopy(SCOPE),
        "registration_revision": "9",
        "coverage": {
            "requesting_workload_id": WORKLOAD_ID,
            "required_subjects_digest": "sha256:" + "9" * 64,
            "policy_manifest_count": 1,
            "workload_count": 1,
            "portal_view_count": 1,
        },
        "entries": entries,
        "snapshot_digest": "sha256:" + "8" * 64,
        "signatures": ["vector-test-only-signature"],
    }


def default_environment(
    *,
    action: str = READ_ACTION,
    resource_attribute: Mapping[str, Any] | None = None,
    actor_overrides: Mapping[str, Any] | None = None,
    org_units: Sequence[Mapping[str, Any]] | None = None,
    tenant: Mapping[str, Any] | None | bool = True,
    caller: Mapping[str, Any] | None = None,
    request_resource_type: str = RESOURCE_TYPE,
) -> dict[str, Any]:
    actor: dict[str, Any] = {
        "user_id": USER_ID,
        "membership_active": True,
        "org_unit_ids": [ORG_UNIT_ID],
        "principal_digest": PRINCIPAL_DIGEST,
        "membership_id": MEMBERSHIP_ID,
    }
    if actor_overrides:
        actor.update(dict(actor_overrides))
    if org_units is None:
        org_units = [
            {
                "tenant_id": TENANT_ID,
                "org_unit_id": ORG_UNIT_ID,
                "state": "ACTIVE",
                "revision": "1",
                "not_before": NOT_BEFORE,
                "valid_until": VALID_UNTIL,
            },
            {
                "tenant_id": TENANT_ID,
                "org_unit_id": ORG_UNIT_ID_2,
                "state": "ACTIVE",
                "revision": "1",
                "not_before": NOT_BEFORE,
                "valid_until": VALID_UNTIL,
            },
        ]
    return {
        "tenant": {"tenant_id": TENANT_ID} if tenant is True else tenant,
        "caller": copy.deepcopy(dict(caller)) if caller is not None else {"caller_id": CALLER_ID},
        "actor": actor,
        "request": {"action": action, "resource_type": request_resource_type},
        "resource_attribute": (
            copy.deepcopy(dict(resource_attribute))
            if resource_attribute is not None
            else copy.deepcopy(RESOURCE_FACTS_ATTRIBUTES)
        ),
        "org_units": [copy.deepcopy(dict(unit)) for unit in org_units],
    }


def build_baseline(
    *,
    action: str = READ_ACTION,
    data_scope: Mapping[str, Any] | None = None,
    field_projection: Mapping[str, Any] | None = None,
    not_after: str = VALID_UNTIL,
    effective_freshness_class: str = "LOCAL_READ",
    resource_type: str = RESOURCE_TYPE,
    resource_attributes: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    from foundation_sdk.identity_context import field_projection_digest

    attributes = (
        copy.deepcopy(RESOURCE_FACTS_ATTRIBUTES)
        if resource_attributes is None
        else copy.deepcopy(dict(resource_attributes))
    )
    resource_facts = {
        "resource_id": "doc_1" if resource_type == RESOURCE_TYPE else "folder_1",
        "version": "1",
        "attributes": attributes,
    }
    facts_digest = _domain_digest(
        "omni.foundation.resource-facts.v1",
        {
            "resource_id": resource_facts["resource_id"],
            "version": resource_facts["version"],
            "attributes": resource_facts["attributes"],
        },
    )
    return {
        "schema": "omni.foundation.authorization-scope.v1",
        "contract_version": "1.0",
        "action": action,
        "resource": {
            "resource_type": resource_type,
            "selector": {"kind": "COLLECTION", "resource_instance_digest": None},
        },
        "data_scope": copy.deepcopy(dict(data_scope)) if data_scope is not None else None,
        "data_scope_digest": None if data_scope is None else data_scope["scope_digest"],
        "field_projection": copy.deepcopy(dict(field_projection)) if field_projection is not None else None,
        "field_projection_digest": (
            None if field_projection is None else field_projection_digest(field_projection)
        ),
        "effective_freshness_class": effective_freshness_class,
        "approval_required": False,
        "not_after": not_after,
        "operation_digest": OPERATION_DIGEST,
        "request_payload_digest": PAYLOAD_DIGEST,
        "resource_attribute_digest": facts_digest,
        "parent_scope_digest": None,
    }


def default_freshness(
    *,
    issued_at: str = ISSUED_AT,
    attestation_max_stale_ms: int = MAX_STALE,
    bundle_max_stale_ms: int = MAX_STALE,
    descriptor_effective_max_stale_ms: int = MAX_STALE,
    valid_until: str = VALID_UNTIL,
    scope_not_after: str | None = VALID_UNTIL,
    valid_until_overrides: Mapping[str, str | None] | None = None,
) -> dict[str, Any]:
    windows = {
        "attestation": valid_until,
        "bundle": valid_until,
        "trust": valid_until,
        "identity": valid_until,
    }
    if valid_until_overrides:
        windows.update(dict(valid_until_overrides))
    return {
        "attestation_issued_at": issued_at,
        "attestation_max_stale_ms": attestation_max_stale_ms,
        "bundle_max_stale_ms": bundle_max_stale_ms,
        "descriptor_effective_max_stale_ms": descriptor_effective_max_stale_ms,
        "valid_until": windows,
        "scope_not_after": scope_not_after,
    }


def make_input(
    *,
    bundle: Mapping[str, Any] | None = None,
    environment: Mapping[str, Any] | None = None,
    registration: Mapping[str, Any] | None = None,
    effective_now: str = NOW,
    baseline: Mapping[str, Any] | None | bool = True,
    freshness: Mapping[str, Any] | None = None,
    max_instructions: int = 4096,
    max_duration_ms: float = 10.0,
    type_map: Mapping[str, str] | None = None,
    workload_id: str = WORKLOAD_ID,
) -> dict[str, Any]:
    if baseline is True:
        action = (environment or default_environment())["request"]["action"]
        baseline_value: Any = build_baseline(action=action)
    else:
        baseline_value = baseline
    return {
        "schema": "omni.foundation.local-pep-decision-input.v1",
        "bundle": copy.deepcopy(dict(bundle if bundle is not None else build_bundle())),
        "type_map": dict(type_map if type_map is not None else TYPE_MAP),
        "environment": copy.deepcopy(
            dict(environment if environment is not None else default_environment())
        ),
        "workload_id": workload_id,
        "registration_snapshot": copy.deepcopy(
            dict(registration if registration is not None else default_registration())
        ),
        "effective_now": effective_now,
        "authorization_baseline": (
            None if baseline_value is None else copy.deepcopy(dict(baseline_value))
        ),
        "max_instructions": max_instructions,
        "max_duration_ms": max_duration_ms,
        "freshness": copy.deepcopy(freshness if freshness is not None else default_freshness()),
    }


def _projection(result: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "decision": result["decision"],
        "effective_category": result["effective_category"],
        "approval_required": result["approval_required"],
        "data_scopes": result["data_scopes"],
        "field_projection": result["field_projection"],
        "matched_rule_ids": result["matched_rule_ids"],
        "reason_code": result["reason_code"],
        "freshness_bound_ms": result["freshness_bound_ms"],
        "valid_until": result["valid_until"],
        "effective_deadline": result["effective_deadline"],
    }


def _decisions_vectors() -> list[dict[str, Any]]:
    from foundation_sdk.contract import ContractError

    vectors: list[dict[str, Any]] = []

    def add(vector_id: str, description: str, input_value: dict[str, Any], expected: dict[str, Any]) -> None:
        try:
            result = evaluate_local_pep_decision(input_value)
            actual: dict[str, Any] = _projection(result)
        except ContractError as error:
            actual = {"error_code": error.error_code}
        for field, value in expected.items():
            assert actual.get(field) == value, (vector_id, field, actual.get(field), value)
        vectors.append(
            {
                "vector_id": vector_id,
                "description": description,
                "input": input_value,
                "expected": expected,
            }
        )

    read_allow = {
        "decision": "ALLOW",
        "effective_category": "LOCAL_READ",
        "approval_required": False,
        "data_scopes": [],
        "field_projection": None,
        "matched_rule_ids": ["rule_read"],
        "reason_code": None,
        "freshness_bound_ms": 300_000,
        "valid_until": VALID_UNTIL,
        "effective_deadline": VALID_UNTIL,
    }
    write_allow = {
        "decision": "ALLOW",
        "effective_category": "LOCAL_WRITE",
        "approval_required": False,
        "data_scopes": [],
        "field_projection": None,
        "matched_rule_ids": ["rule_write"],
        "reason_code": None,
        "freshness_bound_ms": 60_000,
        "valid_until": VALID_UNTIL,
        "effective_deadline": VALID_UNTIL,
    }

    # --- T1 freshness boundaries ------------------------------------------- #
    add(
        "decision.accept.local-read-allow",
        "LOCAL_READ age 30s inside the 300s cap as ALLOW",
        make_input(),
        read_allow,
    )
    org_unit_rule = build_rule(
        "rule_write", effect="ALLOW", actions=[WRITE_ACTION],
        principal_selector={"kind": "ORG_UNIT_ID", "value": ORG_UNIT_ID},
    )
    write_bundle = build_bundle(rules=[org_unit_rule])
    add(
        "decision.accept.local-write-org-unit-allow",
        "LOCAL_WRITE within the 60s cap and an ACTIVE OrgUnitRecord match",
        make_input(bundle=write_bundle, environment=default_environment(action=WRITE_ACTION)),
        write_allow,
    )
    add(
        "decision.accept.age-under-max-stale-local-read",
        "age == 300000 - 1ms is still inside the LOCAL_READ freshness bound",
        make_input(freshness=default_freshness(issued_at="2026-12-31T11:55:00.001Z")),
        read_allow,
    )
    add(
        "decision.reject.age-equals-max-stale-local-read",
        "age == 300000ms is rejected at equality",
        make_input(freshness=default_freshness(issued_at="2026-12-31T11:55:00.000Z")),
        {"error_code": "snapshot_stale"},
    )
    add(
        "decision.accept.age-under-max-stale-local-write",
        "age == 60000 - 1ms is inside the LOCAL_WRITE freshness bound",
        make_input(
            bundle=write_bundle,
            environment=default_environment(action=WRITE_ACTION),
            freshness=default_freshness(issued_at="2026-12-31T11:59:00.001Z"),
        ),
        write_allow,
    )
    add(
        "decision.reject.age-equals-max-stale-local-write",
        "age == 60000ms is rejected at equality for LOCAL_WRITE",
        make_input(
            bundle=write_bundle,
            environment=default_environment(action=WRITE_ACTION),
            freshness=default_freshness(issued_at="2026-12-31T11:59:00.000Z"),
        ),
        {"error_code": "snapshot_stale"},
    )
    add(
        "decision.reject.descriptor-max-stale-smaller",
        "descriptor effective_max_stale_ms tightens the age bound",
        make_input(
            bundle=write_bundle,
            environment=default_environment(action=WRITE_ACTION),
            freshness=default_freshness(
                issued_at="2026-12-31T11:59:50.000Z", descriptor_effective_max_stale_ms=10_000
            ),
        ),
        {"error_code": "snapshot_stale"},
    )
    add(
        "decision.reject.bundle-max-stale-smaller",
        "bundle max_stale_ms below the category cap tightens the age bound",
        make_input(
            bundle=write_bundle,
            environment=default_environment(action=WRITE_ACTION),
            freshness=default_freshness(
                issued_at="2026-12-31T11:59:00.001Z", bundle_max_stale_ms=59_999
            ),
        ),
        {"error_code": "snapshot_stale"},
    )
    for key in ("attestation", "bundle", "trust", "identity"):
        add(
            f"decision.reject.valid-until-{key}-equal",
            f"effective_now == {key} valid_until is rejected at equality",
            make_input(freshness=default_freshness(valid_until_overrides={key: NOW})),
            {"error_code": "snapshot_stale"},
        )
    add(
        "decision.reject.scope-not-after-equal",
        "effective_now == scope not_after is rejected at equality",
        make_input(freshness=default_freshness(scope_not_after=NOW)),
        {"error_code": "snapshot_stale"},
    )
    add(
        "decision.reject.future-issued-at-over-skew",
        "issued_at beyond the fixed 5000ms future skew is rejected",
        make_input(freshness=default_freshness(issued_at="2026-12-31T12:00:05.001Z")),
        {"error_code": "snapshot_stale"},
    )
    add(
        "decision.accept.future-issued-at-within-skew",
        "issued_at exactly at the 5000ms future skew edge keeps age at zero",
        make_input(freshness=default_freshness(issued_at="2026-12-31T12:00:05.000Z")),
        read_allow,
    )
    add(
        "decision.reject.effective-now-outside-bundle-window",
        "effective_now equal to the bundle valid_until is outside the material window",
        make_input(effective_now=VALID_UNTIL, freshness=default_freshness(valid_until="2026-12-31T12:05:00.000Z")),
        {"error_code": "snapshot_stale"},
    )

    # --- T9 effective category gate --------------------------------------- #
    fresh_gate = {
        "decision": "DENY",
        "effective_category": "FRESH_SENSITIVE",
        "approval_required": False,
        "data_scopes": [],
        "field_projection": None,
        "matched_rule_ids": [],
        "reason_code": "fresh_facts_required",
        "freshness_bound_ms": 0,
        "valid_until": VALID_UNTIL,
        "effective_deadline": None,
    }
    add(
        "decision.deny.fresh-facts-required",
        "FRESH_SENSITIVE fails closed without FS-04 verified fresh facts",
        make_input(environment=default_environment(action=FRESH_ACTION)),
        fresh_gate,
    )
    approve_gate = {
        "decision": "DENY",
        "effective_category": "CRITICAL_APPROVAL",
        "approval_required": True,
        "data_scopes": [],
        "field_projection": None,
        "matched_rule_ids": [],
        "reason_code": "approval_facts_required",
        "freshness_bound_ms": 0,
        "valid_until": VALID_UNTIL,
        "effective_deadline": None,
    }
    add(
        "decision.deny.approval-facts-required",
        "CRITICAL_APPROVAL fails closed without Grant/ExecutionPermit facts",
        make_input(environment=default_environment(action=APPROVE_ACTION)),
        approve_gate,
    )
    public_rule = build_rule("rule_public", effect="ALLOW", actions=[PUBLIC_ACTION])
    public_bundle = build_bundle(rules=[public_rule])
    add(
        "decision.accept.public-nonsecurity-allow",
        "PUBLIC_NONSECURITY ignores the zero descriptor cap and serves the proven public subset",
        make_input(
            bundle=public_bundle,
            environment=default_environment(action=PUBLIC_ACTION),
            baseline=build_baseline(action=PUBLIC_ACTION, effective_freshness_class="PUBLIC_NONSECURITY"),
            freshness=default_freshness(descriptor_effective_max_stale_ms=0),
        ),
        {
            "decision": "ALLOW",
            "effective_category": "PUBLIC_NONSECURITY",
            "approval_required": False,
            "data_scopes": [],
            "field_projection": None,
            "matched_rule_ids": ["rule_public"],
            "reason_code": None,
            "freshness_bound_ms": 300_000,
            "valid_until": VALID_UNTIL,
            "effective_deadline": VALID_UNTIL,
        },
    )

    # --- T7 DENY precedence, selectors and module_ids --------------------- #
    mixed_rules = [
        build_rule("rule_allow", effect="ALLOW", actions=[READ_ACTION]),
        build_rule("rule_approval", effect="APPROVAL_REQUIRED", actions=[READ_ACTION]),
        build_rule("rule_deny", effect="DENY", actions=[READ_ACTION]),
    ]
    add(
        "decision.deny.deny-over-allow-and-approval",
        "DENY dominates ALLOW and APPROVAL_REQUIRED with sorted matched ids",
        make_input(bundle=build_bundle(rules=mixed_rules)),
        {
            "decision": "DENY",
            "effective_category": "LOCAL_READ",
            "approval_required": False,
            "data_scopes": [],
            "field_projection": None,
            "matched_rule_ids": ["rule_allow", "rule_approval", "rule_deny"],
            "reason_code": "policy_denied",
            "freshness_bound_ms": 300_000,
            "valid_until": VALID_UNTIL,
            "effective_deadline": None,
        },
    )
    add(
        "decision.deny.no-rule-match",
        "no applicable rule defaults to DENY",
        make_input(
            bundle=build_bundle(
                rules=[build_rule("rule_write_only", effect="ALLOW", actions=[WRITE_ACTION])]
            )
        ),
        {
            "decision": "DENY",
            "effective_category": "LOCAL_READ",
            "approval_required": False,
            "data_scopes": [],
            "field_projection": None,
            "matched_rule_ids": [],
            "reason_code": "policy_denied",
            "freshness_bound_ms": 300_000,
            "valid_until": VALID_UNTIL,
            "effective_deadline": None,
        },
    )
    add(
        "decision.decision.approval-required-effect",
        "APPROVAL_REQUIRED rule effect yields APPROVAL_REQUIRED when the descriptor is not promoted",
        make_input(
            bundle=build_bundle(
                rules=[build_rule("rule_read_approval", effect="APPROVAL_REQUIRED", actions=[READ_ACTION])]
            )
        ),
        {
            "decision": "APPROVAL_REQUIRED",
            "effective_category": "LOCAL_READ",
            "approval_required": False,
            "data_scopes": [],
            "field_projection": None,
            "matched_rule_ids": ["rule_read_approval"],
            "reason_code": "approval_required",
            "freshness_bound_ms": 300_000,
            "valid_until": VALID_UNTIL,
            "effective_deadline": None,
        },
    )
    principal_rule = build_rule(
        "rule_principal", effect="ALLOW", actions=[READ_ACTION],
        principal_selector={"kind": "PRINCIPAL_DIGEST", "value": PRINCIPAL_DIGEST},
    )
    add(
        "decision.accept.selector-principal-digest",
        "PRINCIPAL_DIGEST selector matches the stable principal digest",
        make_input(bundle=build_bundle(rules=[principal_rule])),
        {**read_allow, "matched_rule_ids": ["rule_principal"]},
    )
    add(
        "decision.deny.selector-principal-digest-mismatch",
        "PRINCIPAL_DIGEST selector mismatch does not apply the rule",
        make_input(
            bundle=build_bundle(rules=[principal_rule]),
            environment=default_environment(actor_overrides={"principal_digest": "sha256:" + "ab" * 32}),
        ),
        {"decision": "DENY", "reason_code": "policy_denied", "matched_rule_ids": []},
    )
    membership_rule = build_rule(
        "rule_membership", effect="ALLOW", actions=[READ_ACTION],
        principal_selector={"kind": "MEMBERSHIP_ID", "value": MEMBERSHIP_ID},
    )
    add(
        "decision.accept.selector-membership-id",
        "MEMBERSHIP_ID selector matches an ACTIVE membership record",
        make_input(bundle=build_bundle(rules=[membership_rule])),
        {**read_allow, "matched_rule_ids": ["rule_membership"]},
    )
    add(
        "decision.deny.selector-membership-inactive",
        "MEMBERSHIP_ID selector does not match when membership is inactive",
        make_input(
            bundle=build_bundle(rules=[membership_rule]),
            environment=default_environment(actor_overrides={"membership_active": False}),
        ),
        {"decision": "DENY", "reason_code": "policy_denied", "matched_rule_ids": []},
    )
    module_rule = build_rule(
        "rule_module", effect="ALLOW", actions=[READ_ACTION], module_ids=[MODULE_ID]
    )
    add(
        "decision.accept.module-ids-match",
        "module_ids matches the signed Manifest module_id",
        make_input(bundle=build_bundle(rules=[module_rule])),
        {**read_allow, "matched_rule_ids": ["rule_module"]},
    )
    other_module_rule = build_rule(
        "rule_module_other", effect="ALLOW", actions=[READ_ACTION], module_ids=["other_module"]
    )
    add(
        "decision.deny.module-ids-mismatch",
        "module_ids mismatch makes the rule inapplicable",
        make_input(bundle=build_bundle(rules=[other_module_rule])),
        {"decision": "DENY", "reason_code": "policy_denied", "matched_rule_ids": []},
    )
    condition_rule = build_rule(
        "rule_read_condition",
        effect="ALLOW",
        actions=[READ_ACTION],
        conditions=expr(
            "AND",
            expr("EQ", attr("ACTOR", "user_id"), lit("STRING", USER_ID)),
            expr("EQ", attr("REQUEST", "action"), lit("STRING", READ_ACTION)),
            expr("EQ", attr("RESOURCE_ATTRIBUTE", "document_id"), lit("STRING", "doc_1")),
        ),
    )
    add(
        "decision.accept.condition-matches",
        "conditions over ACTOR, REQUEST and RESOURCE_ATTRIBUTE match",
        make_input(bundle=build_bundle(rules=[condition_rule])),
        {**read_allow, "matched_rule_ids": ["rule_read_condition"]},
    )
    add(
        "decision.deny.condition-no-match",
        "a non-matching condition keeps the rule inactive",
        make_input(
            bundle=build_bundle(rules=[condition_rule]),
            environment=default_environment(resource_attribute={"document_id": "doc_other", "owner_id": USER_ID}),
        ),
        {"decision": "DENY", "reason_code": "policy_denied", "matched_rule_ids": []},
    )
    string_set_rule = build_rule(
        "rule_read_tags",
        effect="ALLOW",
        actions=[READ_ACTION],
        conditions=expr("IN", lit("STRING", "alpha"), attr("RESOURCE_ATTRIBUTE", "tags")),
    )
    add(
        "decision.accept.string-set-resource-attribute",
        "STRING_SET RESOURCE_ATTRIBUTE membership is supported by LocalPep",
        make_input(bundle=build_bundle(rules=[string_set_rule])),
        {**read_allow, "matched_rule_ids": ["rule_read_tags"]},
    )

    # --- T7 baseline attenuation ------------------------------------------ #
    baseline_scope = build_data_scope(
        expr("EQ", attr("RESOURCE_ATTRIBUTE", "owner_id"), lit("STRING", USER_ID))
    )
    widening_scope = build_data_scope(
        expr(
            "OR",
            expr("EQ", attr("RESOURCE_ATTRIBUTE", "owner_id"), lit("STRING", USER_ID)),
            expr("EQ", attr("RESOURCE_ATTRIBUTE", "owner_id"), lit("STRING", "other")),
        ),
        scope_id="ds_wide",
    )
    add(
        "decision.reject.baseline-data-scope-widening",
        "OR data_scope widening the baseline is forbidden",
        make_input(
            bundle=build_bundle(
                rules=[build_rule("rule_read_wide", effect="ALLOW", actions=[READ_ACTION], data_scope=widening_scope)]
            ),
            baseline=build_baseline(data_scope=baseline_scope),
        ),
        {"error_code": "forbidden"},
    )
    narrowed_scope = build_data_scope(
        expr(
            "AND",
            baseline_scope["expression"],
            expr("EQ", attr("RESOURCE_ATTRIBUTE", "document_id"), lit("STRING", "doc_1")),
        ),
        scope_id="ds_narrow",
    )
    add(
        "decision.accept.baseline-data-scope-and-narrowing",
        "AND-root narrowing of the baseline data_scope is allowed",
        make_input(
            bundle=build_bundle(
                rules=[build_rule("rule_read_narrow", effect="ALLOW", actions=[READ_ACTION], data_scope=narrowed_scope)]
            ),
            baseline=build_baseline(data_scope=baseline_scope),
        ),
        {
            **read_allow,
            "matched_rule_ids": ["rule_read_narrow"],
            "data_scopes": [narrowed_scope],
        },
    )
    projection_baseline = build_baseline(field_projection={"fields": ["document_id"]})
    add(
        "decision.reject.baseline-field-projection-widening",
        "field projection widening the baseline is forbidden",
        make_input(
            bundle=build_bundle(
                rules=[
                    build_rule(
                        "rule_read_wide",
                        effect="ALLOW",
                        actions=[READ_ACTION],
                        field_projection={"fields": ["document_id", "owner_id"]},
                    )
                ]
            ),
            baseline=projection_baseline,
        ),
        {"error_code": "forbidden"},
    )
    add(
        "decision.accept.baseline-field-projection-subset",
        "subset field projection attenuates the baseline",
        make_input(
            bundle=build_bundle(
                rules=[
                    build_rule(
                        "rule_read_subset",
                        effect="ALLOW",
                        actions=[READ_ACTION],
                        field_projection={"fields": ["document_id"]},
                    )
                ]
            ),
            baseline=projection_baseline,
        ),
        {
            **read_allow,
            "matched_rule_ids": ["rule_read_subset"],
            "field_projection": {"fields": ["document_id"]},
        },
    )
    add(
        "decision.reject.baseline-action-mismatch",
        "an ALLOW rule for another action is forbidden against the baseline",
        make_input(
            bundle=build_bundle(
                rules=[build_rule("rule_read", effect="ALLOW", actions=[READ_ACTION])]
            ),
            baseline=build_baseline(action=WRITE_ACTION, effective_freshness_class="LOCAL_WRITE"),
        ),
        {"error_code": "forbidden"},
    )
    intersection_rules = [
        build_rule(
            "rule_read_a",
            effect="ALLOW",
            actions=[READ_ACTION],
            field_projection={"fields": ["document_id", "owner_id"]},
        ),
        build_rule(
            "rule_read_b",
            effect="ALLOW",
            actions=[READ_ACTION],
            field_projection={"fields": ["document_id"]},
        ),
    ]
    add(
        "decision.accept.field-projection-intersection",
        "multiple ALLOW field projections intersect deterministically",
        make_input(bundle=build_bundle(rules=intersection_rules), baseline=None),
        {
            **read_allow,
            "matched_rule_ids": ["rule_read_a", "rule_read_b"],
            "field_projection": {"fields": ["document_id"]},
        },
    )
    scope_rules = [
        build_rule("rule_read_1", effect="ALLOW", actions=[READ_ACTION], data_scope=baseline_scope),
        build_rule("rule_read_2", effect="ALLOW", actions=[READ_ACTION], data_scope=narrowed_scope),
    ]
    add(
        "decision.accept.data-scopes-sorted-unique",
        "ALLOW data scopes are canonical sorted and deduplicated",
        make_input(
            bundle=build_bundle(rules=scope_rules),
            baseline=build_baseline(data_scope=baseline_scope),
        ),
        {
            **read_allow,
            "matched_rule_ids": ["rule_read_1", "rule_read_2"],
            "data_scopes": _canonical_sorted([baseline_scope, narrowed_scope]),
        },
    )

    # --- T8 ORG_UNIT_ID selector ------------------------------------------ #
    org_environment = default_environment(action=WRITE_ACTION)
    add(
        "decision.accept.org-unit-active-window",
        "ORG_UNIT_ID matches an ACTIVE OrgUnitRecord inside its window",
        make_input(bundle=write_bundle, environment=org_environment),
        write_allow,
    )
    add(
        "decision.reject.org-unit-disabled",
        "a DISABLED OrgUnitRecord never matches",
        make_input(
            bundle=write_bundle,
            environment=default_environment(
                action=WRITE_ACTION,
                org_units=[
                    {
                        "tenant_id": TENANT_ID,
                        "org_unit_id": ORG_UNIT_ID,
                        "state": "DISABLED",
                        "revision": "2",
                        "not_before": NOT_BEFORE,
                        "valid_until": VALID_UNTIL,
                    }
                ],
            ),
        ),
        {"decision": "DENY", "reason_code": "policy_denied", "matched_rule_ids": []},
    )
    add(
        "decision.reject.org-unit-expired-boundary",
        "an OrgUnitRecord expiring exactly at effective_now does not match",
        make_input(
            bundle=write_bundle,
            environment=default_environment(
                action=WRITE_ACTION,
                org_units=[
                    {
                        "tenant_id": TENANT_ID,
                        "org_unit_id": ORG_UNIT_ID,
                        "state": "ACTIVE",
                        "revision": "1",
                        "not_before": NOT_BEFORE,
                        "valid_until": NOW,
                    }
                ],
            ),
        ),
        {"decision": "DENY", "reason_code": "policy_denied", "matched_rule_ids": []},
    )
    add(
        "decision.reject.org-unit-cross-tenant",
        "an OrgUnitRecord from another tenant never matches",
        make_input(
            bundle=write_bundle,
            environment=default_environment(
                action=WRITE_ACTION,
                org_units=[
                    {
                        "tenant_id": "other",
                        "org_unit_id": ORG_UNIT_ID,
                        "state": "ACTIVE",
                        "revision": "1",
                        "not_before": NOT_BEFORE,
                        "valid_until": VALID_UNTIL,
                    }
                ],
            ),
        ),
        {"decision": "DENY", "reason_code": "policy_denied", "matched_rule_ids": []},
    )
    add(
        "decision.reject.org-unit-not-in-membership",
        "org_unit_ids not containing the selector value never matches",
        make_input(
            bundle=write_bundle,
            environment=default_environment(
                action=WRITE_ACTION, actor_overrides={"org_unit_ids": [ORG_UNIT_ID_2]}
            ),
        ),
        {"decision": "DENY", "reason_code": "policy_denied", "matched_rule_ids": []},
    )
    add(
        "decision.reject.org-unit-record-missing",
        "a missing OrgUnitRecord never matches",
        make_input(
            bundle=write_bundle,
            environment=default_environment(action=WRITE_ACTION, org_units=[]),
        ),
        {"decision": "DENY", "reason_code": "policy_denied", "matched_rule_ids": []},
    )

    # --- T18 registration current state and view isolation ---------------- #
    add(
        "decision.reject.registration-manifest-revoked",
        "a REVOKED RegistrationSnapshot MANIFEST denies local decisions",
        make_input(registration=default_registration(manifest_state="REVOKED")),
        {
            "decision": "DENY",
            "effective_category": "LOCAL_READ",
            "approval_required": False,
            "data_scopes": [],
            "field_projection": None,
            "matched_rule_ids": [],
            "reason_code": "registration_not_active",
            "freshness_bound_ms": 300_000,
            "valid_until": VALID_UNTIL,
            "effective_deadline": None,
        },
    )
    add(
        "decision.reject.registration-workload-revoked",
        "a REVOKED RegistrationSnapshot WORKLOAD denies local decisions",
        make_input(registration=default_registration(workload_state="REVOKED")),
        {"decision": "DENY", "reason_code": "registration_not_active", "matched_rule_ids": []},
    )
    add(
        "decision.reject.registration-manifest-missing",
        "a missing MANIFEST entry denies local decisions",
        make_input(registration=default_registration(include_manifest=False)),
        {"decision": "DENY", "reason_code": "registration_not_active", "matched_rule_ids": []},
    )
    add(
        "decision.accept.microfrontend-revoked-does-not-affect-api",
        "a REVOKED MICROFRONTEND view never changes API allow/deny",
        make_input(registration=default_registration(view_state="REVOKED")),
        read_allow,
    )

    # --- T10 AST / budget / evaluation errors ----------------------------- #
    add(
        "decision.deny.instruction-budget-exceeded",
        "instruction budget overrun returns DENY runtime_evaluation_error without partial ALLOW",
        make_input(
            bundle=build_bundle(
                rules=[
                    build_rule(
                        "rule_read_budget",
                        effect="ALLOW",
                        actions=[READ_ACTION],
                        conditions=expr(
                            "AND",
                            expr("EXISTS", attr("RESOURCE_ATTRIBUTE", "document_id")),
                            expr("EXISTS", attr("RESOURCE_ATTRIBUTE", "owner_id")),
                        ),
                    ),
                    build_rule("rule_read_plain", effect="ALLOW", actions=[READ_ACTION]),
                ]
            ),
            max_instructions=1,
        ),
        {
            "decision": "DENY",
            "effective_category": "LOCAL_READ",
            "approval_required": False,
            "data_scopes": [],
            "field_projection": None,
            "matched_rule_ids": [],
            "reason_code": "runtime_evaluation_error",
            "freshness_bound_ms": 300_000,
            "valid_until": VALID_UNTIL,
            "effective_deadline": None,
        },
    )
    missing_attribute_rule = build_rule(
        "rule_read_missing_attr",
        effect="ALLOW",
        actions=[READ_ACTION],
        conditions=expr("EQ", attr("RESOURCE_ATTRIBUTE", "tags"), lit("STRING_SET", ["alpha"])),
    )
    add(
        "decision.deny.condition-attribute-missing",
        "a condition reading an absent attribute fails closed with runtime_evaluation_error",
        make_input(
            bundle=build_bundle(rules=[missing_attribute_rule]),
            environment=default_environment(resource_attribute={"document_id": "doc_1", "owner_id": USER_ID}),
        ),
        {"decision": "DENY", "reason_code": "runtime_evaluation_error", "matched_rule_ids": []},
    )
    unsorted_and = copy.deepcopy(build_bundle())
    unsorted_and["rules"][0]["conditions"] = {
        "op": "AND",
        "args": [
            expr("EXISTS", attr("RESOURCE_ATTRIBUTE", "owner_id")),
            expr("EXISTS", attr("RESOURCE_ATTRIBUTE", "document_id")),
        ],
    }
    add(
        "decision.reject.unsorted-and",
        "unsorted AND arguments are rejected as invalid_request",
        make_input(bundle=unsorted_and),
        {"error_code": "invalid_request"},
    )
    all_operator = copy.deepcopy(build_bundle())
    all_operator["rules"][0]["conditions"] = {
        "op": "ALL",
        "args": [attr("RESOURCE_ATTRIBUTE", "document_id")],
    }
    add(
        "decision.reject.all-operator",
        "ALL is not a legal operator and no normalization marker exists",
        make_input(bundle=all_operator),
        {"error_code": "invalid_request"},
    )
    unknown_feature = copy.deepcopy(build_bundle())
    unknown_feature["required_features"] = ["unknown-feature-v1"]
    add(
        "decision.reject.unknown-feature",
        "unknown features are rejected before digest or relation work",
        make_input(bundle=unknown_feature),
        {"error_code": "invalid_request"},
    )
    tampered_composition = copy.deepcopy(build_bundle())
    tampered_composition["composition_digest"] = "sha256:" + "0" * 64
    add(
        "decision.reject.composition-digest-tamper",
        "tampered composition_digest is an integrity_error",
        make_input(bundle=tampered_composition),
        {"error_code": "integrity_error"},
    )
    cross_scope_bundle = build_bundle()
    cross_scope_bundle["rules"][0]["source_scope"] = {
        "scope_type": "CALLER",
        "tenant_id": "other",
        "caller_id": "portal",
        "scope_key": "caller:other:portal",
    }
    cross_scope_bundle = copy.deepcopy(cross_scope_bundle)
    body = {k: v for k, v in cross_scope_bundle.items() if k not in {"content_digest", "content_signatures"}}
    cross_scope_bundle["content_digest"] = _domain_digest("omni.foundation.policy-bundle.v1", body)
    cross_scope_bundle["content_signatures"] = [_jws(cross_scope_bundle["content_digest"].encode("ascii"))]
    add(
        "decision.reject.rule-source-scope-cross-tenant",
        "a rule source_scope outside the bundle dependencies is an integrity_error",
        make_input(bundle=cross_scope_bundle),
        {"error_code": "integrity_error"},
    )
    # --- I-01/T17 multi-resource-type PolicyBundle ------------------------- #
    multi_descriptors = default_descriptors() + [
        build_descriptor(
            FOLDER_ACTION,
            declared_category="LOCAL_READ",
            effective_max_stale_ms=300_000,
            resource_type=FOLDER_RESOURCE_TYPE,
        )
    ]
    multi_rules = [
        build_rule("rule_read", effect="ALLOW", actions=[READ_ACTION]),
        build_rule(
            "rule_folder",
            effect="ALLOW",
            actions=[FOLDER_ACTION],
            resource_types=[FOLDER_RESOURCE_TYPE],
            conditions=expr("EQ", attr("RESOURCE_ATTRIBUTE", "folder_id"), lit("STRING", "folder_1")),
        ),
    ]
    multi_bundle = build_bundle(rules=multi_rules, descriptors=multi_descriptors)
    add(
        "decision.accept.multi-resource-document-allow",
        "a multi-resource bundle allows the document action with the bundle-wide type map",
        make_input(bundle=multi_bundle, type_map=MULTI_RESOURCE_TYPE_MAP),
        read_allow,
    )
    add(
        "decision.accept.multi-resource-folder-allow",
        "the same multi-resource bundle evaluates the folder resource type and its folder_id rule",
        make_input(
            bundle=multi_bundle,
            environment=default_environment(
                action=FOLDER_ACTION,
                request_resource_type=FOLDER_RESOURCE_TYPE,
                resource_attribute=copy.deepcopy(FOLDER_RESOURCE_FACTS_ATTRIBUTES),
            ),
            type_map=MULTI_RESOURCE_TYPE_MAP,
            baseline=build_baseline(
                action=FOLDER_ACTION,
                resource_type=FOLDER_RESOURCE_TYPE,
                resource_attributes=FOLDER_RESOURCE_FACTS_ATTRIBUTES,
            ),
        ),
        {
            "decision": "ALLOW",
            "effective_category": "LOCAL_READ",
            "approval_required": False,
            "data_scopes": [],
            "field_projection": None,
            "matched_rule_ids": ["rule_folder"],
            "reason_code": None,
            "freshness_bound_ms": 300_000,
            "valid_until": VALID_UNTIL,
            "effective_deadline": VALID_UNTIL,
        },
    )
    add(
        "decision.reject.multi-resource-action-only-type-map",
        "an action-only type map cannot normalize rules bound to another resource type",
        make_input(bundle=multi_bundle, type_map=TYPE_MAP),
        {"error_code": "invalid_request"},
    )
    return vectors


def _snapshot_vectors() -> list[dict[str, Any]]:
    def vector(vector_id: str, kind: str, params: dict[str, Any], expected: dict[str, Any], description: str) -> dict[str, Any]:
        return {
            "vector_id": vector_id,
            "description": description,
            "kind": kind,
            "params": params,
            "expected": expected,
        }

    return [
        vector(
            "snapshot.bootstrap.accept.default",
            "bootstrap_accept",
            {},
            {
                "accepted": True,
                "error_code": None,
                "policy_revision": 1,
                "revocation_cursor": "rev:caller:acme:portal:1",
                "attestation_request_fields": sorted(
                    [
                        "schema",
                        "contract_version",
                        "snapshot_id",
                        "workload_id",
                        "request_id",
                        "nonce",
                        "known_content_digest",
                    ]
                ),
            },
            "a complete signed test-only snapshot reaches READY through bootstrap",
        ),
        vector(
            "snapshot.bootstrap.reject.request-digest-mismatch",
            "bootstrap_reject",
            {"mutation": "request_digest"},
            {"accepted": False, "error_code": "context_mismatch"},
            "BootstrapResponse request_digest must echo the wire request digest",
        ),
        vector(
            "snapshot.bootstrap.reject.request-echo",
            "bootstrap_reject",
            {"mutation": "request_id"},
            {"accepted": False, "error_code": "context_mismatch"},
            "BootstrapResponse must echo request_id",
        ),
        vector(
            "snapshot.bootstrap.reject.response-digest",
            "bootstrap_reject",
            {"mutation": "response_digest"},
            {"accepted": False, "error_code": "integrity_error"},
            "response_digest must match the response body",
        ),
        vector(
            "snapshot.bootstrap.reject.response-signature",
            "bootstrap_reject",
            {"mutation": "response_signature"},
            {"accepted": False, "error_code": "unauthenticated"},
            "BootstrapResponse signatures must verify with an authorized CONTENT key",
        ),
        vector(
            "snapshot.bootstrap.reject.sdk-min-version",
            "bootstrap_reject",
            {"mutation": "sdk_min_version"},
            {"accepted": False, "error_code": "forbidden"},
            "incompatible sdk_min_version fails closed",
        ),
        vector(
            "snapshot.bootstrap.reject.issued-at-future",
            "bootstrap_reject",
            {"mutation": "issued_at_future"},
            {"accepted": False, "error_code": "snapshot_stale"},
            "future response issued_at beyond skew is rejected",
        ),
        vector(
            "snapshot.bootstrap.reject.attestation-signature",
            "bootstrap_reject",
            {"mutation": "attestation_signature"},
            {"accepted": False, "error_code": "unauthenticated"},
            "bootstrap policy_attestation is structurally bound and signature checked",
        ),
        vector(
            "snapshot.bootstrap.reject.attestation-head-divergent",
            "bootstrap_reject",
            {"mutation": "attestation_head"},
            {"accepted": False, "error_code": "integrity_error"},
            "bootstrap policy_attestation must bind the same snapshot_head",
        ),
        vector(
            "snapshot.bootstrap.reject.attestation-not-bound",
            "bootstrap_reject",
            {"mutation": "fresh_attestation_wrong_nonce"},
            {"accepted": False, "error_code": "context_mismatch"},
            "readiness requires a fresh AttestationRequest-bound attestation",
        ),
        vector(
            "snapshot.bootstrap.reject.unpinned-root",
            "bootstrap_reject",
            {"mutation": "unpinned_root"},
            {"accepted": False, "error_code": "unauthenticated"},
            "self-signed or unpinned roots are rejected by the six-field pin",
        ),
        vector(
            "snapshot.bootstrap.accept.rotated-root",
            "bootstrap_accept",
            {"mutation": "rotated_root"},
            {"accepted": True, "error_code": None, "verified_root_id": "root_fs03_next"},
            "a complete rotation proof chain authorizes the new root",
        ),
        vector(
            "snapshot.refresh.accept.same-revision",
            "refresh_accept",
            {},
            {"accepted": True, "error_code": None, "outcome": "PUBLISHED", "new_attestation": True},
            "same-revision refresh obtains a new attestation_id and advances issued_at",
        ),
        vector(
            "snapshot.refresh.reject.replayed-attestation",
            "refresh_reject",
            {"mutation": "replay_attestation"},
            {"accepted": False, "error_code": "snapshot_stale"},
            "reusing the prior attestation identity and issued_at is rejected",
        ),
        vector(
            "snapshot.bootstrap.reject.revision-rollback",
            "bootstrap_reject_persisted",
            {"mutation": "revision_rollback"},
            {"accepted": False, "error_code": "snapshot_stale"},
            "persisted higher watermarks reject lower candidates",
        ),
        vector(
            "snapshot.bootstrap.reject.same-revision-different-content",
            "bootstrap_reject_persisted",
            {"mutation": "same_revision_different_content"},
            {"accepted": False, "error_code": "integrity_error"},
            "same revision cannot change content or compiler provenance",
        ),
        vector(
            "snapshot.bootstrap.reject.snapshot-id-reuse",
            "bootstrap_reject_persisted",
            {"mutation": "snapshot_id_reuse"},
            {"accepted": False, "error_code": "integrity_error"},
            "snapshot_id is byte-immutable across heads",
        ),
        vector(
            "snapshot.bootstrap.reject.corrupted-checkpoint",
            "bootstrap_reject_persisted",
            {"mutation": "corrupted_checkpoint"},
            {"accepted": False, "error_code": "persistent_state_conflict"},
            "corrupted SDK-local envelopes fail closed",
        ),
        vector(
            "snapshot.bootstrap.accept.cold-start-1001-tombstone",
            "bootstrap_accept",
            {"mutation": "cold_start_1001"},
            {
                "accepted": True,
                "error_code": None,
                "revocation_cursor": "rev:caller:acme:portal:1001",
                "view_state": "REVOKED",
            },
            "cold start after 1001+ revocations keeps the REVOKED view tombstone",
        ),
        vector(
            "snapshot.bootstrap.reject.warm-start-gap",
            "bootstrap_reject_persisted",
            {"mutation": "warm_start_gap"},
            {"accepted": False, "error_code": "revocation_gap"},
            "a warm start page declaring a gap is never applied",
        ),
        vector(
            "snapshot.bootstrap.reject.approval-not-promoted",
            "bootstrap_reject",
            {"mutation": "approval_not_promoted"},
            {"accepted": False, "error_code": "invalid_request"},
            "APPROVAL_REQUIRED rules without CRITICAL promotion are rejected at acceptance",
        ),
        vector(
            "snapshot.bootstrap.reject.critical-missing-template",
            "bootstrap_reject",
            {"mutation": "critical_missing_template"},
            {"accepted": False, "error_code": "invalid_request"},
            "CRITICAL_APPROVAL descriptors require template, OA and request binding",
        ),
        vector(
            "snapshot.bootstrap.reject.undeclared-attribute",
            "bootstrap_reject",
            {"mutation": "undeclared_attribute"},
            {"accepted": False, "error_code": "integrity_error"},
            "rules may only reference ResourceDescriptor declared attributes",
        ),
        vector(
            "snapshot.bootstrap.reject.cross-tenant-rule",
            "bootstrap_reject",
            {"mutation": "cross_tenant_rule"},
            {"accepted": False, "error_code": "integrity_error"},
            "cross-tenant rules and dependencies are rejected",
        ),
        vector(
            "snapshot.bootstrap.accept.multi-resource-types",
            "bootstrap_accept",
            {"mutation": "multi_resource"},
            {
                "accepted": True,
                "error_code": None,
                "resource_attribute_type_map": {
                    "document_id": "STRING",
                    "folder_id": "STRING",
                    "owner_id": "STRING",
                    "risk_score": "NUMBER",
                    "tags": "STRING_SET",
                },
            },
            "a complete PolicyBundle spanning two resource types is accepted with a bundle-wide type map",
        ),
        vector(
            "snapshot.bootstrap.reject.resource-type-conflict",
            "bootstrap_reject",
            {"mutation": "resource_type_conflict"},
            {"accepted": False, "error_code": "integrity_error"},
            "conflicting attribute types for one name across ResourceDescriptors fail closed",
        ),
        vector(
            "snapshot.bootstrap.reject.type-mismatch",
            "bootstrap_reject",
            {"mutation": "type_mismatch"},
            {"accepted": False, "error_code": "invalid_request"},
            "type-invalid rule expressions are rejected at acceptance in both languages",
        ),
        vector(
            "snapshot.bootstrap.accept.empty-revocation-genesis",
            "bootstrap_accept",
            {"mutation": "empty_revocation"},
            {"accepted": True, "error_code": None, "revocation_cursor": "rev:caller:acme:portal:1"},
            "an empty genesis RevocationPage is a valid accepted material state",
        ),
        vector(
            "snapshot.refresh.accept.empty-revocation",
            "refresh_accept",
            {"mutation": "empty_revocation"},
            {"accepted": True, "error_code": None, "outcome": "PUBLISHED", "new_attestation": True},
            "an empty-genesis-revocation snapshot refreshes without an integrity error",
        ),
        vector(
            "snapshot.restart.accept.empty-revocation",
            "restart_accept",
            {"mutation": "empty_revocation"},
            {
                "accepted": True,
                "error_code": None,
                "new_attestation": True,
                "revocation_cursor": "rev:caller:acme:portal:1",
            },
            "an empty-genesis-revocation snapshot restarts from the persisted envelope",
        ),
        vector(
            "snapshot.local-pep.accept.multi-resource",
            "local_pep_accept",
            {"mutation": "multi_resource"},
            {
                "authorized": True,
                "error_code": None,
                "decisions": ["ALLOW", "ALLOW"],
                "matched_rule_ids": [["rule_read"], ["rule_folder"]],
            },
            "LocalPep evaluates both resource-type actions of a multi-resource bundle",
        ),
        vector(
            "snapshot.local-pep.reject.stale-scope-resource-type",
            "local_pep_reject",
            {"mutation": "stale_scope_resource_type"},
            {"authorized": False, "error_code": "invalid_request"},
            "a context sealed before a resource-type rebinding is rejected against the current descriptor",
        ),
        vector(
            "snapshot.local-pep.reject.stale-scope-category-escalation",
            "local_pep_reject",
            {"mutation": "stale_scope_category_escalation"},
            {"authorized": False, "error_code": "invalid_request"},
            "a context sealed before a category escalation is rejected with a ContractError",
        ),
    ]


def generate() -> tuple[bytes, bytes]:
    decisions = {
        "artifact_type": "foundation-local-pep-vectors",
        "contract_version": "1.0",
        "source_id": "conformance.local_pep.decisions.v1",
        "vector_version": "1.0",
        "test_only": True,
        "production_trust_bundle": "UNCOVERED",
        "production_trust_status": "UNVERIFIED/UNCOVERED",
        "provenance": (
            "TEST ONLY deterministic vectors generated by "
            "conformance/local_pep/generate_vectors.py from fixed test seeds; "
            "real Foundation online attestation, platform interoperability and "
            "production provenance proofs are UNCOVERED"
        ),
        "vectors": _decisions_vectors(),
    }
    snapshots = {
        "artifact_type": "foundation-local-pep-snapshot-vectors",
        "contract_version": "1.0",
        "source_id": "conformance.local_pep.snapshots.v1",
        "vector_version": "1.0",
        "test_only": True,
        "production_trust_bundle": "UNCOVERED",
        "production_trust_status": "UNVERIFIED/UNCOVERED",
        "fixture": (
            "Recipes are materialized by each language's deterministic test-only "
            "signed fixture builder from fixed test seeds; the derived material is "
            "never production evidence"
        ),
        "vectors": _snapshot_vectors(),
    }
    decisions_bytes = (
        json.dumps(decisions, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    ).encode("utf-8")
    snapshots_bytes = (
        json.dumps(snapshots, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    ).encode("utf-8")
    return decisions_bytes, snapshots_bytes


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    arguments = parser.parse_args()
    decisions_bytes, snapshots_bytes = generate()
    VECTOR_DIR.mkdir(parents=True, exist_ok=True)
    if arguments.check:
        ok = True
        for path, payload in ((DECISIONS_PATH, decisions_bytes), (SNAPSHOTS_PATH, snapshots_bytes)):
            if not path.is_file() or path.read_bytes() != payload:
                print(f"drift: {path}", file=sys.stderr)
                ok = False
        if not ok:
            return 1
        print("local_pep vectors are up to date")
        return 0
    DECISIONS_PATH.write_bytes(decisions_bytes)
    SNAPSHOTS_PATH.write_bytes(snapshots_bytes)
    print(f"wrote {DECISIONS_PATH.relative_to(REPOSITORY)} and {SNAPSHOTS_PATH.relative_to(REPOSITORY)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
