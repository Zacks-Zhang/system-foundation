#!/usr/bin/env python3
"""Exercise the eighteen routed Policy operations (S05-02 to S05-06) through the public dispatcher."""

from __future__ import annotations

import copy
import json
import hashlib
from pathlib import Path
from typing import Any

from foundation_sdk import canonicalize, execute_policy_operation

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]


def _invoke(request: dict[str, Any]) -> dict[str, Any]:
    raw = json.dumps(request, separators=(",", ":"), ensure_ascii=False).encode()
    return execute_policy_operation(raw)


def _s05_03_requests() -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Build the four flat S05-03 requests and their golden digests from the vectors."""

    document = json.loads(
        (REPOSITORY_ROOT / "contract/generated/vectors/policy.json").read_bytes()
    )
    values = document["values"]
    requests = {
        "policy_source_digest": {
            **copy.deepcopy(values["source_input"]),
            "operation": "policy_source_digest",
            "direct_rule": None,
            "resource_attribute_type_map": {},
        },
        "policy_composition_digest": {
            **copy.deepcopy(values["composition_input"]),
            "operation": "policy_composition_digest",
        },
        "policy_rbac_inputs_digest": {
            **copy.deepcopy(values["rbac_inputs"]),
            "operation": "policy_rbac_inputs_digest",
            "resource_attribute_type_map": {},
        },
        "policy_rbac_compile": {
            **copy.deepcopy(values["rbac_compile"]),
            "operation": "policy_rbac_compile",
            "resource_attribute_type_map": {},
        },
    }
    vector_ids = {
        "policy_source_digest": "policy.source.accept.role-binding",
        "policy_composition_digest": "policy.composition.accept",
        "policy_rbac_inputs_digest": "policy.rbac-inputs.accept",
        "policy_rbac_compile": "policy.rbac.compile.accept",
    }
    expected = {
        item["vector_id"]: item["expected"]["digest"]
        for item in document["vectors"]
        if item["vector_id"] in vector_ids.values()
    }
    return requests, {name: expected[vector_id] for name, vector_id in vector_ids.items()}


def _direct_source_request(scope: dict[str, Any]) -> dict[str, Any]:
    """Build a DIRECT policy_source_digest request for the given scope."""

    return {
        "operation": "policy_source_digest",
        "source_kind": "DIRECT",
        "scope": copy.deepcopy(scope),
        "role_definition": None,
        "role_binding": None,
        "permission": None,
        "resource_attribute_type_map": {},
        "direct_rule": {
            "rule_id": "direct-read",
            "rule_revision": "1",
            "rule_origin": "DIRECT",
            "effect": "ALLOW",
            "principal_selector": None,
            "actions": ["urn:omni:action:acme.report:read"],
            "resource_types": ["urn:omni:resource:acme.report:report"],
            "conditions": None,
            "data_scope": None,
            "field_projection": None,
            "approval_template_id": None,
            "approval_template_revision": None,
            "source_role_binding_id": None,
            "source_role_binding_revision": None,
            "source_role_definition_revision": None,
            "source_permission_id": None,
            "source_scope": copy.deepcopy(scope),
            "source_revision": "1",
            "source_digest": None,
            "not_before": None,
            "expires_at": None,
            "required_features": [],
        },
    }


def _domain_digest(domain: str, value: Any) -> str:
    return "sha256:" + hashlib.sha256(
        domain.encode("ascii") + b"\x00" + canonicalize(value)
    ).hexdigest()


def _sorted(values: list[Any]) -> list[Any]:
    return sorted(values, key=canonicalize)


def _s05_04_requests() -> dict[str, dict[str, Any]]:
    """Build the S05-04 fragment/bundle/self/provenance requests from S05-03 outputs."""

    descriptor = json.loads(
        (REPOSITORY_ROOT / "contract/generated/vectors/policy.json").read_bytes()
    )["values"]["rbac_compile"]["effective_actions"][0]
    scopes = [
        {"scope_type": "GLOBAL", "tenant_id": None, "caller_id": None, "scope_key": "global"},
        {"scope_type": "TENANT", "tenant_id": "acme", "caller_id": None, "scope_key": "tenant:acme"},
        {"scope_type": "CALLER", "tenant_id": "acme", "caller_id": "portal", "scope_key": "caller:acme:portal"},
    ]
    role_definition = {
        "role_id": "reader",
        "role_revision": "1",
        "scope": None,
        "state": "ACTIVE",
        "permissions": [
            {
                "permission_id": "read",
                "actions": ["urn:omni:action:acme.report:read"],
                "resource_types": ["urn:omni:resource:acme.report:report"],
                "conditions": None,
                "data_scope": None,
                "field_projection": None,
            }
        ],
        "not_before": None,
        "expires_at": None,
    }
    role_binding = {
        "role_binding_id": "bind-read",
        "role_binding_revision": "1",
        "role_id": "reader",
        "role_definition_revision": "1",
        "scope": None,
        "state": "ACTIVE",
        "principal_selector": {"kind": "USER_ID", "value": "u1"},
        "not_before": None,
        "expires_at": None,
    }
    fragments = []
    rbac_inputs = []
    dependencies = []
    for scope in scopes:
        direct = _direct_source_request(scope)
        direct["direct_rule"]["rule_id"] = "direct-" + scope["scope_type"].lower()
        # A DIRECT rule cannot carry its own digest: the supplied placeholder is
        # excluded from the preimage and the result digest is the authority.
        direct["direct_rule"]["source_digest"] = "sha256:" + "0" * 64
        source = _invoke(direct)
        assert source["accepted"], source
        rule = direct["direct_rule"]
        rule["source_digest"] = source["digest"]
        rule["module_ids"] = []
        fragment = {
            "scope": scope,
            "policy_revision": "1",
            "rules": [rule],
            "effective_actions": [descriptor],
        }
        fragment_result = _invoke({"operation": "policy_fragment_digest", "value": fragment})
        assert fragment_result["accepted"], fragment_result
        role = {**copy.deepcopy(role_definition), "scope": scope}
        binding = {**copy.deepcopy(role_binding), "scope": scope}
        rbac_input = {"scope": scope, "role_definitions": [role], "role_bindings": [binding]}
        fragments.append(fragment)
        rbac_inputs.append(rbac_input)
        dependencies.append(
            {
                "scope": scope,
                "revision": "1",
                "digest": fragment_result["digest"],
                "rbac_input_digest": _domain_digest(
                    "omni.foundation.rbac-input.v1",
                    {
                        "role_bindings": _sorted([binding]),
                        "role_definitions": _sorted([role]),
                    },
                ),
            }
        )
    window = {
        "not_before": "2026-11-25T00:00:00.000Z",
        "valid_until": "2026-11-26T00:00:00.000Z",
        "max_stale_ms": 1000,
    }
    compile_request = {
        "operation": "policy_bundle_compile",
        "value": {
            "schema": "omni.foundation.policy-compile-input.v1",
            "contract_version": "1.0",
            "bundle_id": "bundle-example",
            "scope": scopes[2],
            "policy_revision": "1",
            "created_at": "2026-11-25T00:00:00.000Z",
            "not_before": window["not_before"],
            "valid_until": window["valid_until"],
            "max_stale_ms": window["max_stale_ms"],
            "rbac_compiler_owner": "foundation",
            "rbac_compiler_version": "rbac-to-policy.v1",
            "rbac_compiler_revision": "1",
            "fragments": fragments,
            "policy_dependencies": dependencies,
            "rbac_inputs": rbac_inputs,
            "input_windows": [window],
            "manifest_actions": {descriptor["action"]: descriptor["manifest_digest"]},
            "resource_attribute_types": ["urn:omni:resource:acme.report:report"],
            "resource_attribute_type_map": {},
            "content_signatures": ["A.B.C"],
            "effective_now": "2026-11-25T12:00:00.000Z",
        },
    }
    return {
        "policy_bundle_compile": compile_request,
        "_context": {
            "schema": "omni.foundation.policy-bundle-validation-context.v1",
            "contract_version": "1.0",
            "bundle": None,
            "fragments": fragments,
            "rbac_inputs": rbac_inputs,
            "manifest_actions": {descriptor["action"]: descriptor["manifest_digest"]},
            "resource_attribute_types": ["urn:omni:resource:acme.report:report"],
            "resource_attribute_type_map": {},
            "available_features": [],
            "input_windows": [window],
            "effective_now": "2026-11-25T12:00:00.000Z",
        },
    }


def _s05_05_requests() -> dict[str, dict[str, Any]]:
    """Build one public request for each S05-05 operation from frozen vectors."""

    document = json.loads(
        (REPOSITORY_ROOT / "contract/generated/vectors/policy.json").read_bytes()
    )
    values = document["values"]
    decision = copy.deepcopy(values["decision"])
    decision["resource_attribute_type_map"] = decision.pop(
        "resource_attribute_types"
    )
    decision["max_duration_ms"] = 10
    decision["max_instructions"] = 4096
    delegation = copy.deepcopy(values["delegation_input"])
    delegation["effective_now"] = "2026-11-25T12:00:00.000Z"
    delegation["resource_attribute_type_map"] = {}
    authorization = copy.deepcopy(values["auth_input"])
    authorization["effective_now"] = "2026-11-25T12:00:00.000Z"
    authorization["resource_attribute_type_map"] = {"owner_id": "STRING"}
    head_vector = next(
        item
        for item in document["vectors"]
        if item["vector_id"] == "policy.head.accept.transition"
    )
    head = copy.deepcopy(head_vector["input"]["value"])
    return {
        "authorization_data_scope_validate": {
            "operation": "authorization_data_scope_validate",
            **authorization,
        },
        "delegation_constraints_validate": {
            "operation": "delegation_constraints_validate",
            **delegation,
        },
        "policy_decision": {"operation": "policy_decision", **decision},
        "policy_head_validate": {"operation": "policy_head_validate", **head},
    }


def main() -> int:
    scope = {
        "attribute_schema_digest": "sha256:" + "0" * 64,
        "expression": {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
                {"kind": "LITERAL", "type": "STRING", "value": "acme"},
            ],
        },
        "policy_revision": "1",
        "required_features": [],
        "resource_type": "urn:omni:resource:acme.report:report",
        "scope_digest": "sha256:a956960a98eb2d0b746b211621718ab07abe4a30e1ede5baae6dba3bae17f8cf",
        "scope_id": "ds-validate-tenant",
    }
    requests = {
        "data_scope_compile": {
            "operation": "data_scope_compile",
            "value": scope,
            "field_mapping": {"digest": scope["attribute_schema_digest"], "fields": {}},
            "resource_attribute_types": {},
            "available_features": [],
            "expected_resource_type": scope["resource_type"],
            "expected_policy_revision": scope["policy_revision"],
            "operations": ["list"],
        },
        "data_scope_digest": {
            "operation": "data_scope_digest",
            "value": scope,
            "resource_attribute_type_map": {},
        },
        "data_scope_validate": {
            "operation": "data_scope_validate",
            "value": scope,
            "resource_attribute_type_map": {},
        },
        "hook_expression_validate": {
            "operation": "hook_expression_validate",
            "value": True,
        },
        "policy_expr_validate": {
            "operation": "policy_expr_validate",
            "value": scope["expression"],
        },
        "policy_scope_validate": {
            "operation": "policy_scope_validate",
            "value": {
                "scope_type": "CALLER",
                "tenant_id": "acme",
                "caller_id": "portal",
                "scope_key": "caller:acme:portal",
            },
        },
    }
    accepted = {name: _invoke(request) for name, request in requests.items()}
    tag_expression = {
        "op": "IN",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "tags"},
            {"kind": "LITERAL", "type": "STRING_SET", "value": ["b", "a"]},
        ],
    }
    tag_body = {
        "scope_id": "ds-example-tags",
        "resource_type": "urn:omni:resource:acme.report:report",
        "expression": {
            **tag_expression,
            "args": [
                tag_expression["args"][0],
                {
                    **tag_expression["args"][1],
                    "value": ["a", "b"],
                },
            ],
        },
        "required_features": ["resource-attributes-v1"],
        "attribute_schema_digest": "sha256:" + "1" * 64,
        "policy_revision": "1",
    }
    tag_scope = {
        **tag_body,
        "scope_digest": "sha256:"
        + hashlib.sha256(
            b"omni.foundation.data-scope.v1\x00" + canonicalize(tag_body)
        ).hexdigest(),
    }
    missing_map = _invoke(
        {"operation": "data_scope_validate", "value": requests["data_scope_validate"]["value"]}
    )
    unused_map = _invoke(
        {
            "operation": "data_scope_validate",
            "value": requests["data_scope_validate"]["value"],
            "resource_attribute_type_map": {"unused": "NUMBER"},
        }
    )
    mismatch_map = _invoke(
        {
            "operation": "data_scope_validate",
            "value": tag_scope,
            "resource_attribute_type_map": {"tags": "NUMBER"},
        }
    )
    negatives = {
        "missing-map": missing_map,
        "unused-map": unused_map,
        "mismatch-map": mismatch_map,
    }
    expected_errors = {
        "missing-map": "invalid_request",
        "unused-map": "integrity_error",
        "mismatch-map": "invalid_request",
    }
    for name, result in negatives.items():
        assert result["accepted"] is False
        assert result["error_code"] == expected_errors[name]

    s05_03, golden_digests = _s05_03_requests()
    provenance = {name: _invoke(request) for name, request in s05_03.items()}
    for name, digest in golden_digests.items():
        assert provenance[name]["digest"] == digest

    stale_binding = copy.deepcopy(s05_03["policy_rbac_compile"])
    stale_binding["role_bindings"][0]["role_definition_revision"] = "999"
    cross_scope_source = copy.deepcopy(s05_03["policy_source_digest"])
    cross_scope_source["role_binding"]["scope"]["caller_id"] = "other"
    s05_03_negatives = {
        "stale-active-binding": _invoke(stale_binding),
        "cross-scope-source": _invoke(cross_scope_source),
    }
    s05_03_errors = {
        "stale-active-binding": "invalid_request",
        "cross-scope-source": "integrity_error",
    }
    for name, result in s05_03_negatives.items():
        assert result["accepted"] is False
        assert result["error_code"] == s05_03_errors[name]
    # A DIRECT rule cannot carry its own digest: any placeholder value digests
    # to the same result, and refilling that result is a fixed point.
    direct_placeholder = _direct_source_request(s05_03["policy_source_digest"]["scope"])
    direct_placeholder["direct_rule"]["source_digest"] = "sha256:" + "0" * 64
    direct_result = _invoke(direct_placeholder)
    direct_refilled = copy.deepcopy(direct_placeholder)
    direct_refilled["direct_rule"]["source_digest"] = direct_result["digest"]
    assert _invoke(direct_refilled)["digest"] == direct_result["digest"]
    compile_fragment = json.loads(bytes.fromhex(provenance["policy_rbac_compile"]["canonical_hex"]))
    s05_04_requests = _s05_04_requests()
    compiled = _invoke(s05_04_requests["policy_bundle_compile"])
    assert compiled["accepted"], compiled
    bundle = json.loads(bytes.fromhex(compiled["canonical_hex"]))
    self_validated = _invoke(
        {"operation": "policy_bundle_self_validate", "value": bundle}
    )
    context = {**s05_04_requests["_context"], "bundle": bundle}
    provenance_validated = _invoke(
        {"operation": "policy_bundle_provenance_validate", "value": context}
    )
    assert self_validated["proof_kind"] == "SELF_ONLY"
    assert self_validated["provenance_proof"] is None
    assert provenance_validated["proof_kind"] == "PROVENANCE"
    assert (
        provenance_validated["digest"]
        == provenance_validated["provenance_proof"]["proof_digest"]
    )
    stale = _invoke(
        {
            "operation": "policy_bundle_provenance_validate",
            "value": {**context, "effective_now": "2026-11-26T00:00:00.000Z"},
        }
    )
    unknown_feature = _invoke(
        {
            "operation": "policy_bundle_self_validate",
            "value": {**bundle, "required_features": ["future-unsafe-v1"]},
        }
    )
    removed_alias = _invoke(
        {"operation": "policy_bundle_validate", "value": bundle}
    )
    s05_04 = {
        "policy_bundle_compile": {
            "accepted": compiled["accepted"],
            "digest": compiled["digest"],
            "suppressed_effects": compiled["suppressed_effects"],
        },
        "policy_bundle_self_validate": {
            "accepted": self_validated["accepted"],
            "proof_kind": self_validated["proof_kind"],
            "digest": self_validated["digest"],
        },
        "policy_bundle_provenance_validate": {
            "accepted": provenance_validated["accepted"],
            "proof_kind": provenance_validated["proof_kind"],
            "proof_digest": provenance_validated["provenance_proof"]["proof_digest"],
            "source_digests": provenance_validated["provenance_proof"]["source_digests"],
        },
        "stale_effective_now": {
            "accepted": stale["accepted"],
            "error_code": stale["error_code"],
        },
        "unknown_feature": {
            "accepted": unknown_feature["accepted"],
            "error_code": unknown_feature["error_code"],
        },
        "removed_policy_bundle_validate": {
            "operation": removed_alias["operation"],
            "accepted": removed_alias["accepted"],
            "error_code": removed_alias["error_code"],
        },
    }
    s05_05 = {
        name: _invoke(request) for name, request in _s05_05_requests().items()
    }
    assert all(result["accepted"] for result in s05_05.values()), s05_05
    assert s05_05["policy_decision"]["decision"] == "ALLOW"
    assert s05_05["policy_decision"]["matched_rule_ids"]
    assert s05_05["policy_head_validate"]["digest"].startswith("sha256:")
    assert s05_05["authorization_data_scope_validate"]["digest"].startswith(
        "sha256:"
    )
    assert s05_05["delegation_constraints_validate"]["digest"] is None
    print(
        json.dumps(
            {
                "s05_05": {
                    name: {
                        "accepted": result["accepted"],
                        "decision": result["decision"],
                        "digest": result["digest"],
                        "matched_rule_ids": result["matched_rule_ids"],
                        "suppressed_effects": result["suppressed_effects"],
                    }
                    for name, result in s05_05.items()
                },
                "s05_04": s05_04,
                "accepted": {
                    name: {
                        "accepted": result["accepted"],
                        "digest": result["digest"],
                        "suppressed_effects": result["suppressed_effects"],
                    }
                    for name, result in accepted.items()
                },
                "type_map_negatives": {
                    name: {
                        "accepted": result["accepted"],
                        "error_code": result["error_code"],
                        "suppressed_effects": result["suppressed_effects"],
                    }
                    for name, result in negatives.items()
                },
                "s05_03": {
                    name: {
                        "accepted": result["accepted"],
                        "digest": result["digest"],
                        "suppressed_effects": result["suppressed_effects"],
                    }
                    for name, result in provenance.items()
                },
                "s05_03_compiled_rules": [rule["rule_id"] for rule in compile_fragment["rules"]],
                "s05_03_direct_source": {
                    "accepted": direct_result["accepted"],
                    "digest": direct_result["digest"],
                    "supplied_digest_excluded": True,
                },
                "s05_03_negatives": {
                    name: {
                        "accepted": result["accepted"],
                        "error_code": result["error_code"],
                    }
                    for name, result in s05_03_negatives.items()
                },
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
