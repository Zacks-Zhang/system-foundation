#!/usr/bin/env python3
"""Exercise the six S05-02 operations through the public raw-byte dispatcher."""

from __future__ import annotations

import json
import hashlib
from typing import Any

from foundation_sdk import canonicalize, execute_policy_operation


def _invoke(request: dict[str, Any]) -> dict[str, Any]:
    raw = json.dumps(request, separators=(",", ":"), ensure_ascii=False).encode()
    return execute_policy_operation(raw)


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
    future = _invoke({"operation": "policy_decision", "value": {}})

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
    print(
        json.dumps(
            {
                "accepted": {
                    name: {
                        "accepted": result["accepted"],
                        "digest": result["digest"],
                        "suppressed_effects": result["suppressed_effects"],
                    }
                    for name, result in accepted.items()
                },
                "future_policy_decision": {
                    "accepted": future["accepted"],
                    "error_code": future["error_code"],
                },
                "type_map_negatives": {
                    name: {
                        "accepted": result["accepted"],
                        "error_code": result["error_code"],
                        "suppressed_effects": result["suppressed_effects"],
                    }
                    for name, result in negatives.items()
                },
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
