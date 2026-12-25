"""Executable Manifest/Resource/Action/URN example and test-only L0 probe."""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from foundation_sdk import (
    ContractError,
    canonicalize,
    check_manifest_submission,
    derive_approval_request,
    effective_action_digest,
    event_schema_digest,
    manifest_digest,
    parse_json,
    validate_effective_action,
    validate_manifest,
    validate_manifest_set,
    validate_namespace_ownership,
    validate_urn,
)
from foundation_sdk._generated import (
    CATALOG_FILE_SHA256,
    CONTRACT_VERSION,
    GENERATION_PROFILE,
    MACHINE_IDENTITY,
)


_OPERATIONS = {
    "approval_request_derive",
    "effective_action_validate",
    "manifest_set_validate",
    "manifest_submission",
    "manifest_validate",
    "namespace_validate",
    "urn_validate",
}


def _protected_jws(kid: str, digest_domain: str) -> str:
    header = {
        "alg": "EdDSA",
        "kid": kid,
        "typ": "JWT",
        "contract_version": CONTRACT_VERSION,
        "digest_domain": digest_domain,
    }
    encoded = base64.urlsafe_b64encode(
        canonicalize(header)
    ).rstrip(b"=").decode("ascii")
    return encoded + ".AA.AA"


def _result(vector: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "vector_id": vector["vector_id"],
        "canonical_hex": None,
        "digest": None,
        "accepted": False,
        "error_code": None,
    }
    if vector["operation"] == "manifest_submission":
        result["status"] = None
    elif vector["operation"] == "approval_request_derive":
        result.update({"operation_digest": None, "payload_digest": None})
    return result


def run_vector(vector: dict[str, Any]) -> dict[str, Any]:
    """Execute one raw vector through the public SDK without reading `expected`."""

    result = _result(vector)
    try:
        operation = vector["operation"]
        inputs = vector["input"]
        if operation not in _OPERATIONS or not isinstance(inputs, dict):
            raise ContractError("invalid_request", "unsupported Manifest vector operation")
        if operation == "manifest_validate":
            checked = validate_manifest(
                inputs["value"],
                registered_extension_namespaces=inputs.get("registered_extension_namespaces", ()),
                namespace_ownerships=inputs.get("namespace_ownerships", ()),
                effective_now=inputs.get("effective_now"),
            )
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest)
        elif operation == "manifest_submission":
            submission = check_manifest_submission(inputs["value"], inputs["existing"])
            result["status"] = submission.status
        elif operation == "manifest_set_validate":
            checked = validate_manifest_set(inputs["value"])
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest)
        elif operation == "effective_action_validate":
            checked = validate_effective_action(
                inputs["value"],
                manifest=inputs["manifest"],
                policy_approval_required=inputs.get("policy_approval_required", False),
                hook_approval_required=inputs.get("hook_approval_required", False),
                approval_request_effective=inputs.get("approval_request_effective"),
                registered_extension_namespaces=inputs.get("registered_extension_namespaces", ()),
                namespace_ownerships=inputs.get("namespace_ownerships", ()),
                effective_now=inputs.get("effective_now"),
            )
            result.update(canonical_hex=checked.canonical.hex(), digest=checked.digest)
        elif operation == "approval_request_derive":
            derived = derive_approval_request(**inputs)
            result.update(
                canonical_hex=derived.operation_canonical.hex(),
                digest=derived.operation_digest,
                operation_digest=derived.operation_digest,
                payload_digest=derived.payload_digest,
            )
        elif operation == "urn_validate":
            value = validate_urn(inputs["kind"], inputs["value"])
            result["canonical_hex"] = value.encode("utf-8").hex()
        else:
            checked = validate_namespace_ownership(
                inputs["ownership"],
                kind=inputs["kind"],
                value=inputs["value"],
                effective_now=inputs["effective_now"],
            )
            result["canonical_hex"] = checked.namespace.encode("utf-8").hex()
        result["accepted"] = True
    except ContractError as error:
        result["error_code"] = error.error_code
    except (KeyError, TypeError, ValueError):
        result["error_code"] = "invalid_request"
    finally:
        if not result["accepted"]:
            result["canonical_hex"] = None
            result["digest"] = None
            if "status" in result:
                result["status"] = None
            if "operation_digest" in result:
                result["operation_digest"] = None
                result["payload_digest"] = None
    return result


def _read_vectors(catalog_path: Path, vector_path: Path) -> list[dict[str, Any]]:
    raw_catalog = catalog_path.read_bytes()
    if "sha256:" + hashlib.sha256(raw_catalog).hexdigest() != CATALOG_FILE_SHA256:
        raise ContractError("invalid_request", "catalog file digest differs from generated constants")
    catalog = parse_json(raw_catalog)
    if (
        not isinstance(catalog, dict)
        or catalog.get("machine_identity") != MACHINE_IDENTITY
        or catalog.get("generation_profile") != GENERATION_PROFILE
    ):
        raise ContractError("invalid_request", "catalog identity differs from generated constants")
    raw_vectors = vector_path.read_bytes()
    artifacts = catalog.get("artifacts")
    if not isinstance(artifacts, list):
        raise ContractError("invalid_request", "catalog artifacts must be an array")
    matching = [
        artifact for artifact in artifacts
        if isinstance(artifact, dict)
        and artifact.get("kind") == "vectors"
        and isinstance(artifact.get("path"), str)
        and (catalog_path.parent / artifact["path"]).resolve() == vector_path.resolve()
    ]
    if len(matching) != 1:
        raise ContractError("invalid_request", "Manifest vectors are not a unique catalog artifact")
    artifact = matching[0]
    if artifact.get("sha256") != "sha256:" + hashlib.sha256(raw_vectors).hexdigest():
        raise ContractError("invalid_request", "Manifest vector artifact digest mismatch")
    document = parse_json(raw_vectors)
    if (
        not isinstance(document, dict)
        or document.get("machine_identity") != MACHINE_IDENTITY
        or document.get("generation_profile") != GENERATION_PROFILE
        or document.get("contract_version") != CONTRACT_VERSION
        or document.get("vector_version") != catalog.get("vector_version")
        or document.get("source_id") != artifact.get("source_id")
        or not isinstance(document.get("vectors"), list)
        or not all(isinstance(item, dict) for item in document["vectors"])
    ):
        raise ContractError("invalid_request", "Manifest vector envelope is invalid")
    return document["vectors"]


def _example() -> None:
    event_schema = {
        "additionalProperties": False,
        "properties": {"document_id": {"minLength": 1, "type": "string"}},
        "required": ["document_id"],
        "type": "object",
    }
    manifest: dict[str, Any] = {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": CONTRACT_VERSION,
        "required_features": ["approval-grant-v1", "resource-instance-digest-v1"],
        "min_reader_minor": 0,
        "publisher_id": "pub_example",
        "module_id": "docs",
        "module_namespace": "com.example.docs",
        "module_version": "1.0.0",
        "manifest_revision": "1",
        "created_at": "2026-11-23T10:00:00.000Z",
        "workload": {
            "workload_id": "wl_docs",
            "issuer": "https://issuer.example.com",
            "default_audiences": ["https://api.example.com"],
        },
        "apis": [{
            "api_id": "documents",
            "api_version": "1.0.0",
            "protocol": "HTTP",
            "base_uri": "https://docs.example.com",
            "operations": [{
                "operation_id": "read_document",
                "action": "urn:omni:action:example.docs:read",
                "method": "GET",
                "path": "/documents/{document_id}",
            }],
        }],
        "sdk_requirements": [{
            "language": "PYTHON",
            "package_name": "foundation-sdk",
            "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1,
            "min_contract_minor": 0,
        }],
        "required_capabilities": ["urn:omni:capability:foundation:approval.grant"],
        "resources": [{
            "resource_type": "urn:omni:resource:example.docs:document",
            "display_name": "Document",
            "attributes": [{
                "name": "document_id",
                "type": "STRING",
                "required": True,
                "sensitive": False,
            }],
            "data_scope_features": ["document_id"],
        }],
        "actions": [
            {
                "action": "urn:omni:action:example.docs:read",
                "resource_type": "urn:omni:resource:example.docs:document",
                "declared_category": "LOCAL_READ",
                "side_effect": False,
                "max_stale_ms": 300000,
                "approval_template_id": None,
                "approval_template_revision": None,
                "idempotency_required": False,
                "request_schema": "sha256:" + "1" * 64,
            },
            {
                "action": "urn:omni:action:example.docs:delete",
                "resource_type": "urn:omni:resource:example.docs:document",
                "declared_category": "LOCAL_WRITE",
                "side_effect": True,
                "max_stale_ms": 60000,
                "approval_template_id": None,
                "approval_template_revision": None,
                "idempotency_required": True,
                "request_schema": "sha256:" + "2" * 64,
            },
            {
                "action": "urn:omni:action:example.docs:request-approval",
                "resource_type": "urn:omni:resource:example.docs:document",
                "declared_category": "FRESH_SENSITIVE",
                "side_effect": False,
                "max_stale_ms": 0,
                "approval_template_id": None,
                "approval_template_revision": None,
                "idempotency_required": False,
                "request_schema": "sha256:" + "3" * 64,
            },
        ],
        "hooks": [],
        "microfrontends": [],
        "events": [{
            "event_type": "com.example.docs.created",
            "data_schema": {"schema": event_schema, "schema_digest": event_schema_digest(event_schema)},
            "aggregate_type": "document",
        }],
        "usage_meters": [],
        "environment_bindings": [],
        "reconciliation": {"idempotency_scope": "MODULE", "max_clock_skew_ms": 30000},
        "extensions": {},
        "manifest_digest": "sha256:" + "0" * 64,
        "signatures": [_protected_jws("kid_manifest", "omni.foundation.manifest.v1")],
    }
    manifest["manifest_digest"] = manifest_digest(manifest)
    ownership = {
        "namespace": "example.docs",
        "scope": "GLOBAL",
        "owner_publisher_id": "pub_example",
        "allowed_prefixes": [],
        "valid_until": "2027-01-01T00:00:00.000Z",
        "delegation_revision": "1",
    }
    module_ownership = {
        **ownership,
        "namespace": manifest["module_namespace"],
    }
    checked = validate_manifest(
        manifest,
        namespace_ownerships=[ownership, module_ownership],
        effective_now="2026-11-23T10:00:00.000Z",
    )
    set_value = {
        "schema": "omni.foundation.manifest-set.v1",
        "contract_version": "1.0",
        "entries": [{
            "publisher_id": "pub_example",
            "module_id": "docs",
            "manifest_revision": "1",
            "manifest_digest": checked.digest,
            "action": "urn:omni:action:example.docs:read",
        }],
    }
    request_effective = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": "urn:omni:action:example.docs:request-approval",
        "resource_type": "urn:omni:resource:example.docs:document",
        "declared_category": "FRESH_SENSITIVE",
        "effective_category": "FRESH_SENSITIVE",
        "effective_max_stale_ms": 0,
        "approval_template_id": None,
        "approval_template_revision": None,
        "oa_capability": None,
        "approval_request_action": None,
        "approval_request_field_projection": None,
        "action_descriptor_digest": "sha256:" + "0" * 64,
        "manifest_digest": checked.digest,
        "effective_revision": "1",
    }
    request_effective["action_descriptor_digest"] = effective_action_digest(request_effective)
    promoted = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": "urn:omni:action:example.docs:delete",
        "resource_type": "urn:omni:resource:example.docs:document",
        "declared_category": "LOCAL_WRITE",
        "effective_category": "CRITICAL_APPROVAL",
        "effective_max_stale_ms": 0,
        "approval_template_id": "delete-template",
        "approval_template_revision": "1",
        "oa_capability": "urn:omni:capability:foundation:approval.grant",
        "approval_request_action": "urn:omni:action:example.docs:request-approval",
        "approval_request_field_projection": {"fields": ["document_id"]},
        "action_descriptor_digest": "sha256:" + "0" * 64,
        "manifest_digest": checked.digest,
        "effective_revision": "2",
    }
    promoted["action_descriptor_digest"] = effective_action_digest(promoted)
    validate_effective_action(
        promoted,
        manifest=manifest,
        policy_approval_required=True,
        approval_request_effective=request_effective,
    )
    approval = derive_approval_request(
        target_scope_digest="sha256:" + "a" * 64,
        approval_request_action=promoted["approval_request_action"],
        approval_operation={
            "tenant_id": "tenant_example",
            "caller_id": "caller_example",
            "principal_digest": "sha256:" + "7" * 64,
            "execution_context_digest": "sha256:" + "8" * 64,
            "authorization_scope_digest": "sha256:" + "9" * 64,
            "identity_revision": "5",
            "identity_epoch": "6",
            "trust_revision": "7",
            "policy_revision": "8",
        },
        target_field_projection=["document_id", "owner_id"],
        approval_request_field_projection=["document_id"],
    )
    result = {
        "contract_version": CONTRACT_VERSION,
        "manifest": {"canonical_hex": checked.canonical.hex(), "digest": checked.digest},
        "submission": check_manifest_submission(manifest, [copy.deepcopy(manifest)]).status,
        "manifest_set": {
            "canonical_hex": validate_manifest_set(set_value).canonical.hex(),
            "digest": validate_manifest_set(set_value).digest,
        },
        "promotion": {
            "declared_category": promoted["declared_category"],
            "effective_category": promoted["effective_category"],
            "digest": promoted["action_descriptor_digest"],
        },
        "approval_request": {
            "operation_digest": approval.operation_digest,
            "payload_digest": approval.payload_digest,
            "field_projection": list(approval.field_projection),
        },
        "urn": validate_urn("resource", "urn:omni:resource:example.docs:document"),
        "namespace": validate_namespace_ownership(
            ownership,
            kind="action",
            value="urn:omni:action:example.docs:read",
            effective_now="2026-11-23T10:00:00.000Z",
        ).namespace,
        "UNCOVERED": [
            "真实 Manifest 接受/激活组件与 JWS TrustBundle",
            "后续 Principal/Execution、Policy、Trust、Fence、Approval/Permit",
            "完整 HTTP/Event/Audit/Usage 路径与真实组件",
        ],
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--vector", type=Path)
    args = parser.parse_args(argv)
    if args.catalog is None and args.vector is None:
        _example()
        return 0
    if args.catalog is None or args.vector is None:
        parser.error("--catalog and --vector must be supplied together")
    try:
        results = [run_vector(vector) for vector in _read_vectors(args.catalog, args.vector)]
    except (OSError, ContractError) as error:
        error_code = error.error_code if isinstance(error, ContractError) else "invalid_request"
        sys.stderr.buffer.write(canonicalize({"accepted": False, "error_code": error_code}) + b"\n")
        return 2
    sys.stdout.buffer.write(canonicalize(results) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
