"""Bind verified context, request bytes, replay state and async work for Contract 1.0."""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from foundation_sdk._generated import (
    CATALOG_FILE_SHA256,
    CONTRACT_VERSION,
    GENERATION_PROFILE,
    MACHINE_IDENTITY,
)
from foundation_sdk import (
    ContractError,
    HTTPBody,
    InMemoryNonceStore,
    InMemoryReplayStore,
    ReplayGuard,
    async_context_record_digest,
    attenuate_authorization_scope,
    authorization_scope_digest,
    build_request_binding,
    canonicalize,
    context_envelope_digest,
    effective_action_digest,
    execution_context_digest,
    field_projection_digest,
    http_body_digest,
    normalize_semantic_headers,
    parse_json,
    parse_time,
    principal_context_digest,
    raw_envelope_digest,
    request_binding_digest,
    resource_facts_digest,
    restore_async_context_record,
    semantic_headers_digest,
    sign_async_context_record,
    sign_context_envelope,
    validate_action_invocation,
    validate_authorization_scope,
    validate_resource_facts,
    verify_async_context_record,
    verify_context_envelope,
    verify_request_binding,
)


class TestOnlyTrustView:
    """Local vector fixture; this is not a production TrustBundle."""

    __test__ = False

    def __init__(self, value: dict[str, Any]) -> None:
        if value.get("test_only") is not True:
            raise ContractError("invalid_request", "test-only trust marker is required")
        warning = value.get("warning")
        if not isinstance(warning, str) or "not a production TrustBundle" not in warning:
            raise ContractError("invalid_request", "test-only trust warning is required")
        self._keys = value.get("keys")
        self._issuer = value.get("issuer")
        self._workload_id = value.get("workload_id")
        if not isinstance(self._keys, dict) or not isinstance(self._issuer, str):
            raise ContractError("invalid_request", "test-only trust keys and issuer are required")

    def get_context_envelope_key(
        self, kid: str, *, issuer: str, workload_id: str, effective_now: datetime
    ) -> dict[str, str]:
        del effective_now
        if issuer != self._issuer or workload_id != self._workload_id:
            raise ContractError("unauthenticated", "context workload owner mismatch")
        try:
            return self._keys[kid]
        except KeyError as error:
            raise ContractError("unauthenticated", "context workload key is not registered") from error

    def get_async_context_record_key(
        self, kid: str, *, workload_id: str, effective_now: datetime
    ) -> dict[str, str]:
        del effective_now
        if workload_id != self._workload_id:
            raise ContractError("unauthenticated", "async record workload owner mismatch")
        try:
            return self._keys[kid]
        except KeyError as error:
            raise ContractError("unauthenticated", "async record key is not registered") from error


def _result(vector_id: str) -> dict[str, Any]:
    return {
        "vector_id": vector_id,
        "canonical_hex": None,
        "digest": None,
        "accepted": False,
        "error_code": None,
    }


_VECTOR_EXTRA_FIELDS = {
    "context_envelope_validate": (
        "jti",
        "raw_envelope_digest",
        "request_binding_digest",
        "scope_digest",
        "verified_kid",
    ),
    "replay_consume": ("jti",),
    "async_context_validate": ("record_digest", "verified_kid"),
    "async_context_restore": ("record_digest", "verified_kid"),
}


def run_vector(vector: dict[str, Any]) -> dict[str, Any]:
    """Execute one vector through the public SDK without reading expected output."""

    operation = vector.get("operation")
    extra_fields = _VECTOR_EXTRA_FIELDS.get(operation, ()) if isinstance(operation, str) else ()
    result = _result(vector["vector_id"])
    result.update({field: None for field in extra_fields})
    try:
        inputs = vector["input"]
        if operation == "semantic_headers_digest":
            normalized = normalize_semantic_headers(inputs["headers"])
            result["canonical_hex"] = canonicalize(normalized).hex()
            result["digest"] = semantic_headers_digest(inputs["headers"])
        elif operation == "raw_envelope_digest":
            result["digest"] = raw_envelope_digest(inputs["jws"])
        elif operation == "http_body_digest":
            raw = base64.b64decode(inputs["raw_base64"], validate=True)
            result["digest"] = HTTPBody.create(raw, content_type=inputs.get("content_type")).digest
        elif operation in {"request_binding_build", "request_binding_validate"}:
            raw = base64.b64decode(inputs["raw_base64"], validate=True)
            body = HTTPBody.create(raw, content_type=inputs.get("content_type"))
            arguments = {
                "method": inputs["method"],
                "uri": inputs["uri"],
                "body": body,
                "semantic_headers": inputs["semantic_headers"],
                "operation_digest": inputs["operation_digest"],
            }
            if operation == "request_binding_build":
                binding = build_request_binding(**arguments)
                result["canonical_hex"] = canonicalize(binding).hex()
                result["digest"] = request_binding_digest(binding)
            else:
                result["digest"] = verify_request_binding(inputs["value"], **arguments)
        elif operation == "resource_facts_validate":
            facts = validate_resource_facts(
                inputs["value"], resource_descriptor=inputs["resource_descriptor"]
            )
            result["canonical_hex"] = facts.canonical.hex()
            result["digest"] = facts.digest
        elif operation == "authorization_scope_validate":
            scope = validate_authorization_scope(
                inputs["value"],
                effective_action=inputs["effective_action"],
                resource_descriptor=inputs["resource_descriptor"],
                declared_fields=inputs["declared_fields"],
                expected_resource_instance_digest=inputs.get("expected_resource_instance_digest"),
            )
            result["canonical_hex"] = scope.canonical.hex()
            result["digest"] = scope.digest
        elif operation == "action_invocation_validate":
            verified = verify_context_envelope(
                inputs["jws"],
                trust_view=TestOnlyTrustView(inputs["test_only_trust"]),
                effective_action=inputs["effective_action"],
                resource_descriptor=inputs["resource_descriptor"],
                declared_fields=inputs["declared_fields"],
                expected_issuer=inputs["expected_issuer"],
                expected_workload_id=inputs["expected_workload_id"],
                expected_audience=inputs["expected_audience"],
                effective_now=parse_time(inputs["effective_now"]),
                expected_resource_instance_digest=inputs.get("expected_resource_instance_digest"),
            )
            validated = validate_action_invocation(
                inputs["value"],
                expected_scope=verified.scope,
                effective_action=inputs["effective_action"],
                resource_descriptor=inputs["resource_descriptor"],
                declared_fields=inputs["declared_fields"],
                expected_resource_instance_digest=inputs.get("expected_resource_instance_digest"),
            )
            result["canonical_hex"] = verified.scope.canonical.hex()
            result["digest"] = validated.scope_digest
        elif operation == "context_envelope_validate":
            verified = verify_context_envelope(
                inputs["jws"],
                trust_view=TestOnlyTrustView(inputs["test_only_trust"]),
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
            result.update({
                "scope_digest": verified.scope.digest,
                "request_binding_digest": verified.request_binding_digest,
                "jti": verified.payload["jti"],
                "verified_kid": verified.verified_kid,
                "raw_envelope_digest": verified.raw_envelope_digest,
            })
        elif operation == "scope_attenuate":
            child = attenuate_authorization_scope(
                inputs["parent"],
                inputs["child"],
                effective_action=inputs["effective_action"],
                resource_descriptor=inputs["resource_descriptor"],
                declared_fields=inputs["declared_fields"],
                expected_resource_instance_digest=inputs.get("expected_resource_instance_digest"),
            )
            result["canonical_hex"] = child.canonical.hex()
            result["digest"] = child.digest
        elif operation == "replay_consume":
            verified = verify_context_envelope(
                inputs["jws"],
                trust_view=TestOnlyTrustView(inputs["test_only_trust"]),
                effective_action=inputs["effective_action"],
                resource_descriptor=inputs["resource_descriptor"],
                declared_fields=inputs["declared_fields"],
                expected_issuer=inputs["expected_issuer"],
                expected_workload_id=inputs["expected_workload_id"],
                expected_audience=inputs["expected_audience"],
                effective_now=parse_time(inputs["effective_now"]),
                expected_resource_instance_digest=inputs.get("expected_resource_instance_digest"),
            )
            store = InMemoryReplayStore(
                initial_records=inputs["records"],
                unavailable=inputs.get("store_unavailable", False),
            )
            record = ReplayGuard(store).consume(
                verified, effective_now=parse_time(inputs["effective_now"])
            )
            result["jti"] = None if record is None else record.jti
        elif operation == "nonce_consume":
            store = InMemoryNonceStore(
                initial_records=inputs["records"],
                unavailable=inputs.get("store_unavailable", False),
            )
            store.consume(
                purpose=inputs["purpose"],
                nonce=inputs["nonce"],
                valid_until=parse_time(inputs["valid_until"]),
                effective_now=parse_time(inputs["effective_now"]),
            )
        elif operation in {"async_context_validate", "async_context_restore"}:
            arguments = {
                "trust_view": TestOnlyTrustView(inputs["test_only_trust"]),
                "effective_action": inputs["effective_action"],
                "resource_descriptor": inputs["resource_descriptor"],
                "declared_fields": inputs["declared_fields"],
                "expected_original_workload_id": inputs["expected_original_workload_id"],
                "effective_now": parse_time(inputs["effective_now"]),
                "expected_resource_instance_digest": inputs.get("expected_resource_instance_digest"),
            }
            if operation == "async_context_restore":
                verified = restore_async_context_record(
                    inputs["value"], current_actor=inputs["current_actor"], **arguments
                )
            else:
                verified = verify_async_context_record(inputs["value"], **arguments)
            result["canonical_hex"] = verified.canonical.hex()
            result["digest"] = verified.digest
            result["record_digest"] = verified.digest
            result["verified_kid"] = verified.verified_kids[0]
        else:
            raise ContractError("invalid_request", f"unsupported context vector operation: {operation}")
        result["accepted"] = True
    except ContractError as error:
        result["error_code"] = error.error_code
    finally:
        if not result["accepted"]:
            result["canonical_hex"] = None
            result["digest"] = None
            for field in extra_fields:
                result[field] = None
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
        raise ContractError("invalid_request", "context vectors are not a unique catalog artifact")
    artifact = matching[0]
    if artifact.get("sha256") != "sha256:" + hashlib.sha256(raw_vectors).hexdigest():
        raise ContractError("invalid_request", "context vector artifact digest mismatch")
    document = parse_json(raw_vectors)
    if (
        not isinstance(document, dict)
        or document.get("machine_identity") != MACHINE_IDENTITY
        or document.get("generation_profile") != GENERATION_PROFILE
        or document.get("contract_version") != CONTRACT_VERSION
        or document.get("test_only") is not True
        or document.get("production_trust_bundle") != "UNCOVERED"
        or not isinstance(document.get("vectors"), list)
    ):
        raise ContractError("invalid_request", "context vector envelope is invalid")
    return document["vectors"]


def _private_jwk() -> dict[str, str]:
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": base64.urlsafe_b64encode(public).rstrip(b"=").decode("ascii"),
        "d": base64.urlsafe_b64encode(private.private_bytes_raw()).rstrip(b"=").decode("ascii"),
    }


def _example() -> None:
    """Demonstrate the complete S04 in-memory vertical slice."""

    now = datetime.now(timezone.utc).replace(microsecond=0)
    action = "urn:omni:action:documents:read"
    resource_type = "urn:omni:resource:documents:document"
    declared_fields = ["title", "owner_id"]
    instance_digest = "sha256:" + "1" * 64
    issuer = "https://workload-issuer.example.test"
    audience = "https://foundation.example.test"
    workload_id = "workload-document"
    context_kid = "context-envelope-example"
    record_kid = "async-record-example"

    principal = {
        "schema": "omni.foundation.principal-context.v1",
        "contract_version": CONTRACT_VERSION,
        "tenant_id": "tenant-example",
        "caller_id": "caller-example",
        "actor_kind": "CALLER_ONLY",
        "client": {"client_id": "client-example", "mapping_id": "mapping-example"},
        "end_user": None,
        "extensions": {},
    }
    principal_digest = principal_context_digest(principal)
    execution = {
        "schema": "omni.foundation.execution-context.v1",
        "contract_version": CONTRACT_VERSION,
        "principal_digest": principal_digest,
        "session": None,
        "delegation": None,
        "assertion_reference": None,
        "identity_revision": "11",
        "identity_epoch": "2",
        "extensions": {},
    }
    actor = {
        "schema": "omni.foundation.actor-context.v1",
        "contract_version": CONTRACT_VERSION,
        "principal": principal,
        "execution": execution,
        "principal_digest": principal_digest,
        "execution_context_digest": execution_context_digest(execution),
    }
    effective_action = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": CONTRACT_VERSION,
        "action": action,
        "resource_type": resource_type,
        "declared_category": "LOCAL_READ",
        "effective_category": "LOCAL_READ",
        "effective_max_stale_ms": 120000,
        "approval_template_id": None,
        "approval_template_revision": None,
        "oa_capability": None,
        "approval_request_action": None,
        "approval_request_field_projection": None,
        "action_descriptor_digest": "sha256:" + "0" * 64,
        "manifest_digest": "sha256:" + "4" * 64,
        "effective_revision": "7",
    }
    effective_action["action_descriptor_digest"] = effective_action_digest(effective_action)
    resource_descriptor = {
        "resource_type": resource_type,
        "display_name": "Document",
        "attributes": [
            {"name": "owner_id", "type": "STRING", "required": True, "sensitive": False},
            {"name": "tags", "type": "STRING_SET", "required": False, "sensitive": False},
        ],
        "data_scope_features": ["owner_id", "resource-instance-digest-v1"],
    }
    resource_facts = {
        "resource_id": "document-example",
        "version": "3",
        "attributes": {"owner_id": "owner-example", "tags": ["zeta", "alpha"]},
    }
    facts_material = validate_resource_facts(resource_facts, resource_descriptor=resource_descriptor)
    body = HTTPBody.create(b"", content_type="application/json")
    headers = {"accept": ["application/json"], "idempotency-key": ["request-example"]}
    operation_digest = "sha256:" + "2" * 64
    request_binding = build_request_binding(
        method="GET",
        uri="https://api.example.test/v1/documents/document-example?view=summary",
        body=body,
        semantic_headers=headers,
        operation_digest=operation_digest,
    )
    not_after = (now + timedelta(seconds=45)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    projection = {"fields": ["owner_id", "title"]}
    scope = {
        "schema": "omni.foundation.authorization-scope.v1",
        "contract_version": CONTRACT_VERSION,
        "action": action,
        "resource": {
            "resource_type": resource_type,
            "selector": {"kind": "INSTANCE", "resource_instance_digest": instance_digest},
        },
        "data_scope": None,
        "data_scope_digest": None,
        "field_projection": projection,
        "field_projection_digest": field_projection_digest(projection),
        "effective_freshness_class": "LOCAL_READ",
        "approval_required": False,
        "not_after": not_after,
        "operation_digest": operation_digest,
        "request_payload_digest": "sha256:" + "3" * 64,
        "resource_attribute_digest": facts_material.digest,
        "parent_scope_digest": None,
    }
    scope_material = validate_authorization_scope(
        scope,
        effective_action=effective_action,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_resource_instance_digest=instance_digest,
    )
    invocation = {
        "action": action,
        "resource": copy.deepcopy(scope["resource"]),
        "resource_facts": copy.deepcopy(resource_facts),
        "operation_digest": scope["operation_digest"],
        "request_payload_digest": scope["request_payload_digest"],
        "field_projection": {"fields": ["owner_id"]},
    }
    key = _private_jwk()
    public = {field: key[field] for field in ("kty", "crv", "x")}
    trust = TestOnlyTrustView({
        "test_only": True,
        "warning": "test-only workload keys; not a production TrustBundle",
        "issuer": issuer,
        "workload_id": workload_id,
        "keys": {context_kid: public, record_kid: public},
    })
    now_epoch = int(now.timestamp())
    envelope = {
        "schema": "omni.foundation.context-envelope.v1",
        "iss": issuer,
        "sub": workload_id,
        "aud": [audience],
        "iat": now_epoch,
        "nbf": now_epoch,
        "exp": now_epoch + 60,
        "not_after": not_after,
        "jti": "request-example",
        "actor": actor,
        "assertion_digest": None,
        "authorization_scope": scope,
        "request_binding": request_binding,
        "policy_revision": "12",
        "trust_revision": "13",
        "identity_revision": execution["identity_revision"],
        "fence_epoch": None,
        "hop": 0,
        "parent_envelope_digest": None,
        "traceparent": "00-" + "1" * 32 + "-" + "2" * 16 + "-01",
        "extensions": {},
    }
    raw_envelope = sign_context_envelope(envelope, private_key_jwk=key, kid=context_kid)
    verified = verify_context_envelope(
        raw_envelope,
        trust_view=trust,
        effective_action=effective_action,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_issuer=issuer,
        expected_workload_id=workload_id,
        expected_audience=audience,
        effective_now=now,
        expected_resource_instance_digest=instance_digest,
    )
    invocation_result = validate_action_invocation(
        invocation,
        expected_scope=verified.scope,
        effective_action=effective_action,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_resource_instance_digest=instance_digest,
    )
    self_reported_scope_rejected = False
    try:
        validate_action_invocation(
            invocation,
            expected_scope=scope,
            effective_action=effective_action,
            resource_descriptor=resource_descriptor,
            declared_fields=declared_fields,
            expected_resource_instance_digest=instance_digest,
        )
    except ContractError as error:
        self_reported_scope_rejected = error.error_code == "invalid_request"
    replay_store = InMemoryReplayStore()
    replay_record = ReplayGuard(replay_store).consume(verified, effective_now=now)
    replay_rejected = False
    try:
        ReplayGuard(replay_store).consume(verified, effective_now=now)
    except ContractError as error:
        replay_rejected = error.error_code == "integrity_error"

    nonce = base64.urlsafe_b64encode(b"n" * 16).rstrip(b"=").decode("ascii")
    nonce_store = InMemoryNonceStore()
    nonce_store.consume(
        purpose="BOOTSTRAP", nonce=nonce, valid_until=now + timedelta(seconds=60), effective_now=now
    )

    async_body = {
        "schema": "omni.foundation.async-context-record.v1",
        "contract_version": CONTRACT_VERSION,
        "record_id": "record-example",
        "record_issued_at": now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "actor": actor,
        "authorization_scope": scope,
        "assertion_digest": None,
        "request_binding_digest": request_binding_digest(request_binding),
        "original_workload_id": workload_id,
        "original_not_after": not_after,
        "approval_ref": None,
        "permit_ref": None,
        "policy_revision": "12",
        "trust_revision": "13",
        "extensions": {},
        "record_digest": "sha256:" + "0" * 64,
        "record_signatures": ["a.b.c"],
    }
    async_body["record_digest"] = async_context_record_digest(async_body)
    async_record = sign_async_context_record(async_body, private_key_jwk=key, kid=record_kid)
    restored = restore_async_context_record(
        async_record,
        trust_view=trust,
        effective_action=effective_action,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_original_workload_id=workload_id,
        effective_now=now + timedelta(seconds=10),
        current_actor=actor,
        expected_resource_instance_digest=instance_digest,
    )
    worker_scope = copy.deepcopy(restored.record["authorization_scope"])
    worker_scope["parent_scope_digest"] = scope_material.digest
    worker_envelope = copy.deepcopy(envelope)
    worker_envelope.update({
        "iat": now_epoch + 10,
        "nbf": now_epoch + 10,
        "exp": now_epoch + 60,
        "jti": "worker-example",
        "authorization_scope": worker_scope,
        "hop": 1,
        "parent_envelope_digest": verified.raw_envelope_digest,
    })
    worker_raw = sign_context_envelope(worker_envelope, private_key_jwk=key, kid=context_kid)
    worker_verified = verify_context_envelope(
        worker_raw,
        trust_view=trust,
        effective_action=effective_action,
        resource_descriptor=resource_descriptor,
        declared_fields=declared_fields,
        expected_issuer=issuer,
        expected_workload_id=workload_id,
        expected_audience=audience,
        effective_now=now + timedelta(seconds=10),
        expected_resource_instance_digest=instance_digest,
        parent_context=verified,
    )

    print(json.dumps({
        "contract_version": CONTRACT_VERSION,
        "actor_context": verified.actor.value,
        "effective_action": verified.effective_action["action"],
        "authorization_scope_digest": verified.scope.digest,
        "request_binding_digest": verified.request_binding_digest,
        "action_invocation_scope_digest": invocation_result.scope_digest,
        "self_reported_scope_rejected": self_reported_scope_rejected,
        "raw_envelope_digest": verified.raw_envelope_digest,
        "verified_kid": verified.verified_kid,
        "replay": replay_record.as_dict() if replay_record else None,
        "duplicate_jti_rejected": replay_rejected,
        "nonce": nonce_store.records[0].as_dict(),
        "async": {
            "record_digest": restored.digest,
            "scope_digest": restored.scope_digest,
            "worker_envelope_digest": worker_verified.raw_envelope_digest,
            "worker_hop": worker_verified.payload["hop"],
            "contains_scope_digest": "scope_digest" in restored.record,
        },
        "UNCOVERED": [
            "生产 Policy/Trust/Fence/HTTP 服务与真实传输",
            "真实 IdP、TrustBundle、Postgres 和持久 Replay/Nonce",
            "完整 L2/L3、部署与生产准入",
        ],
    }, ensure_ascii=False, indent=2))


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
