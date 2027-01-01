#!/usr/bin/env python3
"""Offline FS-03 policy material acceptance and LocalPep demonstration.

Builds an ephemeral, test-only signed snapshot in memory (fresh Ed25519 keys
generated for this process; no private key, token or credential is printed),
bootstraps the FS-01 Runtime through ``PolicySnapshotAuthority``, prints the
LocalPep decisions for a LOCAL_READ ALLOW, a FRESH_SENSITIVE fail-closed and a
refreshed attestation, and reports explicit UNCOVERED markers.

Real Foundation online bootstrap/attestation, KMS/HSM, Keycloak/Postgres,
platform interoperability and complete provenance proofs remain UNCOVERED. It
contains no network call and no secret.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from foundation_sdk import (
    BootstrapTrustPin,
    Cancellation,
    ContractError,
    CoreEndpoint,
    Deadline,
    EndpointPurpose,
    HttpLimits,
    KeyPurpose,
    LocalPep,
    PolicyMaterialConfig,
    PolicyRefresher,
    PolicySnapshotAuthority,
    PortBinding,
    Runtime,
    RuntimeLimits,
    SdkConfig,
    SnapshotWatermark,
    VerifiedMaterialBundle,
    build_request_binding,
    canonicalize,
    ensure_watermark_not_lower,
    execution_context_digest,
    parse_snapshot_time,
    principal_context_digest,
    public_key_thumbprint,
    sign_context_envelope,
    trust_root_digest,
    validate_authorization_scope,
    validate_resource_facts,
    verify_context_envelope,
)
from foundation_sdk import policy as policy_module
from foundation_sdk.context_envelope import HTTPBody
from foundation_sdk.manifest import effective_action_digest, manifest_digest, manifest_preimage
from foundation_sdk.policy import (
    _bundle_features,
    _canonical_sorted,
    _composition_digest,
    _derived_rule_features,
    _manifest_set_digest,
)
from foundation_sdk.snapshot import (
    ATTESTATION_REQUEST_DOMAIN,
    BOOTSTRAP_REQUEST_DOMAIN,
    BOOTSTRAP_RESPONSE_DOMAIN,
    IDENTITY_SNAPSHOT_DOMAIN,
    POLICY_ATTESTATION_DOMAIN,
    POLICY_BUNDLE_DOMAIN,
    REGISTRATION_SNAPSHOT_DOMAIN,
    REVOCATION_DOMAIN,
    REVOCATION_PAGE_DOMAIN,
    SNAPSHOT_CONTENT_DOMAIN,
    SNAPSHOT_HEAD_DOMAIN,
    TRUST_BUNDLE_DOMAIN,
    component_digests,
    domain_separated_digest,
    registration_coverage_digest,
)

TRUST_DOMAIN = "trust_fs03_example"
SERVICE_ID = "docs"
WORKLOAD_ID = "wl_docs"
TENANT_ID = "acme"
CALLER_ID = "portal"
USER_ID = "user_a"
MEMBERSHIP_ID = "mem_a"
ORG_UNIT_ID = "unit_a"
READ_ACTION = "urn:omni:action:acme.docs:read"
FRESH_ACTION = "urn:omni:action:acme.docs:fresh"
RESOURCE_TYPE = "urn:omni:resource:acme.docs:document"
SCOPE = {"scope_type": "CALLER", "tenant_id": TENANT_ID, "caller_id": CALLER_ID, "scope_key": "caller:acme:portal"}
NOW = "2026-12-31T12:00:00.000Z"
NOT_BEFORE = "2026-12-31T11:00:00.000Z"
VALID_UNTIL = "2026-12-31T12:02:00.000Z"
ISSUED_AT = "2026-12-31T11:59:30.000Z"
MAX_STALE = 300_000


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _jwk(private: Ed25519PrivateKey) -> dict[str, str]:
    raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "x": _b64u(raw)}


def _private_jwk(private: Ed25519PrivateKey) -> dict[str, str]:
    from cryptography.hazmat.primitives.serialization import NoEncryption, PrivateFormat

    jwk = _jwk(private)
    jwk["d"] = _b64u(private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
    return jwk


def _jws(private: Ed25519PrivateKey, kid: str, typ: str, domain: str | None, payload: bytes, extra: Mapping[str, Any] | None = None) -> str:
    header: dict[str, Any] = {"alg": "EdDSA", "kid": kid, "typ": typ, "contract_version": "1.0"}
    if domain is not None:
        header["digest_domain"] = domain
    if extra:
        header.update(extra)
    header_segment = _b64u(canonicalize(header))
    payload_segment = _b64u(payload)
    signature = private.sign(f"{header_segment}.{payload_segment}".encode("ascii"))
    return f"{header_segment}.{payload_segment}.{_b64u(signature)}"


def _digest(domain: str, value: Any) -> str:
    return domain_separated_digest(domain, value)


def _build_materials() -> dict[str, Any]:
    root_private = Ed25519PrivateKey.generate()
    content_private = Ed25519PrivateKey.generate()
    attest_private = Ed25519PrivateKey.generate()
    context_private = Ed25519PrivateKey.generate()
    root_jwk = _jwk(root_private)
    content_jwk = _jwk(content_private)
    attest_jwk = _jwk(attest_private)
    root_usages = ["CONTENT", "ATTESTATION"]
    root_digest = trust_root_digest(
        {"trust_domain": TRUST_DOMAIN, "root_id": "root_example", "usages": root_usages, "public_key_jwk": root_jwk}
    )
    pin = BootstrapTrustPin(
        trust_domain=TRUST_DOMAIN, root_id="root_example", min_root_revision="1", root_digest=root_digest,
        public_key_jwk=root_jwk, public_key_thumbprint=public_key_thumbprint(root_jwk),
    )

    def key(kid: str, jwk: Mapping[str, str], usages: Sequence[str]) -> dict[str, Any]:
        return {
            "kid": kid, "root_id": "root_example", "issuer": "https://trust.example.test", "usages": list(usages),
            "public_key_jwk": dict(jwk), "not_before": NOT_BEFORE, "valid_until": VALID_UNTIL,
            "state": "ACTIVE", "key_revision": "1",
        }

    trust_body = {
        "schema": "omni.foundation.trust-bundle.v1", "contract_version": "1.0", "trust_domain": TRUST_DOMAIN,
        "trust_scope": "GLOBAL", "tenant_id": None, "trust_revision": "7", "issued_at": ISSUED_AT,
        "not_before": NOT_BEFORE, "valid_until": VALID_UNTIL, "max_stale_ms": MAX_STALE,
        "roots": [{"root_id": "root_example", "root_revision": "1", "root_digest": root_digest, "usages": root_usages,
                   "public_key_jwk": root_jwk, "not_before": NOT_BEFORE, "valid_until": VALID_UNTIL, "state": "ACTIVE"}],
        "root_rotation_proofs": [],
        "keys": [key("content-key-1", content_jwk, ["CONTENT"]), key("attest-key-1", attest_jwk, ["ATTESTATION"])],
        "issuer_trusts": [],
    }
    trust_bundle = {
        **trust_body,
        "content_digest": _digest(TRUST_BUNDLE_DOMAIN, trust_body),
        "content_signatures": [_jws(content_private, "content-key-1", "omni-trust-bundle+jws", TRUST_BUNDLE_DOMAIN, canonicalize(trust_body))],
    }

    base = next(
        item["input"]["value"]
        for item in json.loads((__import__("pathlib").Path(__file__).resolve().parents[3] / "contract/generated/vectors/manifest.json").read_bytes())["vectors"]
        if item["vector_id"] == "manifest.accept.base"
    )
    manifest = copy.deepcopy(base)
    manifest["events"] = []
    manifest["usage_meters"] = []
    manifest["environment_bindings"] = []
    manifest["microfrontends"] = []
    manifest["actions"] = [
        {"action": READ_ACTION, "resource_type": RESOURCE_TYPE, "declared_category": "LOCAL_READ", "side_effect": False,
         "idempotency_required": False, "max_stale_ms": 300_000, "approval_template_id": None,
         "approval_template_revision": None, "request_schema": "sha256:" + "1" * 64},
        {"action": FRESH_ACTION, "resource_type": RESOURCE_TYPE, "declared_category": "FRESH_SENSITIVE", "side_effect": True,
         "idempotency_required": True, "max_stale_ms": 0, "approval_template_id": None,
         "approval_template_revision": None, "request_schema": "sha256:" + "2" * 64},
    ]
    manifest["resources"] = [{
        "display_name": "Document", "resource_type": RESOURCE_TYPE,
        "attributes": [{"name": "document_id", "type": "STRING", "required": True, "sensitive": False}],
        "data_scope_features": ["document_id"],
    }]
    manifest_body = {k: v for k, v in manifest.items() if k not in {"manifest_digest", "signatures"}}
    md = manifest_digest(manifest_body)
    manifest["manifest_digest"] = md
    manifest["signatures"] = [_jws(content_private, "content-key-1", "omni-manifest+jws", "omni.foundation.manifest.v1", md.encode("ascii"))]

    workload_preimage = {
        "schema": "omni.foundation.workload-registration-descriptor.v1", "contract_version": "1.0",
        "workload_id": WORKLOAD_ID, "registration_revision": "1", "manifest_digest": md,
        "workload_key_thumbprint": public_key_thumbprint(content_jwk),
    }
    from foundation_sdk.contract import descriptor_digest

    workload_descriptor = {
        **workload_preimage,
        "descriptor_digest": descriptor_digest(workload_preimage),
        "signatures": [_jws(content_private, "content-key-1", "omni-workload-registration-descriptor+jws",
                            "omni.foundation.workload-registration.v1", canonicalize(workload_preimage))],
    }

    def descriptor(action: str, declared: str, max_stale: int) -> dict[str, Any]:
        body = {
            "schema": "omni.foundation.effective-action-descriptor.v1", "contract_version": "1.0",
            "action": action, "resource_type": RESOURCE_TYPE, "declared_category": declared,
            "effective_category": declared, "effective_max_stale_ms": max_stale,
            "approval_template_id": None, "approval_template_revision": None, "oa_capability": None,
            "approval_request_action": None, "approval_request_field_projection": None,
            "manifest_digest": md, "effective_revision": "1", "action_descriptor_digest": "sha256:" + "0" * 64,
        }
        body["action_descriptor_digest"] = effective_action_digest(body)
        return body

    descriptors = [descriptor(READ_ACTION, "LOCAL_READ", 300_000), descriptor(FRESH_ACTION, "FRESH_SENSITIVE", 0)]

    def rule(rule_id: str, action: str, effect: str = "ALLOW") -> dict[str, Any]:
        item = {
            "rule_id": rule_id, "rule_revision": "1", "rule_origin": "DIRECT", "effect": effect,
            "principal_selector": None, "actions": [action], "resource_types": [RESOURCE_TYPE],
            "conditions": None, "data_scope": None, "field_projection": None, "module_ids": [],
            "approval_template_id": None, "approval_template_revision": None,
            "source_role_binding_id": None, "source_role_binding_revision": None,
            "source_role_definition_revision": None, "source_permission_id": None,
            "source_scope": copy.deepcopy(SCOPE), "source_revision": "1",
            "source_digest": _digest("omni.foundation.policy-source.v1", {"rule_id": rule_id}),
            "not_before": None, "expires_at": None, "required_features": [],
        }
        item["required_features"] = _canonical_sorted(_derived_rule_features(item))
        return item

    rules = [rule("rule_read", READ_ACTION), rule("rule_fresh", FRESH_ACTION)]
    dependencies = [
        {"scope": {"scope_type": "GLOBAL", "tenant_id": None, "caller_id": None, "scope_key": "global"},
         "revision": "1", "digest": _digest("omni.foundation.policy-source.v1", {"scope": "global"}),
         "rbac_input_digest": _digest("omni.foundation.rbac-input.v1", {"scope": "global"})},
        {"scope": {"scope_type": "TENANT", "tenant_id": TENANT_ID, "caller_id": None, "scope_key": f"tenant:{TENANT_ID}"},
         "revision": "1", "digest": _digest("omni.foundation.policy-source.v1", {"scope": "tenant"}),
         "rbac_input_digest": _digest("omni.foundation.rbac-input.v1", {"scope": "tenant"})},
        {"scope": copy.deepcopy(SCOPE), "revision": "1",
         "digest": _digest("omni.foundation.policy-source.v1", {"scope": "caller"}),
         "rbac_input_digest": _digest("omni.foundation.rbac-input.v1", {"scope": "caller"})},
    ]
    compiler = {"rbac_compiler_owner": "rbac_example", "rbac_compiler_version": "rbac-to-policy.v1", "rbac_compiler_revision": "1"}
    sorted_rules = _canonical_sorted([policy_module._normalize_rule(item, None, clock=lambda: 0.0) for item in rules])
    sorted_descriptors = _canonical_sorted([policy_module._normalize_effective_action(item) for item in descriptors])
    bundle_body = {
        "schema": "omni.foundation.policy-bundle.v1", "contract_version": "1.0", "bundle_id": "bundle-example",
        "scope": copy.deepcopy(SCOPE), "policy_revision": "1", "created_at": ISSUED_AT, "not_before": NOT_BEFORE,
        "valid_until": VALID_UNTIL, "max_stale_ms": MAX_STALE, "default_effect": "DENY",
        "rbac_compiler_owner": "rbac_example", "rbac_compiler_version": "rbac-to-policy.v1",
        "rbac_compiler_revision": "1", "rbac_input_digest": _digest("omni.foundation.rbac-input.v1", {"bundle": "example"}),
        "policy_dependencies": dependencies,
        "composition_digest": _composition_digest(dependencies, compiler, copy.deepcopy(SCOPE)),
        "rules": sorted_rules, "effective_actions": sorted_descriptors,
        "required_features": _bundle_features(sorted_rules, sorted_descriptors),
        "manifest_set_digest": _manifest_set_digest(sorted_rules, sorted_descriptors, None),
    }
    bundle = {
        **bundle_body,
        "content_digest": _digest(POLICY_BUNDLE_DOMAIN, bundle_body),
        "content_signatures": [_jws(content_private, "content-key-1", "omni-policy-bundle+jws", POLICY_BUNDLE_DOMAIN, canonicalize(bundle_body))],
    }

    window = {"not_before": NOT_BEFORE, "valid_until": VALID_UNTIL}
    identity_body = {
        "schema": "omni.foundation.identity-snapshot.v1", "contract_version": "1.0", "scope": copy.deepcopy(SCOPE),
        "identity_revision": "12", "identity_epoch": "3", "issued_at": ISSUED_AT, "not_before": NOT_BEFORE,
        "valid_until": VALID_UNTIL, "max_stale_ms": MAX_STALE,
        "clients": [{"mapping_id": "map_a", "client_id": "client_a", "caller_id": CALLER_ID, "state": "ACTIVE", "revision": "1", **window}],
        "callers": [{"caller_id": CALLER_ID, "state": "ACTIVE", "revision": "1", **window}],
        "users": [{"user_id": USER_ID, "state": "ACTIVE", "revision": "1", **window}],
        "memberships": [{"membership_id": MEMBERSHIP_ID, "user_id": USER_ID, "org_unit_ids": [ORG_UNIT_ID], "state": "ACTIVE", "revision": "1", **window}],
        "org_units": [{"tenant_id": TENANT_ID, "org_unit_id": ORG_UNIT_ID, "state": "ACTIVE", "revision": "1", **window}],
        "sessions": [{"session_id": "sess_a", "session_epoch": "1", "user_id": USER_ID, "caller_id": CALLER_ID, "state": "ACTIVE", "revision": "1", **window}],
        "delegations": [],
    }
    identity = {
        **identity_body,
        "content_digest": _digest(IDENTITY_SNAPSHOT_DOMAIN, identity_body),
        "content_signatures": [_jws(content_private, "content-key-1", "omni-identity-snapshot+jws", IDENTITY_SNAPSHOT_DOMAIN, canonicalize(identity_body))],
    }

    entries = [
        {"subject_type": "MANIFEST", "subject_id": "manifest-" + md[7:], "subject_digest": md, "state": "ACTIVE",
         "revision": "7", **window, "descriptor": copy.deepcopy(manifest)},
        {"subject_type": "WORKLOAD", "subject_id": WORKLOAD_ID, "subject_digest": workload_descriptor["descriptor_digest"],
         "state": "ACTIVE", "revision": "1", **window, "descriptor": copy.deepcopy(workload_descriptor)},
    ]
    subjects = [{"subject_type": e["subject_type"], "subject_id": e["subject_id"], "subject_digest": e["subject_digest"]} for e in entries]
    registration_body = {
        "schema": "omni.foundation.registration-snapshot.v1", "contract_version": "1.0", "scope": copy.deepcopy(SCOPE),
        "registration_revision": "5",
        "coverage": {"requesting_workload_id": WORKLOAD_ID, "required_subjects_digest": registration_coverage_digest(subjects).digest,
                     "policy_manifest_count": 1, "workload_count": 1, "portal_view_count": 0},
        "entries": entries,
    }
    registration = {
        **registration_body,
        "snapshot_digest": _digest(REGISTRATION_SNAPSHOT_DOMAIN, registration_body),
        "signatures": [_jws(attest_private, "attest-key-1", "omni-registration-snapshot+jws", REGISTRATION_SNAPSHOT_DOMAIN, canonicalize(registration_body))],
    }

    revocation_body = {
        "schema": "omni.foundation.revocation.v1", "contract_version": "1.0", "revocation_id": "rev-session-1",
        "scope": copy.deepcopy(SCOPE), "subject_type": "SESSION", "subject_id": "sess_old", "subject_digest": None,
        "subject_revision": None, "subject_epoch": "1", "reason_code": "SESSION_LOGOUT",
        "effective_at": "2026-12-31T11:59:00.000Z", "recorded_at": "2026-12-31T11:59:00.000Z",
        "cursor": "rev:caller:acme:portal:1", "previous_cursor": None,
    }
    revocation = {
        **revocation_body,
        "revocation_digest": _digest(REVOCATION_DOMAIN, revocation_body),
        "signatures": [_jws(content_private, "content-key-1", "omni-revocation+jws", REVOCATION_DOMAIN, canonicalize(revocation_body))],
    }
    page_body = {
        "schema": "omni.foundation.revocation-page.v1", "contract_version": "1.0", "scope": copy.deepcopy(SCOPE),
        "from_cursor": "rev:caller:acme:portal:1", "next_cursor": "rev:caller:acme:portal:1",
        "entries": [revocation], "gap": False,
    }
    page = {
        **page_body,
        "page_digest": _digest(REVOCATION_PAGE_DOMAIN, page_body),
        "signatures": [_jws(content_private, "content-key-1", "omni-revocation-page+jws", REVOCATION_PAGE_DOMAIN, canonicalize(page_body))],
    }
    content = {"policy_bundle": bundle, "trust_bundle": trust_bundle, "identity_snapshot": identity,
               "registration_snapshot": registration, "revocation_page": page}
    head_body = {
        "schema": "omni.foundation.snapshot-head.v1", "contract_version": "1.0", "scope": copy.deepcopy(SCOPE),
        "snapshot_id": "snap-example-1", "identity_revision": "12", "identity_epoch": "3", "policy_revision": "1",
        "policy_head_revision": "7", "policy_dependencies": copy.deepcopy(bundle["policy_dependencies"]),
        "policy_composition_digest": bundle["composition_digest"], "trust_revision": "7",
        "registration_revision": "5", "registration_snapshot_digest": registration["snapshot_digest"],
        "revocation_cursor": "rev:caller:acme:portal:1", "manifest_set_digest": bundle["manifest_set_digest"],
        "snapshot_digest": _digest(SNAPSHOT_CONTENT_DOMAIN, content),
    }
    head = {
        **head_body,
        "head_digest": _digest(SNAPSHOT_HEAD_DOMAIN, head_body),
        "head_signatures": [_jws(attest_private, "attest-key-1", "omni-snapshot-head+jws", SNAPSHOT_HEAD_DOMAIN, canonicalize(head_body))],
    }
    return {
        "pin": pin, "trust": trust_bundle, "manifest": manifest, "content": content, "head": head,
        "content_private": content_private, "attest_private": attest_private, "context_private": context_private,
        "context_jwk": _jwk(context_private), "workload_descriptor": workload_descriptor,
        "manifest_digest": md, "bundle": bundle, "registration": registration,
    }


class _ExampleSource:
    """Minimal test-only PolicySnapshotSource returning the in-memory fixture."""

    production_backed = False

    def __init__(self, materials: dict[str, Any]) -> None:
        self.materials = materials
        self.attest_requests: list[dict[str, Any]] = []
        self._serial = 0
        self._last_issued_at: datetime | None = None

    def _attestation(self, request: Mapping[str, Any]) -> dict[str, Any]:
        self._serial += 1
        issued_at = f"2026-12-31T11:59:30.{self._serial:03d}Z"
        content = self.materials["content"]
        head = self.materials["head"]
        body = {
            "schema": "omni.foundation.policy-attestation.v1", "contract_version": "1.0",
            "attestation_id": f"att-example-{self._serial}", "snapshot_id": request["snapshot_id"],
            "scope": copy.deepcopy(head["scope"]), "issued_at": issued_at, "not_before": issued_at,
            "valid_until": VALID_UNTIL, "max_stale_ms": MAX_STALE,
            "content_digest": _digest(SNAPSHOT_CONTENT_DOMAIN, content), "component_digests": component_digests(content),
            "head": copy.deepcopy(head), "request_id": request["request_id"], "workload_id": request["workload_id"],
            "nonce": request["nonce"], "request_digest": _digest(ATTESTATION_REQUEST_DOMAIN, request),
        }
        return {
            **body, "attestation_digest": _digest(POLICY_ATTESTATION_DOMAIN, body),
            "signatures": [_jws(self.materials["attest_private"], "attest-key-1", "omni-policy-attestation+jws",
                                POLICY_ATTESTATION_DOMAIN, canonicalize(body), extra={"attestation_id": body["attestation_id"]})],
        }

    async def bootstrap(self, request: Mapping[str, Any], *, deadline: Deadline, cancellation: Cancellation) -> dict[str, Any]:
        self.attest_requests.append(copy.deepcopy(dict(request)))
        head = self.materials["head"]
        content = self.materials["content"]
        trust = self.materials["trust"]
        pseudo = {
            "schema": "omni.foundation.attestation-request.v1", "contract_version": "1.0",
            "snapshot_id": head["snapshot_id"], "workload_id": request["workload_id"],
            "request_id": request["request_id"], "nonce": request["nonce"], "known_content_digest": head["snapshot_digest"],
        }
        attestation = self._attestation(pseudo)
        body = {
            "schema": "omni.foundation.bootstrap-response.v1", "contract_version": "1.0",
            "request_id": request["request_id"], "request_digest": _digest(BOOTSTRAP_REQUEST_DOMAIN, request),
            "nonce": request["nonce"], "workload_id": request["workload_id"], "trust_bundle": copy.deepcopy(trust),
            "snapshot_head": copy.deepcopy(head), "snapshot_content": copy.deepcopy(content),
            "policy_attestation": attestation, "sdk_min_version": "0.1.0", "issued_at": ISSUED_AT, "valid_until": VALID_UNTIL,
        }
        response_digest = _digest(BOOTSTRAP_RESPONSE_DOMAIN, body)
        signature = _jws(self.materials["content_private"], "content-key-1", "omni-bootstrap-response+jws", None,
                         response_digest.encode("ascii"), extra={"response_digest": response_digest})
        return {**body, "response_digest": response_digest, "signatures": [signature]}

    async def head(self, scope: Mapping[str, Any], *, deadline: Deadline, cancellation: Cancellation) -> dict[str, Any]:
        return copy.deepcopy(self.materials["head"])

    async def snapshot(self, snapshot_id: str, *, deadline: Deadline, cancellation: Cancellation) -> dict[str, Any]:
        return copy.deepcopy(self.materials["content"])

    async def attest(self, request: Mapping[str, Any], *, deadline: Deadline, cancellation: Cancellation) -> dict[str, Any]:
        self.attest_requests.append(copy.deepcopy(dict(request)))
        return self._attestation(request)

    async def revocations(self, cursor: str | None, limit: int, *, deadline: Deadline, cancellation: Cancellation) -> dict[str, Any]:
        return copy.deepcopy(self.materials["content"]["revocation_page"])


def _verified_context(materials: dict[str, Any], action: str) -> tuple[Any, dict[str, Any]]:
    head = materials["head"]
    bundle = materials["bundle"]
    descriptor = next(item for item in bundle["effective_actions"] if item["action"] == action)
    resource_descriptor = materials["manifest"]["resources"][0]
    facts = {"resource_id": "doc_1", "version": "1", "attributes": {"document_id": "doc_1"}}
    facts_digest = validate_resource_facts(facts, resource_descriptor=resource_descriptor).digest
    scope = {
        "schema": "omni.foundation.authorization-scope.v1", "contract_version": "1.0", "action": action,
        "resource": {"resource_type": RESOURCE_TYPE, "selector": {"kind": "COLLECTION", "resource_instance_digest": None}},
        "data_scope": None, "data_scope_digest": None, "field_projection": None, "field_projection_digest": None,
        "effective_freshness_class": descriptor["effective_category"],
        "approval_required": descriptor["effective_category"] == "CRITICAL_APPROVAL",
        "not_after": VALID_UNTIL, "operation_digest": "sha256:" + "2" * 64,
        "request_payload_digest": "sha256:" + "3" * 64, "resource_attribute_digest": facts_digest,
        "parent_scope_digest": None,
    }
    validate_authorization_scope(scope, effective_action=descriptor, resource_descriptor=resource_descriptor,
                                 declared_fields=["document_id"])
    principal = {
        "schema": "omni.foundation.principal-context.v1", "contract_version": "1.0", "tenant_id": TENANT_ID,
        "caller_id": CALLER_ID, "actor_kind": "END_USER",
        "client": {"client_id": "client_a", "mapping_id": "map_a"},
        "end_user": {"user_id": USER_ID, "membership_id": MEMBERSHIP_ID, "org_unit_ids": [ORG_UNIT_ID]},
        "extensions": {},
    }
    execution = {
        "schema": "omni.foundation.execution-context.v1", "contract_version": "1.0",
        "principal_digest": principal_context_digest(principal),
        "session": {"session_id": "sess_a", "session_epoch": "1", "session_revision": "1", "state": "ACTIVE"},
        "delegation": None,
        "assertion_reference": {"actor_issuer": "https://issuer.example.com",
                                "actor_issuer_key_thumbprint": public_key_thumbprint(materials["context_jwk"]),
                                "assertion_digest": "sha256:" + "9" * 64},
        "identity_revision": "12", "identity_epoch": "3", "extensions": {},
    }
    actor = {
        "schema": "omni.foundation.actor-context.v1", "contract_version": "1.0", "principal": principal,
        "execution": execution, "principal_digest": execution["principal_digest"],
        "execution_context_digest": execution_context_digest(execution),
    }
    iat = int(parse_snapshot_time(NOW).timestamp())
    payload = {
        "schema": "omni.foundation.context-envelope.v1", "iss": "https://issuer.example.com", "sub": WORKLOAD_ID,
        "aud": "https://api.example.com", "iat": iat, "nbf": iat, "exp": iat + 120,
        "not_after": "2026-12-31T12:02:00.000Z", "jti": "ctx_jti_example", "actor": actor,
        "assertion_digest": execution["assertion_reference"]["assertion_digest"], "authorization_scope": scope,
        "request_binding": build_request_binding(method="POST", uri="https://api.example.com/documents/doc_1",
                                                   body=HTTPBody.create(b""), semantic_headers={},
                                                   operation_digest=scope["operation_digest"]),
        "policy_revision": head["policy_revision"], "trust_revision": head["trust_revision"],
        "identity_revision": "12", "fence_epoch": None, "hop": 0, "parent_envelope_digest": None,
        "traceparent": "00-" + "1" * 32 + "-" + "2" * 16 + "-01", "extensions": {},
    }
    wire = sign_context_envelope(payload, private_key_jwk=_private_jwk(materials["context_private"]), kid="ctx-key-1")

    class _TrustView:
        def get_context_envelope_key(self, kid: str, *, issuer: str, workload_id: str, effective_now: datetime) -> Mapping[str, str]:
            return dict(materials["context_jwk"])

    context = verify_context_envelope(
        wire, trust_view=_TrustView(), effective_action=descriptor, resource_descriptor=resource_descriptor,
        declared_fields=["document_id"], expected_issuer="https://issuer.example.com",
        expected_workload_id=WORKLOAD_ID, expected_audience="https://api.example.com",
        effective_now=parse_snapshot_time(NOW),
    )
    invocation = {
        "action": action, "resource": copy.deepcopy(scope["resource"]), "resource_facts": facts,
        "operation_digest": scope["operation_digest"], "request_payload_digest": scope["request_payload_digest"],
        "field_projection": None,
    }
    return context, invocation


async def main() -> dict[str, Any]:
    materials = _build_materials()
    clock_wall = parse_snapshot_time(NOW)

    class _Clock:
        def wall_time(self) -> datetime:
            return clock_wall

        def monotonic(self) -> int:
            return 10_000_000_000

    _ = _Clock
    from dataclasses import dataclass as _dataclass
    from datetime import timedelta as _timedelta

    class ManualClock:
        def __init__(self) -> None:
            self.wall = parse_snapshot_time(NOW)
            self.mono = 10_000_000_000

        def wall_time(self) -> datetime:
            return self.wall

        def monotonic(self) -> int:
            return self.mono

        def advance(self, milliseconds: int) -> None:
            self.wall += _timedelta(milliseconds=milliseconds)
            self.mono += milliseconds * 1_000_000

    @_dataclass
    class FakeKeyProvider:
        binding: PortBinding
        purposes: frozenset = frozenset({KeyPurpose.CONTEXT_ENVELOPE})
        production_backed: bool = False

        async def sign(self, key_ref: str, payload: bytes, purpose: KeyPurpose, *, deadline: Deadline, cancellation: Cancellation):
            raise ContractError("invalid_request", "example key provider does not sign")

        async def public_metadata(self, key_ref: str, *, deadline: Deadline, cancellation: Cancellation):
            raise ContractError("invalid_request", "example key provider has no metadata")

    @_dataclass
    class FakeReplayStore:
        binding: PortBinding
        production_backed: bool = False
        persistent_cross_instance: bool = False
        atomic: bool = False

        async def consume(self, *args, **kwargs):
            raise ContractError("invalid_request", "example replay store is unused")

    @_dataclass
    class FakeHttpTransport:
        binding: PortBinding
        purposes: frozenset = frozenset(EndpointPurpose)
        production_backed: bool = False

        async def send(self, *args, **kwargs):
            raise ContractError("invalid_request", "example transport is unused")

    @_dataclass
    class FakeSnapshotStore:
        binding: PortBinding
        production_backed: bool = False
        persistent: bool = False
        atomic_compare_and_save: bool = False
        bundle: VerifiedMaterialBundle | None = None

        async def load(self, *, deadline: Deadline, cancellation: Cancellation):
            return self.bundle

        async def compare_and_save(self, expected, bundle: VerifiedMaterialBundle, *, deadline: Deadline, cancellation: Cancellation):
            current = self.bundle.watermark if self.bundle is not None else None
            if expected != current:
                raise ContractError("revision_conflict", "example compare-and-save expected watermark is stale")
            ensure_watermark_not_lower(current, bundle.watermark)
            self.bundle = bundle
            return bundle.watermark

    clock = ManualClock()
    binding = PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID)
    store = FakeSnapshotStore(binding)
    source = _ExampleSource(materials)
    material_config = PolicyMaterialConfig(
        service_id=SERVICE_ID, workload_id=WORKLOAD_ID, trust_domain=TRUST_DOMAIN, snapshot_scope=SCOPE,
        source=source, snapshot_store=store, clock=clock,
    )
    authority = PolicySnapshotAuthority(material_config)
    config = SdkConfig.for_tests_only(
        service_id=SERVICE_ID, workload_id=WORKLOAD_ID, manifest_bytes=canonicalize(materials["manifest"]),
        manifest_source_version=materials["manifest"]["manifest_revision"],
        core_endpoints=(
            CoreEndpoint(EndpointPurpose.BOOTSTRAP, "https://core.example.test/bootstrap"),
            CoreEndpoint(EndpointPurpose.ATTESTATION, "https://core.example.test/attest"),
            CoreEndpoint(EndpointPurpose.SNAPSHOT, "https://core.example.test/snapshot"),
        ),
        required_capabilities=frozenset(materials["manifest"]["required_capabilities"]),
        required_key_purposes=frozenset({KeyPurpose.CONTEXT_ENVELOPE}),
        trust_domain=TRUST_DOMAIN, root_pin=materials["pin"], min_trust_revision=1, trust_epoch=1,
        clock=clock, key_provider=FakeKeyProvider(binding), snapshot_store=store,
        replay_store=FakeReplayStore(binding), http_transport=FakeHttpTransport(binding),
        bootstrap_authority=authority,
        http_limits=HttpLimits(50, 100, 100, 100, 300, 1_000_000, 1_000_000),
        limits=RuntimeLimits(1_000, 1_000, 60_000, 1, 1, 1_000_000, 2, 4),
    )
    runtime = Runtime(config)
    refresher = PolicyRefresher(runtime)
    await runtime.bootstrap()
    material_source = refresher.material_source
    pep = LocalPep(material_source)
    read_context, read_invocation = _verified_context(materials, READ_ACTION)
    read = pep.authorize(read_context, read_invocation)
    fresh_context, fresh_invocation = _verified_context(materials, FRESH_ACTION)
    fresh = pep.authorize(fresh_context, fresh_invocation)
    first = material_source.current()
    report = await refresher.refresh_now("example")
    second = material_source.current()
    await refresher.close(100)
    assert first is not None and second is not None
    return {
        "runtime_state_after_bootstrap": "READY",
        "local_read_decision": read.to_mapping(),
        "fresh_sensitive_decision": fresh.to_mapping(),
        "refresh_outcome": report.outcome,
        "refresh_attestation_advanced": second.attestation_id != first.attestation_id,
        "test_only_fixture": True,
        "REAL_FOUNDATION_ONLINE_ATTESTATION": "UNCOVERED",
        "REAL_PLATFORM_INTEROP": "UNCOVERED",
        "PRODUCTION_KMS": "UNCOVERED",
        "FULL_PROVENANCE_CONTEXT": "UNCOVERED",
        "FRESH_FACTS": "UNCOVERED",
    }


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main()), indent=2, sort_keys=True, default=str))
