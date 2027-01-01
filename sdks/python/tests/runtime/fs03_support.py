"""FS-03 test support: real Ed25519 signed fixtures and a fake PolicySnapshotSource.

Every key, JWS and snapshot here is generated at test time from fixed test-only
seeds. Nothing in this module is a production adapter; the real Foundation
online bootstrap/attestation/Keycloak/Postgres interoperability stays UNCOVERED.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import itertools
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from foundation_sdk import (
    BootstrapTrustPin,
    SnapshotWatermark,
    VerifiedMaterialBundle,
    Cancellation,
    ContractError,
    CoreEndpoint,
    Deadline,
    EndpointPurpose,
    HttpLimits,
    HTTPBody,
    KeyPurpose,
    PortBinding,
    RuntimeLimits,
    Runtime,
    SdkConfig,
    build_request_binding,
    canonicalize,
    execution_context_digest,
    field_projection_digest,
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
from foundation_sdk.contract import descriptor_digest
from foundation_sdk.manifest import effective_action_digest, manifest_digest, manifest_preimage
from foundation_sdk.policy import (
    _bundle_features,
    _canonical_sorted,
    _composition_digest,
    _derived_rule_features,
    _manifest_set_digest,
)
from foundation_sdk.runtime import (
    LocalPep,
    PolicyMaterialConfig,
    PolicyRecoveryCheckpoint,
    PolicyRefresher,
    PolicySnapshotAuthority,
    RuntimePolicyMaterialSource,
)
from foundation_sdk.runtime.policy_materials import BOOTSTRAP_RESPONSE_TYP
from foundation_sdk.snapshot import (
    ATTESTATION_REQUEST_DOMAIN,
    BOOTSTRAP_REQUEST_DOMAIN,
    BOOTSTRAP_RESPONSE_DOMAIN,
    IDENTITY_SNAPSHOT_DOMAIN,
    POLICY_ATTESTATION_DOMAIN,
    POLICY_ATTESTATION_TYP,
    POLICY_BUNDLE_DOMAIN,
    POLICY_BUNDLE_TYP,
    REGISTRATION_SNAPSHOT_DOMAIN,
    REGISTRATION_SNAPSHOT_TYP,
    REVOCATION_DOMAIN,
    REVOCATION_PAGE_DOMAIN,
    REVOCATION_PAGE_TYP,
    REVOCATION_TYP,
    SNAPSHOT_CONTENT_DOMAIN,
    SNAPSHOT_HEAD_DOMAIN,
    SNAPSHOT_HEAD_TYP,
    TRUST_BUNDLE_DOMAIN,
    TRUST_BUNDLE_TYP,
    component_digests,
    domain_separated_digest,
    parse_snapshot_time as snapshot_time,
    registration_coverage_digest,
)

from .support import (
    MANIFEST as BASE_MANIFEST,
    FakeHttpTransport,
    FakeKeyProvider,
    FakeReplayStore,
    FakeSnapshotStore,
    ManualClock,
)

REPOSITORY = __import__("pathlib").Path(__file__).resolve().parents[4]

TRUST_DOMAIN = "trust_fs03"
SERVICE_ID = "docs"
WORKLOAD_ID = "wl_docs"
ISSUER_URL = "https://trust.fs03.test"
CONTENT_KID = "content-key-1"
ATTEST_KID = "attest-key-1"
CONTEXT_KID = "ctx-key-1"
WORKLOAD_KID = "workload-key-1"
ROOT_ID = "root_fs03"
ROOT_REVISION = "3"
TENANT_ID = "acme"
CALLER_ID = "portal"
USER_ID = "user_a"
MEMBERSHIP_ID = "mem_a"
ORG_UNIT_ID = "unit_a"
ORG_UNIT_ID_2 = "unit_b"
CLIENT_ID = "client_a"
MAPPING_ID = "map_a"
SESSION_ID = "sess_a"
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
FOLDER_ACTION = "urn:omni:action:acme.docs:list-folders"
RESOURCE_TYPE = "urn:omni:resource:acme.docs:document"
FOLDER_RESOURCE_TYPE = "urn:omni:resource:acme.docs:folder"
OA_CAPABILITY = "urn:omni:capability:foundation:approval.grant"
APPROVAL_TEMPLATE_ID = "approval-template-1"
APPROVAL_TEMPLATE_REVISION = "1"

RESOURCE_FACTS_ATTRIBUTES = {
    "document_id": "doc_1",
    "owner_id": USER_ID,
    "tags": ["alpha", "beta"],
    "risk_score": 1,
}
FOLDER_RESOURCE_FACTS_ATTRIBUTES = {"folder_id": "folder_1", "owner_id": USER_ID}
OPERATION_DIGEST = "sha256:" + "2" * 64
PAYLOAD_DIGEST = "sha256:" + "3" * 64
INSTANCE_DIGEST = "sha256:" + "4" * 64
TRACEPARENT = "00-" + "1" * 32 + "-" + "2" * 16 + "-01"
AUDIENCE = "https://api.example.com"
WORKLOAD_ISSUER = "https://issuer.example.com"

NOW_STR = "2026-12-31T12:00:00.000Z"
NOW = snapshot_time(NOW_STR)
BASE_NOT_BEFORE = "2026-12-31T11:00:00.000Z"
BASE_VALID_UNTIL = "2026-12-31T12:02:00.000Z"
BASE_ISSUED_AT = "2026-12-31T11:59:30.000Z"
BASE_RECORDED_AT = "2026-12-31T11:59:00.000Z"
BASE_ENVELOPE_NOT_AFTER = "2026-12-31T12:00:50.000Z"
BASE_SCOPE_NOT_AFTER = "2026-12-31T12:00:45.000Z"
BASE_POLICY_NOT_AFTER = "2026-12-31T12:05:00.000Z"
MAX_STALE = 300_000

DIGEST_ONE = "sha256:" + "1" * 64
DIGEST_TWO = "sha256:" + "2" * 64
_ATTESTATION_COUNTER = itertools.count(1)


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode_base64url_for_tests(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _private_key(label: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode("utf-8")).digest())


def _public_jwk(private: Ed25519PrivateKey) -> dict[str, str]:
    raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "x": _b64u(raw)}


def _private_jwk(private: Ed25519PrivateKey) -> dict[str, str]:
    jwk = _public_jwk(private)
    jwk["d"] = _b64u(private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
    return jwk


ROOT_PRIVATE = _private_key("fs03-root-key-v1")
CONTENT_PRIVATE = _private_key("fs03-content-key-v1")
ATTEST_PRIVATE = _private_key("fs03-attest-key-v1")
WORKLOAD_PRIVATE = _private_key("fs03-workload-key-v1")
CONTEXT_PRIVATE = _private_key("fs03-context-envelope-key-v1")

ROOT_JWK = _public_jwk(ROOT_PRIVATE)
CONTENT_JWK = _public_jwk(CONTENT_PRIVATE)
ATTEST_JWK = _public_jwk(ATTEST_PRIVATE)
WORKLOAD_JWK = _public_jwk(WORKLOAD_PRIVATE)
CONTEXT_JWK = _public_jwk(CONTEXT_PRIVATE)
WORKLOAD_THUMBPRINT = public_key_thumbprint(WORKLOAD_JWK)
CONTEXT_THUMBPRINT = public_key_thumbprint(CONTEXT_JWK)
ROOT_THUMBPRINT = public_key_thumbprint(ROOT_JWK)


def _jws(
    private: Ed25519PrivateKey,
    kid: str,
    typ: str,
    domain: str | None,
    payload: bytes,
    extra: Mapping[str, Any] | None = None,
) -> str:
    header: dict[str, Any] = {
        "alg": "EdDSA",
        "kid": kid,
        "typ": typ,
        "contract_version": "1.0",
    }
    if domain is not None:
        header["digest_domain"] = domain
    if extra:
        header.update(extra)
    header_segment = _b64u(canonicalize(header))
    payload_segment = _b64u(payload)
    signature = private.sign(f"{header_segment}.{payload_segment}".encode("ascii"))
    return f"{header_segment}.{payload_segment}.{_b64u(signature)}"


def _domain_digest(domain: str, value: Any) -> str:
    return domain_separated_digest(domain, value)


def wire_time(value: datetime) -> str:
    aware = value.astimezone(timezone.utc)
    return aware.strftime("%Y-%m-%dT%H:%M:%S.") + f"{aware.microsecond // 1000:03d}Z"


# --------------------------------------------------------------------------- #
# Building blocks
# --------------------------------------------------------------------------- #
ROOT_USAGES = ["CONTENT", "ATTESTATION"]


def root_digest_for(root_id: str, public_jwk: Mapping[str, str], usages: Sequence[str] = ROOT_USAGES) -> str:
    return trust_root_digest(
        {
            "trust_domain": TRUST_DOMAIN,
            "root_id": root_id,
            "usages": list(usages),
            "public_key_jwk": dict(public_jwk),
        }
    )


def root_record(
    *,
    root_id: str = ROOT_ID,
    public_jwk: Mapping[str, str] = ROOT_JWK,
    usages: Sequence[str] = ROOT_USAGES,
    root_revision: str = ROOT_REVISION,
    state: str = "ACTIVE",
    not_before: str = BASE_NOT_BEFORE,
    valid_until: str = BASE_VALID_UNTIL,
) -> dict[str, Any]:
    digest = root_digest_for(root_id, public_jwk, usages)
    return {
        "root_id": root_id,
        "root_revision": root_revision,
        "root_digest": digest,
        "usages": list(usages),
        "public_key_jwk": dict(public_jwk),
        "not_before": not_before,
        "valid_until": valid_until,
        "state": state,
    }


def build_pin() -> BootstrapTrustPin:
    root = root_record()
    return BootstrapTrustPin(
        trust_domain=TRUST_DOMAIN,
        root_id=ROOT_ID,
        min_root_revision=ROOT_REVISION,
        root_digest=root["root_digest"],
        public_key_jwk=dict(ROOT_JWK),
        public_key_thumbprint=ROOT_THUMBPRINT,
    )


def wire_pin(pin: BootstrapTrustPin) -> dict[str, Any]:
    return {
        "trust_domain": pin.trust_domain,
        "root_id": pin.root_id,
        "min_root_revision": pin.min_root_revision,
        "root_digest": pin.root_digest,
        "public_key_jwk": dict(pin.public_key_jwk),
        "public_key_thumbprint": pin.public_key_thumbprint,
    }


def key_record(
    kid: str,
    public_jwk: Mapping[str, str],
    usages: Sequence[str],
    *,
    root_id: str = ROOT_ID,
    state: str = "ACTIVE",
    not_before: str = BASE_NOT_BEFORE,
    valid_until: str = BASE_VALID_UNTIL,
    key_revision: str = "1",
    issuer: str = ISSUER_URL,
) -> dict[str, Any]:
    return {
        "kid": kid,
        "root_id": root_id,
        "issuer": issuer,
        "usages": list(usages),
        "public_key_jwk": dict(public_jwk),
        "not_before": not_before,
        "valid_until": valid_until,
        "state": state,
        "key_revision": key_revision,
    }


def build_rotation_proof(
    *,
    old_root_id: str,
    old_root_revision: str,
    old_root_digest: str,
    old_public_jwk: Mapping[str, str],
    old_private: Ed25519PrivateKey,
    new_root_id: str,
    new_root_revision: str,
    new_root_digest: str,
    new_public_jwk: Mapping[str, str],
    new_private: Ed25519PrivateKey,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "old_root_id": old_root_id,
        "old_root_revision": old_root_revision,
        "old_root_digest": old_root_digest,
        "new_root_id": new_root_id,
        "new_root_revision": new_root_revision,
        "new_root_digest": new_root_digest,
    }
    rotation_digest = _domain_digest("omni.foundation.root-rotation-proof.v1", body)
    payload = canonicalize({**body, "rotation_digest": rotation_digest})
    extra = {"rotation_digest": rotation_digest}
    possession = _jws(
        new_private,
        new_root_id,
        "omni-root-rotation-possession+jws",
        "omni.foundation.root-rotation-proof.v1",
        payload,
        extra=extra,
    )
    approval = _jws(
        old_private,
        old_root_id,
        "omni-root-rotation-approval+jws",
        "omni.foundation.root-rotation-proof.v1",
        payload,
        extra=extra,
    )
    return {
        **body,
        "rotation_digest": rotation_digest,
        "new_root_possession_proof": possession,
        "old_root_signature": approval,
    }


def build_trust_bundle(
    *,
    trust_revision: str = "13",
    issued_at: str = BASE_ISSUED_AT,
    not_before: str = BASE_NOT_BEFORE,
    valid_until: str = BASE_VALID_UNTIL,
    max_stale_ms: int = MAX_STALE,
    keys: Sequence[dict[str, Any]] | None = None,
    roots: Sequence[dict[str, Any]] | None = None,
    root_rotation_proofs: Sequence[dict[str, Any]] = (),
    content_private: Ed25519PrivateKey = CONTENT_PRIVATE,
    content_kid: str = CONTENT_KID,
) -> dict[str, Any]:
    if keys is None:
        keys = [
            key_record(CONTENT_KID, CONTENT_JWK, ["CONTENT"]),
            key_record(ATTEST_KID, ATTEST_JWK, ["ATTESTATION"]),
        ]
    if roots is None:
        roots = [root_record()]
    body = {
        "schema": "omni.foundation.trust-bundle.v1",
        "contract_version": "1.0",
        "trust_domain": TRUST_DOMAIN,
        "trust_scope": "GLOBAL",
        "tenant_id": None,
        "trust_revision": trust_revision,
        "issued_at": issued_at,
        "not_before": not_before,
        "valid_until": valid_until,
        "max_stale_ms": max_stale_ms,
        "roots": list(roots),
        "root_rotation_proofs": list(root_rotation_proofs),
        "keys": list(keys),
        "issuer_trusts": [],
    }
    content_digest = _domain_digest(TRUST_BUNDLE_DOMAIN, body)
    signature = _jws(content_private, content_kid, TRUST_BUNDLE_TYP, TRUST_BUNDLE_DOMAIN, canonicalize(body))
    return {**body, "content_digest": content_digest, "content_signatures": [signature]}


def _action_descriptor(
    action: str,
    declared_category: str,
    *,
    side_effect: bool,
    idempotency_required: bool,
    max_stale_ms: int,
    approval_template_id: str | None = None,
    approval_template_revision: str | None = None,
) -> dict[str, Any]:
    return {
        "action": action,
        "resource_type": RESOURCE_TYPE,
        "declared_category": declared_category,
        "side_effect": side_effect,
        "idempotency_required": idempotency_required,
        "max_stale_ms": max_stale_ms,
        "approval_template_id": approval_template_id,
        "approval_template_revision": approval_template_revision,
        "request_schema": DIGEST_ONE,
    }


def default_manifest_actions() -> list[dict[str, Any]]:
    return [
        _action_descriptor(READ_ACTION, "LOCAL_READ", side_effect=False, idempotency_required=False, max_stale_ms=300_000),
        _action_descriptor(WRITE_ACTION, "LOCAL_WRITE", side_effect=True, idempotency_required=True, max_stale_ms=60_000),
        _action_descriptor(FRESH_ACTION, "FRESH_SENSITIVE", side_effect=True, idempotency_required=True, max_stale_ms=0),
        _action_descriptor(
            APPROVE_ACTION,
            "CRITICAL_APPROVAL",
            side_effect=True,
            idempotency_required=True,
            max_stale_ms=0,
            approval_template_id=APPROVAL_TEMPLATE_ID,
            approval_template_revision=APPROVAL_TEMPLATE_REVISION,
        ),
        _action_descriptor(
            REQUEST_APPROVAL_ACTION,
            "FRESH_SENSITIVE",
            side_effect=True,
            idempotency_required=True,
            max_stale_ms=0,
        ),
    ]


def default_manifest_resources() -> list[dict[str, Any]]:
    return [
        {
            "display_name": "Document",
            "resource_type": RESOURCE_TYPE,
            "attributes": [
                {"name": "document_id", "type": "STRING", "required": True, "sensitive": False},
                {"name": "owner_id", "type": "STRING", "required": True, "sensitive": False},
                {"name": "tags", "type": "STRING_SET", "required": False, "sensitive": False},
                {"name": "risk_score", "type": "NUMBER", "required": False, "sensitive": False},
            ],
            "data_scope_features": [
                "document_id",
                "owner_id",
                "tags",
                "resource-instance-digest-v1",
            ],
        }
    ]


def build_manifest(
    *,
    manifest_revision: str = "7",
    actions: Sequence[dict[str, Any]] | None = None,
    resources: Sequence[dict[str, Any]] | None = None,
    microfrontends: Sequence[dict[str, Any]] | None = None,
    hooks: Sequence[dict[str, Any]] | None = None,
    required_features: Sequence[str] | None = None,
) -> dict[str, Any]:
    manifest = copy.deepcopy(BASE_MANIFEST)
    manifest["manifest_revision"] = manifest_revision
    manifest["events"] = []
    manifest["usage_meters"] = []
    manifest["environment_bindings"] = []
    if hooks is not None:
        manifest["hooks"] = copy.deepcopy(list(hooks))
    manifest["actions"] = copy.deepcopy(list(actions)) if actions is not None else default_manifest_actions()
    manifest["resources"] = (
        copy.deepcopy(list(resources)) if resources is not None else default_manifest_resources()
    )
    if microfrontends is not None:
        manifest["microfrontends"] = copy.deepcopy(list(microfrontends))
    if required_features is not None:
        manifest["required_features"] = list(required_features)
    body = {key: value for key, value in manifest.items() if key not in {"manifest_digest", "signatures"}}
    digest = manifest_digest(body)
    # SDK-local test convention: the Manifest JWS payload is the manifest_digest
    # string so nested snapshot JWS stay within the frozen 16384-byte bound.
    signature = _jws(
        CONTENT_PRIVATE,
        CONTENT_KID,
        "omni-manifest+jws",
        "omni.foundation.manifest.v1",
        digest.encode("ascii"),
    )
    manifest["manifest_digest"] = digest
    manifest["signatures"] = [signature]
    return manifest


def build_workload_descriptor(
    manifest_digest_value: str,
    *,
    registration_revision: str = "4",
    workload_id: str = WORKLOAD_ID,
) -> dict[str, Any]:
    preimage = {
        "schema": "omni.foundation.workload-registration-descriptor.v1",
        "contract_version": "1.0",
        "workload_id": workload_id,
        "registration_revision": registration_revision,
        "manifest_digest": manifest_digest_value,
        "workload_key_thumbprint": WORKLOAD_THUMBPRINT,
    }
    digest = descriptor_digest(preimage)
    body = {**preimage, "descriptor_digest": digest}
    signature = _jws(
        WORKLOAD_PRIVATE,
        WORKLOAD_KID,
        "omni-workload-registration-descriptor+jws",
        "omni.foundation.workload-registration.v1",
        canonicalize(body),
    )
    return {**body, "signatures": [signature]}


def build_identity_snapshot(
    *,
    identity_revision: str = "12",
    identity_epoch: str = "3",
    issued_at: str = BASE_ISSUED_AT,
    not_before: str = BASE_NOT_BEFORE,
    valid_until: str = BASE_VALID_UNTIL,
    max_stale_ms: int = MAX_STALE,
    clients: Sequence[dict[str, Any]] | None = None,
    callers: Sequence[dict[str, Any]] | None = None,
    users: Sequence[dict[str, Any]] | None = None,
    memberships: Sequence[dict[str, Any]] | None = None,
    org_units: Sequence[dict[str, Any]] | None = None,
    sessions: Sequence[dict[str, Any]] | None = None,
    delegations: Sequence[dict[str, Any]] | None = None,
    scope: Mapping[str, Any] = SCOPE,
) -> dict[str, Any]:
    window = {"not_before": not_before, "valid_until": valid_until}

    def record(identifier: str, key: str, **extra: Any) -> dict[str, Any]:
        return {
            key: identifier,
            "state": "ACTIVE",
            "revision": "1",
            **window,
            **extra,
        }

    if clients is None:
        clients = [record(MAPPING_ID, "mapping_id", client_id=CLIENT_ID, caller_id=CALLER_ID)]
    if callers is None:
        callers = [record(CALLER_ID, "caller_id")]
    if users is None:
        users = [record(USER_ID, "user_id")]
    if org_units is None:
        org_units = [
            record(ORG_UNIT_ID, "org_unit_id", tenant_id=TENANT_ID),
            record(ORG_UNIT_ID_2, "org_unit_id", tenant_id=TENANT_ID),
        ]
    if memberships is None:
        memberships = [record(MEMBERSHIP_ID, "membership_id", user_id=USER_ID, org_unit_ids=[ORG_UNIT_ID])]
    if sessions is None:
        sessions = [
            record(
                SESSION_ID,
                "session_id",
                session_epoch="1",
                user_id=USER_ID,
                caller_id=CALLER_ID,
            )
        ]
    if delegations is None:
        delegations = []
    body: dict[str, Any] = {
        "schema": "omni.foundation.identity-snapshot.v1",
        "contract_version": "1.0",
        "scope": copy.deepcopy(dict(scope)),
        "identity_revision": identity_revision,
        "identity_epoch": identity_epoch,
        "issued_at": issued_at,
        "not_before": not_before,
        "valid_until": valid_until,
        "max_stale_ms": max_stale_ms,
        "clients": copy.deepcopy(list(clients)),
        "callers": copy.deepcopy(list(callers)),
        "users": copy.deepcopy(list(users)),
        "memberships": copy.deepcopy(list(memberships)),
        "org_units": copy.deepcopy(list(org_units)),
        "sessions": copy.deepcopy(list(sessions)),
        "delegations": copy.deepcopy(list(delegations)),
    }
    content_digest = _domain_digest(IDENTITY_SNAPSHOT_DOMAIN, body)
    signature = _jws(
        CONTENT_PRIVATE,
        CONTENT_KID,
        "omni-identity-snapshot+jws",
        IDENTITY_SNAPSHOT_DOMAIN,
        canonicalize(body),
    )
    return {**body, "content_digest": content_digest, "content_signatures": [signature]}


# ---- policy expression / DataScope helpers -------------------------------- #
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
    resource_type: str = RESOURCE_TYPE,
    policy_revision: str = "1",
    attribute_schema_digest: str = DIGEST_TWO,
) -> dict[str, Any]:
    normalized = policy_module._normalize_expr(copy.deepcopy(dict(expression)), None, data_scope=True)
    features = _canonical_sorted(policy_module._source_features(normalized))
    body = {
        "scope_id": scope_id,
        "resource_type": resource_type,
        "expression": normalized,
        "required_features": features,
        "attribute_schema_digest": attribute_schema_digest,
        "policy_revision": policy_revision,
    }
    body["scope_digest"] = _domain_digest("omni.foundation.data-scope.v1", body)
    return body


def build_rule(
    rule_id: str,
    *,
    effect: str = "ALLOW",
    actions: Sequence[str],
    resource_types: Sequence[str] = (RESOURCE_TYPE,),
    principal_selector: Mapping[str, Any] | None = None,
    conditions: Mapping[str, Any] | None = None,
    data_scope: Mapping[str, Any] | None = None,
    field_projection: Mapping[str, Any] | None = None,
    module_ids: Sequence[str] = (),
    required_features: Sequence[str] | None = None,
    not_before: str | None = None,
    expires_at: str | None = None,
    source_scope: Mapping[str, Any] = SCOPE,
    rule_revision: str = "1",
    rule_origin: str = "DIRECT",
) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "rule_id": rule_id,
        "rule_revision": rule_revision,
        "rule_origin": rule_origin,
        "effect": effect,
        "principal_selector": copy.deepcopy(dict(principal_selector)) if principal_selector else None,
        "actions": list(actions),
        "resource_types": list(resource_types),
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
    derived = _derived_rule_features(rule)
    rule["required_features"] = (
        _canonical_sorted(derived) if required_features is None else _canonical_sorted(required_features)
    )
    return rule


def build_effective_descriptor(
    action: str,
    *,
    declared_category: str,
    effective_category: str | None = None,
    effective_max_stale_ms: int,
    manifest_digest_value: str,
    effective_revision: str = "1",
    approval_template_id: str | None = None,
    approval_template_revision: str | None = None,
    oa_capability: str | None = None,
    approval_request_action: str | None = None,
    approval_request_field_projection: Mapping[str, Any] | None = None,
    resource_type: str = RESOURCE_TYPE,
) -> dict[str, Any]:
    body: dict[str, Any] = {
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
        "manifest_digest": manifest_digest_value,
        "effective_revision": effective_revision,
        "action_descriptor_digest": "sha256:" + "0" * 64,
    }
    digest = effective_action_digest(body)
    body["action_descriptor_digest"] = digest
    return body


def default_descriptors(manifest_digest_value: str) -> list[dict[str, Any]]:
    return [
        build_effective_descriptor(
            READ_ACTION,
            declared_category="LOCAL_READ",
            effective_max_stale_ms=300_000,
            manifest_digest_value=manifest_digest_value,
        ),
        build_effective_descriptor(
            WRITE_ACTION,
            declared_category="LOCAL_WRITE",
            effective_max_stale_ms=60_000,
            manifest_digest_value=manifest_digest_value,
        ),
        build_effective_descriptor(
            FRESH_ACTION,
            declared_category="FRESH_SENSITIVE",
            effective_max_stale_ms=0,
            manifest_digest_value=manifest_digest_value,
        ),
        build_effective_descriptor(
            APPROVE_ACTION,
            declared_category="CRITICAL_APPROVAL",
            effective_max_stale_ms=0,
            manifest_digest_value=manifest_digest_value,
            approval_template_id=APPROVAL_TEMPLATE_ID,
            approval_template_revision=APPROVAL_TEMPLATE_REVISION,
            oa_capability=OA_CAPABILITY,
            approval_request_action=REQUEST_APPROVAL_ACTION,
            approval_request_field_projection={"fields": ["document_id", "owner_id"]},
        ),
        build_effective_descriptor(
            REQUEST_APPROVAL_ACTION,
            declared_category="FRESH_SENSITIVE",
            effective_max_stale_ms=0,
            manifest_digest_value=manifest_digest_value,
        ),
    ]


def default_rules(*, policy_revision: str = "1") -> list[dict[str, Any]]:
    return [
        build_rule("rule_read", effect="ALLOW", actions=[READ_ACTION]),
        build_rule(
            "rule_write",
            effect="ALLOW",
            actions=[WRITE_ACTION],
            principal_selector={"kind": "ORG_UNIT_ID", "value": ORG_UNIT_ID},
        ),
        build_rule(
            "rule_fresh",
            effect="ALLOW",
            actions=[FRESH_ACTION],
            principal_selector={"kind": "USER_ID", "value": USER_ID},
        ),
        build_rule(
            "rule_approve",
            effect="ALLOW",
            actions=[APPROVE_ACTION],
            principal_selector={"kind": "MEMBERSHIP_ID", "value": MEMBERSHIP_ID},
        ),
        build_rule(
            "rule_request_approval",
            effect="ALLOW",
            actions=[REQUEST_APPROVAL_ACTION],
            principal_selector={"kind": "PRINCIPAL_DIGEST", "value": default_principal_digest()},
        ),
    ]


def default_dependencies(scope: Mapping[str, Any] = SCOPE) -> list[dict[str, Any]]:
    choices = {
        "GLOBAL": GLOBAL_SCOPE,
        "TENANT": TENANT_SCOPE,
        "CALLER": SCOPE,
    }
    order = ["GLOBAL", "TENANT", "CALLER"][: {"GLOBAL": 1, "TENANT": 2, "CALLER": 3}[scope["scope_type"]]]
    dependencies = []
    for layer in order:
        layer_scope = copy.deepcopy(dict(choices[layer]))
        base = f"fs03-dep-{layer.lower()}-v1"
        dependencies.append(
            {
                "scope": layer_scope,
                "revision": "7" if layer == "CALLER" else "1",
                "digest": "sha256:" + hashlib.sha256((base + "-digest").encode()).hexdigest(),
                "rbac_input_digest": "sha256:" + hashlib.sha256((base + "-rbac").encode()).hexdigest(),
            }
        )
    return dependencies


def build_policy_bundle(
    *,
    manifest_digest_value: str,
    rules: Sequence[Mapping[str, Any]] | None = None,
    descriptors: Sequence[Mapping[str, Any]] | None = None,
    policy_revision: str = "1",
    policy_head_revision: str = "7",
    created_at: str = BASE_ISSUED_AT,
    not_before: str = BASE_NOT_BEFORE,
    valid_until: str = BASE_VALID_UNTIL,
    max_stale_ms: int = MAX_STALE,
    scope: Mapping[str, Any] = SCOPE,
    dependencies: Sequence[Mapping[str, Any]] | None = None,
    rbac_compiler_owner: str = "rbac_fs03",
    rbac_compiler_revision: str = "2",
    rbac_compiler_version: str = "rbac-to-policy.v1",
    rbac_input_digest: str = "sha256:" + "a" * 64,
    bundle_id: str = "bundle-fs03",
) -> dict[str, Any]:
    if rules is None:
        rules = default_rules(policy_revision=policy_revision)
    if descriptors is None:
        descriptors = default_descriptors(manifest_digest_value)
    if dependencies is None:
        dependencies = default_dependencies(scope)
    normalized_rules = _canonical_sorted(
        [policy_module._normalize_rule(copy.deepcopy(dict(rule)), None, clock=lambda: 0.0) for rule in rules]
    )
    normalized_descriptors = _canonical_sorted(
        [policy_module._normalize_effective_action(copy.deepcopy(dict(item))) for item in descriptors]
    )
    compiler = {
        "rbac_compiler_owner": rbac_compiler_owner,
        "rbac_compiler_version": rbac_compiler_version,
        "rbac_compiler_revision": rbac_compiler_revision,
    }
    composition_digest = _composition_digest(list(dependencies), compiler, copy.deepcopy(dict(scope)))
    manifest_set_digest = _manifest_set_digest(
        normalized_rules, normalized_descriptors, None
    )
    required_features = _bundle_features(normalized_rules, normalized_descriptors)
    body: dict[str, Any] = {
        "schema": "omni.foundation.policy-bundle.v1",
        "contract_version": "1.0",
        "bundle_id": bundle_id,
        "scope": copy.deepcopy(dict(scope)),
        "policy_revision": policy_revision,
        "created_at": created_at,
        "not_before": not_before,
        "valid_until": valid_until,
        "max_stale_ms": max_stale_ms,
        "default_effect": "DENY",
        "rbac_compiler_owner": rbac_compiler_owner,
        "rbac_compiler_version": rbac_compiler_version,
        "rbac_compiler_revision": rbac_compiler_revision,
        "rbac_input_digest": rbac_input_digest,
        "policy_dependencies": copy.deepcopy(list(dependencies)),
        "composition_digest": composition_digest,
        "rules": normalized_rules,
        "effective_actions": normalized_descriptors,
        "required_features": required_features,
        "manifest_set_digest": manifest_set_digest,
    }
    content_digest = _domain_digest(POLICY_BUNDLE_DOMAIN, body)
    signature = _jws(
        CONTENT_PRIVATE,
        CONTENT_KID,
        POLICY_BUNDLE_TYP,
        POLICY_BUNDLE_DOMAIN,
        canonicalize(body),
    )
    bundle = {**body, "content_digest": content_digest, "content_signatures": [signature]}
    policy_module._policy_bundle_self_validate(bundle, clock=lambda: 0.0)
    return bundle


# ---- registration / revocations ------------------------------------------- #
def build_registration_snapshot(
    *,
    manifest: Mapping[str, Any],
    manifest_digest_value: str,
    workload_descriptor: Mapping[str, Any],
    scope: Mapping[str, Any] = SCOPE,
    registration_revision: str = "9",
    not_before: str = BASE_NOT_BEFORE,
    valid_until: str = BASE_VALID_UNTIL,
    manifest_state: str = "ACTIVE",
    workload_state: str = "ACTIVE",
    view_state: str = "ACTIVE",
    view_revision: str = "1",
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = [
        {
            "subject_type": "MANIFEST",
            "subject_id": "manifest-" + manifest_digest_value[7:],
            "subject_digest": manifest_digest_value,
            "state": manifest_state,
            "revision": str(manifest["manifest_revision"]),
            "not_before": not_before,
            "valid_until": valid_until,
            "descriptor": copy.deepcopy(dict(manifest)),
        },
        {
            "subject_type": "WORKLOAD",
            "subject_id": WORKLOAD_ID,
            "subject_digest": workload_descriptor["descriptor_digest"],
            "state": workload_state,
            "revision": str(workload_descriptor["registration_revision"]),
            "not_before": not_before,
            "valid_until": valid_until,
            "descriptor": copy.deepcopy(dict(workload_descriptor)),
        },
    ]
    view_digests = sorted({item["artifact_digest"] for item in manifest.get("microfrontends", [])})
    views_by_digest = {item["artifact_digest"]: item for item in manifest.get("microfrontends", [])}
    for digest in view_digests:
        entries.append(
            {
                "subject_type": "MICROFRONTEND",
                "subject_id": "view-" + digest[7:],
                "subject_digest": digest,
                "state": view_state,
                "revision": view_revision if view_state == "ACTIVE" else "2",
                "not_before": not_before,
                "valid_until": valid_until,
                "descriptor": copy.deepcopy(views_by_digest[digest]),
            }
        )
    manifest_digests = [manifest_digest_value]
    subjects = [
        {
            "subject_type": entry["subject_type"],
            "subject_id": entry["subject_id"],
            "subject_digest": entry["subject_digest"],
        }
        for entry in entries
    ]
    coverage = {
        "requesting_workload_id": WORKLOAD_ID,
        "required_subjects_digest": registration_coverage_digest(subjects).digest,
        "policy_manifest_count": len(set(manifest_digests)),
        "workload_count": 1,
        "portal_view_count": len(set(view_digests)),
    }
    body = {
        "schema": "omni.foundation.registration-snapshot.v1",
        "contract_version": "1.0",
        "scope": copy.deepcopy(dict(scope)),
        "registration_revision": registration_revision,
        "coverage": coverage,
        "entries": entries,
    }
    snapshot_digest = _domain_digest(REGISTRATION_SNAPSHOT_DOMAIN, body)
    signature = _jws(
        ATTEST_PRIVATE,
        ATTEST_KID,
        REGISTRATION_SNAPSHOT_TYP,
        REGISTRATION_SNAPSHOT_DOMAIN,
        canonicalize(body),
    )
    return {**body, "snapshot_digest": snapshot_digest, "signatures": [signature]}


def build_revocation_entry(
    index: int,
    *,
    scope: Mapping[str, Any] = SCOPE,
    subject_type: str = "SESSION",
    subject_id: str | None = None,
    subject_epoch: str | None = "1",
    recorded_at: str = BASE_RECORDED_AT,
    reason_code: str = "SESSION_LOGOUT",
) -> dict[str, Any]:
    scope_key = scope["scope_key"]
    cursor = f"rev:{scope_key}:{index}"
    previous = None if index == 1 else f"rev:{scope_key}:{index - 1}"
    body: dict[str, Any] = {
        "schema": "omni.foundation.revocation.v1",
        "contract_version": "1.0",
        "revocation_id": f"rev-session-{index}",
        "scope": copy.deepcopy(dict(scope)),
        "subject_type": subject_type,
        "subject_id": subject_id or f"sess_old_{index}",
        "subject_digest": None,
        "subject_revision": None,
        "subject_epoch": subject_epoch if subject_type in {"SESSION", "DELEGATION"} else None,
        "reason_code": reason_code,
        "effective_at": recorded_at,
        "recorded_at": recorded_at,
        "cursor": cursor,
        "previous_cursor": previous,
    }
    digest = _domain_digest(REVOCATION_DOMAIN, body)
    signature = _jws(CONTENT_PRIVATE, CONTENT_KID, REVOCATION_TYP, REVOCATION_DOMAIN, canonicalize(body))
    return {**body, "revocation_digest": digest, "signatures": [signature]}


def build_revocation_page(
    *,
    scope: Mapping[str, Any] = SCOPE,
    entries: Sequence[Mapping[str, Any]] | None = None,
    from_cursor: str | None = None,
    next_cursor: str | None = None,
    gap: bool = False,
) -> dict[str, Any]:
    scope_key = scope["scope_key"]
    if entries is None:
        entries = [build_revocation_entry(1, scope=scope)]
    entry_list = [copy.deepcopy(dict(item)) for item in entries]
    if from_cursor is None:
        from_cursor = entry_list[0]["cursor"] if entry_list else f"rev:{scope_key}:1"
    if next_cursor is None:
        next_cursor = entry_list[-1]["cursor"] if entry_list else from_cursor
    body: dict[str, Any] = {
        "schema": "omni.foundation.revocation-page.v1",
        "contract_version": "1.0",
        "scope": copy.deepcopy(dict(scope)),
        "from_cursor": from_cursor,
        "next_cursor": next_cursor,
        "entries": entry_list,
        "gap": gap,
    }
    page_digest = _domain_digest(REVOCATION_PAGE_DOMAIN, body)
    signature = _jws(CONTENT_PRIVATE, CONTENT_KID, REVOCATION_PAGE_TYP, REVOCATION_PAGE_DOMAIN, canonicalize(body))
    return {**body, "page_digest": page_digest, "signatures": [signature]}


# ---- snapshot head / content / attestations ------------------------------- #
def build_snapshot_content(
    *,
    bundle: Mapping[str, Any],
    trust_bundle: Mapping[str, Any],
    identity_snapshot: Mapping[str, Any],
    registration_snapshot: Mapping[str, Any],
    revocation_page: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "policy_bundle": copy.deepcopy(dict(bundle)),
        "trust_bundle": copy.deepcopy(dict(trust_bundle)),
        "identity_snapshot": copy.deepcopy(dict(identity_snapshot)),
        "registration_snapshot": copy.deepcopy(dict(registration_snapshot)),
        "revocation_page": copy.deepcopy(dict(revocation_page)),
    }


def build_snapshot_head(
    *,
    content: Mapping[str, Any],
    snapshot_id: str,
    identity_revision: str,
    identity_epoch: str,
    policy_revision: str,
    policy_head_revision: str,
    trust_revision: str,
    registration_revision: str,
    scope: Mapping[str, Any] = SCOPE,
) -> dict[str, Any]:
    bundle = content["policy_bundle"]
    registration = content["registration_snapshot"]
    page = content["revocation_page"]
    content_digest = _domain_digest(SNAPSHOT_CONTENT_DOMAIN, content)
    body: dict[str, Any] = {
        "schema": "omni.foundation.snapshot-head.v1",
        "contract_version": "1.0",
        "scope": copy.deepcopy(dict(scope)),
        "snapshot_id": snapshot_id,
        "identity_revision": identity_revision,
        "identity_epoch": identity_epoch,
        "policy_revision": policy_revision,
        "policy_head_revision": policy_head_revision,
        "policy_dependencies": copy.deepcopy(bundle["policy_dependencies"]),
        "policy_composition_digest": bundle["composition_digest"],
        "trust_revision": trust_revision,
        "registration_revision": registration_revision,
        "registration_snapshot_digest": registration["snapshot_digest"],
        "revocation_cursor": page["next_cursor"],
        "manifest_set_digest": bundle["manifest_set_digest"],
        "snapshot_digest": content_digest,
    }
    head_digest = _domain_digest(SNAPSHOT_HEAD_DOMAIN, body)
    signature = _jws(ATTEST_PRIVATE, ATTEST_KID, SNAPSHOT_HEAD_TYP, SNAPSHOT_HEAD_DOMAIN, canonicalize(body))
    return {**body, "head_digest": head_digest, "head_signatures": [signature]}


def build_attestation_request(
    *,
    snapshot_id: str,
    workload_id: str = WORKLOAD_ID,
    request_id: str = "req-att-1",
    nonce: str = "A" * 24,
    known_content_digest: str | None = None,
) -> dict[str, Any]:
    return {
        "schema": "omni.foundation.attestation-request.v1",
        "contract_version": "1.0",
        "snapshot_id": snapshot_id,
        "workload_id": workload_id,
        "request_id": request_id,
        "nonce": nonce,
        "known_content_digest": known_content_digest,
    }


def build_attestation(
    *,
    request: Mapping[str, Any],
    content: Mapping[str, Any],
    head: Mapping[str, Any],
    attestation_id: str,
    issued_at: str,
    valid_until: str,
    max_stale_ms: int = MAX_STALE,
    not_before: str | None = None,
    scope: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema": "omni.foundation.policy-attestation.v1",
        "contract_version": "1.0",
        "attestation_id": attestation_id,
        "snapshot_id": request["snapshot_id"],
        "scope": copy.deepcopy(dict(head["scope"] if scope is None else scope)),
        "issued_at": issued_at,
        "not_before": not_before or issued_at,
        "valid_until": valid_until,
        "max_stale_ms": max_stale_ms,
        "content_digest": _domain_digest(SNAPSHOT_CONTENT_DOMAIN, content),
        "component_digests": component_digests(content),
        "head": copy.deepcopy(dict(head)),
        "request_id": request["request_id"],
        "workload_id": request["workload_id"],
        "nonce": request["nonce"],
        "request_digest": _domain_digest(ATTESTATION_REQUEST_DOMAIN, request),
    }
    attestation_digest = _domain_digest(POLICY_ATTESTATION_DOMAIN, body)
    signature = _jws(
        ATTEST_PRIVATE,
        ATTEST_KID,
        POLICY_ATTESTATION_TYP,
        POLICY_ATTESTATION_DOMAIN,
        canonicalize(body),
        extra={"attestation_id": attestation_id},
    )
    return {**body, "attestation_digest": attestation_digest, "signatures": [signature]}


def build_bootstrap_response(
    *,
    wire_request: Mapping[str, Any],
    content: Mapping[str, Any],
    head: Mapping[str, Any],
    trust_bundle: Mapping[str, Any],
    policy_attestation: Mapping[str, Any],
    issued_at: str = BASE_ISSUED_AT,
    valid_until: str = BASE_VALID_UNTIL,
    sdk_min_version: str = "0.1.0",
    content_private: Ed25519PrivateKey = CONTENT_PRIVATE,
    content_kid: str = CONTENT_KID,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema": "omni.foundation.bootstrap-response.v1",
        "contract_version": "1.0",
        "request_id": wire_request["request_id"],
        "request_digest": _domain_digest(BOOTSTRAP_REQUEST_DOMAIN, wire_request),
        "nonce": wire_request["nonce"],
        "workload_id": wire_request["workload_id"],
        "trust_bundle": copy.deepcopy(dict(trust_bundle)),
        "snapshot_head": copy.deepcopy(dict(head)),
        "snapshot_content": copy.deepcopy(dict(content)),
        "policy_attestation": copy.deepcopy(dict(policy_attestation)),
        "sdk_min_version": sdk_min_version,
        "issued_at": issued_at,
        "valid_until": valid_until,
    }
    response_digest = _domain_digest(BOOTSTRAP_RESPONSE_DOMAIN, body)
    signature = _jws(
        content_private,
        content_kid,
        BOOTSTRAP_RESPONSE_TYP,
        None,
        response_digest.encode("ascii"),
        extra={"response_digest": response_digest},
    )
    return {**body, "response_digest": response_digest, "signatures": [signature]}


def default_principal_digest() -> str:
    return principal_context_digest(default_principal())


def default_principal(*, actor_kind: str = "END_USER") -> dict[str, Any]:
    if actor_kind == "CALLER_ONLY":
        end_user = None
    else:
        end_user = {
            "user_id": USER_ID,
            "membership_id": MEMBERSHIP_ID,
            "org_unit_ids": [ORG_UNIT_ID],
        }
    return {
        "schema": "omni.foundation.principal-context.v1",
        "contract_version": "1.0",
        "tenant_id": TENANT_ID,
        "caller_id": CALLER_ID,
        "actor_kind": actor_kind,
        "client": {"client_id": CLIENT_ID, "mapping_id": MAPPING_ID},
        "end_user": end_user,
        "extensions": {},
    }


def resign_registration_snapshot(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    body = {
        key: copy.deepcopy(value)
        for key, value in snapshot.items()
        if key not in {"snapshot_digest", "signatures"}
    }
    digest = _domain_digest(REGISTRATION_SNAPSHOT_DOMAIN, body)
    signature = _jws(
        ATTEST_PRIVATE,
        ATTEST_KID,
        REGISTRATION_SNAPSHOT_TYP,
        REGISTRATION_SNAPSHOT_DOMAIN,
        canonicalize(body),
    )
    return {**body, "snapshot_digest": digest, "signatures": [signature]}


def resign_bootstrap_response(
    response: Mapping[str, Any],
    *,
    content_private: Ed25519PrivateKey = CONTENT_PRIVATE,
    content_kid: str = CONTENT_KID,
) -> dict[str, Any]:
    body = {
        key: copy.deepcopy(value)
        for key, value in response.items()
        if key not in {"response_digest", "signatures"}
    }
    response_digest = _domain_digest(BOOTSTRAP_RESPONSE_DOMAIN, body)
    signature = _jws(
        content_private,
        content_kid,
        BOOTSTRAP_RESPONSE_TYP,
        None,
        response_digest.encode("ascii"),
        extra={"response_digest": response_digest},
    )
    return {**body, "response_digest": response_digest, "signatures": [signature]}


def resign_policy_bundle(
    bundle: Mapping[str, Any],
    *,
    content_private: Ed25519PrivateKey = CONTENT_PRIVATE,
    content_kid: str = CONTENT_KID,
) -> dict[str, Any]:
    body = {
        key: copy.deepcopy(value)
        for key, value in bundle.items()
        if key not in {"content_digest", "content_signatures"}
    }
    content_digest = _domain_digest(POLICY_BUNDLE_DOMAIN, body)
    signature = _jws(
        content_private,
        content_kid,
        POLICY_BUNDLE_TYP,
        POLICY_BUNDLE_DOMAIN,
        canonicalize(body),
    )
    return {**body, "content_digest": content_digest, "content_signatures": [signature]}


def resign_snapshot_content(
    content: Mapping[str, Any],
    *,
    snapshot_id: str = "snap-1",
    identity_revision: str = "12",
    identity_epoch: str = "3",
    policy_revision: str = "1",
    policy_head_revision: str = "7",
    trust_revision: str = "13",
    registration_revision: str = "9",
) -> tuple[dict[str, Any], dict[str, Any]]:
    content_copy = copy.deepcopy(dict(content))
    head = build_snapshot_head(
        content=content_copy,
        snapshot_id=snapshot_id,
        identity_revision=identity_revision,
        identity_epoch=identity_epoch,
        policy_revision=policy_revision,
        policy_head_revision=policy_head_revision,
        trust_revision=trust_revision,
        registration_revision=registration_revision,
    )
    return content_copy, head


# --------------------------------------------------------------------------- #
# Snapshot fixture
# --------------------------------------------------------------------------- #
@dataclass
class SnapshotFixture:
    clock: ManualClock
    manifest: dict[str, Any]
    manifest_digest: str
    workload_descriptor: dict[str, Any]
    trust_bundle: dict[str, Any]
    identity_snapshot: dict[str, Any]
    bundle: dict[str, Any]
    registration_snapshot: dict[str, Any]
    revocation_page: dict[str, Any]
    content: dict[str, Any]
    head: dict[str, Any]
    pin: BootstrapTrustPin
    snapshot_id: str
    policy_revision: str
    policy_head_revision: str
    identity_revision: str
    identity_epoch: str
    trust_revision: str
    registration_revision: str
    issued_at: str
    valid_until: str
    not_before: str
    max_stale_ms: int
    attestation_serial: int = 0
    next_issued_at: datetime | None = None
    bootstrap_attestation_id: str = "att-boot-1"
    bootstrap_attestation_issued_at: str = BASE_ISSUED_AT

    @property
    def scope(self) -> dict[str, Any]:
        return copy.deepcopy(SCOPE)

    def current_attestation_request(
        self, *, workload_id: str = WORKLOAD_ID, request_id: str = "req-att-1", nonce: str = "A" * 24
    ) -> dict[str, Any]:
        return build_attestation_request(
            snapshot_id=self.head["snapshot_id"],
            workload_id=workload_id,
            request_id=request_id,
            nonce=nonce,
            known_content_digest=self.head["snapshot_digest"],
        )

    def build_attestation_for(
        self,
        request: Mapping[str, Any],
        *,
        attestation_id: str,
        issued_at: str,
        valid_until: str | None = None,
        max_stale_ms: int | None = None,
        not_before: str | None = None,
        head: Mapping[str, Any] | None = None,
        content: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return build_attestation(
            request=request,
            content=content or self.content,
            head=head or self.head,
            attestation_id=attestation_id,
            issued_at=issued_at,
            valid_until=valid_until or self.valid_until,
            max_stale_ms=self.max_stale_ms if max_stale_ms is None else max_stale_ms,
            not_before=not_before,
        )

    def bootstrap_attestation(self, wire_request: Mapping[str, Any]) -> dict[str, Any]:
        pseudo_request = build_attestation_request(
            snapshot_id=self.head["snapshot_id"],
            workload_id=wire_request["workload_id"],
            request_id=wire_request["request_id"],
            nonce=wire_request["nonce"],
            known_content_digest=self.head["snapshot_digest"],
        )
        return self.build_attestation_for(
            pseudo_request,
            attestation_id=self.bootstrap_attestation_id,
            issued_at=self.bootstrap_attestation_issued_at,
        )

    def build_bootstrap_response_for(self, wire_request: Mapping[str, Any]) -> dict[str, Any]:
        return build_bootstrap_response(
            wire_request=wire_request,
            content=self.content,
            head=self.head,
            trust_bundle=self.trust_bundle,
            policy_attestation=self.bootstrap_attestation(wire_request),
            issued_at=self.issued_at,
            valid_until=self.valid_until,
        )


def build_fixture(
    *,
    now_clock: ManualClock | None = None,
    manifest: Mapping[str, Any] | None = None,
    rules: Sequence[Mapping[str, Any]] | None = None,
    descriptors: Sequence[Mapping[str, Any]] | None = None,
    identity_kwargs: Mapping[str, Any] | None = None,
    registration_kwargs: Mapping[str, Any] | None = None,
    revocation_entries: Sequence[Mapping[str, Any]] | None = None,
    revocation_gap: bool = False,
    policy_revision: str = "1",
    policy_head_revision: str = "7",
    identity_revision: str = "12",
    identity_epoch: str = "3",
    trust_revision: str = "13",
    registration_revision: str = "9",
    snapshot_id: str = "snap-1",
    not_before: str = BASE_NOT_BEFORE,
    valid_until: str = BASE_VALID_UNTIL,
    issued_at: str = BASE_ISSUED_AT,
    max_stale_ms: int = MAX_STALE,
    trust_bundle: Mapping[str, Any] | None = None,
    bundle_kwargs: Mapping[str, Any] | None = None,
    bootstrap_attestation_id: str = "att-boot-1",
    bootstrap_attestation_issued_at: str = BASE_ISSUED_AT,
    identity_snapshot: Mapping[str, Any] | None = None,
    registration_snapshot: Mapping[str, Any] | None = None,
    revocation_page: Mapping[str, Any] | None = None,
) -> SnapshotFixture:
    if now_clock is None:
        clock = ManualClock()
        clock.wall = NOW
    else:
        clock = now_clock
    manifest_dict = copy.deepcopy(dict(manifest)) if manifest is not None else build_manifest()
    md = manifest_digest(manifest_dict)
    if manifest_dict.get("manifest_digest") != md:
        raise AssertionError("fixture manifest_digest is not normalized")
    workload_descriptor = build_workload_descriptor(md)
    trust = (
        copy.deepcopy(dict(trust_bundle))
        if trust_bundle is not None
        else build_trust_bundle(
            trust_revision=trust_revision,
            issued_at=issued_at,
            not_before=not_before,
            valid_until=valid_until,
            max_stale_ms=max_stale_ms,
        )
    )
    if identity_snapshot is not None:
        identity = copy.deepcopy(dict(identity_snapshot))
    else:
        identity_kwargs = dict(identity_kwargs or {})
        identity_kwargs.setdefault("identity_revision", identity_revision)
        identity_kwargs.setdefault("identity_epoch", identity_epoch)
        identity_kwargs.setdefault("not_before", not_before)
        identity_kwargs.setdefault("valid_until", valid_until)
        identity_kwargs.setdefault("issued_at", issued_at)
        identity_kwargs.setdefault("max_stale_ms", max_stale_ms)
        identity = build_identity_snapshot(**identity_kwargs)
    bundle_kwargs = dict(bundle_kwargs or {})
    bundle_kwargs.setdefault("manifest_digest_value", md)
    bundle_kwargs.setdefault("rules", rules)
    bundle_kwargs.setdefault("descriptors", descriptors)
    bundle_kwargs.setdefault("policy_revision", policy_revision)
    bundle_kwargs.setdefault("policy_head_revision", policy_head_revision)
    bundle_kwargs.setdefault("not_before", not_before)
    bundle_kwargs.setdefault("valid_until", valid_until)
    bundle_kwargs.setdefault("max_stale_ms", max_stale_ms)
    bundle = build_policy_bundle(**bundle_kwargs)
    if registration_snapshot is not None:
        registration = copy.deepcopy(dict(registration_snapshot))
    else:
        registration_kwargs = dict(registration_kwargs or {})
        registration_kwargs.setdefault("manifest", manifest_dict)
        registration_kwargs.setdefault("manifest_digest_value", md)
        registration_kwargs.setdefault("workload_descriptor", workload_descriptor)
        registration_kwargs.setdefault("registration_revision", registration_revision)
        registration_kwargs.setdefault("not_before", not_before)
        registration_kwargs.setdefault("valid_until", valid_until)
        registration = build_registration_snapshot(**registration_kwargs)
    if revocation_page is not None:
        page = copy.deepcopy(dict(revocation_page))
    else:
        page = build_revocation_page(
            entries=list(revocation_entries) if revocation_entries is not None else None,
            gap=revocation_gap,
        )
    content = build_snapshot_content(
        bundle=bundle,
        trust_bundle=trust,
        identity_snapshot=identity,
        registration_snapshot=registration,
        revocation_page=page,
    )
    head = build_snapshot_head(
        content=content,
        snapshot_id=snapshot_id,
        identity_revision=identity["identity_revision"],
        identity_epoch=identity["identity_epoch"],
        policy_revision=policy_revision,
        policy_head_revision=policy_head_revision,
        trust_revision=trust["trust_revision"],
        registration_revision=registration["registration_revision"],
    )
    fixture = SnapshotFixture(
        clock=clock,
        manifest=manifest_dict,
        manifest_digest=md,
        workload_descriptor=workload_descriptor,
        trust_bundle=trust,
        identity_snapshot=identity,
        bundle=bundle,
        registration_snapshot=registration,
        revocation_page=page,
        content=content,
        head=head,
        pin=build_pin(),
        snapshot_id=snapshot_id,
        policy_revision=policy_revision,
        policy_head_revision=policy_head_revision,
        identity_revision=identity_revision,
        identity_epoch=identity_epoch,
        trust_revision=trust_revision,
        registration_revision=registration_revision,
        issued_at=issued_at,
        valid_until=valid_until,
        not_before=not_before,
        max_stale_ms=max_stale_ms,
        bootstrap_attestation_id=bootstrap_attestation_id,
        bootstrap_attestation_issued_at=bootstrap_attestation_issued_at,
    )
    return fixture


# --------------------------------------------------------------------------- #
# Fake PolicySnapshotSource
# --------------------------------------------------------------------------- #
class FakePolicySnapshotSource:
    """Deterministic test-only PolicySnapshotSource with real Ed25519 signing."""

    production_backed = False

    def __init__(self, fixture: SnapshotFixture) -> None:
        self.fixture = fixture
        self.clock = fixture.clock
        self.calls: list[tuple[str, Any]] = []
        self.bootstrap_requests: list[dict[str, Any]] = []
        self.attest_requests: list[dict[str, Any]] = []
        self.head_requests: list[dict[str, Any]] = []
        self.snapshot_requests: list[str] = []
        self.revocation_requests: list[tuple[str | None, int]] = []
        self.bootstrap_outcomes: list[Any] = []
        self.head_outcomes: list[Any] = []
        self.snapshot_outcomes: list[Any] = []
        self.attest_outcomes: list[Any] = []
        self._serial = 0
        self._last_issued_at: datetime | None = None

    def _resolve(self, outcomes: list[Any], default: Any) -> Any:
        if not outcomes:
            return default
        value = outcomes.pop(0)
        if isinstance(value, BaseException):
            raise value
        if callable(value):
            return value()
        return value

    def _next_attestation(self, request: Mapping[str, Any]) -> dict[str, Any]:
        self._serial = next(_ATTESTATION_COUNTER)
        now = self.clock.wall_time()
        baseline = now - timedelta(seconds=30)
        if self._last_issued_at is not None:
            candidate = self._last_issued_at + timedelta(milliseconds=1)
            issued = candidate if candidate > baseline else baseline
        else:
            issued = baseline
        self._last_issued_at = issued
        return self.fixture.build_attestation_for(
            request,
            attestation_id=f"att-{self._serial}",
            issued_at=wire_time(issued),
            valid_until=self.fixture.valid_until,
            max_stale_ms=self.fixture.max_stale_ms,
        )

    async def bootstrap(
        self,
        request: Mapping[str, Any],
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> dict[str, Any]:
        cancellation.raise_if_cancelled()
        self.calls.append(("bootstrap", copy.deepcopy(dict(request))))
        self.bootstrap_requests.append(copy.deepcopy(dict(request)))
        if self.bootstrap_outcomes:
            return self._resolve(self.bootstrap_outcomes, None)
        return self.fixture.build_bootstrap_response_for(request)

    async def head(
        self,
        scope: Mapping[str, Any],
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> dict[str, Any]:
        cancellation.raise_if_cancelled()
        self.calls.append(("head", copy.deepcopy(dict(scope))))
        self.head_requests.append(copy.deepcopy(dict(scope)))
        if self.head_outcomes:
            return self._resolve(self.head_outcomes, None)
        return copy.deepcopy(self.fixture.head)

    async def snapshot(
        self,
        snapshot_id: str,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> dict[str, Any]:
        cancellation.raise_if_cancelled()
        self.calls.append(("snapshot", snapshot_id))
        self.snapshot_requests.append(snapshot_id)
        if self.snapshot_outcomes:
            return self._resolve(self.snapshot_outcomes, None)
        return copy.deepcopy(self.fixture.content)

    async def attest(
        self,
        request: Mapping[str, Any],
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> dict[str, Any]:
        cancellation.raise_if_cancelled()
        self.calls.append(("attest", copy.deepcopy(dict(request))))
        self.attest_requests.append(copy.deepcopy(dict(request)))
        if self.attest_outcomes:
            return self._resolve(self.attest_outcomes, None)
        return self._next_attestation(request)

    async def revocations(
        self,
        cursor: str | None,
        limit: int,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> dict[str, Any]:
        cancellation.raise_if_cancelled()
        self.calls.append(("revocations", (cursor, limit)))
        self.revocation_requests.append((cursor, limit))
        return build_revocation_page()

    def switch_fixture(self, fixture: SnapshotFixture) -> None:
        self.fixture = fixture
        self.clock = fixture.clock


# --------------------------------------------------------------------------- #
# Runtime harness
# --------------------------------------------------------------------------- #
@dataclass
class Fs03Harness:
    fixture: SnapshotFixture
    runtime: Runtime
    source: FakePolicySnapshotSource
    authority: PolicySnapshotAuthority
    material_config: PolicyMaterialConfig
    store: FakeSnapshotStore
    clock: ManualClock
    material_source: RuntimePolicyMaterialSource
    refresher: PolicyRefresher
    binding: PortBinding

    async def bootstrap(self) -> Runtime:
        return await self.runtime.bootstrap()

    async def refresh(self, reason: str = "test") -> Any:
        return await self.refresher.refresh_now(reason)

    async def close(self, grace: int = 100) -> None:
        await self.refresher.close(grace)


def build_runtime_harness(
    fixture: SnapshotFixture,
    *,
    production: bool = False,
    source: FakePolicySnapshotSource | None = None,
    store: FakeSnapshotStore | None = None,
    config_kwargs: Mapping[str, Any] | None = None,
) -> Fs03Harness:
    clock = fixture.clock
    binding = PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID)
    fixture_source = source or FakePolicySnapshotSource(fixture)
    snapshot_store = store or FakeSnapshotStore(
        binding,
        production_backed=production,
        persistent=production,
        atomic_compare_and_save=production,
    )
    material_config = PolicyMaterialConfig(
        service_id=SERVICE_ID,
        workload_id=WORKLOAD_ID,
        trust_domain=TRUST_DOMAIN,
        snapshot_scope=SCOPE,
        source=fixture_source,
        snapshot_store=snapshot_store,
        clock=clock,
    )
    authority = PolicySnapshotAuthority(material_config)
    manifest_bytes = canonicalize(fixture.manifest)
    kwargs: dict[str, Any] = dict(
        service_id=SERVICE_ID,
        workload_id=WORKLOAD_ID,
        manifest_bytes=manifest_bytes,
        manifest_source_version=fixture.manifest["manifest_revision"],
        core_endpoints=(
            CoreEndpoint(EndpointPurpose.BOOTSTRAP, "https://core.fs03.test/bootstrap"),
            CoreEndpoint(EndpointPurpose.ATTESTATION, "https://core.fs03.test/attest"),
            CoreEndpoint(EndpointPurpose.SNAPSHOT, "https://core.fs03.test/snapshot"),
        ),
        required_capabilities=frozenset(fixture.manifest["required_capabilities"]),
        required_key_purposes=frozenset({KeyPurpose.CONTEXT_ENVELOPE}),
        trust_domain=TRUST_DOMAIN,
        root_pin=fixture.pin,
        min_trust_revision=1,
        trust_epoch=4,
        clock=clock,
        key_provider=FakeKeyProvider(binding, production_backed=production),
        snapshot_store=snapshot_store,
        replay_store=FakeReplayStore(binding, production_backed=production),
        http_transport=FakeHttpTransport(binding, production_backed=production),
        bootstrap_authority=authority,
        http_limits=HttpLimits(50, 100, 100, 100, 300, 1_000_000, 1_000_000),
        limits=RuntimeLimits(
            bootstrap_timeout_ms=1_000,
            refresh_timeout_ms=1_000,
            refresh_interval_ms=60_000,
            max_bootstrap_attempts=1,
            retry_backoff_ms=1,
            max_manifest_bytes=1_000_000,
            max_in_flight=2,
            max_waiters=4,
        ),
    )
    if config_kwargs:
        kwargs.update(dict(config_kwargs))
    config = SdkConfig(**kwargs) if production else SdkConfig.for_tests_only(**kwargs)
    runtime = Runtime(config)
    material_source = RuntimePolicyMaterialSource(runtime)
    refresher = PolicyRefresher(runtime, material_source=material_source)
    return Fs03Harness(
        fixture=fixture,
        runtime=runtime,
        source=fixture_source,
        authority=authority,
        material_config=material_config,
        store=snapshot_store,
        clock=clock,
        material_source=material_source,
        refresher=refresher,
        binding=binding,
    )


# --------------------------------------------------------------------------- #
# VerifiedContext / ActionInvocation builders
# --------------------------------------------------------------------------- #
class _StaticContextTrustView:
    def get_context_envelope_key(
        self, kid: str, *, issuer: str, workload_id: str, effective_now: datetime
    ) -> Any:
        if kid != CONTEXT_KID:
            raise ContractError("unauthenticated", "unknown context envelope kid")
        return dict(CONTEXT_JWK)


def build_actor_context(
    fixture: SnapshotFixture,
    *,
    actor_kind: str = "END_USER",
    principal_overrides: Mapping[str, Any] | None = None,
    session: Mapping[str, Any] | None | bool = True,
    assertion_reference: Mapping[str, Any] | None | bool = True,
) -> dict[str, Any]:
    principal = default_principal(actor_kind=actor_kind)
    if principal_overrides:
        for key, value in principal_overrides.items():
            if key == "end_user" and isinstance(value, Mapping) and principal["end_user"] is not None:
                principal["end_user"].update(value)
            elif key == "client" and isinstance(value, Mapping):
                principal["client"].update(value)
            else:
                principal[key] = value
    principal_digest = principal_context_digest(principal)
    if actor_kind == "CALLER_ONLY":
        session_value = None if session is True else session
        reference_value = None if assertion_reference is True else assertion_reference
    else:
        session_value = (
            {
                "session_id": SESSION_ID,
                "session_epoch": "1",
                "session_revision": "1",
                "state": "ACTIVE",
            }
            if session is True
            else session
        )
        reference_value = (
            {
                "actor_issuer": WORKLOAD_ISSUER,
                "actor_issuer_key_thumbprint": CONTEXT_THUMBPRINT,
                "assertion_digest": "sha256:" + "9" * 64,
            }
            if assertion_reference is True
            else assertion_reference
        )
    execution = {
        "schema": "omni.foundation.execution-context.v1",
        "contract_version": "1.0",
        "principal_digest": principal_digest,
        "session": session_value,
        "delegation": None,
        "assertion_reference": reference_value,
        "identity_revision": fixture.identity_revision,
        "identity_epoch": fixture.identity_epoch,
        "extensions": {},
    }
    return {
        "schema": "omni.foundation.actor-context.v1",
        "contract_version": "1.0",
        "principal": principal,
        "execution": execution,
        "principal_digest": principal_digest,
        "execution_context_digest": execution_context_digest(execution),
    }


def build_authorization_scope(
    fixture: SnapshotFixture,
    *,
    action: str,
    resource_facts: Mapping[str, Any],
    resource_descriptor: Mapping[str, Any],
    field_projection: Mapping[str, Any] | None = None,
    data_scope: Mapping[str, Any] | None = None,
    not_after: str | None = None,
    operation_digest: str = OPERATION_DIGEST,
    request_payload_digest: str = PAYLOAD_DIGEST,
    effective_freshness_class: str | None = None,
    approval_required: bool | None = None,
    selector_kind: str = "COLLECTION",
    resource_instance_digest: str | None = None,
) -> dict[str, Any]:
    descriptor = fixture.bundle_descriptor(action)
    facts = validate_resource_facts(resource_facts, resource_descriptor=resource_descriptor)
    if selector_kind == "INSTANCE" and resource_instance_digest is None:
        resource_instance_digest = INSTANCE_DIGEST
    class_name = effective_freshness_class or descriptor["effective_category"]
    approval = (
        descriptor["effective_category"] == "CRITICAL_APPROVAL"
        if approval_required is None
        else approval_required
    )
    scope: dict[str, Any] = {
        "schema": "omni.foundation.authorization-scope.v1",
        "contract_version": "1.0",
        "action": action,
        "resource": {
            "resource_type": descriptor["resource_type"],
            "selector": {
                "kind": selector_kind,
                "resource_instance_digest": resource_instance_digest if selector_kind == "INSTANCE" else None,
            },
        },
        "data_scope": copy.deepcopy(dict(data_scope)) if data_scope is not None else None,
        "data_scope_digest": None if data_scope is None else data_scope["scope_digest"],
        "field_projection": copy.deepcopy(dict(field_projection)) if field_projection is not None else None,
        "field_projection_digest": (
            None if field_projection is None else field_projection_digest(field_projection)
        ),
        "effective_freshness_class": class_name,
        "approval_required": approval,
        "not_after": not_after or BASE_SCOPE_NOT_AFTER,
        "operation_digest": operation_digest,
        "request_payload_digest": request_payload_digest,
        "resource_attribute_digest": facts.digest,
        "parent_scope_digest": None,
    }
    validate_authorization_scope(
        scope,
        effective_action=descriptor,
        resource_descriptor=resource_descriptor,
        declared_fields=[attribute["name"] for attribute in resource_descriptor["attributes"]],
        expected_resource_instance_digest=(
            resource_instance_digest if selector_kind == "INSTANCE" else None
        ),
    )
    return scope


def build_verified_context(
    fixture: SnapshotFixture,
    *,
    action: str = READ_ACTION,
    resource_type: str = RESOURCE_TYPE,
    resource_facts: Mapping[str, Any] | None = None,
    principal_overrides: Mapping[str, Any] | None = None,
    actor_kind: str = "END_USER",
    with_session: bool = True,
    with_assertion: bool = True,
    data_scope: Mapping[str, Any] | None = None,
    field_projection: Mapping[str, Any] | None = None,
    invocation_field_projection: Mapping[str, Any] | None = None,
    invocation_resource_facts: Mapping[str, Any] | None = None,
    invocation_overrides: Mapping[str, Any] | None = None,
    scope_overrides: Mapping[str, Any] | None = None,
    effective_freshness_class: str | None = None,
    approval_required: bool | None = None,
    selector_kind: str = "COLLECTION",
    effective_now: datetime | None = None,
    scope_not_after: str | None = None,
    envelope_not_after: str | None = None,
    sign_key: Ed25519PrivateKey = CONTEXT_PRIVATE,
    sign_kid: str = CONTEXT_KID,
) -> tuple[Any, dict[str, Any]]:
    """Return a genuinely verified VerifiedContext and its matching ActionInvocation."""

    decision_time = effective_now or fixture.clock.wall_time()
    deadline_default = wire_time(decision_time + timedelta(seconds=120))
    resolved_envelope_not_after = envelope_not_after or deadline_default
    resolved_scope_not_after = scope_not_after or resolved_envelope_not_after
    descriptor = fixture.bundle_descriptor(action)
    resource_descriptor = fixture.resource_descriptor(resource_type)
    if resource_facts is not None:
        facts = copy.deepcopy(dict(resource_facts))
    elif resource_type == RESOURCE_TYPE:
        facts = {
            "resource_id": "doc_1",
            "version": "1",
            "attributes": copy.deepcopy(RESOURCE_FACTS_ATTRIBUTES),
        }
    else:
        raise AssertionError(f"resource_facts are required for {resource_type}")
    scope = build_authorization_scope(
        fixture,
        action=action,
        resource_facts=facts,
        resource_descriptor=resource_descriptor,
        field_projection=field_projection,
        data_scope=data_scope,
        not_after=resolved_scope_not_after,
        effective_freshness_class=effective_freshness_class,
        approval_required=approval_required,
        selector_kind=selector_kind,
    )
    if scope_overrides:
        scope.update(dict(scope_overrides))
    actor = build_actor_context(
        fixture,
        actor_kind=actor_kind,
        principal_overrides=principal_overrides,
        session=with_session,
        assertion_reference=with_assertion,
    )
    invocation = {
        "action": action,
        "resource": copy.deepcopy(scope["resource"]),
        "resource_facts": copy.deepcopy(facts),
        "operation_digest": scope["operation_digest"],
        "request_payload_digest": scope["request_payload_digest"],
        "field_projection": (
            None if invocation_field_projection is None else copy.deepcopy(dict(invocation_field_projection))
        ),
    }
    if invocation_overrides:
        invocation.update(dict(invocation_overrides))
    binding = build_request_binding(
        method="POST",
        uri="https://api.example.com/documents/doc_1",
        body=HTTPBody.create(b""),
        semantic_headers={},
        operation_digest=scope["operation_digest"],
    )
    now_epoch = int(decision_time.timestamp())
    iat = now_epoch
    payload = {
        "schema": "omni.foundation.context-envelope.v1",
        "iss": WORKLOAD_ISSUER,
        "sub": WORKLOAD_ID,
        "aud": AUDIENCE,
        "iat": iat,
        "nbf": iat,
        "exp": iat + 120,
        "not_after": resolved_envelope_not_after,
        "jti": "ctx_jti_1",
        "actor": actor,
        "assertion_digest": (
            actor["execution"]["assertion_reference"]["assertion_digest"]
            if actor["execution"]["assertion_reference"] is not None
            else None
        ),
        "authorization_scope": scope,
        "request_binding": binding,
        "policy_revision": fixture.head["policy_revision"],
        "trust_revision": fixture.head["trust_revision"],
        "identity_revision": actor["execution"]["identity_revision"],
        "fence_epoch": None,
        "hop": 0,
        "parent_envelope_digest": None,
        "traceparent": TRACEPARENT,
        "extensions": {},
    }
    wire = sign_context_envelope(payload, private_key_jwk=_private_jwk(sign_key), kid=sign_kid)
    context = verify_context_envelope(
        wire,
        trust_view=_StaticContextTrustView(),
        effective_action=descriptor,
        resource_descriptor=resource_descriptor,
        declared_fields=[attribute["name"] for attribute in resource_descriptor["attributes"]],
        expected_issuer=WORKLOAD_ISSUER,
        expected_workload_id=WORKLOAD_ID,
        expected_audience=AUDIENCE,
        effective_now=decision_time,
        expected_resource_instance_digest=(
            INSTANCE_DIGEST if selector_kind == "INSTANCE" else None
        ),
    )
    _ = invocation_resource_facts
    return context, invocation


def _bundle_descriptor(self: SnapshotFixture, action: str) -> dict[str, Any]:
    for descriptor in self.bundle["effective_actions"]:
        if descriptor["action"] == action:
            return copy.deepcopy(descriptor)
    raise KeyError(action)


def _resource_descriptor(self: SnapshotFixture, resource_type: str = RESOURCE_TYPE) -> dict[str, Any]:
    for resource in self.manifest["resources"]:
        if resource["resource_type"] == resource_type:
            return copy.deepcopy(resource)
    raise KeyError(resource_type)


SnapshotFixture.bundle_descriptor = _bundle_descriptor  # type: ignore[attr-defined]
SnapshotFixture.resource_descriptor = _resource_descriptor  # type: ignore[attr-defined]


def evaluator_input(
    fixture: SnapshotFixture,
    *,
    action: str = READ_ACTION,
    resource_type: str = RESOURCE_TYPE,
    resource_facts: Mapping[str, Any] | None = None,
    environment: Mapping[str, Any] | None = None,
    effective_now: str | None = None,
    authorization_baseline: Mapping[str, Any] | None = None,
    freshness: Mapping[str, Any] | None = None,
    registration_snapshot: Mapping[str, Any] | None = None,
    workload_id: str = WORKLOAD_ID,
    max_instructions: int = 4096,
    max_duration_ms: float = 10.0,
    type_map: Mapping[str, str] | None = None,
    bundle: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build one closed language-neutral LocalPep evaluator input from a fixture."""

    descriptor = fixture.bundle_descriptor(action)
    resource_descriptor = fixture.resource_descriptor(resource_type)
    if resource_facts is not None:
        facts = copy.deepcopy(dict(resource_facts))
    else:
        facts = {
            "resource_id": "doc_1",
            "version": "1",
            "attributes": copy.deepcopy(RESOURCE_FACTS_ATTRIBUTES),
        }
    if environment is None:
        environment = {
            "tenant": {"tenant_id": TENANT_ID},
            "caller": {"caller_id": CALLER_ID},
            "actor": {
                "user_id": USER_ID,
                "membership_active": True,
                "org_unit_ids": [ORG_UNIT_ID],
                "principal_digest": default_principal_digest(),
                "membership_id": MEMBERSHIP_ID,
            },
            "request": {"action": action, "resource_type": resource_type},
            "resource_attribute": copy.deepcopy(dict(facts["attributes"])),
            "org_units": [
                {
                    "tenant_id": TENANT_ID,
                    "org_unit_id": ORG_UNIT_ID,
                    "state": "ACTIVE",
                    "revision": "1",
                    "not_before": fixture.not_before,
                    "valid_until": fixture.valid_until,
                },
                {
                    "tenant_id": TENANT_ID,
                    "org_unit_id": ORG_UNIT_ID_2,
                    "state": "ACTIVE",
                    "revision": "1",
                    "not_before": fixture.not_before,
                    "valid_until": fixture.valid_until,
                },
            ],
        }
    if authorization_baseline is None:
        authorization_baseline = build_authorization_scope(
            fixture,
            action=action,
            resource_facts=facts,
            resource_descriptor=resource_descriptor,
            not_after=fixture.valid_until,
        )
    if freshness is None:
        freshness = {
            "attestation_issued_at": fixture.issued_at,
            "attestation_max_stale_ms": fixture.max_stale_ms,
            "bundle_max_stale_ms": fixture.max_stale_ms,
            "descriptor_effective_max_stale_ms": descriptor["effective_max_stale_ms"],
            "valid_until": {
                "attestation": fixture.valid_until,
                "bundle": fixture.valid_until,
                "trust": fixture.valid_until,
                "identity": fixture.valid_until,
            },
            "scope_not_after": fixture.valid_until,
        }
    if type_map is None:
        type_map = {attribute["name"]: attribute["type"] for attribute in resource_descriptor["attributes"]}
    return {
        "schema": "omni.foundation.local-pep-decision-input.v1",
        "bundle": copy.deepcopy(dict(bundle if bundle is not None else fixture.bundle)),
        "type_map": dict(type_map),
        "environment": copy.deepcopy(dict(environment)),
        "workload_id": workload_id,
        "registration_snapshot": copy.deepcopy(
            dict(registration_snapshot if registration_snapshot is not None else fixture.registration_snapshot)
        ),
        "effective_now": effective_now or NOW_STR,
        "authorization_baseline": copy.deepcopy(dict(authorization_baseline)),
        "max_instructions": max_instructions,
        "max_duration_ms": max_duration_ms,
        "freshness": copy.deepcopy(dict(freshness)),
    }


# --------------------------------------------------------------------------- #
# Snapshot recipe executor (shared conformance/local_pep/vectors/snapshots.json)
# --------------------------------------------------------------------------- #
def _rotated_root_fixture() -> SnapshotFixture:
    new_root_private = _private_key("fs03-rotated-root-v1")
    new_root_jwk = _public_jwk(new_root_private)
    root1 = root_record()
    root2 = root_record(
        root_id="root_fs03_next",
        public_jwk=new_root_jwk,
        usages=["CONTENT", "ATTESTATION"],
        root_revision="4",
    )
    proof = build_rotation_proof(
        old_root_id=ROOT_ID,
        old_root_revision=ROOT_REVISION,
        old_root_digest=root1["root_digest"],
        old_public_jwk=ROOT_JWK,
        old_private=ROOT_PRIVATE,
        new_root_id="root_fs03_next",
        new_root_revision="4",
        new_root_digest=root2["root_digest"],
        new_public_jwk=new_root_jwk,
        new_private=new_root_private,
    )
    rotated_bundle = build_trust_bundle(
        roots=[root1, root2],
        root_rotation_proofs=[proof],
        keys=[
            key_record(CONTENT_KID, CONTENT_JWK, ["CONTENT"], root_id="root_fs03_next"),
            key_record(ATTEST_KID, ATTEST_JWK, ["ATTESTATION"], root_id="root_fs03_next"),
        ],
    )
    return build_fixture(trust_bundle=rotated_bundle)


def _folder_resource(*, owner_type: str = "STRING") -> dict[str, Any]:
    return {
        "display_name": "Folder",
        "resource_type": FOLDER_RESOURCE_TYPE,
        "attributes": [
            {"name": "folder_id", "type": "STRING", "required": True, "sensitive": False},
            {"name": "owner_id", "type": owner_type, "required": False, "sensitive": False},
        ],
        "data_scope_features": ["folder_id", "owner_id", "resource-instance-digest-v1"],
    }


def _folder_action_descriptor() -> dict[str, Any]:
    return _action_descriptor(
        FOLDER_ACTION, "LOCAL_READ", side_effect=False, idempotency_required=False, max_stale_ms=300_000
    ) | {"resource_type": FOLDER_RESOURCE_TYPE}


def _multi_resource_fixture(
    *, now_clock: ManualClock | None = None, owner_type: str = "STRING"
) -> SnapshotFixture:
    manifest = build_manifest(
        actions=default_manifest_actions() + [_folder_action_descriptor()],
        resources=default_manifest_resources() + [_folder_resource(owner_type=owner_type)],
    )
    md = manifest_digest(manifest)
    rules = default_rules() + [
        build_rule(
            "rule_folder",
            effect="ALLOW",
            actions=[FOLDER_ACTION],
            resource_types=[FOLDER_RESOURCE_TYPE],
            conditions=expr("EQ", attr("RESOURCE_ATTRIBUTE", "folder_id"), lit("STRING", "folder_1")),
        )
    ]
    descriptors = default_descriptors(md) + [
        build_effective_descriptor(
            FOLDER_ACTION,
            declared_category="LOCAL_READ",
            effective_max_stale_ms=300_000,
            manifest_digest_value=md,
            resource_type=FOLDER_RESOURCE_TYPE,
        )
    ]
    return build_fixture(now_clock=now_clock, manifest=manifest, rules=rules, descriptors=descriptors)


def _read_resource_r2() -> dict[str, Any]:
    return {
        "display_name": "Folder",
        "resource_type": FOLDER_RESOURCE_TYPE,
        "attributes": [
            {"name": "document_id", "type": "STRING", "required": True, "sensitive": False},
            {"name": "owner_id", "type": "STRING", "required": True, "sensitive": False},
            {"name": "tags", "type": "STRING_SET", "required": False, "sensitive": False},
            {"name": "risk_score", "type": "NUMBER", "required": False, "sensitive": False},
        ],
        "data_scope_features": ["document_id", "owner_id", "tags", "resource-instance-digest-v1"],
    }


def _stale_scope_resource_type_fixture(*, now_clock: ManualClock | None = None) -> SnapshotFixture:
    actions = [
        (action | {"resource_type": FOLDER_RESOURCE_TYPE}) if action["action"] == READ_ACTION else action
        for action in default_manifest_actions()
    ]
    manifest = build_manifest(
        actions=actions,
        resources=default_manifest_resources() + [_read_resource_r2()],
    )
    md = manifest_digest(manifest)
    descriptors = [
        build_effective_descriptor(
            READ_ACTION,
            declared_category="LOCAL_READ",
            effective_max_stale_ms=300_000,
            manifest_digest_value=md,
            resource_type=FOLDER_RESOURCE_TYPE,
        )
        if descriptor["action"] == READ_ACTION
        else build_effective_descriptor(
            descriptor["action"],
            declared_category=descriptor["declared_category"],
            effective_max_stale_ms=descriptor["effective_max_stale_ms"],
            manifest_digest_value=md,
            approval_template_id=descriptor["approval_template_id"],
            approval_template_revision=descriptor["approval_template_revision"],
            oa_capability=descriptor["oa_capability"],
            approval_request_action=descriptor["approval_request_action"],
            approval_request_field_projection=descriptor["approval_request_field_projection"],
        )
        for descriptor in default_descriptors(md)
    ]
    return build_fixture(
        now_clock=now_clock,
        manifest=manifest,
        rules=default_rules(),
        descriptors=descriptors,
        policy_revision="2",
        policy_head_revision="8",
        snapshot_id="snap-2",
    )


def _stale_scope_category_fixture(*, now_clock: ManualClock | None = None) -> SnapshotFixture:
    actions = [
        (
            action
            | {
                "declared_category": "FRESH_SENSITIVE",
                "side_effect": False,
                "idempotency_required": False,
                "max_stale_ms": 0,
            }
        )
        if action["action"] == READ_ACTION
        else action
        for action in default_manifest_actions()
    ]
    manifest = build_manifest(actions=actions)
    md = manifest_digest(manifest)
    descriptors = [
        build_effective_descriptor(
            READ_ACTION,
            declared_category="FRESH_SENSITIVE",
            effective_max_stale_ms=0,
            manifest_digest_value=md,
        )
        if descriptor["action"] == READ_ACTION
        else descriptor
        for descriptor in default_descriptors(md)
    ]
    return build_fixture(
        now_clock=now_clock,
        manifest=manifest,
        rules=default_rules(),
        descriptors=descriptors,
        policy_revision="2",
        policy_head_revision="8",
        snapshot_id="snap-2",
    )


def _fixture_for_mutation(
    mutation: str | None, *, now_clock: ManualClock | None = None
) -> SnapshotFixture:
    if mutation is None:
        return build_fixture(now_clock=now_clock)
    if mutation == "multi_resource":
        return _multi_resource_fixture(now_clock=now_clock)
    if mutation == "resource_type_conflict":
        return _multi_resource_fixture(now_clock=now_clock, owner_type="NUMBER")
    if mutation == "type_mismatch":
        return build_fixture(
            now_clock=now_clock,
            rules=default_rules()
            + [
                build_rule(
                    "rule_bad_type",
                    effect="ALLOW",
                    actions=[READ_ACTION],
                    conditions=expr(
                        "EQ",
                        attr("RESOURCE_ATTRIBUTE", "risk_score"),
                        lit("STRING", "not-a-number"),
                    ),
                )
            ],
        )
    if mutation == "empty_revocation":
        return build_fixture(now_clock=now_clock, revocation_entries=[])
    if mutation == "stale_scope_resource_type":
        return _stale_scope_resource_type_fixture(now_clock=now_clock)
    if mutation == "stale_scope_category_escalation":
        return _stale_scope_category_fixture(now_clock=now_clock)
    if mutation == "rotated_root":
        return _rotated_root_fixture()
    if mutation == "unpinned_root":
        other_root_private = _private_key("fs03-other-root-v1")
        other_root_jwk = _public_jwk(other_root_private)
        unpinned_bundle = build_trust_bundle(
            roots=[root_record(root_id="root_other", public_jwk=other_root_jwk)],
            keys=[
                key_record(CONTENT_KID, CONTENT_JWK, ["CONTENT"], root_id="root_other"),
                key_record(ATTEST_KID, ATTEST_JWK, ["ATTESTATION"], root_id="root_other"),
            ],
        )
        return build_fixture(trust_bundle=unpinned_bundle)
    if mutation == "cold_start_1001":
        latest_entry = build_revocation_entry(1001)
        page = build_revocation_page(
            entries=[latest_entry],
            from_cursor=latest_entry["cursor"],
            next_cursor=latest_entry["cursor"],
            gap=True,
        )
        return build_fixture(
            revocation_page=page,
            registration_kwargs={"view_state": "REVOKED", "view_revision": "1"},
        )
    if mutation == "approval_not_promoted":
        descriptors = default_descriptors(build_fixture().manifest_digest)
        rules = [build_rule("rule_read_approval", effect="APPROVAL_REQUIRED", actions=[READ_ACTION])]
        return build_fixture(rules=rules, descriptors=descriptors)
    if mutation == "critical_missing_template":
        md = build_fixture().manifest_digest
        descriptors = default_descriptors(md)
        replacement = build_effective_descriptor(
            APPROVE_ACTION,
            declared_category="CRITICAL_APPROVAL",
            effective_max_stale_ms=0,
            manifest_digest_value=md,
            oa_capability=OA_CAPABILITY,
            approval_request_action=REQUEST_APPROVAL_ACTION,
            approval_request_field_projection={"fields": ["document_id", "owner_id"]},
        )
        descriptors = [replacement if d["action"] == APPROVE_ACTION else d for d in descriptors]
        return build_fixture(descriptors=descriptors)
    if mutation == "undeclared_attribute":
        rules = [
            build_rule("rule_read", effect="ALLOW", actions=[READ_ACTION]),
            build_rule(
                "rule_bad_attr",
                effect="ALLOW",
                actions=[READ_ACTION],
                conditions=expr("EQ", attr("RESOURCE_ATTRIBUTE", "missing_attr"), lit("STRING", "x")),
            ),
        ]
        return build_fixture(rules=rules)
    if mutation == "cross_tenant_rule":
        md = build_fixture().manifest_digest
        other_caller = {
            "scope_type": "CALLER",
            "tenant_id": "other",
            "caller_id": "portal",
            "scope_key": "caller:other:portal",
        }
        build_policy_bundle(
            manifest_digest_value=md,
            rules=[
                build_rule(
                    "rule_other_tenant", effect="ALLOW", actions=[READ_ACTION], source_scope=other_caller
                )
            ],
            descriptors=default_descriptors(md),
        )
        raise AssertionError("cross-tenant bundle unexpectedly built")
    return build_fixture()


def _advanced_clock(milliseconds: int) -> ManualClock:
    clock = ManualClock()
    clock.wall = NOW
    clock.advance(milliseconds)
    return clock


def _corrupt_signature(signature: str) -> str:
    header, payload, raw = signature.split(".")
    decoded = bytearray(_decode_base64url_for_tests(raw))
    decoded[0] ^= 0x01
    return f"{header}.{payload}.{_b64u(bytes(decoded))}"


_RESPONSE_MUTATIONS = {
    "request_digest",
    "request_id",
    "response_digest",
    "response_signature",
    "sdk_min_version",
    "issued_at_future",
    "attestation_signature",
    "attestation_head",
}


async def run_snapshot_recipe(recipe: Mapping[str, Any]) -> dict[str, Any]:
    """Execute one snapshots.json recipe against the deterministic test fixture."""

    kind = recipe["kind"]
    params = recipe.get("params", {})
    mutation = params.get("mutation")

    async def bootstrap_outcome(fixture: SnapshotFixture, harness_kwargs: Mapping[str, Any] | None = None) -> tuple[dict[str, Any], Fs03Harness | None]:
        harness = build_runtime_harness(fixture, **(dict(harness_kwargs) if harness_kwargs else {}))
        try:
            await harness.runtime.bootstrap()
            return {"accepted": True, "error_code": None}, harness
        except ContractError as error:
            return {"accepted": False, "error_code": error.error_code}, harness

    if kind == "bootstrap_accept":
        fixture = _fixture_for_mutation(mutation)
        outcome, harness = await bootstrap_outcome(fixture)
        if not outcome["accepted"]:
            return outcome
        snapshot = harness.material_source.current()
        assert snapshot is not None
        result = dict(outcome)
        result["policy_revision"] = snapshot.checkpoint.policy_revision
        result["revocation_cursor"] = snapshot.checkpoint.revocation_cursor
        result["attestation_request_fields"] = sorted(harness.source.attest_requests[0].keys())
        accepted = harness.authority._last_accepted
        assert accepted is not None
        result["verified_root_id"] = accepted.verified_root_id
        views = [
            entry["state"]
            for entry in snapshot.registration_snapshot["entries"]
            if entry["subject_type"] == "MICROFRONTEND"
        ]
        result["view_state"] = views[0] if views else None
        result["resource_attribute_type_map"] = snapshot.resource_attribute_type_map()
        await harness.close()
        return result

    if kind == "bootstrap_reject":
        if mutation == "cross_tenant_rule":
            try:
                _fixture_for_mutation("cross_tenant_rule")
            except ContractError as error:
                return {"accepted": False, "error_code": error.error_code}
        fixture = _fixture_for_mutation(mutation)
        harness = build_runtime_harness(fixture)
        if mutation == "fresh_attestation_wrong_nonce":
            def wrong_nonce() -> dict:
                request = copy.deepcopy(harness.source.attest_requests[-1])
                request["nonce"] = "B" * 24
                return fixture.build_attestation_for(
                    request, attestation_id="att-wrong", issued_at=BASE_ISSUED_AT
                )

            harness.source.attest_outcomes.append(wrong_nonce)
        elif mutation in _RESPONSE_MUTATIONS:
            def mutate(response: dict) -> None:
                if mutation == "request_digest":
                    response["request_digest"] = "sha256:" + "0" * 64
                elif mutation == "request_id":
                    response["request_id"] = "req_other"
                elif mutation == "response_digest":
                    response["response_digest"] = "sha256:" + "1" * 64
                elif mutation == "response_signature":
                    response["signatures"] = [_corrupt_signature(response["signatures"][0])]
                elif mutation == "sdk_min_version":
                    response["sdk_min_version"] = "0.2.0"
                elif mutation == "issued_at_future":
                    response["issued_at"] = "2026-12-31T12:01:00.000Z"
                elif mutation == "attestation_signature":
                    attestation = response["policy_attestation"]
                    attestation["signatures"] = [_corrupt_signature(attestation["signatures"][0])]
                elif mutation == "attestation_head":
                    response["policy_attestation"]["head"]["policy_head_revision"] = "8"

            resign = mutation in {
                "sdk_min_version",
                "issued_at_future",
                "attestation_signature",
                "attestation_head",
            }
            def build_response() -> dict:
                wire = harness.source.bootstrap_requests[-1]
                response = fixture.build_bootstrap_response_for(wire)
                mutate(response)
                if resign:
                    response = resign_bootstrap_response(response)
                return response

            harness.source.bootstrap_outcomes.append(build_response)
        outcome, _ = await bootstrap_outcome(fixture, {"source": harness.source})
        return outcome

    if kind == "bootstrap_reject_persisted":
        store = FakeSnapshotStore(PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID))
        if mutation == "corrupted_checkpoint":
            fixture = build_fixture()
            base_harness = build_runtime_harness(fixture)

            async def build_corrupted() -> None:
                await base_harness.runtime.bootstrap()
                envelope_bytes = base_harness.store.bundle.snapshot_bytes
                await base_harness.close()
                corrupted = bytearray(envelope_bytes)
                corrupted[len(corrupted) // 2] ^= 0xFF
                store.bundle = _forge_envelope_bundle(fixture, bytes(corrupted))

            await build_corrupted()
            outcome, _ = await bootstrap_outcome(fixture, {"store": store})
            return outcome
        if mutation == "revision_rollback":
            first = build_fixture(
                snapshot_id="snap-2",
                policy_revision="2",
                policy_head_revision="8",
                identity_revision="13",
                registration_revision="10",
                trust_revision="14",
                trust_bundle=build_trust_bundle(trust_revision="14"),
            )
        else:
            first = build_fixture(
                revocation_entries=(
                    [build_revocation_entry(1), build_revocation_entry(2)]
                    if mutation == "warm_start_gap"
                    else None
                )
            )
        first_harness = build_runtime_harness(first, store=store)
        await first_harness.runtime.bootstrap()
        await first_harness.close()
        if mutation == "revision_rollback":
            candidate = build_fixture(now_clock=_advanced_clock(1_000), snapshot_id="snap-3")
        elif mutation == "same_revision_different_content":
            candidate = build_fixture(
                now_clock=_advanced_clock(1_000),
                snapshot_id="snap-2",
                bundle_kwargs={"rbac_compiler_owner": "rbac_other"},
            )
        elif mutation == "snapshot_id_reuse":
            candidate = build_fixture(
                now_clock=_advanced_clock(1_000),
                policy_revision="2",
                policy_head_revision="8",
                snapshot_id="snap-1",
            )
        elif mutation == "warm_start_gap":
            candidate = build_fixture(
                now_clock=_advanced_clock(1_000),
                snapshot_id="snap-2",
                revocation_entries=[build_revocation_entry(1), build_revocation_entry(2)],
                revocation_gap=True,
            )
        else:
            raise AssertionError(f"unknown persisted mutation {mutation}")
        outcome, _ = await bootstrap_outcome(candidate, {"store": store})
        if mutation == "revision_rollback" and outcome["accepted"]:
            raise AssertionError("rollback candidate unexpectedly accepted")
        return outcome

    if kind == "refresh_accept":
        fixture = _fixture_for_mutation(mutation)
        harness = build_runtime_harness(fixture)
        await harness.runtime.bootstrap()
        first = harness.material_source.current()
        assert first is not None
        report = await harness.refresh("recipe")
        second = harness.material_source.current()
        result = {
            "accepted": report.error_code is None,
            "error_code": report.error_code,
            "outcome": report.outcome,
            "new_attestation": (
                second is not None and second.attestation_id != first.attestation_id
            ),
        }
        await harness.close()
        return result

    if kind == "refresh_reject":
        fixture = build_fixture()
        harness = build_runtime_harness(fixture)
        await harness.runtime.bootstrap()
        with harness.authority._lock:
            prior = copy.deepcopy(harness.authority._last_attestation)
        assert prior is not None
        harness.source.attest_outcomes.append(
            lambda: fixture.build_attestation_for(
                harness.source.attest_requests[-1],
                attestation_id=prior["attestation_id"],
                issued_at=prior["issued_at"],
            )
        )
        report = await harness.refresh("recipe-replay")
        return {
            "accepted": report.error_code is None,
            "error_code": report.error_code,
            "outcome": report.outcome,
        }

    if kind == "restart_accept":
        store = FakeSnapshotStore(PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID))
        first_harness = build_runtime_harness(_fixture_for_mutation(mutation), store=store)
        await first_harness.runtime.bootstrap()
        first_snapshot = first_harness.material_source.current()
        assert first_snapshot is not None
        await first_harness.close()
        candidate = _fixture_for_mutation(mutation, now_clock=_advanced_clock(1_000))
        outcome, second_harness = await bootstrap_outcome(candidate, {"store": store})
        if not outcome["accepted"]:
            return outcome
        snapshot = second_harness.material_source.current()
        assert snapshot is not None
        result = dict(outcome)
        result["new_attestation"] = snapshot.attestation_id != first_snapshot.attestation_id
        result["revocation_cursor"] = snapshot.checkpoint.revocation_cursor
        await second_harness.close()
        return result

    if kind in {"local_pep_accept", "local_pep_reject"}:
        if kind == "local_pep_reject":
            v1 = build_fixture()
            h1 = build_runtime_harness(v1)
            await h1.runtime.bootstrap()
            context, invocation = build_verified_context(v1, action=READ_ACTION)
            await h1.close()
            if mutation in {"stale_scope_resource_type", "stale_scope_category_escalation"}:
                v2 = _fixture_for_mutation(mutation)
            else:
                raise AssertionError(f"unknown stale scope mutation {mutation}")
            h2 = build_runtime_harness(v2)
            await h2.runtime.bootstrap()
            try:
                decision = LocalPep(h2.material_source).authorize(context, invocation)
                return {"authorized": True, "error_code": None, "decision": decision.decision}
            except ContractError as error:
                return {"authorized": False, "error_code": error.error_code}
            finally:
                await h2.close()
        if mutation != "multi_resource":
            raise AssertionError(f"unknown local pep mutation {mutation}")
        fixture = _fixture_for_mutation(mutation)
        harness = build_runtime_harness(fixture)
        try:
            await harness.runtime.bootstrap()
            pep = LocalPep(harness.material_source)
            read_context, read_invocation = build_verified_context(fixture, action=READ_ACTION)
            read_decision = pep.authorize(read_context, read_invocation)
            folder_context, folder_invocation = build_verified_context(
                fixture,
                action=FOLDER_ACTION,
                resource_type=FOLDER_RESOURCE_TYPE,
                resource_facts={
                    "resource_id": "folder_1",
                    "version": "1",
                    "attributes": copy.deepcopy(FOLDER_RESOURCE_FACTS_ATTRIBUTES),
                },
            )
            folder_decision = pep.authorize(folder_context, folder_invocation)
            return {
                "authorized": True,
                "error_code": None,
                "decisions": [read_decision.decision, folder_decision.decision],
                "matched_rule_ids": [
                    list(read_decision.matched_rule_ids),
                    list(folder_decision.matched_rule_ids),
                ],
            }
        finally:
            await harness.close()

    raise AssertionError(f"unknown snapshot recipe kind {kind}")


def _forge_envelope_bundle(fixture: SnapshotFixture, envelope_bytes: bytes) -> VerifiedMaterialBundle:
    import hashlib as _hashlib

    digest = "sha256:" + _hashlib.sha256(envelope_bytes).hexdigest()
    watermark = SnapshotWatermark(
        policy_revision=int(fixture.policy_revision),
        policy_head_revision=int(fixture.policy_head_revision),
        identity_revision=int(fixture.identity_revision),
        identity_epoch=int(fixture.identity_epoch),
        trust_revision=int(fixture.trust_revision),
        trust_epoch=4,
        registration_revision=int(fixture.registration_revision),
        revocation_ordinal=int(fixture.revocation_page["next_cursor"].split(":")[-1]),
        digest=digest,
    )
    return VerifiedMaterialBundle(
        snapshot_bytes=envelope_bytes,
        snapshot_digest=digest,
        watermark=watermark,
        trust_domain=TRUST_DOMAIN,
        service_id=SERVICE_ID,
        workload_id=WORKLOAD_ID,
        attestation_id="att-persisted",
        issued_at=parse_snapshot_time(fixture.issued_at),
        valid_until=parse_snapshot_time(fixture.valid_until),
        max_stale_ms=fixture.max_stale_ms,
        capabilities=frozenset(fixture.manifest["required_capabilities"]),
    )
