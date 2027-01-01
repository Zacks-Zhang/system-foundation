from __future__ import annotations

import base64
import copy
import os
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from foundation_contract.jsonio import canonicalize
from foundation_contract.manifest import manifest_digest
from foundation_core import migrations
from foundation_core.config import CoreConfig
from foundation_core.policy.compiler import build_effective_action
from foundation_core.policy.config import PolicyConfig, PolicyLimits
from foundation_core.policy.models import (
    CompilerIdentity,
    caller_scope,
    global_scope,
    tenant_scope,
)
from foundation_core.policy.service import PolicyService
from foundation_core.trust_config import TrustConfig
from foundation_core.trust_service import TrustService

from trust_support import (
    KeyMaterial,
    TRUST_NOW,
    bundle_body,
    make_key,
    pin_for_root,
    root_descriptor,
    seed_tenant,
    signing_key_descriptor,
)


POLICY_TRUST_DOMAIN = "foundation-policy"
ROOT_ID = "root-policy"
CONTENT_KID = "policy-content-1"
ATTESTATION_KID = "policy-attestation-1"
COMPILER_OWNER = "foundation"
COMPILER_VERSION = "rbac-to-policy.v1"
COMPILER_REVISION = 1
POLICY_NOW = "2026-12-30T12:00:00.000Z"
POLICY_NOW_DT = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
NOT_BEFORE = "2026-12-30T00:00:00.000Z"
VALID_UNTIL = "2026-12-31T00:00:00.000Z"
CREATED_AT = "2026-12-30T11:00:00.000Z"
ISSUED_AT = "2026-12-30T11:59:00.000Z"
TENANT_ACME = "acme"
TENANT_GLOBEX = "globex"
RESOURCE_TYPE = "urn:omni:resource:acme.docs:document"
ACTION_READ = "urn:omni:action:acme.docs:read"
ACTION_CREATE = "urn:omni:action:acme.docs:create"
ACTION_DELETE = "urn:omni:action:acme.docs:delete"
ACTION_APPROVAL = "urn:omni:action:acme.docs:request-approval"
OA_CAPABILITY = "urn:omni:capability:foundation:approval.grant"
_MANIFEST_SIGNING_KEY = Ed25519PrivateKey.generate()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _manifest_jws(body: dict[str, Any], *, kid: str = "pub-acme") -> str:
    header = {
        "alg": "EdDSA",
        "kid": kid,
        "typ": "omni-manifest+jwt",
        "contract_version": "1.0",
        "digest_domain": "omni.foundation.manifest.v1",
    }
    payload = canonicalize(body)
    signing_input = f"{b64url(canonicalize(header))}.{b64url(payload)}"
    signature = _MANIFEST_SIGNING_KEY.sign(signing_input.encode("ascii"))
    return f"{signing_input}.{b64url(signature)}"


def action_descriptor(
    action: str,
    *,
    declared_category: str = "LOCAL_READ",
    max_stale_ms: int = 300_000,
    side_effect: bool = False,
    idempotency_required: bool = False,
    approval_template_id: str | None = None,
    approval_template_revision: str | None = None,
    resource_type: str = RESOURCE_TYPE,
    request_schema: str = "sha256:" + "1" * 64,
) -> dict[str, Any]:
    return {
        "action": action,
        "resource_type": resource_type,
        "declared_category": declared_category,
        "side_effect": side_effect,
        "max_stale_ms": max_stale_ms,
        "approval_template_id": approval_template_id,
        "approval_template_revision": approval_template_revision,
        "idempotency_required": idempotency_required,
        "request_schema": request_schema,
    }


def build_manifest(
    *,
    manifest_revision: str = "1",
    actions: list[dict[str, Any]] | None = None,
    hooks: list[dict[str, Any]] | None = None,
    required_features: list[str] | None = None,
    required_capabilities: list[str] | None = None,
    created_at: str = CREATED_AT,
    publisher_id: str = "pub_acme",
    module_id: str = "docs",
    module_namespace: str = "com.acme.docs",
) -> dict[str, Any]:
    action_rows = actions if actions is not None else [action_descriptor(ACTION_READ)]
    first_action = action_rows[0]["action"]
    manifest = {
        "schema": "omni.foundation.manifest.v1",
        "contract_version": "1.0",
        "required_features": list(required_features or []),
        "min_reader_minor": 0,
        "publisher_id": publisher_id,
        "module_id": module_id,
        "module_namespace": module_namespace,
        "module_version": "1.0.0",
        "manifest_revision": manifest_revision,
        "created_at": created_at,
        "workload": {
            "workload_id": "wl_docs",
            "default_audiences": ["https://audience.foundation.example.test"],
            "issuer": "https://issuer.foundation.example.test",
            "key_thumbprints": ["thumb_example"],
        },
        "apis": [
            {
                "api_id": "documents",
                "api_version": "1.0.0",
                "base_uri": "https://docs.example.com",
                "protocol": "HTTP",
                "operations": [
                    {
                        "operation_id": "read_document",
                        "action": first_action,
                        "method": "GET",
                        "path": "/documents/{document_id}",
                    }
                ],
            }
        ],
        "sdk_requirements": [
            {
                "language": "PYTHON",
                "package_name": "foundation-sdk",
                "package_version": ">=1.0.0 <2.0.0",
                "min_contract_major": 1,
                "min_contract_minor": 0,
            }
        ],
        "required_capabilities": list(required_capabilities or []),
        "resources": [
            {
                "resource_type": RESOURCE_TYPE,
                "display_name": "Document",
                "attributes": [
                    {
                        "name": "document_id",
                        "type": "STRING",
                        "required": True,
                        "sensitive": False,
                    }
                ],
                "data_scope_features": [],
            }
        ],
        "actions": copy.deepcopy(action_rows),
        "hooks": copy.deepcopy(hooks or []),
        "microfrontends": [],
        "events": [],
        "usage_meters": [],
        "reconciliation": {"idempotency_scope": "MODULE", "max_clock_skew_ms": 30_000},
        "extensions": {},
        "manifest_digest": "sha256:" + "0" * 64,
        "signatures": [],
    }
    body = {key: value for key, value in manifest.items() if key not in {"manifest_digest", "signatures"}}
    manifest["manifest_digest"] = manifest_digest(body)
    manifest["signatures"] = [_manifest_jws(body)]
    return manifest


def approval_hook(
    *,
    hook_id: str = "approve-hook",
    action: str = ACTION_READ,
    template_id: str = "approval-template",
    template_revision: str = "1",
) -> dict[str, Any]:
    return {
        "hook_id": hook_id,
        "point": "REQUIRE_APPROVAL",
        "actions": [action],
        "approval_template_id": template_id,
        "approval_template_revision": template_revision,
        "expression": {"operator": "TRUE"},
        "output_schema": {"fields": ["approved"]},
    }


def role_definition(
    *,
    role_id: str = "reader",
    scope: dict[str, Any],
    permissions: list[dict[str, Any]] | None = None,
    revision: str = "1",
    state: str = "ACTIVE",
    not_before: str | None = None,
    expires_at: str | None = None,
) -> dict[str, Any]:
    return {
        "role_id": role_id,
        "role_revision": revision,
        "scope": copy.deepcopy(scope),
        "state": state,
        "permissions": copy.deepcopy(
            permissions
            if permissions is not None
            else [
                {
                    "permission_id": "read",
                    "actions": [ACTION_READ],
                    "resource_types": [RESOURCE_TYPE],
                    "conditions": None,
                    "data_scope": None,
                    "field_projection": None,
                }
            ]
        ),
        "not_before": not_before,
        "expires_at": expires_at,
    }


def role_binding(
    *,
    binding_id: str = "bind-read",
    role_id: str = "reader",
    scope: dict[str, Any],
    revision: str = "1",
    role_definition_revision: str = "1",
    state: str = "ACTIVE",
    principal_selector: dict[str, str] | None = None,
    not_before: str | None = None,
    expires_at: str | None = None,
) -> dict[str, Any]:
    return {
        "role_binding_id": binding_id,
        "role_binding_revision": revision,
        "role_id": role_id,
        "role_definition_revision": role_definition_revision,
        "scope": copy.deepcopy(scope),
        "state": state,
        "principal_selector": copy.deepcopy(
            principal_selector if principal_selector is not None else {"kind": "USER_ID", "value": "u1"}
        ),
        "not_before": not_before,
        "expires_at": expires_at,
    }


def rbac_input(
    *,
    scope: dict[str, Any],
    role_definitions: list[dict[str, Any]] | None = None,
    role_bindings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "scope": copy.deepcopy(scope),
        "role_definitions": copy.deepcopy(
            role_definitions if role_definitions is not None else [role_definition(scope=scope)]
        ),
        "role_bindings": copy.deepcopy(
            role_bindings if role_bindings is not None else [role_binding(scope=scope)]
        ),
    }


def input_window(
    *,
    not_before: str = NOT_BEFORE,
    valid_until: str = VALID_UNTIL,
    max_stale_ms: int = 300_000,
) -> dict[str, Any]:
    return {"not_before": not_before, "valid_until": valid_until, "max_stale_ms": max_stale_ms}


def layer(
    *,
    scope: dict[str, Any],
    policy_revision: str = "1",
    rbac: dict[str, Any] | None = None,
    rbac_input_revision: str | None = None,
    effective_actions: list[dict[str, Any]] | None = None,
    direct_rules: list[dict[str, Any]] | None = None,
    window: dict[str, Any] | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "scope": copy.deepcopy(scope),
        "policy_revision": policy_revision,
        "input_window": copy.deepcopy(window if window is not None else input_window()),
    }
    if rbac_input_revision is not None:
        entry["rbac_input_revision"] = rbac_input_revision
    else:
        entry["rbac_input"] = copy.deepcopy(rbac if rbac is not None else rbac_input(scope=scope))
    if effective_actions is not None:
        entry["effective_actions"] = copy.deepcopy(effective_actions)
    if direct_rules is not None:
        entry["direct_rules"] = copy.deepcopy(direct_rules)
    return entry


def compile_spec(
    *,
    target_scope: dict[str, Any],
    layers: list[dict[str, Any]],
    manifests: list[dict[str, Any]],
    bundle_id: str = "bundle-1",
    policy_revision: str = "1",
    created_at: str = CREATED_AT,
    effective_now: str = POLICY_NOW,
    max_stale_ms: int | None = None,
    type_map: dict[str, str] | None = None,
    types: list[str] | None = None,
) -> dict[str, Any]:
    window = next(
        (item["input_window"] for item in layers if item["scope"] == target_scope),
        input_window(),
    )
    bundle: dict[str, Any] = {
        "bundle_id": bundle_id,
        "policy_revision": policy_revision,
        "created_at": created_at,
    }
    if max_stale_ms is not None:
        bundle["max_stale_ms"] = max_stale_ms
    return {
        "target_scope": copy.deepcopy(target_scope),
        "bundle": bundle,
        "inputs": copy.deepcopy(layers),
        "manifests": copy.deepcopy(manifests),
        "resource_attribute_types": list(types if types is not None else [RESOURCE_TYPE]),
        "resource_attribute_type_map": dict(type_map or {}),
        "effective_now": effective_now,
    }


def effective_action_for(
    manifest: dict[str, Any],
    action: str = ACTION_READ,
    *,
    effective_now: str = POLICY_NOW,
    effective_max_stale_ms: int | None = None,
) -> dict[str, Any]:
    return build_effective_action(
        manifest,
        action,
        effective_now=effective_now,
        effective_max_stale_ms=effective_max_stale_ms,
    )


def tamper_jws(signature: str) -> str:
    header, payload, raw = signature.split(".")
    decoded = bytearray(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
    decoded[0] ^= 0x01
    return f"{header}.{payload}.{b64url(bytes(decoded))}"


def forge_jws(
    material: KeyMaterial,
    *,
    header: dict[str, Any],
    payload: bytes,
) -> str:
    private_key = serialization.load_pem_private_key(material.path.read_bytes(), password=None)
    signing_input = f"{b64url(canonicalize(header))}.{b64url(payload)}"
    signature = private_key.sign(signing_input.encode("ascii"))
    return f"{signing_input}.{b64url(signature)}"


@dataclass(frozen=True)
class PolicyStack:
    real_database: Any
    service: PolicyService
    config: PolicyConfig
    content_key: KeyMaterial
    attestation_key: KeyMaterial
    root: dict[str, Any]
    trust_bundle: dict[str, Any]


def policy_config(
    real_database: Any,
    *,
    content_key: KeyMaterial,
    attestation_key: KeyMaterial,
    compiler_revision: int = COMPILER_REVISION,
    limits: PolicyLimits | None = None,
) -> PolicyConfig:
    return PolicyConfig(
        db=real_database.app,
        profile="isolated-local",
        trust_domain=POLICY_TRUST_DOMAIN,
        compiler=CompilerIdentity(
            owner=COMPILER_OWNER,
            version=COMPILER_VERSION,
            revision=compiler_revision,
        ),
        content_signer_key_file=content_key.path,
        content_signer_kid=CONTENT_KID,
        attestation_signer_key_file=attestation_key.path,
        attestation_signer_kid=ATTESTATION_KID,
        limits=limits if limits is not None else PolicyLimits(),
    )


def policy_env(
    real_database: Any,
    *,
    content_key: KeyMaterial,
    attestation_key: KeyMaterial,
    compiler_revision: int = COMPILER_REVISION,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    app_password_file = os.environ.get("FOUNDATION_TEST_CORE_APP_PASSWORD_FILE")
    migrations_dir = os.environ.get("FOUNDATION_TEST_MIGRATIONS_DIR")
    if not app_password_file or not migrations_dir:
        raise RuntimeError("FOUNDATION_TEST_* environment is required; run through core/scripts/ci.sh")
    env = {
        "FOUNDATION_DB_HOST": real_database.admin_host,
        "FOUNDATION_DB_PORT": str(real_database.admin_port),
        "FOUNDATION_DB_NAME": real_database.db_name,
        "FOUNDATION_DB_USER": "foundation_core_app",
        "FOUNDATION_DB_PASSWORD_FILE": app_password_file,
        "FOUNDATION_DB_SSLMODE": "disable",
        "FOUNDATION_DB_CONNECT_TIMEOUT_SECONDS": "10",
        "FOUNDATION_DB_STATEMENT_TIMEOUT_MS": "60000",
        "FOUNDATION_MIGRATIONS_DIR": migrations_dir,
        "FOUNDATION_POLICY_PROFILE": "isolated-local",
        "FOUNDATION_POLICY_TRUST_DOMAIN": POLICY_TRUST_DOMAIN,
        "FOUNDATION_POLICY_COMPILER_OWNER": COMPILER_OWNER,
        "FOUNDATION_POLICY_COMPILER_VERSION": COMPILER_VERSION,
        "FOUNDATION_POLICY_COMPILER_REVISION": str(compiler_revision),
        "FOUNDATION_POLICY_CONTENT_SIGNER_KEY_FILE": str(content_key.path),
        "FOUNDATION_POLICY_CONTENT_SIGNER_KID": CONTENT_KID,
        "FOUNDATION_POLICY_ATTESTATION_SIGNER_KEY_FILE": str(attestation_key.path),
        "FOUNDATION_POLICY_ATTESTATION_SIGNER_KID": ATTESTATION_KID,
    }
    if extra:
        env.update(extra)
    return env


def _publisher_config(real_database: Any) -> CoreConfig:
    value = os.environ.get("FOUNDATION_TEST_TRUST_PUBLISHER_PASSWORD_FILE")
    if not value:
        raise RuntimeError("FOUNDATION_TEST_TRUST_PUBLISHER_PASSWORD_FILE is required; run through core/scripts/ci.sh")
    publisher_file = Path(value)
    try:
        password = publisher_file.read_text(encoding="utf-8").rstrip("\n")
    except OSError:
        raise RuntimeError("cannot read publisher password file") from None
    if not password:
        raise RuntimeError("publisher password file is empty")
    return replace(
        real_database.app,
        db_user="foundation_trust_publisher",
        db_password=password,
        db_password_file=publisher_file,
    )


@pytest.fixture
def policy_stack(real_database: Any, tmp_path: Path) -> PolicyStack:
    migrations.migrate(real_database.migrator, real_database.migrations_dir)
    seed_tenant(real_database, TENANT_ACME)
    seed_tenant(real_database, TENANT_GLOBEX)
    publisher = TrustConfig(db=_publisher_config(real_database), profile="isolated-local")
    reader = TrustConfig(db=real_database.app, profile="isolated-local")
    trust_service = TrustService(publisher, reader_config=reader)
    root_key = make_key(tmp_path, "policy-root")
    content_key = make_key(tmp_path, "policy-content")
    attestation_key = make_key(tmp_path, "policy-attestation")
    root = root_descriptor(
        root_key,
        trust_domain=POLICY_TRUST_DOMAIN,
        root_id=ROOT_ID,
        usages=("CONTENT", "ATTESTATION"),
    )
    keys = [
        signing_key_descriptor(
            content_key,
            kid=CONTENT_KID,
            root_id=ROOT_ID,
            usages=("CONTENT",),
        ),
        signing_key_descriptor(
            attestation_key,
            kid=ATTESTATION_KID,
            root_id=ROOT_ID,
            usages=("ATTESTATION",),
        ),
    ]
    body = bundle_body(
        trust_revision="1",
        roots=[root],
        keys=keys,
        trust_domain=POLICY_TRUST_DOMAIN,
        trust_scope="GLOBAL",
        tenant_id=None,
        issued_at=ISSUED_AT,
    )
    pin = pin_for_root(trust_domain=POLICY_TRUST_DOMAIN, root=root)
    trust_service.publish_bundle(
        bundle_body=body,
        signers=[content_key.signer(CONTENT_KID)],
        pin=pin,
        expected_head_revision=None,
        now=TRUST_NOW,
    )
    stored = trust_service.get_bundle(
        trust_domain=POLICY_TRUST_DOMAIN,
        trust_scope="GLOBAL",
        tenant_id=None,
        trust_revision=1,
        effective_now=TRUST_NOW,
    )
    if stored is None:
        raise RuntimeError("published trust bundle is absent")
    config = policy_config(
        real_database,
        content_key=content_key,
        attestation_key=attestation_key,
    )
    service = PolicyService(config)
    return PolicyStack(
        real_database=real_database,
        service=service,
        config=config,
        content_key=content_key,
        attestation_key=attestation_key,
        root=root,
        trust_bundle=copy.deepcopy(stored.document),
    )
