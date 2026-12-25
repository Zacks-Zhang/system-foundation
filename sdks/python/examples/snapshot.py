"""Executable trust/snapshot example and test-only L0 vector probe.

The example builds an explicitly test-only TrustBundle, IdentitySnapshot,
RevocationPage, RegistrationSnapshot, SnapshotHead and PolicyAttestation with
throwaway Ed25519 keys, then drives the public verification API the way an SDK
consumer would. Nothing here is a production TrustBundle, bootstrap pin or KMS.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from foundation_sdk import (
    sign_workload_registration_descriptor,
    ContractError,
    apply_revocation_page,
    attestation_request_digest,
    canonicalize,
    effective_action_digest,
    load_snapshot,
    manifest_digest,
    match_org_unit,
    parse_json,
    registration_coverage_digest,
    snapshot_content_digest,
    validate_bootstrap_pin,
    validate_identity_snapshot,
    validate_policy_attestation,
    validate_registration_snapshot,
    validate_snapshot_head,
    validate_trust_bundle,
)
from foundation_sdk._generated import (
    CATALOG_FILE_SHA256,
    CONTRACT_VERSION,
    GENERATION_PROFILE,
    MACHINE_IDENTITY,
)
from foundation_sdk.snapshot import (
    IDENTITY_SNAPSHOT_DOMAIN,
    POLICY_ATTESTATION_DOMAIN,
    REGISTRATION_SNAPSHOT_DOMAIN,
    REVOCATION_DOMAIN,
    REVOCATION_PAGE_DOMAIN,
    SNAPSHOT_HEAD_DOMAIN,
    TRUST_BUNDLE_DOMAIN,
    TRUST_ROOT_PIN_DOMAIN,
    execute_snapshot_operation,
    parse_snapshot_time,
)

NOW = parse_snapshot_time("2026-12-10T00:04:00.000Z")
ISSUED = "2026-12-10T00:00:00.000Z"
VALID_UNTIL = "2026-12-11T00:00:00.000Z"
SCOPE = {"scope_type": "CALLER", "tenant_id": "acme", "caller_id": "portal", "scope_key": "caller:acme:portal"}
TRUST_DOMAIN = "foundation-example"
TYP = {
    "trust_bundle": "omni-trust-bundle+jws",
    "identity": "omni-identity-snapshot+jws",
    "revocation": "omni-revocation+jws",
    "revocation_page": "omni-revocation-page+jws",
    "registration_snapshot": "omni-registration-snapshot+jws",
    "snapshot_head": "omni-snapshot-head+jws",
    "attestation": "omni-policy-attestation+jws",
}
SIGNED_OPERATIONS = {
    "trust_bundle_validate", "bootstrap_pin_validate", "root_rotation_verify", "identity_snapshot_validate",
    "registration_snapshot_validate", "snapshot_head_validate", "policy_attestation_validate", "revocation_validate",
}


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _jwk(public: Ed25519PrivateKey) -> dict[str, str]:  # type: ignore[arg-type]
    raw = public.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) if isinstance(public, Ed25519PrivateKey) else public.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "x": _b64(raw)}


def _thumbprint(jwk: dict[str, str]) -> str:
    return _b64(hashlib.sha256(canonicalize({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]})).digest())


def _digest(domain: str, value: Any) -> str:
    return "sha256:" + hashlib.sha256(domain.encode("utf-8") + b"\x00" + canonicalize(value)).hexdigest()


def _sign(private: Ed25519PrivateKey, kid: str, typ: str, domain: str, payload: bytes, extra: dict[str, str] | None = None) -> str:
    header = {"alg": "EdDSA", "kid": kid, "typ": typ, "contract_version": "1.0", "digest_domain": domain, **(extra or {})}
    signing_input = _b64(canonicalize(header)) + "." + _b64(payload)
    return signing_input + "." + _b64(private.sign(signing_input.encode("ascii")))


def _signed(body: dict[str, Any], domain: str, digest_field: str, signature_field: str, typ: str, key: Ed25519PrivateKey, kid: str, extra: dict[str, str] | None = None) -> dict[str, Any]:
    payload = canonicalize(body)
    return {**body, digest_field: _digest(domain, body), signature_field: [_sign(key, kid, typ, domain, payload, extra)]}


def _example() -> None:
    root_key, content_key, attest_key, revoke_key, workload_key = (Ed25519PrivateKey.generate() for _ in range(5))
    root_public = _jwk(root_key)
    root = {
        "root_id": "root-example", "root_revision": "1", "root_digest": _digest(TRUST_ROOT_PIN_DOMAIN, {
            "trust_domain": TRUST_DOMAIN, "root_id": "root-example", "usages": ["CONTENT", "ATTESTATION", "WORKLOAD"], "public_key_jwk": root_public,
        }), "usages": ["CONTENT", "ATTESTATION", "WORKLOAD"], "public_key_jwk": root_public,
        "not_before": ISSUED, "valid_until": VALID_UNTIL, "state": "ACTIVE",
    }
    keys = [
        {"kid": "content-key", "root_id": "root-example", "issuer": "https://issuer.example.test", "usages": ["CONTENT"],
         "public_key_jwk": _jwk(content_key), "not_before": ISSUED, "valid_until": VALID_UNTIL, "state": "ACTIVE", "key_revision": "1"},
        {"kid": "attest-key", "root_id": "root-example", "issuer": "https://issuer.example.test", "usages": ["ATTESTATION"],
         "public_key_jwk": _jwk(attest_key), "not_before": ISSUED, "valid_until": VALID_UNTIL, "state": "ACTIVE", "key_revision": "1"},
        {"kid": "revoke-key", "root_id": "root-example", "issuer": "https://issuer.example.test", "usages": ["CONTENT", "ATTESTATION"],
         "public_key_jwk": _jwk(revoke_key), "not_before": ISSUED, "valid_until": VALID_UNTIL, "state": "ACTIVE", "key_revision": "1"},
        {"kid": "workload-key", "root_id": "root-example", "issuer": "https://issuer.workload.example.test", "usages": ["WORKLOAD"],
         "public_key_jwk": _jwk(workload_key), "not_before": ISSUED, "valid_until": VALID_UNTIL, "state": "ACTIVE", "key_revision": "1"},
    ]
    trust_bundle = _signed({
        "schema": "omni.foundation.trust-bundle.v1", "contract_version": "1.0", "trust_domain": TRUST_DOMAIN,
        "trust_scope": "GLOBAL", "tenant_id": None, "trust_revision": "1", "issued_at": ISSUED, "not_before": ISSUED,
        "valid_until": VALID_UNTIL, "max_stale_ms": 300000, "roots": [root], "root_rotation_proofs": [], "keys": keys,
        "issuer_trusts": [],
    }, TRUST_BUNDLE_DOMAIN, "content_digest", "content_signatures", TYP["trust_bundle"], content_key, "content-key")
    pin = {
        "trust_domain": TRUST_DOMAIN, "root_id": "root-example", "min_root_revision": "1", "root_digest": root["root_digest"],
        "public_key_jwk": root_public, "public_key_thumbprint": _thumbprint(root_public),
    }
    state = {"state": "ACTIVE", "revision": "1", "not_before": ISSUED, "valid_until": VALID_UNTIL}
    identity = _signed({
        "schema": "omni.foundation.identity-snapshot.v1", "contract_version": "1.0", "scope": SCOPE,
        "identity_revision": "1", "identity_epoch": "1", "issued_at": ISSUED, "not_before": ISSUED, "valid_until": VALID_UNTIL,
        "max_stale_ms": 300000, "clients": [], "callers": [], "users": [{"user_id": "u-1", **state}],
        "memberships": [{"membership_id": "m-1", "user_id": "u-1", "org_unit_ids": ["ou-eng"], **state}],
        "org_units": [{"tenant_id": "acme", "org_unit_id": "ou-eng", **state}], "sessions": [], "delegations": [],
    }, IDENTITY_SNAPSHOT_DOMAIN, "content_digest", "content_signatures", TYP["identity"], content_key, "content-key")
    revocation = _signed({
        "schema": "omni.foundation.revocation.v1", "contract_version": "1.0", "revocation_id": "rev-1", "scope": SCOPE,
        "subject_type": "SESSION", "subject_id": "sess-old", "subject_digest": None, "subject_revision": None,
        "subject_epoch": "1", "reason_code": "SESSION_LOGOUT", "effective_at": ISSUED, "recorded_at": ISSUED,
        "cursor": "rev:caller:acme:portal:1", "previous_cursor": None,
    }, REVOCATION_DOMAIN, "revocation_digest", "signatures", TYP["revocation"], revoke_key, "revoke-key")
    page = _signed({
        "schema": "omni.foundation.revocation-page.v1", "contract_version": "1.0", "scope": SCOPE,
        "from_cursor": "rev:caller:acme:portal:1", "next_cursor": "rev:caller:acme:portal:1", "entries": [revocation], "gap": False,
    }, REVOCATION_PAGE_DOMAIN, "page_digest", "signatures", TYP["revocation_page"], revoke_key, "revoke-key")
    action_urn = "urn:omni:action:acme.docs:read"
    workload_thumbprint = _thumbprint(_jwk(workload_key))
    manifest_body = {
        "schema": "omni.foundation.manifest.v1", "contract_version": "1.0", "required_features": [], "min_reader_minor": 0,
        "publisher_id": "pub-example", "module_id": "docs", "module_namespace": "acme.docs", "module_version": "1.0.0",
        "manifest_revision": "1", "created_at": ISSUED,
        "workload": {
            "workload_id": "wl-api", "issuer": "https://issuer.workload.example.test",
            "default_audiences": ["https://api.example.test"], "key_thumbprints": [workload_thumbprint],
        },
        "apis": [{
            "api_id": "documents", "api_version": "1.0.0", "protocol": "HTTP", "base_uri": "https://api.example.test",
            "operations": [{"operation_id": "read_document", "action": action_urn, "method": "GET", "path": "/documents"}],
        }],
        "sdk_requirements": [{
            "language": "PYTHON", "package_name": "foundation-sdk", "package_version": ">=1.0.0 <2.0.0",
            "min_contract_major": 1, "min_contract_minor": 0,
        }],
        "required_capabilities": [],
        "resources": [{
            "resource_type": "urn:omni:resource:acme.docs:document", "display_name": "Document",
            "attributes": [], "data_scope_features": [],
        }],
        "actions": [{
            "action": action_urn, "resource_type": "urn:omni:resource:acme.docs:document", "declared_category": "LOCAL_READ",
            "side_effect": False, "max_stale_ms": 300000, "approval_template_id": None, "approval_template_revision": None,
            "idempotency_required": False, "request_schema": "sha256:" + "11" * 32,
        }],
        "hooks": [], "microfrontends": [], "events": [], "usage_meters": [],
        "reconciliation": {"idempotency_scope": "MODULE", "max_clock_skew_ms": 5000}, "extensions": {},
    }
    covered_manifest_digest = manifest_digest(manifest_body)
    manifest = {
        **manifest_body, "manifest_digest": covered_manifest_digest,
        "signatures": [_sign(
            content_key, "content-key", "omni-manifest+jws", "omni.foundation.manifest.v1", canonicalize(manifest_body),
        )],
    }
    effective_action = {
        "schema": "omni.foundation.effective-action-descriptor.v1", "contract_version": "1.0", "action": action_urn,
        "resource_type": "urn:omni:resource:acme.docs:document", "declared_category": "LOCAL_READ",
        "effective_category": "LOCAL_READ", "effective_max_stale_ms": 300000, "approval_template_id": None,
        "approval_template_revision": None, "oa_capability": None, "approval_request_action": None,
        "approval_request_field_projection": None, "action_descriptor_digest": "sha256:" + "00" * 32,
        "manifest_digest": covered_manifest_digest, "effective_revision": "1",
    }
    effective_action["action_descriptor_digest"] = effective_action_digest(effective_action)
    workload_private = {**_jwk(workload_key), "d": _b64(workload_key.private_bytes_raw())}
    descriptor = sign_workload_registration_descriptor(
        {"schema": "omni.foundation.workload-registration-descriptor.v1", "contract_version": "1.0", "workload_id": "wl-api",
         "registration_revision": "4", "manifest_digest": covered_manifest_digest, "workload_key_thumbprint": workload_thumbprint},
        private_key_jwk=workload_private, kid="workload-key", typ="omni-workload-registration-descriptor+jws",
    )
    manifest_subject = {
        "subject_type": "MANIFEST", "subject_id": "manifest-" + covered_manifest_digest[7:],
        "subject_digest": covered_manifest_digest,
    }
    workload_subject = {"subject_type": "WORKLOAD", "subject_id": "wl-api", "subject_digest": descriptor["descriptor_digest"]}
    registration = _signed({
        "schema": "omni.foundation.registration-snapshot.v1", "contract_version": "1.0", "scope": SCOPE,
        "registration_revision": "1", "coverage": {
            "requesting_workload_id": "wl-api",
            "required_subjects_digest": _digest(
                "omni.foundation.registration-coverage.v1",
                sorted([manifest_subject, workload_subject], key=canonicalize),
            ),
            "policy_manifest_count": 1, "workload_count": 1, "portal_view_count": 0,
        },
        "entries": [
            {**manifest_subject, "state": "ACTIVE", "revision": "1", "not_before": ISSUED, "valid_until": VALID_UNTIL, "descriptor": manifest},
            {**workload_subject, "state": "ACTIVE", "revision": "4", "not_before": ISSUED, "valid_until": VALID_UNTIL, "descriptor": descriptor},
        ],
    }, REGISTRATION_SNAPSHOT_DOMAIN, "snapshot_digest", "signatures", TYP["registration_snapshot"], attest_key, "attest-key")
    rbac_input_digest = _digest("omni.foundation.rbac-input.v1", {"role_definitions": [], "role_bindings": []})
    dependencies = [
        {"scope": scope, "revision": "1", "digest": _digest("omni.foundation.policy-fragment.v1", {"scope": scope["scope_key"]}),
         "rbac_input_digest": rbac_input_digest}
        for scope in (
            {"scope_type": "GLOBAL", "tenant_id": None, "caller_id": None, "scope_key": "global"},
            {"scope_type": "TENANT", "tenant_id": "acme", "caller_id": None, "scope_key": "tenant:acme"},
            SCOPE,
        )
    ]
    policy_body = {
        "schema": "omni.foundation.policy-bundle.v1", "contract_version": "1.0", "bundle_id": "bundle-example", "scope": SCOPE,
        "policy_revision": "1", "created_at": ISSUED, "not_before": ISSUED, "valid_until": VALID_UNTIL, "max_stale_ms": 300000,
        "default_effect": "DENY", "rbac_compiler_owner": "foundation", "rbac_compiler_version": "rbac-to-policy.v1",
        "rbac_compiler_revision": "1", "rbac_input_digest": rbac_input_digest, "policy_dependencies": dependencies,
        "composition_digest": _digest("omni.foundation.policy-composition.v1", {
            "scope": SCOPE, "rbac_compiler_owner": "foundation", "rbac_compiler_revision": "1",
            "rbac_compiler_version": "rbac-to-policy.v1", "policy_dependencies": dependencies,
        }),
        "rules": [], "effective_actions": [effective_action], "required_features": [],
        "manifest_set_digest": _digest(
            "omni.foundation.manifest-set.v1",
            [{"manifest_digest": covered_manifest_digest, "action": action_urn}],
        ),
    }
    policy_bundle = _signed(policy_body, "omni.foundation.policy-bundle.v1", "content_digest", "content_signatures",
                            "omni-policy-bundle+jws", content_key, "content-key")
    content = {"policy_bundle": policy_bundle, "trust_bundle": trust_bundle, "identity_snapshot": identity, "registration_snapshot": registration, "revocation_page": page}
    snapshot_digest = snapshot_content_digest(content).digest
    head = _signed({
        "schema": "omni.foundation.snapshot-head.v1", "contract_version": "1.0", "scope": SCOPE, "snapshot_id": "snap-example",
        "identity_revision": "1", "identity_epoch": "1", "policy_revision": "1", "policy_head_revision": "1", "policy_dependencies": dependencies,
        "policy_composition_digest": policy_bundle["composition_digest"], "trust_revision": "1", "registration_revision": "1",
        "registration_snapshot_digest": registration["snapshot_digest"], "revocation_cursor": page["next_cursor"],
        "manifest_set_digest": policy_bundle["manifest_set_digest"], "snapshot_digest": snapshot_digest,
    }, SNAPSHOT_HEAD_DOMAIN, "head_digest", "head_signatures", TYP["snapshot_head"], attest_key, "attest-key")
    request = {"schema": "omni.foundation.attestation-request.v1", "contract_version": "1.0", "snapshot_id": "snap-example",
               "workload_id": "wl-api", "request_id": "req-example", "nonce": _b64(bytes(range(16))), "known_content_digest": snapshot_digest}
    components = {
        "policy_bundle_digest": policy_bundle["content_digest"], "trust_bundle_digest": trust_bundle["content_digest"],
        "identity_snapshot_digest": identity["content_digest"], "registration_snapshot_digest": registration["snapshot_digest"],
        "revocation_page_digest": page["page_digest"],
    }
    attestation = _signed({
        "schema": "omni.foundation.policy-attestation.v1", "contract_version": "1.0", "attestation_id": "att-example",
        "snapshot_id": "snap-example", "scope": SCOPE, "issued_at": ISSUED, "not_before": ISSUED, "valid_until": VALID_UNTIL,
        "max_stale_ms": 300000, "content_digest": snapshot_digest, "component_digests": components, "head": head,
        "request_id": "req-example", "workload_id": "wl-api", "nonce": request["nonce"], "request_digest": attestation_request_digest(request).digest,
    }, POLICY_ATTESTATION_DOMAIN, "attestation_digest", "signatures", TYP["attestation"], attest_key, "attest-key", {"attestation_id": "att-example"})
    report = {
        "contract_version": CONTRACT_VERSION,
        "trust_bundle": validate_trust_bundle(trust_bundle, effective_now=NOW).digest,
        "bootstrap_pin": validate_bootstrap_pin(pin, trust_bundle=trust_bundle, effective_now=NOW).verified_kid,
        "org_unit": match_org_unit(identity, membership_id="m-1", org_unit_ids=["ou-eng"], tenant_id="acme", effective_now=NOW).digest,
        "revocation_cursor": apply_revocation_page(page, highest_cursor=None, highest_digest=None, trust_bundle=trust_bundle, effective_now=NOW).next_cursor,
        "snapshot_digest": snapshot_digest,
        "head": validate_snapshot_head(head, snapshot_content=content, trust_bundle=trust_bundle, effective_now=NOW).digest,
        "attestation": validate_policy_attestation(attestation, attestation_request=request, snapshot_content=content, trust_bundle=trust_bundle, effective_now=NOW).verified_kid,
        "ready": load_snapshot(
            snapshot_head=head, snapshot_content=content, policy_attestation=attestation, attestation_request=request,
            persisted_state={"highest_policy_revision": None, "highest_policy_head_revision": None, "highest_identity_revision": None,
                             "highest_identity_epoch": None, "highest_trust_revision": None, "highest_registration_revision": None,
                             "highest_revocation_cursor": None, "highest_revocation_digest": None},
            trust_bundle=trust_bundle, effective_now=NOW, process={"restarted": False, "monotonic_anchor": True},
        ).digest,
        "UNCOVERED": [
            "真实 bootstrap/fresh 在线 attestation、生产 KMS 与 root 保护",
            "Fence（S07）、HTTP/Event/Audit/Usage（S08）、生产 NonceStore/ReplayStore 持久化",
            "PolicyBundle 语义（S05）与 workload descriptor JWS 验签（S01）",
        ],
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))


def _result(vector: dict[str, Any]) -> dict[str, Any]:
    result = {"vector_id": vector["vector_id"], "canonical_hex": None, "digest": None, "accepted": False, "error_code": None}
    if vector["operation"] in SIGNED_OPERATIONS:
        result["verified_kid"] = None
    elif vector["operation"] == "revocation_page_apply":
        result["next_cursor"] = None
    return result


def run_vector(vector: dict[str, Any]) -> dict[str, Any]:
    result = _result(vector)
    try:
        material = execute_snapshot_operation(vector["operation"], vector["input"])
        if material.canonical is not None:
            result["canonical_hex"] = material.canonical.hex()
        result["digest"] = material.digest
        if "verified_kid" in result:
            result["verified_kid"] = material.verified_kid
        if "next_cursor" in result:
            result["next_cursor"] = material.next_cursor
        result["accepted"] = True
    except ContractError as error:
        result["error_code"] = error.error_code
    except (KeyError, TypeError, ValueError):
        result["error_code"] = "invalid_request"
    finally:
        if not result["accepted"]:
            for field in ("canonical_hex", "digest", "verified_kid", "next_cursor"):
                if field in result:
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
    matching = [
        artifact for artifact in catalog.get("artifacts", [])
        if isinstance(artifact, dict) and artifact.get("kind") == "vectors"
        and (catalog_path.parent / str(artifact.get("path"))).resolve() == vector_path.resolve()
    ]
    if len(matching) != 1:
        raise ContractError("invalid_request", "snapshot vectors are not a unique catalog artifact")
    if matching[0].get("sha256") != "sha256:" + hashlib.sha256(raw_vectors).hexdigest():
        raise ContractError("invalid_request", "snapshot vector artifact digest mismatch")
    document = parse_json(raw_vectors)
    if not isinstance(document, dict) or document.get("machine_identity") != MACHINE_IDENTITY or document.get("generation_profile") != GENERATION_PROFILE or document.get("source_id") != "vectors.snapshot.v1" or not isinstance(document.get("vectors"), list):
        raise ContractError("invalid_request", "snapshot vector envelope is invalid")
    if document.get("test_only") is not True or document.get("production_trust_bundle") != "UNCOVERED":
        raise ContractError("invalid_request", "snapshot vectors must be explicitly test-only with production trust uncovered")
    return document["vectors"]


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
