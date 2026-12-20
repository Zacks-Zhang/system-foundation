"""Trust / Identity / Registration / Snapshot semantics for Contract 1.0 (Wire 6.2-6.6).

Every public function validates closed structure against the generated schemas,
recomputes domain-separated digests (Wire 1.3) and verifies Ed25519 compact JWS
with keys resolved from an already validated TrustBundle. Nothing here fetches
remote material, persists state or signs with production keys.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator, FormatChecker

from .errors import ContractError
from .jsonio import canonicalize, parse_json
from .semantics import descriptor_digest, domain_separated_digest
from .workload_jws import _decode_base64url, _public_jwk

TRUST_BUNDLE_DOMAIN = "omni.foundation.trust-bundle.v1"
POLICY_BUNDLE_DOMAIN = "omni.foundation.policy-bundle.v1"
TRUST_ROOT_PIN_DOMAIN = "omni.foundation.trust-root-pin.v1"
ROOT_ROTATION_DOMAIN = "omni.foundation.root-rotation-proof.v1"
BOOTSTRAP_REQUEST_DOMAIN = "omni.foundation.bootstrap-request.v1"
BOOTSTRAP_RESPONSE_DOMAIN = "omni.foundation.bootstrap-response.v1"
IDENTITY_SNAPSHOT_DOMAIN = "omni.foundation.identity-snapshot.v1"
ORG_UNIT_RECORD_DOMAIN = "omni.foundation.org-unit-record.v1"
REVOCATION_DOMAIN = "omni.foundation.revocation.v1"
REVOCATION_PAGE_DOMAIN = "omni.foundation.revocation-page.v1"
REGISTRATION_SNAPSHOT_DOMAIN = "omni.foundation.registration-snapshot.v1"
REGISTRATION_COVERAGE_DOMAIN = "omni.foundation.registration-coverage.v1"
SNAPSHOT_HEAD_DOMAIN = "omni.foundation.snapshot-head.v1"
SNAPSHOT_CONTENT_DOMAIN = "omni.foundation.snapshot-content.v1"
ATTESTATION_REQUEST_DOMAIN = "omni.foundation.attestation-request.v1"
POLICY_ATTESTATION_DOMAIN = "omni.foundation.policy-attestation.v1"

TRUST_BUNDLE_TYP = "omni-trust-bundle+jws"
POLICY_BUNDLE_TYP = "omni-policy-bundle+jws"
IDENTITY_SNAPSHOT_TYP = "omni-identity-snapshot+jws"
REVOCATION_TYP = "omni-revocation+jws"
REVOCATION_PAGE_TYP = "omni-revocation-page+jws"
REGISTRATION_SNAPSHOT_TYP = "omni-registration-snapshot+jws"
SNAPSHOT_HEAD_TYP = "omni-snapshot-head+jws"
POLICY_ATTESTATION_TYP = "omni-policy-attestation+jws"
ROTATION_POSSESSION_TYP = "omni-root-rotation-possession+jws"
ROTATION_APPROVAL_TYP = "omni-root-rotation-approval+jws"

ROOT_USAGES = {"CONTENT", "ATTESTATION", "FENCE_ATTESTATION", "WORKLOAD", "ACTOR", "APPROVAL", "RESTORE"}
PIN_FIELDS = {"trust_domain", "root_id", "min_root_revision", "root_digest", "public_key_jwk", "public_key_thumbprint"}
SNAPSHOT_CONTENT_FIELDS = {"policy_bundle", "trust_bundle", "identity_snapshot", "registration_snapshot", "revocation_page"}
COMPONENT_DIGEST_FIELDS = {"policy_bundle_digest", "trust_bundle_digest", "identity_snapshot_digest", "registration_snapshot_digest", "revocation_page_digest"}
COVERAGE_FIELDS = {"requesting_workload_id", "required_subjects_digest", "policy_manifest_count", "workload_count", "portal_view_count"}
PERSISTED_STATE_FIELDS = {"highest_policy_revision", "highest_policy_head_revision", "highest_identity_revision", "highest_identity_epoch", "highest_trust_revision", "highest_registration_revision", "highest_revocation_cursor", "highest_revocation_digest"}
DIGEST_ADDRESSED_SUBJECTS = {"MANIFEST", "WORKLOAD", "MICROFRONTEND"}
REGISTRATION_DESCRIPTOR_TYPES = {
    "MANIFEST": "Manifest",
    "WORKLOAD": "WorkloadRegistrationDescriptor",
    "MICROFRONTEND": "MicrofrontendDescriptor",
}
UTC_TIME = re.compile(r"(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", re.ASCII)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
CURSOR = re.compile(r"rev:(global|tenant:[a-z][a-z0-9-]{0,55}|caller:[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9_-]{0,127}):([1-9][0-9]*)", re.ASCII)
FUTURE_SKEW_MS = 5000
REVOCATION_EFFECTIVE_AT_SKEW_MS = 5000
JWS_HEADER_FIELDS = {"alg", "kid", "typ", "contract_version", "digest_domain"}
FORBIDDEN_HEADER_FIELDS = {"jku", "x5u", "jwk", "crit", "b64"}
_MISSING = object()


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _schema(name: str, catalog_path: Any) -> dict[str, Any]:
    from .semantics import _schema as load_schema

    return load_schema(name, catalog_path)


def _validate(value: Any, name: str, catalog_path: Any = None) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _invalid(f"{name} must be an object")
    validator = Draft202012Validator(_schema(name, catalog_path), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(value), key=lambda error: list(error.absolute_path))
    if errors:
        path = ".".join(str(part) for part in errors[0].absolute_path) or "<root>"
        raise _invalid(f"{name} validation failed at {path}")
    return value


def _without(value: Mapping[str, Any], *keys: str) -> dict[str, Any]:
    return {key: item for key, item in value.items() if key not in keys}


def _canonical(value: Any) -> bytes:
    return canonicalize(copy.deepcopy(value))


def _digest(domain: str, value: Any) -> str:
    return domain_separated_digest(domain, value)


def _check_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise _invalid(f"{label} is not a sha256 digest")
    return value


def _revision(value: Any, label: str) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]{0,19}", value) or int(value) > 18446744073709551615:
        raise _invalid(f"{label} is outside the canonical uint64 string grammar")
    return int(value)


def parse_snapshot_time(value: Any, label: str = "time") -> datetime:
    if not isinstance(value, str) or not UTC_TIME.fullmatch(value):
        raise _invalid(f"{label} must use YYYY-MM-DDTHH:mm:ss.sssZ")
    from .identity_context import parse_time

    return parse_time(value)


def _thumbprint(public_jwk: Any) -> str:
    key = _public_jwk(public_jwk)
    canonical = canonicalize({"crv": key["crv"], "kty": key["kty"], "x": key["x"]})
    return base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b"=").decode("ascii")


def _cursor(value: Any, label: str = "cursor") -> tuple[str, int]:
    if not isinstance(value, str) or not CURSOR.fullmatch(value):
        raise _invalid(f"{label} is not a canonical rev:<scope_key>:<sequence> cursor")
    match = CURSOR.fullmatch(value)
    assert match is not None
    return match.group(1), int(match.group(2))


def _scope(value: Any, *, catalog_path: Any = None) -> dict[str, Any]:
    return _require_valid_scope(_validate(value, "PolicyScope", catalog_path))


def _same_scope(left: Any, right: Any) -> bool:
    return _canonical(left) == _canonical(right)


def _scope_key(scope: Mapping[str, Any]) -> str:
    return str(scope["scope_key"])


def _require_valid_scope(scope: dict[str, Any]) -> dict[str, Any]:
    if scope["scope_type"] == "GLOBAL":
        expected_tenant, expected_caller, expected_key = None, None, "global"
    elif scope["scope_type"] == "TENANT":
        expected_tenant, expected_caller = scope["tenant_id"], None
        expected_key = f"tenant:{expected_tenant}"
    else:
        expected_tenant, expected_caller = scope["tenant_id"], scope["caller_id"]
        expected_key = f"caller:{expected_tenant}:{expected_caller}"
    if (
        scope["tenant_id"] != expected_tenant
        or scope["caller_id"] != expected_caller
        or scope["scope_key"] != expected_key
    ):
        raise _invalid("PolicyScope fields and scope_key disagree")
    return scope


def _same(left: Any, right: Any) -> bool:
    return _canonical(left) == _canonical(right)


def _unique(values: Sequence[Any], key: str, label: str) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for item in values:
        if not isinstance(item, dict) or not isinstance(item.get(key), str):
            raise _invalid(f"{label} entries must carry a string {key}")
        if item[key] in seen:
            raise _invalid(f"duplicate {label} {key}: {item[key]}", "integrity_error")
        seen[item[key]] = item
    return seen


@dataclass(frozen=True)
class SnapshotMaterial:
    canonical: bytes
    digest: str
    verified_kid: str | None = None
    next_cursor: str | None = None


@dataclass(frozen=True)
class SnapshotLoad:
    canonical: bytes
    digest: str
    head: dict[str, Any]
    revocation_cursor: str
    gap: bool


# ---- JWS ---------------------------------------------------------------------
def _decode_segment(segment: str, label: str) -> bytes:
    return _decode_base64url(segment, label)


def _parse_header(segment: str) -> dict[str, Any]:
    try:
        header = parse_json(_decode_segment(segment, "protected header"))
    except ContractError as error:
        raise _invalid("JWS protected header is not canonical JSON") from error
    if not isinstance(header, dict):
        raise _invalid("JWS protected header must be an object")
    return header


def verify_compact_jws(
    signature: Any,
    *,
    payload: bytes,
    domain: str,
    typ: str,
    kid: str,
    public_jwk: Any,
    extra: Mapping[str, Any] | None = None,
) -> None:
    """Verify one Ed25519 compact JWS whose payload must be exactly `payload`."""

    if not isinstance(signature, str) or signature.count(".") != 2:
        raise _invalid("signature is not three-segment compact base64url")
    header_segment, payload_segment, signature_segment = signature.split(".")
    header = _parse_header(header_segment)
    required = JWS_HEADER_FIELDS | set(extra or {})
    if set(header) != required or set(header) & FORBIDDEN_HEADER_FIELDS:
        raise _invalid("JWS protected header members are not the allowlisted closed set", "unauthenticated")
    if header["alg"] != "EdDSA" or header["contract_version"] != "1.0" or header["digest_domain"] != domain:
        raise _invalid("JWS alg/contract_version/digest_domain is not allowlisted", "unauthenticated")
    if header["typ"] != typ or header["kid"] != kid:
        raise _invalid("JWS typ/kid does not match the signing purpose", "unauthenticated")
    for key, expected in (extra or {}).items():
        if header[key] != expected:
            raise _invalid(f"JWS protected header {key} does not match the signed object", "unauthenticated")
    if _decode_segment(payload_segment, "payload") != payload:
        raise _invalid("JWS payload is not the canonical digest preimage", "integrity_error")
    key = _public_jwk(public_jwk)
    public_bytes = _decode_segment(key["x"], "public JWK x")
    try:
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(
            _decode_segment(signature_segment, "signature"),
            f"{header_segment}.{payload_segment}".encode("ascii"),
        )
    except InvalidSignature as error:
        raise _invalid("Ed25519 Compact JWS signature mismatch", "unauthenticated") from error
    except ValueError as error:
        raise _invalid("Ed25519 signature is malformed", "unauthenticated") from error


# ---- trust -------------------------------------------------------------------
def trust_root_digest(value: Any) -> str:
    if not isinstance(value, dict) or set(value) != {"trust_domain", "root_id", "usages", "public_key_jwk"}:
        raise _invalid("trust root digest preimage must be the closed four-member descriptor")
    if not isinstance(value["trust_domain"], str) or not ID.fullmatch(value["trust_domain"]):
        raise _invalid("trust_domain is not an id")
    if not isinstance(value["root_id"], str) or not ID.fullmatch(value["root_id"]):
        raise _invalid("root_id is not an id")
    usages = value["usages"]
    if (
        not isinstance(usages, list)
        or not usages
        or len(set(usages)) != len(usages)
        or any(not isinstance(item, str) or item not in ROOT_USAGES for item in usages)
    ):
        raise _invalid("root usages must be a non-empty unique subset of the allowlist")
    _public_jwk(value["public_key_jwk"])
    return _digest(TRUST_ROOT_PIN_DOMAIN, value)


def _check_root(root: dict[str, Any], trust_domain: str) -> None:
    _revision(root["root_revision"], "root_revision")
    recomputed = trust_root_digest({
        "trust_domain": trust_domain, "root_id": root["root_id"], "usages": root["usages"],
        "public_key_jwk": root["public_key_jwk"],
    })
    if recomputed != root["root_digest"]:
        raise _invalid("root_digest does not match the trust-root-pin preimage", "integrity_error")


def _window(now: datetime, not_before: Any, valid_until: Any, label: str) -> None:
    start = parse_snapshot_time(not_before, f"{label} not_before")
    end = parse_snapshot_time(valid_until, f"{label} valid_until")
    if start >= end:
        raise _invalid(f"{label} validity window is empty", "integrity_error")
    if now < start or now >= end:
        raise _invalid(f"{label} is outside its validity window at effective_now", "snapshot_stale")


def validate_trust_bundle(value: Any, *, effective_now: datetime, catalog_path: Any = None) -> SnapshotMaterial:
    bundle = _validate(value, "TrustBundle", catalog_path)
    now = effective_now
    if (bundle["trust_scope"] == "TENANT") != (bundle["tenant_id"] is not None):
        raise _invalid("TENANT trust scope requires tenant_id and GLOBAL requires null")
    roots = _unique(bundle["roots"], "root_id", "root")
    for root in bundle["roots"]:
        _check_root(root, bundle["trust_domain"])
        _window(now, root["not_before"], root["valid_until"], f"root {root['root_id']}")
    keys = _unique(bundle["keys"], "kid", "signing key")
    for key in bundle["keys"]:
        root = roots.get(key["root_id"])
        if root is None:
            raise _invalid(f"signing key {key['kid']} references a missing root", "integrity_error")
        if not set(key["usages"]).issubset(root["usages"]):
            raise _invalid(f"signing key {key['kid']} usages exceed its root", "integrity_error")
        _revision(key["key_revision"], "key_revision")
        _window(now, key["not_before"], key["valid_until"], f"key {key['kid']}")
    _unique(bundle["issuer_trusts"], "issuer", "issuer trust")
    for proof in bundle["root_rotation_proofs"]:
        _verify_rotation_proof(proof, roots=roots, catalog_path=catalog_path)
    body = _without(bundle, "content_digest", "content_signatures")
    if _digest(TRUST_BUNDLE_DOMAIN, body) != bundle["content_digest"]:
        raise _invalid("content_digest does not match the TrustBundle preimage", "integrity_error")
    payload = _canonical(body)
    verified_kid = _verify_bundle_signatures(
        bundle["content_signatures"], payload=payload, domain=TRUST_BUNDLE_DOMAIN, typ=TRUST_BUNDLE_TYP,
        usage="CONTENT", keys=bundle["keys"], roots=roots, effective_now=now,
    )
    _window(now, bundle["not_before"], bundle["valid_until"], "trust bundle")
    _check_age(now, bundle["issued_at"], bundle["max_stale_ms"], "trust bundle")
    return SnapshotMaterial(payload, bundle["content_digest"], verified_kid)


def _check_age(now: datetime, issued_at: Any, max_stale_ms: Any, label: str) -> None:
    issued = parse_snapshot_time(issued_at, f"{label} issued_at")
    if issued > now:
        delta = (issued - now).total_seconds() * 1000
        if delta > FUTURE_SKEW_MS:
            raise _invalid(f"{label} issued_at is in the future", "snapshot_stale")
    age = max(0, int((now - issued).total_seconds() * 1000))
    if not isinstance(max_stale_ms, int) or isinstance(max_stale_ms, bool) or max_stale_ms < 0:
        raise _invalid(f"{label} max_stale_ms must be a non-negative integer")
    if age >= max_stale_ms:
        raise _invalid(f"{label} exceeds max_stale_ms at effective_now", "snapshot_stale")


def _resolve_key(kid: Any, *, usage: str, keys: Sequence[dict[str, Any]], roots: Mapping[str, dict[str, Any]], effective_now: datetime) -> dict[str, Any]:
    if not isinstance(kid, str):
        raise _invalid("JWS kid is not a string", "unauthenticated")
    matches = [key for key in keys if key["kid"] == kid]
    if len(matches) != 1:
        raise _invalid(f"JWS kid {kid!r} does not resolve to exactly one trust key", "unauthenticated")
    key = matches[0]
    root = roots.get(key["root_id"])
    if root is None or usage not in key["usages"] or usage not in root["usages"]:
        raise _invalid(f"trust key {kid!r} is not authorized for {usage}", "unauthenticated")
    if usage == "ATTESTATION" and key["usages"] != ["ATTESTATION"]:
        raise _invalid(f"trust key {kid!r} is not dedicated to ATTESTATION", "unauthenticated")
    if key["state"] != "ACTIVE" or root["state"] == "REVOKED":
        raise _invalid(f"trust key {kid!r} or its root is not active", "unauthenticated")
    start = parse_snapshot_time(key["not_before"], "key not_before")
    end = parse_snapshot_time(key["valid_until"], "key valid_until")
    if not start <= effective_now < end:
        raise _invalid(f"trust key {kid!r} is outside its validity window", "unauthenticated")
    return key


def _verify_bundle_signatures(
    signatures: Sequence[Any],
    *,
    payload: bytes,
    domain: str,
    typ: str,
    usage: str,
    keys: Sequence[dict[str, Any]],
    roots: Mapping[str, dict[str, Any]],
    effective_now: datetime,
    extra: Mapping[str, Any] | None = None,
) -> str:
    if not isinstance(signatures, list) or not signatures:
        raise _invalid("at least one content signature is required", "unauthenticated")
    failures: list[ContractError] = []
    for signature in signatures:
        try:
            header = _parse_header(signature.split(".")[0]) if isinstance(signature, str) and signature.count(".") == 2 else {}
            kid = header.get("kid")
            key = _resolve_key(kid, usage=usage, keys=keys, roots=roots, effective_now=effective_now)
            verify_compact_jws(signature, payload=payload, domain=domain, typ=typ, kid=kid, public_jwk=key["public_key_jwk"], extra=extra)
            return str(kid)
        except ContractError as error:
            if error.error_code not in {"unauthenticated", "integrity_error"}:
                raise
            failures.append(error)
    raise _invalid("no trust key verified the signature: " + "; ".join(str(error) for error in failures), "unauthenticated")


def _verify_rotation_proof(
    proof: dict[str, Any],
    *,
    roots: Mapping[str, dict[str, Any]],
    old_root: dict[str, Any] | None = None,
    new_root: dict[str, Any] | None = None,
    catalog_path: Any = None,
) -> None:
    _validate(proof, "RootRotationProof", catalog_path)
    body = _without(proof, "new_root_possession_proof", "old_root_signature", "rotation_digest")
    if _digest(ROOT_ROTATION_DOMAIN, body) != proof["rotation_digest"]:
        raise _invalid("rotation_digest does not match the rotation preimage", "integrity_error")
    if _revision(proof["new_root_revision"], "new_root_revision") <= _revision(proof["old_root_revision"], "old_root_revision"):
        raise _invalid("root rotation must strictly advance root_revision", "integrity_error")
    old = old_root or roots.get(proof["old_root_id"])
    new = new_root or roots.get(proof["new_root_id"])
    if old is None or new is None:
        raise _invalid("rotation proof references an unknown root", "unauthenticated")
    if old["root_digest"] != proof["old_root_digest"] or new["root_digest"] != proof["new_root_digest"]:
        raise _invalid("rotation proof digests do not match the referenced roots", "integrity_error")
    if _revision(new["root_revision"], "root_revision") != _revision(proof["new_root_revision"], "new_root_revision"):
        raise _invalid("rotation new_root_revision differs from the referenced root", "integrity_error")
    if old["root_id"] == proof["old_root_id"] and _revision(old["root_revision"], "old_root_revision") != _revision(proof["old_root_revision"], "old_root_revision"):
        raise _invalid("rotation old_root_revision differs from the referenced root", "integrity_error")
    payload = _canonical({**body, "rotation_digest": proof["rotation_digest"]})
    extra = {"rotation_digest": proof["rotation_digest"]}
    verify_compact_jws(
        proof["new_root_possession_proof"], payload=payload, domain=ROOT_ROTATION_DOMAIN, typ=ROTATION_POSSESSION_TYP,
        kid=proof["new_root_id"], public_jwk=new["public_key_jwk"], extra=extra,
    )
    verify_compact_jws(
        proof["old_root_signature"], payload=payload, domain=ROOT_ROTATION_DOMAIN, typ=ROTATION_APPROVAL_TYP,
        kid=proof["old_root_id"], public_jwk=old["public_key_jwk"], extra=extra,
    )


def verify_root_rotation(
    value: Any,
    *,
    old_root_public_jwk: Any,
    new_root_public_jwk: Any,
    effective_now: datetime,
    catalog_path: Any = None,
) -> SnapshotMaterial:
    proof = _validate(value, "RootRotationProof", catalog_path)
    old_public = _public_jwk(old_root_public_jwk)
    new_public = _public_jwk(new_root_public_jwk)
    body = _without(proof, "new_root_possession_proof", "old_root_signature", "rotation_digest")
    if _digest(ROOT_ROTATION_DOMAIN, body) != proof["rotation_digest"]:
        raise _invalid("rotation_digest does not match the rotation preimage", "integrity_error")
    if _revision(proof["new_root_revision"], "new_root_revision") <= _revision(proof["old_root_revision"], "old_root_revision"):
        raise _invalid("root rotation must strictly advance root_revision", "integrity_error")
    payload = _canonical({**body, "rotation_digest": proof["rotation_digest"]})
    extra = {"rotation_digest": proof["rotation_digest"]}
    verify_compact_jws(
        proof["new_root_possession_proof"], payload=payload, domain=ROOT_ROTATION_DOMAIN, typ=ROTATION_POSSESSION_TYP,
        kid=proof["new_root_id"], public_jwk=new_public, extra=extra,
    )
    verify_compact_jws(
        proof["old_root_signature"], payload=payload, domain=ROOT_ROTATION_DOMAIN, typ=ROTATION_APPROVAL_TYP,
        kid=proof["old_root_id"], public_jwk=old_public, extra=extra,
    )
    _ = effective_now
    return SnapshotMaterial(_canonical(body), proof["rotation_digest"], proof["new_root_id"])


def validate_bootstrap_pin(
    pin: Any,
    *,
    trust_bundle: Any,
    effective_now: datetime,
    catalog_path: Any = None,
) -> SnapshotMaterial:
    if not isinstance(pin, dict) or set(pin) != PIN_FIELDS:
        raise _invalid("BootstrapTrustPin must carry exactly the six self-contained members; digest-only pins are rejected")
    for field in ("trust_domain", "root_id"):
        if not isinstance(pin[field], str) or not ID.fullmatch(pin[field]):
            raise _invalid(f"{field} is not an id")
    _revision(pin["min_root_revision"], "min_root_revision")
    _check_digest(pin["root_digest"], "root_digest")
    _public_jwk(pin["public_key_jwk"])
    if not isinstance(pin["public_key_thumbprint"], str) or not THUMBPRINT.fullmatch(pin["public_key_thumbprint"]):
        raise _invalid("public_key_thumbprint is not a canonical RFC 7638 thumbprint")
    if _thumbprint(pin["public_key_jwk"]) != pin["public_key_thumbprint"]:
        raise _invalid("public_key_thumbprint does not match public_key_jwk")
    material = validate_trust_bundle(trust_bundle, effective_now=effective_now, catalog_path=catalog_path)
    bundle = trust_bundle
    if bundle["trust_domain"] != pin["trust_domain"]:
        raise _invalid("trust_domain differs from the pinned trust domain", "unauthenticated")
    roots = {root["root_id"]: root for root in bundle["roots"]}
    pinned = roots.get(pin["root_id"])
    if pinned is None:
        raise _invalid("pinned root is absent from the TrustBundle; self-signed, fixture or unknown roots are rejected", "unauthenticated")
    if _revision(pinned["root_revision"], "root_revision") < _revision(pin["min_root_revision"], "min_root_revision"):
        raise _invalid("pinned root revision is below min_root_revision", "revision_conflict")
    recomputed = trust_root_digest({
        "trust_domain": bundle["trust_domain"], "root_id": pinned["root_id"], "usages": pinned["usages"],
        "public_key_jwk": pinned["public_key_jwk"],
    })
    if recomputed != pin["root_digest"] or pinned["root_digest"] != pin["root_digest"]:
        raise _invalid("pin root_digest differs from the root descriptor recomputed with the response usages", "integrity_error")
    if _thumbprint(pinned["public_key_jwk"]) != pin["public_key_thumbprint"] or pinned["public_key_jwk"] != pin["public_key_jwk"]:
        raise _invalid("pinned root public key differs from the pin", "integrity_error")
    keys = {key["kid"]: key for key in bundle["keys"]}
    signer = keys.get(str(material.verified_kid))
    assert signer is not None
    if not _root_authorized(
        signer["root_id"], pinned, bundle["root_rotation_proofs"], roots, catalog_path=catalog_path
    ):
        raise _invalid("content signer root is neither pinned nor authorized by a complete rotation chain", "unauthenticated")
    return SnapshotMaterial(_canonical(pin), pin["root_digest"], material.verified_kid)


def _root_authorized(
    root_id: str,
    pinned: dict[str, Any],
    proofs: Sequence[dict[str, Any]],
    roots: Mapping[str, dict[str, Any]],
    *,
    catalog_path: Any = None,
) -> bool:
    if root_id == pinned["root_id"]:
        return True
    frontier = {pinned["root_id"]: (pinned, _revision(pinned["root_revision"], "root_revision"))}
    for _ in range(len(proofs) + 1):
        advanced = False
        for proof in proofs:
            if proof["old_root_id"] in frontier and proof["new_root_id"] not in frontier:
                old_root, old_revision = frontier[proof["old_root_id"]]
                if _revision(proof["old_root_revision"], "old_root_revision") != old_revision:
                    continue
                _verify_rotation_proof(
                    proof,
                    roots=roots,
                    old_root=old_root,
                    new_root=roots.get(proof["new_root_id"]),
                    catalog_path=catalog_path,
                )
                new_root = roots[proof["new_root_id"]]
                frontier[proof["new_root_id"]] = (new_root, _revision(proof["new_root_revision"], "new_root_revision"))
                advanced = True
                if proof["new_root_id"] == root_id:
                    return True
        if not advanced:
            break
    return root_id in frontier


def bootstrap_request_digest(value: Any, *, catalog_path: Any = None) -> SnapshotMaterial:
    request = _validate(value, "BootstrapRequest", catalog_path)
    body = _canonical(request)
    return SnapshotMaterial(body, _digest(BOOTSTRAP_REQUEST_DOMAIN, request))


def attestation_request_digest(value: Any, *, catalog_path: Any = None) -> SnapshotMaterial:
    request = _validate(value, "AttestationRequest", catalog_path)
    body = _canonical(request)
    return SnapshotMaterial(body, _digest(ATTESTATION_REQUEST_DOMAIN, request))


# ---- identity ----------------------------------------------------------------
def _entity_records(snapshot: dict[str, Any]) -> list[tuple[str, Sequence[dict[str, Any]], str]]:
    return [
        ("clients", snapshot["clients"], "mapping_id"),
        ("callers", snapshot["callers"], "caller_id"),
        ("users", snapshot["users"], "user_id"),
        ("memberships", snapshot["memberships"], "membership_id"),
        ("sessions", snapshot["sessions"], "session_id"),
        ("delegations", snapshot["delegations"], "delegation_id"),
    ]


def _org_units(snapshot: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    for unit in snapshot["org_units"]:
        key = (unit["tenant_id"], unit["org_unit_id"])
        if key in seen:
            raise _invalid("duplicate OrgUnitRecord", "integrity_error")
        seen[key] = unit
    return seen


def _identity_checks(snapshot: dict[str, Any]) -> None:
    for label, records, key in _entity_records(snapshot):
        _unique(records, key, label)
    units = _org_units(snapshot)
    for membership in snapshot["memberships"]:
        for unit_id in membership["org_unit_ids"]:
            if (snapshot["scope"]["tenant_id"], unit_id) not in units:
                raise _invalid(f"membership {membership['membership_id']} references a missing org unit", "integrity_error")


def validate_identity_snapshot(value: Any, *, trust_bundle: Any, effective_now: datetime, catalog_path: Any = None) -> SnapshotMaterial:
    snapshot = _validate(value, "IdentitySnapshot", catalog_path)
    _require_valid_scope(snapshot["scope"])
    _identity_checks(snapshot)
    bundle = _validate(trust_bundle, "TrustBundle", catalog_path)
    roots = {root["root_id"]: root for root in bundle["roots"]}
    body = _without(snapshot, "content_digest", "content_signatures")
    if _digest(IDENTITY_SNAPSHOT_DOMAIN, body) != snapshot["content_digest"]:
        raise _invalid("content_digest does not match the IdentitySnapshot preimage", "integrity_error")
    payload = _canonical(body)
    verified_kid = _verify_bundle_signatures(
        snapshot["content_signatures"], payload=payload, domain=IDENTITY_SNAPSHOT_DOMAIN, typ=IDENTITY_SNAPSHOT_TYP,
        usage="CONTENT", keys=bundle["keys"], roots=roots, effective_now=effective_now,
    )
    _window(effective_now, snapshot["not_before"], snapshot["valid_until"], "identity snapshot")
    _check_age(effective_now, snapshot["issued_at"], snapshot["max_stale_ms"], "identity snapshot")
    return SnapshotMaterial(payload, snapshot["content_digest"], verified_kid)


def _selector_window(now: datetime, not_before: Any, valid_until: Any, label: str) -> None:
    try:
        _window(now, not_before, valid_until, label)
    except ContractError as error:
        if error.error_code == "snapshot_stale":
            raise _invalid(f"{label} is outside its validity window; the selector does not match", "forbidden") from error
        raise


def match_org_unit(
    identity_snapshot: Any,
    *,
    membership_id: Any,
    org_unit_ids: Sequence[Any],
    tenant_id: Any,
    effective_now: datetime,
    catalog_path: Any = None,
) -> SnapshotMaterial:
    snapshot = _validate(identity_snapshot, "IdentitySnapshot", catalog_path)
    _require_valid_scope(snapshot["scope"])
    _identity_checks(snapshot)
    if not isinstance(membership_id, str) or not isinstance(tenant_id, str):
        raise _invalid("membership_id and tenant_id must be strings")
    if not isinstance(org_unit_ids, list) or not org_unit_ids or not all(isinstance(item, str) for item in org_unit_ids):
        raise _invalid("org_unit_ids must be a non-empty string array")
    if snapshot["scope"]["tenant_id"] != tenant_id:
        raise _invalid("org unit tenant differs from the identity snapshot scope", "forbidden")
    memberships = {item["membership_id"]: item for item in snapshot["memberships"]}
    membership = memberships.get(membership_id)
    if membership is None:
        raise _invalid("membership is absent from the identity snapshot", "forbidden")
    if membership["state"] != "ACTIVE" or not set(org_unit_ids).issubset(membership["org_unit_ids"]):
        raise _invalid("membership is not active for the requested org units", "forbidden")
    _selector_window(effective_now, membership["not_before"], membership["valid_until"], "membership")
    units = _org_units(snapshot)
    matched: dict[str, Any] | None = None
    for unit_id in org_unit_ids:
        unit = units.get((tenant_id, unit_id))
        if unit is None or unit["state"] != "ACTIVE":
            raise _invalid(f"org unit {unit_id} is missing, cross-tenant or not active", "forbidden")
        _selector_window(effective_now, unit["not_before"], unit["valid_until"], f"org unit {unit_id}")
        if matched is None:
            matched = unit
    assert matched is not None
    return SnapshotMaterial(_canonical(matched), _digest(ORG_UNIT_RECORD_DOMAIN, matched))


# ---- revocation --------------------------------------------------------------
def _check_subject(record: dict[str, Any]) -> None:
    subject_type = record["subject_type"]
    digest = record["subject_digest"]
    if subject_type in DIGEST_ADDRESSED_SUBJECTS:
        if digest is None:
            raise _invalid(f"{subject_type} revocation requires subject_digest")
    elif digest is not None:
        raise _invalid(f"{subject_type} revocation must carry a null subject_digest")
    if subject_type in DIGEST_ADDRESSED_SUBJECTS and record["subject_revision"] is None:
        raise _invalid(f"{subject_type} revocation requires subject_revision")
    if subject_type not in {"SESSION", "DELEGATION"} and record["subject_epoch"] is not None:
        raise _invalid(f"{subject_type} revocation must carry a null subject_epoch")
    if subject_type == "MANIFEST" and record["subject_id"] != "manifest-" + str(digest)[7:]:
        raise _invalid("MANIFEST subject_id must be manifest- plus the digest hex")
    if subject_type == "MICROFRONTEND" and record["subject_id"] != "view-" + str(digest)[7:]:
        raise _invalid("MICROFRONTEND subject_id must be view- plus the digest hex")
    scope_key, sequence = _cursor(record["cursor"])
    if scope_key != _scope_key(record["scope"]):
        raise _invalid("cursor scope differs from the revocation scope")
    if (sequence == 1) != (record["previous_cursor"] is None):
        raise _invalid("genesis revocation must have a null previous_cursor and later ones a cursor")
    if record["previous_cursor"] is not None:
        previous_key, previous_sequence = _cursor(record["previous_cursor"])
        if previous_key != scope_key:
            raise _invalid("previous_cursor must carry the same scope as the revocation")
        if previous_sequence != sequence - 1:
            raise _invalid("previous_cursor must be the immediately preceding cursor of the same scope", "integrity_error")


def validate_revocation(
    value: Any,
    *,
    expected_scope: Any,
    trust_bundle: Any,
    effective_now: datetime,
    catalog_path: Any = None,
) -> SnapshotMaterial:
    record = _validate(value, "Revocation", catalog_path)
    _require_valid_scope(record["scope"])
    _check_subject(record)
    if not _same_scope(record["scope"], _scope(expected_scope, catalog_path=catalog_path)):
        raise _invalid("revocation scope differs from the expected scope")
    body = _without(record, "revocation_digest", "signatures")
    if _digest(REVOCATION_DOMAIN, body) != record["revocation_digest"]:
        raise _invalid("revocation_digest does not match the revocation preimage", "integrity_error")
    bundle = _validate(trust_bundle, "TrustBundle", catalog_path)
    roots = {root["root_id"]: root for root in bundle["roots"]}
    payload = _canonical(body)
    verified_kid = _verify_bundle_signatures(
        record["signatures"], payload=payload, domain=REVOCATION_DOMAIN, typ=REVOCATION_TYP,
        usage="CONTENT", keys=bundle["keys"], roots=roots, effective_now=effective_now,
    )
    recorded_at = parse_snapshot_time(record["recorded_at"], "revocation recorded_at")
    effective_at = parse_snapshot_time(record["effective_at"], "revocation effective_at")
    if effective_at > recorded_at + timedelta(milliseconds=REVOCATION_EFFECTIVE_AT_SKEW_MS):
        raise _invalid(
            "revocation effective_at exceeds recorded_at by more than the fixed 5000ms window",
            "integrity_error",
        )
    return SnapshotMaterial(payload, record["revocation_digest"], verified_kid)


def _validate_page(page: dict[str, Any], bundle: dict[str, Any], effective_now: datetime, catalog_path: Any) -> None:
    _require_valid_scope(page["scope"])
    roots = {root["root_id"]: root for root in bundle["roots"]}
    body = _without(page, "page_digest", "signatures")
    if _digest(REVOCATION_PAGE_DOMAIN, body) != page["page_digest"]:
        raise _invalid("page_digest does not match the RevocationPage preimage", "integrity_error")
    scope_key = _scope_key(page["scope"])
    from_key, from_sequence = _cursor(page["from_cursor"])
    next_key, next_sequence = _cursor(page["next_cursor"])
    if from_key != scope_key or next_key != scope_key:
        raise _invalid("page cursors must carry the page scope", "integrity_error")
    # from_cursor is the first returned position: a non-empty page starts with the
    # entry at from_cursor (genesis pages therefore start at sequence 1 with a null
    # previous_cursor); every later entry chains to the previous entry's cursor.
    previous: str | None = f"rev:{scope_key}:{from_sequence - 1}" if from_sequence > 1 else None
    expected_sequence = from_sequence
    for entry in page["entries"]:
        validate_revocation(
            entry, expected_scope=page["scope"], trust_bundle=bundle, effective_now=effective_now,
            catalog_path=catalog_path,
        )
        _, sequence = _cursor(entry["cursor"])
        if sequence != expected_sequence or entry["previous_cursor"] != previous:
            raise _invalid("revocation page entries are not continuous from from_cursor", "integrity_error")
        previous = entry["cursor"]
        expected_sequence += 1
    if page["entries"]:
        if next_sequence != expected_sequence - 1:
            raise _invalid("next_cursor must be the last returned cursor", "integrity_error")
    elif page["next_cursor"] != page["from_cursor"]:
        raise _invalid("an empty page must return from_cursor as next_cursor", "integrity_error")
    _verify_bundle_signatures(
        page["signatures"], payload=_canonical(body), domain=REVOCATION_PAGE_DOMAIN, typ=REVOCATION_PAGE_TYP,
        usage="CONTENT", keys=bundle["keys"], roots=roots, effective_now=effective_now,
    )


def apply_revocation_page(
    value: Any,
    *,
    highest_cursor: Any,
    highest_digest: Any = _MISSING,
    trust_bundle: Any,
    effective_now: datetime,
    catalog_path: Any = None,
) -> SnapshotMaterial:
    page = _validate(value, "RevocationPage", catalog_path)
    bundle = _validate(trust_bundle, "TrustBundle", catalog_path)
    _validate_page(page, bundle, effective_now, catalog_path)
    if highest_digest is _MISSING:
        raise _invalid("highest_digest is required", "integrity_error")
    if (highest_cursor is None) != (highest_digest is None):
        raise _invalid("highest_cursor and highest_digest must be null together", "integrity_error")
    if highest_digest is not None and (not isinstance(highest_digest, str) or not DIGEST.fullmatch(highest_digest)):
        raise _invalid("highest_digest must be a sha256 digest", "integrity_error")
    scope_key = _scope_key(page["scope"])
    from_sequence = _cursor(page["from_cursor"])[1]
    next_sequence = _cursor(page["next_cursor"])[1]
    if page["gap"]:
        # A gap page is never applied, but a conflicting replayed entry is an integrity
        # failure even when the page also declares a gap.
        if highest_cursor is not None and highest_digest is not None and page["entries"]:
            if isinstance(highest_digest, str) and DIGEST.fullmatch(highest_digest):
                try:
                    highest_key, highest_sequence = _cursor(highest_cursor)
                except ContractError:
                    highest_key, highest_sequence = None, -1
                if highest_key == scope_key and any(
                    _cursor(entry["cursor"])[1] == highest_sequence
                    and entry["revocation_digest"] != highest_digest
                    for entry in page["entries"]
                ):
                    raise _invalid("replayed revocation carries a different digest", "integrity_error")
        raise _invalid("revocation page declares a gap; entries are not applied after the local cursor", "revocation_gap")
    if highest_cursor is None:
        if highest_digest is not None:
            raise _invalid("highest_digest without highest_cursor", "integrity_error")
        if from_sequence != 1:
            raise _invalid("revocation page does not start at genesis", "revocation_gap")
        return SnapshotMaterial(None, None, None, page["next_cursor"] if page["entries"] else page["from_cursor"])
    if highest_digest is not None and (not isinstance(highest_digest, str) or not DIGEST.fullmatch(highest_digest)):
        raise _invalid("highest_digest must be a sha256 digest", "integrity_error")
    highest_key, highest_sequence = _cursor(highest_cursor)
    if highest_key != scope_key:
        raise _invalid("page scope differs from the local highest cursor scope", "integrity_error")
    if not page["entries"]:
        if from_sequence in {highest_sequence, highest_sequence + 1}:
            return SnapshotMaterial(None, None, None, highest_cursor)
        raise _invalid("an empty page from a cursor other than the local position leaves the local cursor stale", "cursor_stale")
    # Wire 6.5: an entry at the locally stored highest sequence must carry the locally
    # recorded digest, including when the page starts earlier and advances past it.
    if highest_digest is not None:
        for entry in page["entries"]:
            if _cursor(entry["cursor"])[1] == highest_sequence and entry["revocation_digest"] != highest_digest:
                raise _invalid("replayed revocation carries a different digest", "integrity_error")
    if next_sequence <= highest_sequence:
        return SnapshotMaterial(None, None, None, highest_cursor)
    if from_sequence > highest_sequence + 1:
        raise _invalid("revocation page skips sequences after the local cursor", "revocation_gap")
    return SnapshotMaterial(None, None, None, page["next_cursor"])


# ---- registration ------------------------------------------------------------
def registration_coverage_digest(value: Any) -> SnapshotMaterial:
    if not isinstance(value, list) or not value:
        raise _invalid("coverage subjects must be a non-empty array")
    seen: set[tuple[str, str, str]] = set()
    for subject in value:
        if not isinstance(subject, dict) or set(subject) != {"subject_type", "subject_id", "subject_digest"}:
            raise _invalid("coverage subjects must be closed (subject_type,subject_id,subject_digest) records")
        if subject["subject_type"] not in DIGEST_ADDRESSED_SUBJECTS or not isinstance(subject["subject_id"], str):
            raise _invalid("coverage subject type or id is invalid")
        _check_digest(subject["subject_digest"], "subject_digest")
        key = (subject["subject_type"], subject["subject_id"], subject["subject_digest"])
        if key in seen:
            raise _invalid("coverage subjects contain a duplicate")
        seen.add(key)
    ordered = sorted(value, key=_canonical)
    return SnapshotMaterial(_canonical(ordered), _digest(REGISTRATION_COVERAGE_DOMAIN, ordered))


def _require_registration_descriptor_variants(value: Any, catalog_path: Any = None) -> None:
    if not isinstance(value, dict) or not isinstance(value.get("entries"), list):
        return
    for entry in value["entries"]:
        if not isinstance(entry, dict):
            continue
        expected = REGISTRATION_DESCRIPTOR_TYPES.get(entry.get("subject_type"))
        descriptor = entry.get("descriptor")
        if expected is None or not isinstance(descriptor, dict):
            continue
        actual = None
        for candidate in REGISTRATION_DESCRIPTOR_TYPES.values():
            try:
                _validate(descriptor, candidate, catalog_path)
            except ContractError:
                continue
            actual = candidate
            break
        if actual is not None and actual != expected:
            raise _invalid(
                f"{entry.get('subject_type')} descriptor must be {expected}, not {actual}",
                "integrity_error",
            )


def _entry_digest_matches(entry: dict[str, Any], catalog_path: Any) -> bool:
    descriptor = entry["descriptor"]
    if not isinstance(descriptor, dict):
        return False
    if entry["subject_type"] == "MANIFEST":
        if descriptor.get("schema") != "omni.foundation.manifest.v1":
            return False
        if descriptor.get("manifest_digest") != entry["subject_digest"]:
            return False
        from .manifest import manifest_digest

        try:
            return manifest_digest(descriptor, catalog_path=catalog_path) == entry["subject_digest"]
        except ContractError:
            return False
    if entry["subject_type"] == "MICROFRONTEND":
        return "schema" not in descriptor and descriptor.get("artifact_digest") == entry["subject_digest"]
    from .semantics import PREIMAGE_FIELDS

    if descriptor.get("descriptor_digest") != entry["subject_digest"]:
        return False
    if descriptor.get("schema") != "omni.foundation.workload-registration-descriptor.v1":
        return False
    preimage = {field: descriptor.get(field) for field in PREIMAGE_FIELDS}
    try:
        return descriptor_digest(preimage, catalog_path=catalog_path) == entry["subject_digest"]
    except ContractError:
        return False


def _registration_revision(entry: dict[str, Any]) -> int:
    descriptor = entry["descriptor"]
    if entry["subject_type"] == "MANIFEST":
        return _revision(descriptor["manifest_revision"], "manifest_revision")
    if entry["subject_type"] == "WORKLOAD":
        return _revision(descriptor["registration_revision"], "registration_revision")
    return _revision(entry["revision"], "RegistrationStateRecord revision")


def _check_registration_revocation_binding(entries: Sequence[dict[str, Any]], page: dict[str, Any]) -> None:
    by_subject = {(entry["subject_type"], entry["subject_id"]): entry for entry in entries}
    for revocation in page["entries"]:
        if revocation["subject_type"] not in DIGEST_ADDRESSED_SUBJECTS:
            continue
        current = by_subject.get((revocation["subject_type"], revocation["subject_id"]))
        if current is None:
            continue
        current_revision = _registration_revision(current)
        revocation_revision = _revision(revocation["subject_revision"], "revocation subject_revision")
        if revocation_revision > current_revision:
            raise _invalid("revocation references a future registration revision", "integrity_error")
        if revocation["subject_digest"] != current["subject_digest"]:
            if revocation["subject_type"] == "WORKLOAD" and revocation_revision < current_revision:
                continue
            raise _invalid("revocation subject_digest conflicts with the current registration subject", "integrity_error")
        if revocation_revision == current_revision:
            if current["state"] != "REVOKED":
                raise _invalid("current registration state conflicts with a revocation", "integrity_error")
        elif revocation["subject_type"] != "MICROFRONTEND":
            raise _invalid("revocation revision and digest conflict with the current registration subject", "integrity_error")


def validate_registration_snapshot(
    value: Any,
    *,
    requesting_workload_id: Any,
    manifest_digests: Sequence[Any],
    view_artifact_digests: Sequence[Any],
    trust_bundle: Any,
    effective_now: datetime,
    revocation_page: Any = _MISSING,
    catalog_path: Any = None,
) -> SnapshotMaterial:
    _require_registration_descriptor_variants(value, catalog_path)
    snapshot = _validate(value, "RegistrationSnapshot", catalog_path)
    _require_valid_scope(snapshot["scope"])
    if not isinstance(requesting_workload_id, str) or not ID.fullmatch(requesting_workload_id):
        raise _invalid("requesting_workload_id is not an id")
    for digest in [*manifest_digests, *view_artifact_digests]:
        _check_digest(digest, "required subject digest")
    bundle = _validate(trust_bundle, "TrustBundle", catalog_path)
    roots = {root["root_id"]: root for root in bundle["roots"]}
    body = _without(snapshot, "snapshot_digest", "signatures")
    if _digest(REGISTRATION_SNAPSHOT_DOMAIN, body) != snapshot["snapshot_digest"]:
        raise _invalid("snapshot_digest does not match the RegistrationSnapshot preimage", "integrity_error")
    payload = _canonical(body)
    verified_kid = _verify_bundle_signatures(
        snapshot["signatures"], payload=payload, domain=REGISTRATION_SNAPSHOT_DOMAIN, typ=REGISTRATION_SNAPSHOT_TYP,
        usage="ATTESTATION", keys=bundle["keys"], roots=roots, effective_now=effective_now,
    )
    coverage = snapshot["coverage"]
    if not isinstance(coverage, dict) or set(coverage) != COVERAGE_FIELDS:
        raise _invalid("coverage must be the closed five-member object")
    for field in ("policy_manifest_count", "workload_count", "portal_view_count"):
        if not isinstance(coverage[field], int) or isinstance(coverage[field], bool) or coverage[field] < 0:
            raise _invalid(f"coverage {field} must be a non-negative integer")
    if coverage["requesting_workload_id"] != requesting_workload_id:
        raise _invalid("coverage requesting_workload_id differs from the request", "integrity_error")
    required: dict[tuple[str, str], str] = {}
    for digest in manifest_digests:
        required[("MANIFEST", "manifest-" + digest[7:])] = digest
    required[("WORKLOAD", requesting_workload_id)] = ""
    for digest in view_artifact_digests:
        required[("MICROFRONTEND", "view-" + digest[7:])] = digest
    present: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in snapshot["entries"]:
        key = (entry["subject_type"], entry["subject_id"])
        if key in present:
            raise _invalid("RegistrationSnapshot contains a duplicate subject", "integrity_error")
        present[key] = entry
        if not _entry_digest_matches(entry, catalog_path):
            raise _invalid(f"entry {entry['subject_id']} subject_digest differs from its descriptor", "integrity_error")
    for key, digest in required.items():
        entry = present.get(key)
        if entry is None:
            raise _invalid(f"RegistrationSnapshot coverage is missing required subject {key}", "integrity_error")
        if digest and entry["subject_digest"] != digest:
            raise _invalid(f"required subject {key} carries a different digest", "integrity_error")
        if key[0] == "WORKLOAD":
            for other in snapshot["entries"]:
                if other["subject_type"] == "WORKLOAD" and other["subject_id"] != requesting_workload_id:
                    raise _invalid("RegistrationSnapshot carries a workload outside the coverage", "integrity_error")
    for key in present:
        if key not in required:
            raise _invalid(f"RegistrationSnapshot carries an extra subject {key} outside the coverage", "integrity_error")
    subjects = [{"subject_type": e["subject_type"], "subject_id": e["subject_id"], "subject_digest": e["subject_digest"]} for e in snapshot["entries"]]
    if _digest(REGISTRATION_COVERAGE_DOMAIN, sorted(subjects, key=_canonical)) != coverage["required_subjects_digest"]:
        raise _invalid("coverage required_subjects_digest differs from the recomputed subject set", "integrity_error")
    if (
        coverage["policy_manifest_count"] != len(set(manifest_digests))
        or coverage["workload_count"] != 1
        or coverage["portal_view_count"] != len(set(view_artifact_digests))
    ):
        raise _invalid("coverage counts differ from the recomputed subject set", "integrity_error")
    manifest_set = set(manifest_digests)
    for entry in snapshot["entries"]:
        if entry["subject_type"] == "WORKLOAD":
            descriptor = entry["descriptor"]
            if descriptor["workload_id"] != requesting_workload_id or descriptor["workload_id"] != entry["subject_id"]:
                raise _invalid("WORKLOAD descriptor workload_id differs from the requested/entry identity", "integrity_error")
            if descriptor["manifest_digest"] not in manifest_set:
                raise _invalid("WORKLOAD descriptor manifest_digest is outside the covered Manifest set", "integrity_error")
    for entry in snapshot["entries"]:
        if entry["subject_type"] in {"MANIFEST", "WORKLOAD"} and entry["state"] != "ACTIVE":
            raise _invalid(
                f"RegistrationSnapshot {entry['subject_type']} {entry['subject_id']} is not ACTIVE",
                "integrity_error",
            )
    if revocation_page is None:
        raise _invalid("revocation_page must be omitted rather than null")
    if revocation_page is not _MISSING:
        page = _validate(revocation_page, "RevocationPage", catalog_path)
        _require_valid_scope(page["scope"])
        for entry in page["entries"]:
            _require_valid_scope(entry["scope"])
        _check_registration_revocation_binding(snapshot["entries"], page)
    return SnapshotMaterial(payload, snapshot["snapshot_digest"], verified_kid)


# ---- snapshot ----------------------------------------------------------------
def snapshot_content_digest(value: Any, *, catalog_path: Any = None) -> SnapshotMaterial:
    if isinstance(value, dict):
        _require_registration_descriptor_variants(value.get("registration_snapshot"), catalog_path)
    content = _validate(value, "SnapshotContent", catalog_path)
    policy_bundle = content["policy_bundle"]
    _require_valid_scope(policy_bundle["scope"])
    for dependency in policy_bundle["policy_dependencies"]:
        _require_valid_scope(dependency["scope"])
    _require_valid_scope(content["identity_snapshot"]["scope"])
    _require_valid_scope(content["registration_snapshot"]["scope"])
    page = content["revocation_page"]
    _require_valid_scope(page["scope"])
    for entry in page["entries"]:
        _require_valid_scope(entry["scope"])
    body = {key: content[key] for key in sorted(SNAPSHOT_CONTENT_FIELDS)}
    return SnapshotMaterial(_canonical(body), _digest(SNAPSHOT_CONTENT_DOMAIN, content))


def component_digests(content: Mapping[str, Any], *, catalog_path: Any = None) -> dict[str, str]:
    snapshot_content_digest(content, catalog_path=catalog_path)
    return {
        "policy_bundle_digest": content["policy_bundle"]["content_digest"],
        "trust_bundle_digest": content["trust_bundle"]["content_digest"],
        "identity_snapshot_digest": content["identity_snapshot"]["content_digest"],
        "registration_snapshot_digest": content["registration_snapshot"]["snapshot_digest"],
        "revocation_page_digest": content["revocation_page"]["page_digest"],
    }


def _check_head_binding(head: dict[str, Any], content: dict[str, Any]) -> None:
    policy = content["policy_bundle"]
    identity = content["identity_snapshot"]
    registration = content["registration_snapshot"]
    page = content["revocation_page"]
    expectations = {
        "registration_snapshot_digest": registration["snapshot_digest"],
        "policy_composition_digest": policy["composition_digest"],
        "snapshot_digest": _digest(SNAPSHOT_CONTENT_DOMAIN, content),
        "manifest_set_digest": policy["manifest_set_digest"],
        "identity_revision": identity["identity_revision"],
        "identity_epoch": identity["identity_epoch"],
        "policy_revision": policy["policy_revision"],
        "trust_revision": content["trust_bundle"]["trust_revision"],
        "registration_revision": registration["registration_revision"],
        "revocation_cursor": page["next_cursor"],
        "scope": identity["scope"],
    }
    for field, expected in expectations.items():
        if not _same(head[field], expected):
            raise _invalid(f"SnapshotHead {field} differs from SnapshotContent", "integrity_error")
    if (
        not _same_scope(head["scope"], policy["scope"])
        or not _same_scope(head["scope"], registration["scope"])
        or not _same_scope(head["scope"], page["scope"])
    ):
        raise _invalid(
            "SnapshotHead scope differs from the PolicyBundle, registration, or revocation scope",
            "integrity_error",
        )
    if not _same(head["policy_dependencies"], policy["policy_dependencies"]):
        raise _invalid("SnapshotHead policy_dependencies differ from the PolicyBundle", "integrity_error")


def _check_persisted(head: dict[str, Any], persisted: Mapping[str, Any] | None) -> None:
    if persisted is None:
        return
    if not isinstance(persisted, dict):
        raise _invalid("persisted head must be an object")
    for field in ("identity_revision", "identity_epoch", "policy_revision", "policy_head_revision", "trust_revision", "registration_revision"):
        if field in persisted and persisted[field] is not None:
            if _revision(head[field], field) < _revision(persisted[field], field):
                raise _invalid(f"SnapshotHead {field} regresses below the persisted head", "snapshot_stale")
    if persisted.get("revocation_cursor") is not None:
        _, head_sequence = _cursor(head["revocation_cursor"])
        _, persisted_sequence = _cursor(persisted["revocation_cursor"])
        if head_sequence < persisted_sequence:
            raise _invalid("SnapshotHead revocation_cursor regresses below the persisted head", "snapshot_stale")
    if persisted.get("snapshot_id") == head["snapshot_id"] and "head_digest" in persisted and persisted["head_digest"] != head["head_digest"]:
        raise _invalid("snapshot_id was reused for different head bytes", "integrity_error")


def validate_snapshot_head(
    value: Any,
    *,
    snapshot_content: Any,
    trust_bundle: Any,
    effective_now: datetime,
    persisted_head: Any = None,
    catalog_path: Any = None,
) -> SnapshotMaterial:
    head = _validate(value, "SnapshotHead", catalog_path)
    _require_valid_scope(head["scope"])
    snapshot_content_digest(snapshot_content, catalog_path=catalog_path)
    bundle = _validate(trust_bundle, "TrustBundle", catalog_path)
    roots = {root["root_id"]: root for root in bundle["roots"]}
    body = _without(head, "head_digest", "head_signatures")
    if _digest(SNAPSHOT_HEAD_DOMAIN, body) != head["head_digest"]:
        raise _invalid("head_digest does not match the SnapshotHead preimage", "integrity_error")
    _check_head_binding(head, snapshot_content)
    payload = _canonical(body)
    verified_kid = _verify_bundle_signatures(
        head["head_signatures"], payload=payload, domain=SNAPSHOT_HEAD_DOMAIN, typ=SNAPSHOT_HEAD_TYP,
        usage="ATTESTATION", keys=bundle["keys"], roots=roots, effective_now=effective_now,
    )
    _check_persisted(head, persisted_head)
    return SnapshotMaterial(payload, head["head_digest"], verified_kid)


def validate_policy_attestation(
    value: Any,
    *,
    attestation_request: Any,
    snapshot_content: Any,
    trust_bundle: Any,
    effective_now: datetime,
    previous_attestation: Any = None,
    persisted_head: Any = None,
    catalog_path: Any = None,
) -> SnapshotMaterial:
    attestation = _validate(value, "PolicyAttestation", catalog_path)
    _require_valid_scope(attestation["scope"])
    request = _validate(attestation_request, "AttestationRequest", catalog_path)
    snapshot_content_digest(snapshot_content, catalog_path=catalog_path)
    bundle = _validate(trust_bundle, "TrustBundle", catalog_path)
    roots = {root["root_id"]: root for root in bundle["roots"]}
    body = _without(attestation, "attestation_digest", "signatures")
    if _digest(POLICY_ATTESTATION_DOMAIN, body) != attestation["attestation_digest"]:
        raise _invalid("attestation_digest does not match the PolicyAttestation preimage", "integrity_error")
    if set(attestation["component_digests"]) != COMPONENT_DIGEST_FIELDS or any(v is None for v in attestation["component_digests"].values()):
        raise _invalid("component_digests must carry exactly the five component digests")
    payload = _canonical(body)
    verified_kid = _verify_bundle_signatures(
        attestation["signatures"], payload=payload, domain=POLICY_ATTESTATION_DOMAIN, typ=POLICY_ATTESTATION_TYP,
        usage="ATTESTATION", keys=bundle["keys"], roots=roots, effective_now=effective_now,
        extra={"attestation_id": attestation["attestation_id"]},
    )
    request_digest = _digest(ATTESTATION_REQUEST_DOMAIN, request)
    for field in ("request_id", "workload_id", "nonce", "snapshot_id"):
        if attestation[field] != request[field]:
            raise _invalid(f"attestation {field} does not bind the AttestationRequest", "context_mismatch")
    if attestation["request_digest"] != request_digest:
        raise _invalid("attestation request_digest differs from the recomputed AttestationRequest digest", "context_mismatch")
    if attestation["component_digests"] != component_digests(snapshot_content, catalog_path=catalog_path):
        raise _invalid("attestation component_digests differ from SnapshotContent", "integrity_error")
    if attestation["content_digest"] != _digest(SNAPSHOT_CONTENT_DOMAIN, snapshot_content):
        raise _invalid("attestation content_digest binds a different SnapshotContent", "context_mismatch")
    validate_snapshot_head(
        attestation["head"], snapshot_content=snapshot_content, trust_bundle=bundle, effective_now=effective_now,
        persisted_head=persisted_head, catalog_path=catalog_path,
    )
    if attestation["snapshot_id"] != attestation["head"]["snapshot_id"] or not _same_scope(attestation["scope"], attestation["head"]["scope"]):
        raise _invalid("attestation snapshot identity differs from its head", "integrity_error")
    issued = parse_snapshot_time(attestation["issued_at"], "attestation issued_at")
    not_before = parse_snapshot_time(attestation["not_before"], "attestation not_before")
    valid_until = parse_snapshot_time(attestation["valid_until"], "attestation valid_until")
    if not_before >= valid_until or issued > effective_now or (issued - effective_now).total_seconds() * 1000 > FUTURE_SKEW_MS:
        raise _invalid("attestation time window is empty or issued in the future", "snapshot_stale")
    if effective_now < not_before or effective_now >= valid_until:
        raise _invalid("attestation is outside its validity window at effective_now", "snapshot_stale")
    age = max(0, int((effective_now - issued).total_seconds() * 1000))
    if age >= attestation["max_stale_ms"]:
        raise _invalid("attestation exceeds max_stale_ms at effective_now", "snapshot_stale")
    if previous_attestation is not None:
        previous = _validate(previous_attestation, "PolicyAttestation", catalog_path)
        if previous["snapshot_id"] == attestation["snapshot_id"]:
            if (
                previous["content_digest"] != attestation["content_digest"]
                or not _same(previous["head"], attestation["head"])
                or not _same(previous["scope"], attestation["scope"])
                or not _same(previous["component_digests"], attestation["component_digests"])
            ):
                raise _invalid("snapshot_id was reused for different content or head bytes", "integrity_error")
            if previous["attestation_id"] == attestation["attestation_id"]:
                raise _invalid("an attestation_id was reused for the same snapshot revision", "snapshot_stale")
            if parse_snapshot_time(previous["issued_at"], "previous issued_at") >= issued:
                raise _invalid("a refreshed attestation must advance issued_at for the same snapshot revision", "snapshot_stale")
    return SnapshotMaterial(payload, attestation["attestation_digest"], verified_kid)


def _validate_policy_bundle(
    bundle: Any,
    *,
    trust_bundle: dict[str, Any],
    attestation: dict[str, Any],
    effective_now: datetime,
) -> None:
    """Self-validate and independently authenticate one snapshot PolicyBundle."""

    from .policy import execute_policy_operation

    result = execute_policy_operation(_canonical({"operation": "policy_bundle_self_validate", "value": bundle}))
    if not result.get("accepted"):
        code = result.get("error_code")
        raise _invalid(
            "PolicyBundle failed S05 self-validation",
            code if code in {"invalid_request", "integrity_error"} else "integrity_error",
        )
    canonical_hex = result.get("canonical_hex")
    if not isinstance(canonical_hex, str):
        raise _invalid("PolicyBundle self-validation returned no canonical preimage", "integrity_error")
    normalized = parse_json(bytes.fromhex(canonical_hex))
    if not isinstance(normalized, dict):
        raise _invalid("normalized PolicyBundle is not an object", "integrity_error")
    body = _without(normalized, "content_digest", "content_signatures")
    if _digest(POLICY_BUNDLE_DOMAIN, body) != bundle["content_digest"]:
        raise _invalid("content_digest does not match the PolicyBundle preimage", "integrity_error")
    roots = {root["root_id"]: root for root in trust_bundle["roots"]}
    _verify_bundle_signatures(
        bundle["content_signatures"], payload=_canonical(body), domain=POLICY_BUNDLE_DOMAIN,
        typ=POLICY_BUNDLE_TYP, usage="CONTENT", keys=trust_bundle["keys"], roots=roots,
        effective_now=effective_now,
    )
    _window(effective_now, bundle["not_before"], bundle["valid_until"], "policy bundle")
    issued = parse_snapshot_time(attestation["issued_at"], "attestation issued_at")
    age = max(0, int((effective_now - issued).total_seconds() * 1000))
    if age >= min(attestation["max_stale_ms"], bundle["max_stale_ms"]):
        raise _invalid("attestation age reaches the effective policy freshness budget", "snapshot_stale")


def load_snapshot(
    *,
    snapshot_head: Any,
    snapshot_content: Any,
    policy_attestation: Any,
    attestation_request: Any,
    persisted_state: Any,
    trust_bundle: Any,
    effective_now: datetime,
    process: Mapping[str, Any],
    catalog_path: Any = None,
) -> SnapshotLoad:
    if not isinstance(process, dict) or set(process) != {"restarted", "monotonic_anchor"}:
        raise _invalid("process must carry exactly restarted and monotonic_anchor")
    if not isinstance(process["restarted"], bool) or not isinstance(process["monotonic_anchor"], bool):
        raise _invalid("process flags must be booleans")
    if process["monotonic_anchor"] is not True:
        raise _invalid("a trusted monotonic anchor of the current process is required before readiness", "snapshot_stale")
    # A restarted process becomes ready only through the fresh attestation validated at
    # effective_now below; persisted windows and anchors are never reused as freshness.
    if not isinstance(persisted_state, dict) or set(persisted_state) != PERSISTED_STATE_FIELDS:
        raise _invalid("persisted_state must carry exactly the eight highest watermarks")
    persisted_cursor = persisted_state["highest_revocation_cursor"]
    persisted_digest = persisted_state["highest_revocation_digest"]
    if persisted_cursor is None:
        if persisted_digest is not None:
            raise _invalid("highest_revocation_digest requires highest_revocation_cursor", "integrity_error")
    else:
        _cursor(persisted_cursor, "highest_revocation_cursor")
        if not isinstance(persisted_digest, str) or not DIGEST.fullmatch(persisted_digest):
            raise _invalid("highest_revocation_cursor requires a sha256 highest_revocation_digest", "integrity_error")
    content = snapshot_content
    snapshot_content_digest(content, catalog_path=catalog_path)
    # The externally supplied TrustBundle is validated first and must be the very same trust
    # material as the snapshot's own bundle before it is used to verify anything.
    validate_trust_bundle(trust_bundle, effective_now=effective_now, catalog_path=catalog_path)
    if not _same(trust_bundle, content["trust_bundle"]):
        raise _invalid("external TrustBundle differs from SnapshotContent.trust_bundle", "integrity_error")
    attestation = validate_policy_attestation(
        policy_attestation, attestation_request=attestation_request, snapshot_content=content,
        trust_bundle=trust_bundle, effective_now=effective_now, catalog_path=catalog_path,
    )
    head_material = validate_snapshot_head(
        snapshot_head, snapshot_content=content, trust_bundle=trust_bundle, effective_now=effective_now,
        catalog_path=catalog_path,
    )
    # The attestation's embedded head and the separately delivered SnapshotHead must be one object.
    if not _same(policy_attestation["head"], snapshot_head):
        raise _invalid("PolicyAttestation head differs from the supplied SnapshotHead", "integrity_error")
    head = snapshot_head
    _validate_policy_bundle(
        content["policy_bundle"], trust_bundle=trust_bundle, attestation=policy_attestation,
        effective_now=effective_now,
    )
    validate_identity_snapshot(content["identity_snapshot"], trust_bundle=trust_bundle, effective_now=effective_now, catalog_path=catalog_path)
    page = _validate(content["revocation_page"], "RevocationPage", catalog_path)
    _validate_page(page, content["trust_bundle"], effective_now, catalog_path)
    validate_registration_snapshot(
        content["registration_snapshot"], requesting_workload_id=attestation_request["workload_id"],
        manifest_digests=sorted({action["manifest_digest"] for action in content["policy_bundle"]["effective_actions"]}),
        view_artifact_digests=sorted({
            view["artifact_digest"]
            for entry in content["registration_snapshot"]["entries"] if entry["subject_type"] == "MANIFEST"
            for view in entry["descriptor"]["microfrontends"]
        }),
        trust_bundle=trust_bundle, effective_now=effective_now, revocation_page=page, catalog_path=catalog_path,
    )
    if persisted_state["highest_revocation_cursor"] is not None:
        persisted_key, persisted_sequence = _cursor(persisted_state["highest_revocation_cursor"])
        for label, candidate in (("page", page["next_cursor"]), ("head", head["revocation_cursor"])):
            candidate_key, candidate_sequence = _cursor(candidate)
            if candidate_key == persisted_key and candidate_sequence < persisted_sequence:
                raise _invalid(f"revocation {label} cursor regresses below the persisted watermark", "snapshot_stale")
        # Warm start: the page must continue the persisted cursor; a gap is never skipped.
        applied = apply_revocation_page(
            page, highest_cursor=persisted_state["highest_revocation_cursor"],
            highest_digest=persisted_state["highest_revocation_digest"],
            trust_bundle=trust_bundle, effective_now=effective_now, catalog_path=catalog_path,
        )
        if applied.next_cursor is None:
            raise _invalid("warm-start revocation page returned no local cursor", "integrity_error")
        revocation_cursor = applied.next_cursor
    else:
        revocation_cursor = page["next_cursor"]
    # Cold start: a gap:true tail page is recorded for replay; current state comes from the
    # complete RegistrationSnapshot, so readiness does not depend on replaying history.
    for watermark, field in (
        ("highest_policy_revision", "policy_revision"),
        ("highest_policy_head_revision", "policy_head_revision"),
        ("highest_identity_revision", "identity_revision"),
        ("highest_identity_epoch", "identity_epoch"),
        ("highest_trust_revision", "trust_revision"),
        ("highest_registration_revision", "registration_revision"),
    ):
        if persisted_state[watermark] is not None and _revision(head[field], field) < _revision(persisted_state[watermark], watermark):
            raise _invalid(f"SnapshotHead {field} regresses below the persisted watermark", "snapshot_stale")
    _ = attestation
    return SnapshotLoad(head_material.canonical, head_material.digest, head, revocation_cursor, page["gap"])


# ---- vector dispatcher -------------------------------------------------------
SNAPSHOT_OPERATIONS = {
    "trust_root_digest", "trust_bundle_validate", "bootstrap_pin_validate", "bootstrap_request_digest",
    "attestation_request_digest", "root_rotation_verify", "identity_org_unit_match", "identity_snapshot_validate",
    "revocation_validate", "revocation_page_apply", "registration_coverage_digest", "registration_snapshot_validate",
    "snapshot_content_digest", "snapshot_head_validate", "policy_attestation_validate", "snapshot_load",
}


def execute_snapshot_operation(operation: str, inputs: Mapping[str, Any], *, catalog_path: Any = None) -> SnapshotMaterial:
    if operation not in SNAPSHOT_OPERATIONS:
        raise _invalid(f"unsupported snapshot operation: {operation}")
    if not isinstance(inputs, dict):
        raise _invalid("snapshot operation input must be an object")
    now = parse_snapshot_time(inputs["effective_now"], "effective_now") if "effective_now" in inputs else None
    value = inputs.get("value")
    if operation == "trust_root_digest":
        body = copy.deepcopy(value)
        material = SnapshotMaterial(_canonical(body), trust_root_digest(value))
    elif operation == "trust_bundle_validate":
        material = validate_trust_bundle(value, effective_now=now, catalog_path=catalog_path)
    elif operation == "bootstrap_pin_validate":
        material = validate_bootstrap_pin(value, trust_bundle=inputs["trust_bundle"], effective_now=now, catalog_path=catalog_path)
    elif operation == "bootstrap_request_digest":
        material = bootstrap_request_digest(value, catalog_path=catalog_path)
    elif operation == "attestation_request_digest":
        material = attestation_request_digest(value, catalog_path=catalog_path)
    elif operation == "root_rotation_verify":
        material = verify_root_rotation(
            value, old_root_public_jwk=inputs["old_root_public_jwk"], new_root_public_jwk=inputs["new_root_public_jwk"],
            effective_now=now, catalog_path=catalog_path,
        )
    elif operation == "identity_org_unit_match":
        material = match_org_unit(
            value, membership_id=inputs["membership_id"], org_unit_ids=inputs["org_unit_ids"], tenant_id=inputs["tenant_id"],
            effective_now=now, catalog_path=catalog_path,
        )
    elif operation == "identity_snapshot_validate":
        material = validate_identity_snapshot(value, trust_bundle=inputs["trust_bundle"], effective_now=now, catalog_path=catalog_path)
    elif operation == "revocation_validate":
        material = validate_revocation(
            value, expected_scope=inputs["expected_scope"], trust_bundle=inputs["trust_bundle"],
            effective_now=now, catalog_path=catalog_path,
        )
    elif operation == "revocation_page_apply":
        required = {"value", "highest_cursor", "highest_digest", "trust_bundle", "effective_now"}
        if set(inputs) != required:
            raise _invalid("revocation_page_apply requires exactly value, highest_cursor, highest_digest, trust_bundle, effective_now")
        material = apply_revocation_page(
            value, highest_cursor=inputs["highest_cursor"], highest_digest=inputs["highest_digest"],
            trust_bundle=inputs["trust_bundle"], effective_now=now, catalog_path=catalog_path,
        )
    elif operation == "registration_coverage_digest":
        material = registration_coverage_digest(value)
    elif operation == "registration_snapshot_validate":
        if "revocation_page" in inputs and inputs["revocation_page"] is None:
            raise _invalid("revocation_page must be omitted rather than null")
        material = validate_registration_snapshot(
            value, requesting_workload_id=inputs["requesting_workload_id"], manifest_digests=inputs["manifest_digests"],
            view_artifact_digests=inputs["view_artifact_digests"], trust_bundle=inputs["trust_bundle"], effective_now=now,
            **(({"revocation_page": inputs["revocation_page"]} if "revocation_page" in inputs else {})),
            catalog_path=catalog_path,
        )
    elif operation == "snapshot_content_digest":
        material = snapshot_content_digest(value, catalog_path=catalog_path)
    elif operation == "snapshot_head_validate":
        material = validate_snapshot_head(
            value, snapshot_content=inputs["snapshot_content"], trust_bundle=inputs["trust_bundle"], effective_now=now,
            persisted_head=inputs.get("persisted_head"), catalog_path=catalog_path,
        )
    elif operation == "policy_attestation_validate":
        material = validate_policy_attestation(
            value, attestation_request=inputs["attestation_request"], snapshot_content=inputs["snapshot_content"],
            trust_bundle=inputs["trust_bundle"], effective_now=now, previous_attestation=inputs.get("previous_attestation"),
            persisted_head=inputs.get("persisted_head"), catalog_path=catalog_path,
        )
    else:
        loaded = load_snapshot(
            snapshot_head=inputs["snapshot_head"], snapshot_content=inputs["snapshot_content"],
            policy_attestation=inputs["policy_attestation"], attestation_request=inputs["attestation_request"],
            persisted_state=inputs["persisted_state"], trust_bundle=inputs["trust_bundle"], effective_now=now,
            process=inputs["process"], catalog_path=catalog_path,
        )
        material = SnapshotMaterial(loaded.canonical, loaded.digest)
    return material
