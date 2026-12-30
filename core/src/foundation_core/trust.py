from __future__ import annotations

import copy
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Mapping, Sequence

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize, parse_json
from foundation_contract.semantics import domain_separated_digest
from foundation_contract.snapshot import (
    ROOT_ROTATION_DOMAIN,
    ROTATION_APPROVAL_TYP,
    ROTATION_POSSESSION_TYP,
    TRUST_BUNDLE_DOMAIN,
    TRUST_BUNDLE_TYP,
    SnapshotMaterial,
    trust_root_digest,
    validate_bootstrap_pin as contract_validate_bootstrap_pin,
    validate_trust_bundle as contract_validate_trust_bundle,
    verify_compact_jws,
    verify_root_rotation,
)

if TYPE_CHECKING:
    from foundation_core.trust_signing import TrustSigner


TRUST_ERROR_CODES = frozenset(
    {
        "unauthenticated",
        "integrity_error",
        "revision_conflict",
        "idempotency_conflict",
        "configuration_error",
        "database_error",
    }
)
_MAX_PIN_BYTES = 1_048_576
_KID = re.compile(r"^[a-z][a-z0-9_-]{0,127}$", re.ASCII)


class TrustError(RuntimeError):
    """Safe internal classification; messages never carry key or pin material."""

    def __init__(self, code: str, message: str) -> None:
        if code not in TRUST_ERROR_CODES:
            raise ValueError("unsupported Foundation trust error classification")
        super().__init__(message)
        self.code = code

    @property
    def error_code(self) -> str:
        return self.code


def mapped_contract_error(error: ContractError, operation: str) -> TrustError:
    mapping = {
        "unauthenticated": "unauthenticated",
        "integrity_error": "integrity_error",
        "revision_conflict": "revision_conflict",
        "invalid_request": "integrity_error",
        "snapshot_stale": "integrity_error",
    }
    code = mapping.get(error.error_code, "integrity_error")
    return TrustError(code, f"{operation} rejected by the frozen Foundation contract ({error.error_code})")


@dataclass(frozen=True)
class TrustScope:
    trust_domain: str
    trust_scope: str
    tenant_id: str | None


@dataclass(frozen=True)
class PinValidation:
    trust_domain: str
    root_id: str
    min_root_revision: str
    pinned_root_revision: str
    content_digest: str
    verified_kid: str


@dataclass(frozen=True)
class ValidatedTrustBundle:
    content_digest: str
    verified_kid: str
    canonical_payload: bytes
    document: dict[str, Any]


@dataclass(frozen=True)
class TrustHead:
    scope: TrustScope
    trust_revision: int
    content_digest: str


@dataclass(frozen=True)
class TrustBundle:
    scope: TrustScope
    trust_revision: int
    content_digest: str
    canonical_bytes: bytes
    document: dict[str, Any]
    verified_kid: str


@dataclass(frozen=True)
class PublishResult:
    scope: TrustScope
    trust_revision: int
    content_digest: str
    verified_kid: str
    head_changed: bool
    replayed: bool

    def as_dict(self) -> dict[str, object]:
        return {
            "status": "ok",
            "operation": "publish",
            "trust_domain": self.scope.trust_domain,
            "trust_scope": self.scope.trust_scope,
            "tenant_id": self.scope.tenant_id,
            "trust_revision": self.trust_revision,
            "content_digest": self.content_digest,
            "verified_kid": self.verified_kid,
            "head_changed": self.head_changed,
            "replayed": self.replayed,
        }


def _aware_now(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise TrustError("integrity_error", "effective time must be timezone-aware")
    return value


def load_protected_pin_file(path: str | Path) -> dict[str, Any]:
    """Read an explicit, protected six-member pin; never synthesize or repair it."""

    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        descriptor = os.open(Path(path), flags)
    except OSError:
        raise TrustError("configuration_error", "pin file is unavailable or is a symbolic link") from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise TrustError("configuration_error", "pin file must be a regular file")
        if stat.S_IMODE(metadata.st_mode) != 0o600:
            raise TrustError("configuration_error", "pin file permissions must be exactly 0600")
        if metadata.st_size <= 0 or metadata.st_size > _MAX_PIN_BYTES:
            raise TrustError("configuration_error", "pin file size is outside the allowed range")
        chunks: list[bytes] = []
        remaining = _MAX_PIN_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    except OSError:
        raise TrustError("configuration_error", "pin file cannot be read") from None
    finally:
        os.close(descriptor)
    if not raw or len(raw) > _MAX_PIN_BYTES:
        raise TrustError("configuration_error", "pin file size is outside the allowed range")
    try:
        value = parse_json(raw)
    except ContractError:
        raise TrustError("configuration_error", "pin file must contain strict UTF-8 JSON") from None
    if not isinstance(value, dict):
        raise TrustError("configuration_error", "pin file must contain one JSON object")
    return value


def validate_trust_bundle_value(
    bundle: Mapping[str, Any],
    *,
    effective_now: datetime,
    catalog_path: Any = None,
) -> ValidatedTrustBundle:
    now = _aware_now(effective_now)
    try:
        material: SnapshotMaterial = contract_validate_trust_bundle(
            copy.deepcopy(dict(bundle)),
            effective_now=now,
            catalog_path=catalog_path,
        )
    except ContractError as error:
        raise mapped_contract_error(error, "TrustBundle validation") from None
    if material.verified_kid is None:
        raise TrustError("unauthenticated", "TrustBundle has no verified content signer")
    return ValidatedTrustBundle(
        content_digest=material.digest,
        verified_kid=material.verified_kid,
        canonical_payload=material.canonical,
        document=copy.deepcopy(dict(bundle)),
    )


def validate_pin_value(
    pin: Mapping[str, Any] | None,
    bundle: Mapping[str, Any],
    *,
    effective_now: datetime,
    catalog_path: Any = None,
) -> PinValidation:
    if pin is None:
        raise TrustError("configuration_error", "an explicit complete BootstrapTrustPin is required")
    if not isinstance(pin, Mapping):
        raise TrustError("integrity_error", "BootstrapTrustPin must be an object")
    now = _aware_now(effective_now)
    try:
        material = contract_validate_bootstrap_pin(
            copy.deepcopy(dict(pin)),
            trust_bundle=copy.deepcopy(dict(bundle)),
            effective_now=now,
            catalog_path=catalog_path,
        )
    except ContractError as error:
        raise mapped_contract_error(error, "BootstrapTrustPin validation") from None
    if material.verified_kid is None:
        raise TrustError("unauthenticated", "pinned TrustBundle has no verified content signer")
    root_id = pin.get("root_id")
    min_revision = pin.get("min_root_revision")
    roots = bundle.get("roots")
    pinned_revision: str | None = None
    if isinstance(roots, list):
        for root in roots:
            if isinstance(root, Mapping) and root.get("root_id") == root_id:
                candidate = root.get("root_revision")
                if isinstance(candidate, str):
                    pinned_revision = candidate
                break
    content_digest = bundle.get("content_digest")
    if (
        not isinstance(root_id, str)
        or not isinstance(min_revision, str)
        or pinned_revision is None
        or not isinstance(content_digest, str)
    ):
        raise TrustError("integrity_error", "validated pin does not resolve a canonical pinned root")
    _validate_pin_trust_closure(
        pin_root_id=root_id,
        verified_kid=material.verified_kid,
        bundle=bundle,
    )
    return PinValidation(
        trust_domain=str(pin["trust_domain"]),
        root_id=root_id,
        min_root_revision=min_revision,
        pinned_root_revision=pinned_revision,
        content_digest=content_digest,
        verified_kid=material.verified_kid,
    )


def _validate_pin_trust_closure(
    *,
    pin_root_id: str,
    verified_kid: str,
    bundle: Mapping[str, Any],
) -> None:
    """Apply T09's structural closure over Contract-validated trust material."""

    roots_list = bundle.get("roots")
    keys_list = bundle.get("keys")
    proofs = bundle.get("root_rotation_proofs")
    if not isinstance(roots_list, list) or not isinstance(keys_list, list) or not isinstance(proofs, list):
        raise TrustError("integrity_error", "validated TrustBundle lacks structured trust material")
    roots: dict[str, Mapping[str, Any]] = {}
    for root in roots_list:
        if not isinstance(root, Mapping) or not isinstance(root.get("root_id"), str):
            raise TrustError("integrity_error", "validated TrustBundle contains a malformed root")
        roots[root["root_id"]] = root
    keys: dict[str, Mapping[str, Any]] = {}
    for key in keys_list:
        if not isinstance(key, Mapping) or not isinstance(key.get("kid"), str):
            raise TrustError("integrity_error", "validated TrustBundle contains a malformed signing key")
        keys[key["kid"]] = key
    pinned = roots.get(pin_root_id)
    signer = keys.get(verified_kid)
    if pinned is None or signer is None:
        raise TrustError("unauthenticated", "pin or verified signer cannot resolve its trust member")
    if pinned.get("state") == "REVOKED":
        raise TrustError("unauthenticated", "a REVOKED pinned root cannot anchor trust")
    pinned_revision = _canonical_revision(pinned.get("root_revision"), "pinned root revision")
    frontier: dict[str, int] = {pin_root_id: pinned_revision}
    for _ in range(len(proofs) + 1):
        changed = False
        for proof in proofs:
            if not isinstance(proof, Mapping):
                raise TrustError("integrity_error", "validated rotation proof is malformed")
            old_id = proof.get("old_root_id")
            new_id = proof.get("new_root_id")
            if not isinstance(old_id, str) or not isinstance(new_id, str) or old_id not in frontier:
                continue
            old_root = roots.get(old_id)
            new_root = roots.get(new_id)
            if old_root is None or new_root is None:
                continue
            proof_old_revision = _canonical_revision(proof.get("old_root_revision"), "proof old root revision")
            proof_new_revision = _canonical_revision(proof.get("new_root_revision"), "proof new root revision")
            if frontier[old_id] != proof_old_revision:
                continue
            if _canonical_revision(old_root.get("root_revision"), "old root revision") != proof_old_revision:
                continue
            if _canonical_revision(new_root.get("root_revision"), "new root revision") != proof_new_revision:
                continue
            if old_root.get("state") == "REVOKED" or new_root.get("state") == "REVOKED":
                continue
            if new_id not in frontier:
                frontier[new_id] = proof_new_revision
                changed = True
        if not changed:
            break
    authorized = set(frontier)
    if roots.get(str(signer.get("root_id")), {}).get("state") == "REVOKED":
        raise TrustError("unauthenticated", "verified signer root is REVOKED")
    if signer.get("root_id") not in authorized:
        raise TrustError("unauthenticated", "verified signer root is not anchored to the pinned root")
    signer_root = roots.get(str(signer.get("root_id")))
    if signer_root is None or signer_root.get("state") == "REVOKED":
        raise TrustError("unauthenticated", "verified signer root is not an active trust anchor")
    for root_id, root in roots.items():
        if root.get("state") != "REVOKED":
            if root_id not in authorized:
                raise TrustError("unauthenticated", "an ACTIVE or RETIRING root is not anchored to the pin")
            continue
        linked_keys = [key for key in keys.values() if key.get("root_id") == root_id]
        if any(key.get("state") != "REVOKED" for key in linked_keys):
            raise TrustError(
                "unauthenticated",
                "an unanchored REVOKED tombstone still has a non-REVOKED signing key",
            )


def _canonical_revision(value: Any, label: str) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]{0,19}", value, re.ASCII):
        raise TrustError("integrity_error", f"{label} is not a canonical uint64 string")
    parsed = int(value)
    if parsed > 18_446_744_073_709_551_615:
        raise TrustError("integrity_error", f"{label} is outside uint64")
    return parsed


def _protected_header(*, kid: str, typ: str, domain: str, rotation_digest: str | None = None) -> dict[str, str]:
    header = {
        "alg": "EdDSA",
        "kid": kid,
        "typ": typ,
        "contract_version": "1.0",
        "digest_domain": domain,
    }
    if rotation_digest is not None:
        header["rotation_digest"] = rotation_digest
    return header


def _signer_public_matches(signer: TrustSigner, expected_jwk: Any) -> bool:
    try:
        actual = canonicalize(dict(signer.public_jwk))
        expected = canonicalize(copy.deepcopy(expected_jwk))
    except (AttributeError, ContractError, TypeError, ValueError):
        return False
    return actual == expected


def _invoke_signer(
    signer: TrustSigner,
    *,
    protected: Mapping[str, Any],
    payload: bytes,
) -> str:
    try:
        signature = signer.sign_compact(protected=protected, payload=payload)
    except TrustError:
        raise
    except Exception:
        raise TrustError("configuration_error", "controlled signer failed without exposing key material") from None
    if not isinstance(signature, str):
        raise TrustError("unauthenticated", "controlled signer returned a malformed compact JWS")
    return signature


def _descriptor_digest(root: Mapping[str, Any], *, trust_domain: str, label: str) -> str:
    try:
        actual = trust_root_digest(
            {
                "trust_domain": trust_domain,
                "root_id": root["root_id"],
                "usages": root["usages"],
                "public_key_jwk": root["public_key_jwk"],
            }
        )
    except (ContractError, KeyError, TypeError):
        raise TrustError("integrity_error", f"{label} is not a canonical trust root descriptor") from None
    if root.get("root_digest") != actual:
        raise TrustError("integrity_error", f"{label} root_digest does not match the frozen descriptor digest")
    return actual


def build_root_rotation_proof(
    *,
    old_root: Mapping[str, Any],
    new_root: Mapping[str, Any],
    old_signer: TrustSigner,
    new_signer: TrustSigner,
    trust_domain: str | None = None,
) -> dict[str, Any]:
    """Build a dual-signed rotation proof using only frozen domain/digest rules."""

    old = copy.deepcopy(dict(old_root))
    new = copy.deepcopy(dict(new_root))
    if old.get("state") == "REVOKED" or new.get("state") == "REVOKED":
        raise TrustError("unauthenticated", "a REVOKED root cannot participate in a new rotation proof")
    domain = trust_domain or old.get("trust_domain") or new.get("trust_domain")
    if not isinstance(domain, str):
        raise TrustError("integrity_error", "rotation proof requires the enclosing trust_domain")
    old_digest = _descriptor_digest(old, trust_domain=domain, label="old root")
    new_digest = _descriptor_digest(new, trust_domain=domain, label="new root")
    if not isinstance(old.get("root_id"), str) or not isinstance(new.get("root_id"), str):
        raise TrustError("integrity_error", "rotation roots must carry string root ids")
    if old_signer.kid != old["root_id"] or new_signer.kid != new["root_id"]:
        raise TrustError("unauthenticated", "rotation signer kid does not match its root")
    if not _signer_public_matches(old_signer, old.get("public_key_jwk")):
        raise TrustError("unauthenticated", "old root signer public key does not match the descriptor")
    if not _signer_public_matches(new_signer, new.get("public_key_jwk")):
        raise TrustError("unauthenticated", "new root signer public key does not match the descriptor")
    old_revision = old.get("root_revision")
    new_revision = new.get("root_revision")
    if not isinstance(old_revision, str) or not isinstance(new_revision, str):
        raise TrustError("integrity_error", "rotation root revisions must use canonical uint64 strings")
    body: dict[str, Any] = {
        "old_root_id": old["root_id"],
        "old_root_revision": old_revision,
        "old_root_digest": old_digest,
        "new_root_id": new["root_id"],
        "new_root_revision": new_revision,
        "new_root_digest": new_digest,
    }
    try:
        rotation_digest = domain_separated_digest(ROOT_ROTATION_DOMAIN, body)
        payload = canonicalize({**body, "rotation_digest": rotation_digest})
    except ContractError as error:
        raise mapped_contract_error(error, "root rotation preimage") from None
    new_protected = _protected_header(
        kid=new["root_id"],
        typ=ROTATION_POSSESSION_TYP,
        domain=ROOT_ROTATION_DOMAIN,
        rotation_digest=rotation_digest,
    )
    old_protected = _protected_header(
        kid=old["root_id"],
        typ=ROTATION_APPROVAL_TYP,
        domain=ROOT_ROTATION_DOMAIN,
        rotation_digest=rotation_digest,
    )
    proof = {
        **body,
        "new_root_possession_proof": _invoke_signer(new_signer, protected=new_protected, payload=payload),
        "old_root_signature": _invoke_signer(old_signer, protected=old_protected, payload=payload),
        "rotation_digest": rotation_digest,
    }
    try:
        verify_root_rotation(
            proof,
            old_root_public_jwk=old["public_key_jwk"],
            new_root_public_jwk=new["public_key_jwk"],
            effective_now=datetime.now(timezone.utc),
        )
    except ContractError as error:
        raise mapped_contract_error(error, "RootRotationProof verification") from None
    return proof


def sign_trust_bundle(
    *,
    bundle_body: Mapping[str, Any],
    signers: Sequence[TrustSigner],
    effective_now: datetime,
) -> dict[str, Any]:
    """Create real compact JWS content signatures over the exact frozen JCS body."""

    now = _aware_now(effective_now)
    if isinstance(signers, (str, bytes)):
        raise TrustError("configuration_error", "signers must be a sequence of TrustSigner implementations")
    try:
        signer_list = list(signers)
    except TypeError:
        raise TrustError("configuration_error", "signers must be an iterable of TrustSigner implementations") from None
    if not signer_list:
        raise TrustError("unauthenticated", "at least one controlled content signer is required")
    working = copy.deepcopy(dict(bundle_body))
    working.pop("content_signatures", None)
    working.pop("content_digest", None)
    try:
        raw_roots = working["roots"]
        raw_keys = working["keys"]
        roots = {item["root_id"]: item for item in raw_roots}
        keys = {item["kid"]: item for item in raw_keys}
    except (KeyError, TypeError):
        raise TrustError("integrity_error", "TrustBundle body is missing structured roots or keys") from None
    if not isinstance(roots, dict) or not isinstance(keys, dict):
        raise TrustError("integrity_error", "TrustBundle roots and keys must be structured arrays")
    ordered_signers: list[tuple[str, TrustSigner]] = []
    seen: set[str] = set()
    for signer in signer_list:
        kid = getattr(signer, "kid", None)
        if not isinstance(kid, str) or not _KID.fullmatch(kid) or kid in seen:
            raise TrustError("unauthenticated", "signers must expose distinct canonical kids")
        seen.add(kid)
        ordered_signers.append((kid, signer))
    ordered_signers.sort(key=lambda item: item[0])
    signatures: list[str] = []
    try:
        content_digest = domain_separated_digest(TRUST_BUNDLE_DOMAIN, working)
        payload = canonicalize(working)
    except ContractError as error:
        raise mapped_contract_error(error, "TrustBundle digest preimage") from None
    for kid, signer in ordered_signers:
        key = keys.get(kid)
        if not isinstance(key, dict):
            raise TrustError("unauthenticated", "controlled signer is not present in the candidate TrustBundle")
        root = roots.get(key.get("root_id"))
        if not isinstance(root, dict):
            raise TrustError("unauthenticated", "controlled signer does not resolve to a bundle root")
        usages = key.get("usages")
        if key.get("state") != "ACTIVE" or not isinstance(usages, list) or "CONTENT" not in usages:
            raise TrustError("unauthenticated", "controlled signer key is not ACTIVE for CONTENT")
        if root.get("state") == "REVOKED":
            raise TrustError("unauthenticated", "controlled signer root is REVOKED")
        if not _signer_public_matches(signer, key.get("public_key_jwk")):
            raise TrustError("unauthenticated", "controlled signer public key does not match the bundle key")
        protected = _protected_header(kid=kid, typ=TRUST_BUNDLE_TYP, domain=TRUST_BUNDLE_DOMAIN)
        signature = _invoke_signer(signer, protected=protected, payload=payload)
        try:
            verify_compact_jws(
                signature,
                payload=payload,
                domain=TRUST_BUNDLE_DOMAIN,
                typ=TRUST_BUNDLE_TYP,
                kid=kid,
                public_jwk=dict(signer.public_jwk),
            )
        except ContractError as error:
            raise mapped_contract_error(error, "controlled content signature verification") from None
        signatures.append(signature)
    candidate = {
        **working,
        "content_digest": content_digest,
        "content_signatures": signatures,
    }
    try:
        contract_validate_trust_bundle(candidate, effective_now=now)
    except ContractError as error:
        raise mapped_contract_error(error, "signed TrustBundle validation") from None
    return candidate
