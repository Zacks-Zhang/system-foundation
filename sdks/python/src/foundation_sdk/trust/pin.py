"""Self-contained bootstrap trust pins and adapters to the existing verifier."""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from foundation_sdk.contract import ContractError, canonicalize
from foundation_sdk.snapshot import SnapshotMaterial, validate_bootstrap_pin


PIN_FIELDS = frozenset(
    {
        "trust_domain",
        "root_id",
        "min_root_revision",
        "root_digest",
        "public_key_jwk",
        "public_key_thumbprint",
    }
)
_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_BASE64URL_32 = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
_MAX_REVISION = (1 << 64) - 1


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _decode_public_key(jwk: Mapping[str, str]) -> Ed25519PublicKey:
    if not isinstance(jwk, Mapping) or set(jwk) != {"kty", "crv", "x"}:
        raise _invalid("public_key_jwk must contain exactly kty, crv and x")
    if jwk["kty"] != "OKP" or jwk["crv"] != "Ed25519":
        raise _invalid("public_key_jwk must be an Ed25519 OKP key")
    encoded = jwk["x"]
    if not isinstance(encoded, str) or not _BASE64URL_32.fullmatch(encoded):
        raise _invalid("public_key_jwk.x must be canonical unpadded base64url for 32 bytes")
    try:
        raw = base64.urlsafe_b64decode(encoded + "=")
    except (ValueError, TypeError) as error:
        raise _invalid("public_key_jwk.x is not valid base64url") from error
    if len(raw) != 32 or base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != encoded:
        raise _invalid("public_key_jwk.x is not canonical base64url for 32 bytes")
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as error:
        raise _invalid("public_key_jwk.x is not an Ed25519 public key") from error


def public_key_thumbprint(public_key_jwk: Mapping[str, str]) -> str:
    """Compute the RFC 7638 thumbprint used by the frozen TrustBundle contract."""

    _decode_public_key(public_key_jwk)
    canonical = canonicalize(
        {"crv": public_key_jwk["crv"], "kty": public_key_jwk["kty"], "x": public_key_jwk["x"]}
    )
    return base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b"=").decode("ascii")


@dataclass(frozen=True, slots=True)
class BootstrapTrustPin:
    trust_domain: str
    root_id: str
    min_root_revision: str
    root_digest: str
    public_key_jwk: Mapping[str, str]
    public_key_thumbprint: str

    def __post_init__(self) -> None:
        for label in ("trust_domain", "root_id"):
            value = getattr(self, label)
            if not isinstance(value, str) or not _ID.fullmatch(value):
                raise _invalid(f"{label} must be a canonical id")
        revision = self.min_root_revision
        if (
            not isinstance(revision, str)
            or not re.fullmatch(r"0|[1-9][0-9]{0,19}", revision, re.ASCII)
            or int(revision) > _MAX_REVISION
        ):
            raise _invalid("min_root_revision must be a canonical unsigned 64-bit decimal string")
        if not isinstance(self.root_digest, str) or not _DIGEST.fullmatch(self.root_digest):
            raise _invalid("root_digest must be a canonical sha256 digest")
        if not isinstance(self.public_key_jwk, Mapping):
            raise _invalid("public_key_jwk must be a mapping")
        frozen_jwk = MappingProxyType(dict(self.public_key_jwk))
        _decode_public_key(frozen_jwk)
        thumbprint = self.public_key_thumbprint
        if not isinstance(thumbprint, str) or not _BASE64URL_32.fullmatch(thumbprint):
            raise _invalid("public_key_thumbprint must be a canonical padded-free base64url digest")
        if public_key_thumbprint(frozen_jwk) != thumbprint:
            raise _invalid("public_key_thumbprint does not match public_key_jwk", "integrity_error")
        object.__setattr__(self, "public_key_jwk", frozen_jwk)

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "BootstrapTrustPin":
        if not isinstance(value, Mapping):
            raise _invalid("BootstrapTrustPin must be supplied as a mapping")
        if set(value) != PIN_FIELDS:
            missing = sorted(PIN_FIELDS - set(value))
            extra = sorted(set(value) - PIN_FIELDS)
            raise _invalid(
                "BootstrapTrustPin must contain exactly the six self-contained fields"
                f" (missing={missing}, extra={extra})"
            )
        jwk = value["public_key_jwk"]
        if not isinstance(jwk, Mapping):
            raise _invalid("public_key_jwk must be a mapping")
        return cls(
            trust_domain=value["trust_domain"],
            root_id=value["root_id"],
            min_root_revision=value["min_root_revision"],
            root_digest=value["root_digest"],
            public_key_jwk=dict(jwk),
            public_key_thumbprint=value["public_key_thumbprint"],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "trust_domain": self.trust_domain,
            "root_id": self.root_id,
            "min_root_revision": self.min_root_revision,
            "root_digest": self.root_digest,
            "public_key_jwk": dict(self.public_key_jwk),
            "public_key_thumbprint": self.public_key_thumbprint,
        }


def verify_bootstrap_pin(
    pin: BootstrapTrustPin,
    *,
    trust_bundle: Any,
    effective_now: datetime,
    catalog_path: Any = None,
) -> SnapshotMaterial:
    """Reuse FS-00's complete TrustBundle and rotation verification."""

    if not isinstance(pin, BootstrapTrustPin):
        raise _invalid("pin must be BootstrapTrustPin")
    return validate_bootstrap_pin(
        pin.to_dict(),
        trust_bundle=trust_bundle,
        effective_now=effective_now,
        catalog_path=catalog_path,
    )


__all__ = ["BootstrapTrustPin", "PIN_FIELDS", "public_key_thumbprint", "verify_bootstrap_pin"]
