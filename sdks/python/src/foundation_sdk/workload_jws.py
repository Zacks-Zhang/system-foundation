from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ._generated._constants import (
    CONTRACT_VERSION,
    DESCRIPTOR_PREIMAGE_FIELDS,
    WORKLOAD_DIGEST_DOMAIN,
)
from .contract import ContractError, canonicalize, descriptor_digest, parse_json, validate_descriptor

_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+", re.ASCII)
_REQUIRED_HEADER = {"alg", "kid", "typ", "contract_version", "digest_domain"}
_ALLOWED_HEADER = _REQUIRED_HEADER | {"b64", "crit"}
_PUBLIC_JWK_FIELDS = {"kty", "crv", "x"}
_PRIVATE_JWK_FIELDS = _PUBLIC_JWK_FIELDS | {"d"}


class WorkloadRegistrationTrustView(Protocol):
    """A local key lookup; production TrustBundle construction is out of scope."""

    def get_workload_registration_key(
        self,
        kid: str,
        *,
        issuer: str,
        effective_now: datetime,
    ) -> Mapping[str, str]: ...


@dataclass(frozen=True)
class WorkloadRegistrationVerification:
    descriptor: dict[str, Any]
    payload: bytes
    descriptor_digest: str
    verified_kids: tuple[str, ...]


def _invalid(message: str) -> ContractError:
    return ContractError("invalid_request", message)


def _encode_base64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _decode_base64url(segment: str, label: str) -> bytes:
    if not _BASE64URL.fullmatch(segment) or len(segment) % 4 == 1:
        raise _invalid(f"{label} is not canonical base64url")
    try:
        decoded = base64.b64decode(
            segment + "=" * (-len(segment) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (binascii.Error, ValueError) as error:
        raise _invalid(f"{label} is not valid base64url") from error
    if _encode_base64url(decoded) != segment:
        raise _invalid(f"{label} is not canonical base64url")
    return decoded


def _segments(value: Any) -> tuple[str, str, str]:
    if not isinstance(value, str) or not value.isascii() or len(value) > 16384:
        raise _invalid("signature must be an ASCII Compact JWS within the schema size limit")
    parts = value.split(".")
    if len(parts) != 3 or any(not _BASE64URL.fullmatch(part) for part in parts):
        raise _invalid("signature must be a non-detached three-segment Compact JWS")
    return parts[0], parts[1], parts[2]


def _protected_header(segment: str) -> dict[str, Any]:
    header = parse_json(_decode_base64url(segment, "protected header"))
    if not isinstance(header, dict):
        raise _invalid("protected header must be an object")
    if set(header) - _ALLOWED_HEADER:
        raise _invalid("protected header contains a forbidden or unknown member")
    missing = _REQUIRED_HEADER - set(header)
    if missing:
        raise _invalid(f"protected header is missing required members: {sorted(missing)}")
    if header["alg"] != "EdDSA":
        raise _invalid("only EdDSA is allowed")
    if not isinstance(header["kid"], str) or not _ID.fullmatch(header["kid"]):
        raise _invalid("kid is not a canonical id")
    if not isinstance(header["typ"], str) or not header["typ"]:
        raise _invalid("typ must be a non-empty string")
    if header["contract_version"] != CONTRACT_VERSION or header["digest_domain"] != WORKLOAD_DIGEST_DOMAIN:
        raise _invalid("protected header contract or digest domain mismatch")
    if "crit" in header or "b64" in header:
        if header.get("crit") != ["b64"] or header.get("b64") is not True:
            raise _invalid("only the registered crit=[b64] with b64=true is understood")
    return header


def _public_key(value: Any) -> Ed25519PublicKey:
    if not isinstance(value, Mapping) or set(value) != _PUBLIC_JWK_FIELDS:
        raise _invalid("trust key must be a closed three-member public OKP JWK")
    if value["kty"] != "OKP" or value["crv"] != "Ed25519" or not isinstance(value["x"], str):
        raise _invalid("trust key must be an Ed25519 OKP key")
    raw = _decode_base64url(value["x"], "public JWK x")
    if len(raw) != 32:
        raise _invalid("Ed25519 public key must contain 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def _private_key(value: Any) -> Ed25519PrivateKey:
    if not isinstance(value, Mapping) or set(value) != _PRIVATE_JWK_FIELDS:
        raise _invalid("signing key must be a closed four-member private OKP JWK")
    public_key = _public_key({field: value[field] for field in _PUBLIC_JWK_FIELDS})
    if not isinstance(value["d"], str):
        raise _invalid("private JWK d must be a string")
    raw = _decode_base64url(value["d"], "private JWK d")
    if len(raw) != 32:
        raise _invalid("Ed25519 private key must contain 32 bytes")
    private_key = Ed25519PrivateKey.from_private_bytes(raw)
    derived = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    expected = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    if derived != expected:
        raise _invalid("private JWK public and private members do not match")
    return private_key


def sign_workload_registration_descriptor(
    value: Any,
    *,
    private_key_jwk: Mapping[str, str],
    kid: str,
    typ: str,
) -> dict[str, Any]:
    """Sign the exact six-field JCS payload and return a full Descriptor."""

    preimage = validate_descriptor(value)
    key = _private_key(private_key_jwk)
    if not isinstance(kid, str) or not _ID.fullmatch(kid):
        raise _invalid("kid is not a canonical id")
    if not isinstance(typ, str) or not typ:
        raise _invalid("typ must be a non-empty string")
    header = {
        "alg": "EdDSA",
        "contract_version": CONTRACT_VERSION,
        "digest_domain": WORKLOAD_DIGEST_DOMAIN,
        "kid": kid,
        "typ": typ,
    }
    protected = _encode_base64url(canonicalize(header))
    payload = canonicalize(preimage)
    signing_input = protected.encode("ascii") + b"." + _encode_base64url(payload).encode("ascii")
    signature = _encode_base64url(key.sign(signing_input))
    compact = signing_input.decode("ascii") + "." + signature
    if not compact.isascii() or len(compact) > 16384:
        raise _invalid("signature must be an ASCII Compact JWS within the schema size limit")
    return {
        **preimage,
        "descriptor_digest": descriptor_digest(preimage),
        "signatures": [compact],
    }


def _verify_one(
    protected_segment: str,
    payload_segment: str,
    decoded_signature: bytes,
    public_key_jwk: Mapping[str, str],
) -> None:
    public_key = _public_key(public_key_jwk)
    signing_input = protected_segment.encode("ascii") + b"." + payload_segment.encode("ascii")
    try:
        public_key.verify(decoded_signature, signing_input)
    except InvalidSignature as error:
        raise ContractError("integrity_error", "Ed25519 Compact JWS signature mismatch") from error


def _parse_payload(payload: bytes) -> dict[str, Any]:
    parsed = parse_json(payload)
    if not isinstance(parsed, dict) or set(parsed) != set(DESCRIPTOR_PREIMAGE_FIELDS):
        raise _invalid("JWS payload must be exactly the six Descriptor preimage fields")
    validate_descriptor(parsed)
    if canonicalize(parsed) != payload:
        raise _invalid("JWS payload bytes are not the RFC 8785 canonical preimage")
    return parsed


def _bind_payload(payload: bytes, parsed: dict[str, Any], descriptor: dict[str, Any]) -> None:
    digest = "sha256:" + hashlib.sha256(
        WORKLOAD_DIGEST_DOMAIN.encode("ascii") + b"\x00" + payload
    ).hexdigest()
    if descriptor["descriptor_digest"] != digest:
        raise ContractError("integrity_error", "Descriptor digest is not bound to the original payload bytes")
    for field in DESCRIPTOR_PREIMAGE_FIELDS:
        if type(descriptor[field]) is not type(parsed[field]) or descriptor[field] != parsed[field]:
            raise ContractError("integrity_error", f"full Descriptor field does not match the signed payload: {field}")


def verify_workload_registration_descriptor(
    value: Any,
    *,
    trust_view: WorkloadRegistrationTrustView,
    issuer: str,
    effective_now: datetime,
) -> WorkloadRegistrationVerification:
    """Verify every signature, then bind canonical payload, digest and full Descriptor."""

    if not isinstance(value, dict) or not isinstance(value.get("signatures"), list):
        raise _invalid("full Descriptor must contain a signatures array")
    signatures = value["signatures"]
    if not 1 <= len(signatures) <= 8:
        raise _invalid("Descriptor must contain between one and eight signatures")
    if not isinstance(issuer, str) or not issuer:
        raise _invalid("expected issuer must be a non-empty string")
    if not isinstance(effective_now, datetime) or effective_now.tzinfo is None:
        raise _invalid("effective_now must be timezone-aware")

    decoded: list[tuple[str, str, str, dict[str, Any]]] = []
    kids: list[str] = []
    for signature in signatures:
        protected_segment, payload_segment, signature_segment = _segments(signature)
        header = _protected_header(protected_segment)
        kid = header["kid"]
        if kid in kids:
            raise _invalid("Descriptor signature kid values must be unique")
        kids.append(kid)
        decoded.append((protected_segment, payload_segment, signature_segment, header))

    payloads: list[bytes] = []
    for protected_segment, payload_segment, signature_segment, header in decoded:
        public_key = trust_view.get_workload_registration_key(
            header["kid"], issuer=issuer, effective_now=effective_now
        )
        payload = _decode_base64url(payload_segment, "payload")
        decoded_signature = _decode_base64url(signature_segment, "signature")
        if len(decoded_signature) != 64:
            raise _invalid("Ed25519 Compact JWS signature must contain 64 bytes")
        _verify_one(protected_segment, payload_segment, decoded_signature, public_key)
        payloads.append(payload)

    payload = payloads[0]
    for signed_payload in payloads:
        if signed_payload != payload:
            raise _invalid("all Descriptor signatures must cover identical payload bytes")
    parsed = _parse_payload(payload)
    descriptor = validate_descriptor(value, full=True)
    _bind_payload(payload, parsed, descriptor)
    return WorkloadRegistrationVerification(
        descriptor=descriptor,
        payload=payload,
        descriptor_digest=descriptor["descriptor_digest"],
        verified_kids=tuple(kids),
    )
