from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from joserfc import jwk, jws
from joserfc.errors import JoseError

from .errors import ContractError
from .jsonio import canonicalize, parse_json
from .semantics import PREIMAGE_FIELDS, _catalog, validate_descriptor

ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
BASE64URL = re.compile(r"[A-Za-z0-9_-]+", re.ASCII)
REQUIRED_HEADER = {"alg", "kid", "typ", "contract_version", "digest_domain"}
ALLOWED_HEADER = REQUIRED_HEADER | {"b64", "crit"}
PUBLIC_JWK_FIELDS = {"kty", "crv", "x"}
PRIVATE_JWK_FIELDS = PUBLIC_JWK_FIELDS | {"d"}
JWS_REGISTRY = jws.JWSRegistry(algorithms=["EdDSA"], strict_check_header=False)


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


def _decode_base64url(segment: str, label: str) -> bytes:
    if not BASE64URL.fullmatch(segment) or len(segment) % 4 == 1:
        raise _invalid(f"{label} is not canonical base64url")
    try:
        decoded = base64.b64decode(
            segment + "=" * (-len(segment) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (binascii.Error, ValueError) as error:
        raise _invalid(f"{label} is not valid base64url") from error
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != segment:
        raise _invalid(f"{label} is not canonical base64url")
    return decoded


def _segments(value: Any) -> tuple[str, str, str]:
    if not isinstance(value, str) or not value.isascii() or len(value) > 16384:
        raise _invalid("signature must be an ASCII Compact JWS within the schema size limit")
    parts = value.split(".")
    if len(parts) != 3 or any(not BASE64URL.fullmatch(part) for part in parts):
        raise _invalid("signature must be a non-detached three-segment Compact JWS")
    return parts[0], parts[1], parts[2]


def _protected_header(segment: str, domain: str) -> dict[str, Any]:
    raw = _decode_base64url(segment, "protected header")
    header = parse_json(raw)
    if not isinstance(header, dict):
        raise _invalid("protected header must be an object")
    if set(header) - ALLOWED_HEADER or set(header) & {"jku", "x5u", "jwk"}:
        raise _invalid("protected header contains a forbidden or unknown member")
    missing = REQUIRED_HEADER - set(header)
    if missing:
        raise _invalid(f"protected header is missing required members: {sorted(missing)}")
    if header["alg"] != "EdDSA":
        raise _invalid("only EdDSA is allowed")
    if not isinstance(header["kid"], str) or not ID.fullmatch(header["kid"]):
        raise _invalid("kid is not a canonical id")
    if not isinstance(header["typ"], str) or not header["typ"]:
        raise _invalid("typ must be a non-empty string")
    if header["contract_version"] != "1.0" or header["digest_domain"] != domain:
        raise _invalid("protected header contract or digest domain mismatch")
    if "crit" in header or "b64" in header:
        if header.get("crit") != ["b64"] or header.get("b64") is not True:
            raise _invalid("only the registered crit=[b64] with b64=true is understood")
    return header


def _public_jwk(value: Any) -> dict[str, str]:
    if not isinstance(value, Mapping) or set(value) != PUBLIC_JWK_FIELDS:
        raise _invalid("trust key must be a closed three-member public OKP JWK")
    key = dict(value)
    if key["kty"] != "OKP" or key["crv"] != "Ed25519" or not isinstance(key["x"], str):
        raise _invalid("trust key must be an Ed25519 OKP key")
    if len(_decode_base64url(key["x"], "public JWK x")) != 32:
        raise _invalid("Ed25519 public key must contain 32 bytes")
    return key


def _private_jwk(value: Any) -> jwk.OKPKey:
    if not isinstance(value, Mapping) or set(value) != PRIVATE_JWK_FIELDS:
        raise _invalid("signing key must be a closed four-member private OKP JWK")
    key = _public_jwk({field: value[field] for field in PUBLIC_JWK_FIELDS})
    if not isinstance(value["d"], str):
        raise _invalid("private JWK d must be a string")
    private_bytes = _decode_base64url(value["d"], "private JWK d")
    if len(private_bytes) != 32:
        raise _invalid("Ed25519 private key must contain 32 bytes")
    derived = Ed25519PrivateKey.from_private_bytes(private_bytes).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    expected = _decode_base64url(key["x"], "public JWK x")
    if derived != expected:
        raise _invalid("private JWK public and private members do not match")
    key["d"] = value["d"]
    try:
        return jwk.OKPKey.import_key(key)
    except (JoseError, TypeError, ValueError) as error:
        raise _invalid("invalid Ed25519 private JWK") from error


def sign_workload_registration_descriptor(
    value: Any,
    *,
    private_key_jwk: Mapping[str, str],
    kid: str,
    typ: str,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    """Sign the exact six-field JCS payload and return a full Descriptor."""

    preimage = validate_descriptor(value, catalog_path=catalog_path)
    key = _private_jwk(private_key_jwk)
    if not isinstance(kid, str) or not ID.fullmatch(kid):
        raise _invalid("kid is not a canonical id")
    if not isinstance(typ, str) or not typ:
        raise _invalid("typ must be a non-empty string")
    domain = _catalog(catalog_path)["workload_digest_domain"]
    header = {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": domain,
        "kid": kid,
        "typ": typ,
    }
    payload = canonicalize(preimage)
    try:
        signature = jws.serialize_compact(header, payload, key, registry=JWS_REGISTRY)
    except (JoseError, TypeError, ValueError) as error:
        raise _invalid("Ed25519 Compact JWS signing failed") from error
    if not signature.isascii() or len(signature) > 16384:
        raise _invalid("signature must be an ASCII Compact JWS within the schema size limit")
    digest = "sha256:" + hashlib.sha256(domain.encode("utf-8") + b"\x00" + payload).hexdigest()
    return {**preimage, "descriptor_digest": digest, "signatures": [signature]}


def _verify_one(
    header_segment: str,
    payload_segment: str,
    signature_segment: str,
    header: dict[str, Any],
    payload: bytes,
    decoded_signature: bytes,
    public_key: Mapping[str, str],
) -> bytes:
    obj = jws.CompactSignature(header, payload)
    obj.segments.update(
        {
            "header": header_segment.encode("ascii"),
            "payload": payload_segment.encode("ascii"),
            "signature": signature_segment.encode("ascii"),
        }
    )
    validated_public_key = _public_jwk(public_key)
    try:
        verified = jws.validate_compact(
            obj, jwk.OKPKey.import_key(validated_public_key), registry=JWS_REGISTRY
        )
    except (JoseError, TypeError, ValueError) as error:
        raise ContractError("unauthenticated", "Ed25519 Compact JWS verification failed") from error
    if not verified:
        raise ContractError("integrity_error", "Ed25519 Compact JWS signature mismatch")
    return payload


def _bind_payload(payload: bytes, descriptor: dict[str, Any], domain: str, catalog_path: Path | None) -> None:
    parsed = parse_json(payload)
    if not isinstance(parsed, dict) or set(parsed) != set(PREIMAGE_FIELDS):
        raise _invalid("JWS payload must be exactly the six Descriptor preimage fields")
    validate_descriptor(parsed, catalog_path=catalog_path)
    if canonicalize(parsed) != payload:
        raise _invalid("JWS payload bytes are not the RFC 8785 canonical preimage")
    digest = "sha256:" + hashlib.sha256(domain.encode("utf-8") + b"\x00" + payload).hexdigest()
    if descriptor["descriptor_digest"] != digest:
        raise ContractError("integrity_error", "Descriptor digest is not bound to the original payload bytes")
    for field in PREIMAGE_FIELDS:
        if type(descriptor[field]) is not type(parsed[field]) or descriptor[field] != parsed[field]:
            raise _invalid(f"full Descriptor field does not match the signed payload: {field}")


def verify_workload_registration_descriptor(
    value: Any,
    *,
    trust_view: WorkloadRegistrationTrustView,
    issuer: str,
    effective_now: datetime,
    catalog_path: Path | None = None,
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
    domain = _catalog(catalog_path)["workload_digest_domain"]

    decoded: list[tuple[str, str, str, dict[str, Any], bytes, bytes]] = []
    kids: list[str] = []
    for signature in signatures:
        header_segment, payload_segment, signature_segment = _segments(signature)
        header = _protected_header(header_segment, domain)
        kid = header["kid"]
        if kid in kids:
            raise _invalid("Descriptor signature kid values must be unique")
        kids.append(kid)
        payload = _decode_base64url(payload_segment, "payload")
        decoded_signature = _decode_base64url(signature_segment, "signature")
        if len(decoded_signature) != 64:
            raise _invalid("Ed25519 Compact JWS signature must contain 64 bytes")
        decoded.append((header_segment, payload_segment, signature_segment, header, payload, decoded_signature))

    payloads: list[bytes] = []
    for header_segment, payload_segment, signature_segment, header, payload, decoded_signature in decoded:
        public_key = trust_view.get_workload_registration_key(
            header["kid"], issuer=issuer, effective_now=effective_now
        )
        payloads.append(
            _verify_one(
                header_segment, payload_segment, signature_segment, header, payload, decoded_signature, public_key
            )
        )

    descriptor = validate_descriptor(value, full=True, catalog_path=catalog_path)
    payload = payloads[0]
    for signed_payload in payloads:
        if signed_payload != payload:
            raise _invalid("all Descriptor signatures must cover identical payload bytes")
        _bind_payload(signed_payload, descriptor, domain, catalog_path)
    return WorkloadRegistrationVerification(
        descriptor=descriptor,
        payload=payload,
        descriptor_digest=descriptor["descriptor_digest"],
        verified_kids=tuple(kids),
    )
