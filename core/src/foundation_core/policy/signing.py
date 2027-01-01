from __future__ import annotations

import base64
import copy
import os
import stat
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize, parse_json
from foundation_contract.snapshot import (
    FORBIDDEN_HEADER_FIELDS,
    JWS_HEADER_FIELDS,
    POLICY_BUNDLE_DOMAIN,
    POLICY_BUNDLE_TYP,
    parse_snapshot_time,
    validate_trust_bundle,
    verify_compact_jws,
)

from foundation_core.policy.errors import PolicyError, mapped_contract_error
from foundation_core.policy.models import (
    CHECKPOINT_DOMAIN,
    CHECKPOINT_TYP,
    ID,
    POLICY_HEAD_DOMAIN,
    POLICY_HEAD_TYP,
    bundle_body_bytes,
    checkpoint_body_bytes,
    head_body_bytes,
)


_MAX_KEY_BYTES = 16_384
_PURPOSE_PAIRS = {
    "CONTENT": frozenset(
        {
            (POLICY_BUNDLE_TYP, POLICY_BUNDLE_DOMAIN),
            (CHECKPOINT_TYP, CHECKPOINT_DOMAIN),
        }
    ),
    "ATTESTATION": frozenset({(POLICY_HEAD_TYP, POLICY_HEAD_DOMAIN)}),
}


@runtime_checkable
class ContentSigner(Protocol):
    """Port for controlled CONTENT Ed25519 signing; production has no adapter."""

    @property
    def kid(self) -> str: ...

    @property
    def public_jwk(self) -> Mapping[str, str]: ...

    def sign_compact(self, *, protected: Mapping[str, Any], payload: bytes) -> str: ...


@runtime_checkable
class AttestationSigner(Protocol):
    """Port for controlled ATTESTATION Ed25519 signing; production has no adapter."""

    @property
    def kid(self) -> str: ...

    @property
    def public_jwk(self) -> Mapping[str, str]: ...

    def sign_compact(self, *, protected: Mapping[str, Any], payload: bytes) -> str: ...


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str, label: str) -> bytes:
    if not isinstance(segment, str) or not segment or len(segment) % 4 == 1:
        raise PolicyError("unauthenticated", f"JWS {label} is not canonical base64url")
    try:
        decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (ValueError, UnicodeError):
        raise PolicyError("unauthenticated", f"JWS {label} is not canonical base64url") from None
    if _b64url(decoded) != segment:
        raise PolicyError("unauthenticated", f"JWS {label} is not canonical base64url")
    return decoded


def _read_private_key(path: Path) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise PolicyError(
            "configuration_error",
            "signing key file is unavailable or is a symbolic link",
        ) from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise PolicyError("configuration_error", "signing key file must be a regular file")
        if stat.S_IMODE(metadata.st_mode) != 0o600:
            raise PolicyError("configuration_error", "signing key file permissions must be exactly 0600")
        if metadata.st_size <= 0 or metadata.st_size > _MAX_KEY_BYTES:
            raise PolicyError("configuration_error", "signing key file size is outside the allowed range")
        chunks: list[bytes] = []
        remaining = _MAX_KEY_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(4096, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    except OSError:
        raise PolicyError("configuration_error", "signing key file cannot be read") from None
    finally:
        os.close(descriptor)
    if not raw or len(raw) > _MAX_KEY_BYTES:
        raise PolicyError("configuration_error", "signing key file size is outside the allowed range")
    return raw


class _FilePolicySigner:
    """Isolated-local Ed25519 PKCS#8 signer bound to one policy signing purpose."""

    __slots__ = ("_kid", "_private_key", "_profile", "_purpose", "_public_jwk")

    def __init__(
        self,
        private_key_path: str | Path,
        *,
        kid: str,
        profile: str,
        purpose: str,
    ) -> None:
        if profile != "isolated-local":
            raise PolicyError(
                "configuration_error",
                "policy signing is available only with the isolated-local profile",
            )
        if not isinstance(kid, str) or not ID.fullmatch(kid):
            raise PolicyError("configuration_error", "signer kid is not a canonical Foundation id")
        raw = _read_private_key(Path(private_key_path))
        try:
            key = serialization.load_pem_private_key(raw, password=None)
        except (TypeError, ValueError):
            raise PolicyError(
                "configuration_error",
                "signing key file is not an unencrypted PKCS#8 PEM key",
            ) from None
        if not isinstance(key, Ed25519PrivateKey):
            raise PolicyError("configuration_error", "signing key must be an Ed25519 private key")
        public = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self._kid = kid
        self._private_key = key
        self._profile = profile
        self._purpose = purpose
        self._public_jwk = MappingProxyType({"kty": "OKP", "crv": "Ed25519", "x": _b64url(public)})

    @property
    def kid(self) -> str:
        return self._kid

    @property
    def public_jwk(self) -> Mapping[str, str]:
        return self._public_jwk

    @property
    def purpose(self) -> str:
        return self._purpose

    def __repr__(self) -> str:
        return f"FilePolicySigner(kid={self._kid!r}, purpose={self._purpose!r}, profile={self._profile!r})"

    def sign_compact(self, *, protected: Mapping[str, Any], payload: bytes) -> str:
        if not isinstance(payload, bytes):
            raise PolicyError("integrity_error", "JWS payload must be exact canonical bytes")
        header = dict(protected)
        if frozenset(header) != frozenset(JWS_HEADER_FIELDS) or set(header) & FORBIDDEN_HEADER_FIELDS:
            raise PolicyError("unauthenticated", "JWS protected header is not the closed allowlisted set")
        if header.get("alg") != "EdDSA" or header.get("contract_version") != "1.0":
            raise PolicyError("unauthenticated", "JWS algorithm or contract version is not allowlisted")
        if header.get("kid") != self._kid:
            raise PolicyError("unauthenticated", "JWS kid does not match the controlled signer")
        pair = (header.get("typ"), header.get("digest_domain"))
        if pair not in _PURPOSE_PAIRS[self._purpose]:
            raise PolicyError(
                "unauthenticated",
                "JWS typ and digest_domain are not allowlisted for the signer purpose",
            )
        encoded_header = _b64url(canonicalize(header))
        encoded_payload = _b64url(payload)
        signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
        signature = self._private_key.sign(signing_input)
        return f"{encoded_header}.{encoded_payload}.{_b64url(signature)}"


class FilePolicyContentSigner(_FilePolicySigner):
    """CONTENT-purpose signer for PolicyBundle and recovery checkpoint bodies."""

    def __init__(self, private_key_path: str | Path, *, kid: str, profile: str) -> None:
        super().__init__(private_key_path, kid=kid, profile=profile, purpose="CONTENT")


class FilePolicyAttestationSigner(_FilePolicySigner):
    """ATTESTATION-purpose signer for PolicyHead bodies."""

    def __init__(self, private_key_path: str | Path, *, kid: str, profile: str) -> None:
        super().__init__(private_key_path, kid=kid, profile=profile, purpose="ATTESTATION")


def _trust_view(
    trust_bundle: Mapping[str, Any], *, effective_now: Any
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    if not isinstance(trust_bundle, Mapping):
        raise PolicyError("configuration_error", "a validated TrustBundle is required for policy signing")
    candidate = copy.deepcopy(dict(trust_bundle))
    try:
        validate_trust_bundle(candidate, effective_now=effective_now)
    except ContractError as error:
        raise mapped_contract_error(error, "TrustBundle validation") from None
    keys = candidate.get("keys")
    roots_list = candidate.get("roots")
    if not isinstance(keys, list) or not isinstance(roots_list, list):
        raise PolicyError("integrity_error", "validated TrustBundle lacks structured keys or roots")
    roots = {str(root["root_id"]): root for root in roots_list if isinstance(root, dict)}
    return keys, roots


def _require_aware_now(effective_now: Any) -> Any:
    if getattr(effective_now, "tzinfo", None) is None or effective_now.utcoffset() is None:
        raise PolicyError("invalid_request", "effective_now must be a timezone-aware datetime")
    return effective_now


def _resolve_key(
    kid: Any,
    *,
    usage: str,
    keys: Sequence[dict[str, Any]],
    roots: Mapping[str, dict[str, Any]],
    effective_now: Any,
) -> dict[str, Any]:
    if not isinstance(kid, str):
        raise PolicyError("unauthenticated", "JWS kid is not a string")
    matches = [key for key in keys if key.get("kid") == kid]
    if len(matches) != 1:
        raise PolicyError("unauthenticated", "JWS kid does not resolve to exactly one trust key")
    key = matches[0]
    root = roots.get(str(key.get("root_id")))
    usages = key.get("usages") if isinstance(key.get("usages"), list) else []
    root_usages = root.get("usages") if isinstance(root, dict) and isinstance(root.get("usages"), list) else []
    if root is None or usage not in usages or usage not in root_usages:
        raise PolicyError("unauthenticated", "trust key is not authorized for the signing purpose")
    if usage == "ATTESTATION" and usages != ["ATTESTATION"]:
        raise PolicyError("unauthenticated", "trust key is not dedicated to ATTESTATION")
    if key.get("state") != "ACTIVE" or root.get("state") == "REVOKED":
        raise PolicyError("unauthenticated", "trust key or its root is not active")
    try:
        start = parse_snapshot_time(key["not_before"], "key not_before")
        end = parse_snapshot_time(key["valid_until"], "key valid_until")
    except (KeyError, ContractError):
        raise PolicyError("unauthenticated", "trust key validity window is malformed") from None
    if not start <= effective_now < end:
        raise PolicyError("unauthenticated", "trust key is outside its validity window")
    return key


def _verify_signatures(
    signatures: Any,
    *,
    payload: bytes,
    domain: str,
    typ: str,
    usage: str,
    trust_bundle: Mapping[str, Any],
    effective_now: Any,
) -> str:
    now = _require_aware_now(effective_now)
    keys, roots = _trust_view(trust_bundle, effective_now=now)
    if not isinstance(signatures, list) or not signatures:
        raise PolicyError("unauthenticated", "at least one policy signature is required")
    failures: list[PolicyError] = []
    for signature in signatures:
        try:
            if not isinstance(signature, str) or signature.count(".") != 2:
                raise PolicyError("unauthenticated", "policy signature is not compact JWS")
            header = parse_json(_b64url_decode(signature.split(".")[0], "protected header"))
            if not isinstance(header, dict):
                raise PolicyError("unauthenticated", "policy JWS protected header must be an object")
            kid = header.get("kid")
            key = _resolve_key(kid, usage=usage, keys=keys, roots=roots, effective_now=now)
            try:
                verify_compact_jws(
                    signature,
                    payload=payload,
                    domain=domain,
                    typ=typ,
                    kid=str(kid),
                    public_jwk=key["public_key_jwk"],
                )
            except ContractError as error:
                mapped = mapped_contract_error(error, "policy signature verification")
                if mapped.code not in {"unauthenticated", "integrity_error"}:
                    raise mapped from None
                failures.append(mapped)
                continue
            return str(kid)
        except PolicyError as error:
            if error.code not in {"unauthenticated", "integrity_error"}:
                raise
            failures.append(error)
        except ContractError as error:
            mapped = mapped_contract_error(error, "policy signature verification")
            if mapped.code not in {"unauthenticated", "integrity_error"}:
                raise mapped from None
            failures.append(mapped)
    raise PolicyError("unauthenticated", "no trust key verified the policy signature")


def verify_policy_bundle_signatures(
    bundle: Mapping[str, Any],
    *,
    trust_bundle: Mapping[str, Any],
    effective_now: Any,
) -> str:
    if not isinstance(bundle, Mapping):
        raise PolicyError("integrity_error", "PolicyBundle must be an object")
    return _verify_signatures(
        bundle.get("content_signatures"),
        payload=bundle_body_bytes(bundle),
        domain=POLICY_BUNDLE_DOMAIN,
        typ=POLICY_BUNDLE_TYP,
        usage="CONTENT",
        trust_bundle=trust_bundle,
        effective_now=effective_now,
    )


def verify_policy_head_signatures(
    head: Mapping[str, Any],
    *,
    trust_bundle: Mapping[str, Any],
    effective_now: Any,
) -> str:
    if not isinstance(head, Mapping):
        raise PolicyError("integrity_error", "PolicyHead must be an object")
    return _verify_signatures(
        head.get("head_signatures"),
        payload=head_body_bytes(head),
        domain=POLICY_HEAD_DOMAIN,
        typ=POLICY_HEAD_TYP,
        usage="ATTESTATION",
        trust_bundle=trust_bundle,
        effective_now=effective_now,
    )


def verify_checkpoint_signatures(
    document: Mapping[str, Any],
    *,
    trust_bundle: Mapping[str, Any],
    effective_now: Any,
) -> str:
    if not isinstance(document, Mapping):
        raise PolicyError("integrity_error", "policy recovery checkpoint must be an object")
    return _verify_signatures(
        document.get("signatures"),
        payload=checkpoint_body_bytes(document),
        domain=CHECKPOINT_DOMAIN,
        typ=CHECKPOINT_TYP,
        usage="CONTENT",
        trust_bundle=trust_bundle,
        effective_now=effective_now,
    )


def _sign_body(
    body_bytes: bytes,
    *,
    signers: Sequence[Any],
    purpose: str,
    domain: str,
    typ: str,
    trust_bundle: Mapping[str, Any],
    effective_now: Any,
) -> list[str]:
    if not isinstance(body_bytes, bytes):
        raise PolicyError("integrity_error", "policy signing payload must be canonical bytes")
    now = _require_aware_now(effective_now)
    if isinstance(signers, (str, bytes)):
        raise PolicyError("configuration_error", "signers must be a sequence of policy signer implementations")
    try:
        signer_list = list(signers)
    except TypeError:
        raise PolicyError("configuration_error", "signers must be an iterable of policy signer implementations") from None
    if not signer_list:
        raise PolicyError("configuration_error", "at least one policy signer is required")
    keys, roots = _trust_view(trust_bundle, effective_now=now)
    ordered: list[tuple[str, Any]] = []
    seen: set[str] = set()
    for signer in signer_list:
        kid = getattr(signer, "kid", None)
        if not isinstance(kid, str) or not ID.fullmatch(kid) or kid in seen:
            raise PolicyError("configuration_error", "signers must expose distinct canonical kids")
        seen.add(kid)
        ordered.append((kid, signer))
    ordered.sort(key=lambda item: item[0])
    signatures: list[str] = []
    for kid, signer in ordered:
        key = _resolve_key(kid, usage=purpose, keys=keys, roots=roots, effective_now=now)
        try:
            signer_jwk = dict(signer.public_jwk)
            matches = canonicalize(signer_jwk) == canonicalize(dict(key["public_key_jwk"]))
        except (AttributeError, TypeError, ValueError, ContractError):
            matches = False
        if not matches:
            raise PolicyError("unauthenticated", "controlled signer public key does not match the TrustBundle key")
        protected = {
            "alg": "EdDSA",
            "kid": kid,
            "typ": typ,
            "contract_version": "1.0",
            "digest_domain": domain,
        }
        try:
            signature = signer.sign_compact(protected=protected, payload=body_bytes)
        except PolicyError:
            raise
        except Exception:
            raise PolicyError(
                "configuration_error",
                "controlled policy signer failed without exposing key material",
            ) from None
        if not isinstance(signature, str):
            raise PolicyError("unauthenticated", "controlled policy signer returned a malformed compact JWS")
        try:
            verify_compact_jws(
                signature,
                payload=body_bytes,
                domain=domain,
                typ=typ,
                kid=kid,
                public_jwk=key["public_key_jwk"],
            )
        except ContractError as error:
            raise mapped_contract_error(error, "controlled policy signature verification") from None
        signatures.append(signature)
    return signatures


def sign_policy_bundle_body(
    body_bytes: bytes,
    *,
    signers: Sequence[ContentSigner],
    trust_bundle: Mapping[str, Any],
    effective_now: Any,
) -> list[str]:
    return _sign_body(
        body_bytes,
        signers=signers,
        purpose="CONTENT",
        domain=POLICY_BUNDLE_DOMAIN,
        typ=POLICY_BUNDLE_TYP,
        trust_bundle=trust_bundle,
        effective_now=effective_now,
    )


def sign_policy_head_body(
    body_bytes: bytes,
    *,
    signers: Sequence[AttestationSigner],
    trust_bundle: Mapping[str, Any],
    effective_now: Any,
) -> list[str]:
    return _sign_body(
        body_bytes,
        signers=signers,
        purpose="ATTESTATION",
        domain=POLICY_HEAD_DOMAIN,
        typ=POLICY_HEAD_TYP,
        trust_bundle=trust_bundle,
        effective_now=effective_now,
    )


def sign_checkpoint_body(
    body_bytes: bytes,
    *,
    signers: Sequence[ContentSigner],
    trust_bundle: Mapping[str, Any],
    effective_now: Any,
) -> list[str]:
    return _sign_body(
        body_bytes,
        signers=signers,
        purpose="CONTENT",
        domain=CHECKPOINT_DOMAIN,
        typ=CHECKPOINT_TYP,
        trust_bundle=trust_bundle,
        effective_now=effective_now,
    )
