from __future__ import annotations

import base64
import os
import re
import stat
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping, Protocol, runtime_checkable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from foundation_contract.jsonio import canonicalize
from foundation_contract.snapshot import (
    FORBIDDEN_HEADER_FIELDS,
    JWS_HEADER_FIELDS,
    ROOT_ROTATION_DOMAIN,
    ROTATION_APPROVAL_TYP,
    ROTATION_POSSESSION_TYP,
    TRUST_BUNDLE_DOMAIN,
    TRUST_BUNDLE_TYP,
)

from foundation_core.trust import TrustError


_KID = re.compile(r"^[a-z][a-z0-9_-]{0,127}$", re.ASCII)
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$", re.ASCII)
_MAX_KEY_BYTES = 16_384
_ROTATION_DIGEST = "rotation_digest"
_SIGNING_PURPOSES = {
    TRUST_BUNDLE_TYP: TRUST_BUNDLE_DOMAIN,
    ROTATION_POSSESSION_TYP: ROOT_ROTATION_DOMAIN,
    ROTATION_APPROVAL_TYP: ROOT_ROTATION_DOMAIN,
}


@runtime_checkable
class TrustSigner(Protocol):
    """Port for controlled Ed25519 signing; production has no bundled adapter."""

    @property
    def kid(self) -> str: ...

    @property
    def public_jwk(self) -> Mapping[str, str]: ...

    def sign_compact(self, *, protected: Mapping[str, Any], payload: bytes) -> str: ...


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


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
        raise TrustError("configuration_error", "signing key file is unavailable or is a symbolic link") from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise TrustError("configuration_error", "signing key file must be a regular file")
        if stat.S_IMODE(metadata.st_mode) != 0o600:
            raise TrustError("configuration_error", "signing key file permissions must be exactly 0600")
        if metadata.st_size <= 0 or metadata.st_size > _MAX_KEY_BYTES:
            raise TrustError("configuration_error", "signing key file size is outside the allowed range")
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
        raise TrustError("configuration_error", "signing key file cannot be read") from None
    finally:
        os.close(descriptor)
    if not raw or len(raw) > _MAX_KEY_BYTES:
        raise TrustError("configuration_error", "signing key file size is outside the allowed range")
    return raw


class FileEd25519Signer:
    """Real Ed25519 PKCS#8 signer restricted to the isolated-local profile."""

    __slots__ = ("_kid", "_private_key", "_profile", "_public_jwk")

    def __init__(self, private_key_path: str | Path, *, kid: str, profile: str) -> None:
        if profile != "isolated-local":
            raise TrustError(
                "configuration_error",
                "FileEd25519Signer is available only with the isolated-local profile",
            )
        if not isinstance(kid, str) or not _KID.fullmatch(kid):
            raise TrustError("configuration_error", "signer kid is not a canonical Foundation id")
        raw = _read_private_key(Path(private_key_path))
        try:
            key = serialization.load_pem_private_key(raw, password=None)
        except (TypeError, ValueError):
            raise TrustError("configuration_error", "signing key file is not an unencrypted PKCS#8 PEM key") from None
        if not isinstance(key, Ed25519PrivateKey):
            raise TrustError("configuration_error", "signing key must be an Ed25519 private key")
        public = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self._kid = kid
        self._private_key = key
        self._profile = profile
        self._public_jwk = MappingProxyType({"kty": "OKP", "crv": "Ed25519", "x": _b64url(public)})

    @property
    def kid(self) -> str:
        return self._kid

    @property
    def public_jwk(self) -> Mapping[str, str]:
        return self._public_jwk

    def __repr__(self) -> str:
        return f"FileEd25519Signer(kid={self._kid!r}, profile={self._profile!r})"

    def sign_compact(self, *, protected: Mapping[str, Any], payload: bytes) -> str:
        if not isinstance(payload, bytes):
            raise TrustError("integrity_error", "JWS payload must be exact canonical bytes")
        header = dict(protected)
        base_fields = frozenset(JWS_HEADER_FIELDS)
        if frozenset(header) not in {base_fields, base_fields | {_ROTATION_DIGEST}}:
            raise TrustError("unauthenticated", "JWS protected header is not the closed allowlisted set")
        if set(header) & set(FORBIDDEN_HEADER_FIELDS):
            raise TrustError("unauthenticated", "JWS protected header contains a forbidden member")
        if header.get("alg") != "EdDSA" or header.get("contract_version") != "1.0":
            raise TrustError("unauthenticated", "JWS algorithm or contract version is not allowlisted")
        if header.get("kid") != self._kid:
            raise TrustError("unauthenticated", "JWS kid does not match the controlled signer")
        for field in ("typ", "digest_domain"):
            value = header.get(field)
            if not isinstance(value, str) or not value or not value.isascii() or "\x00" in value:
                raise TrustError("unauthenticated", f"JWS protected {field} is invalid")
        if _SIGNING_PURPOSES.get(header["typ"]) != header["digest_domain"]:
            raise TrustError("unauthenticated", "JWS typ and digest_domain are not an allowlisted purpose pair")
        if _ROTATION_DIGEST in header:
            rotation_digest = header[_ROTATION_DIGEST]
            if not isinstance(rotation_digest, str) or not _DIGEST.fullmatch(rotation_digest):
                raise TrustError("unauthenticated", "JWS rotation_digest extension is invalid")
        if (header["typ"] == TRUST_BUNDLE_TYP) == (_ROTATION_DIGEST in header):
            raise TrustError("unauthenticated", "JWS rotation_digest extension does not match its signing purpose")
        encoded_header = _b64url(canonicalize(header))
        encoded_payload = _b64url(payload)
        signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
        signature = self._private_key.sign(signing_input)
        return f"{encoded_header}.{encoded_payload}.{_b64url(signature)}"
