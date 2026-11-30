from __future__ import annotations

import base64
import binascii
import hashlib
from typing import Any

import rfc8785

from .errors import FixtureError, OracleError


def canonical_bytes(value: Any) -> bytes:
    try:
        parsed = rfc8785.dumps(value)
    except (TypeError, ValueError) as error:
        raise OracleError("invalid_request", "value is not RFC 8785 JSON") from error
    if not isinstance(parsed, bytes):
        raise RuntimeError("rfc8785 returned a non-bytes value")
    return parsed


def domain_digest(domain: str, value: Any) -> str:
    if not domain or not domain.isascii() or "\x00" in domain:
        raise RuntimeError("digest domain must be non-empty ASCII without NUL")
    canonical = canonical_bytes(value)
    return "sha256:" + hashlib.sha256(domain.encode("ascii") + b"\x00" + canonical).hexdigest()


def sha256_bytes(value: bytes) -> str:
    return "sha256:" + hashlib.sha256(value).hexdigest()


def encode_base64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def decode_base64(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as error:
        raise FixtureError("input_base64 is not standard base64") from error
