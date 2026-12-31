"""RFC 9457 Problem and success response rendering for the Foundation API."""

from __future__ import annotations

import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import canonicalize
from foundation_contract.semantics import problem_details


REQUEST_ID = re.compile(r"^(?:[0-9a-f]{32}|[a-z][a-z0-9_-]{0,127})$", re.ASCII)
CONTRACT_VERSION = "1.0"


class RequestIdError(ValueError):
    """The client supplied an invalid or duplicated X-Request-Id header."""


@dataclass(frozen=True)
class RenderedResponse:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes

    def header(self, name: str) -> str | None:
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return None


def generate_request_id() -> str:
    return secrets.token_hex(16)


def request_id_values(values: Sequence[str]) -> str | None:
    if len(values) == 0:
        return None
    if len(values) != 1:
        raise RequestIdError("multiple X-Request-Id headers")
    value = values[0]
    if not isinstance(value, str) or REQUEST_ID.fullmatch(value) is None:
        raise RequestIdError("invalid X-Request-Id value")
    return value


def resolve_request_id(values: Sequence[str]) -> str:
    resolved = request_id_values(values)
    return generate_request_id() if resolved is None else resolved


def lenient_request_id(values: Sequence[str]) -> str:
    try:
        resolved = request_id_values(values)
    except RequestIdError:
        return generate_request_id()
    return generate_request_id() if resolved is None else resolved


def _headers_tuple(headers: dict[str, str]) -> tuple[tuple[str, str], ...]:
    return tuple(sorted(headers.items()))


def problem_response(
    error_code: str,
    *,
    request_id: str,
    detail: str | None = None,
    revision: str | None = None,
    retry_after_ms: int | None = None,
    object_level: bool = False,
    idempotent: bool = False,
) -> RenderedResponse:
    try:
        built = problem_details(
            error_code,
            request_id=request_id,
            detail=detail,
            revision=revision,
            retry_after_ms=retry_after_ms,
            object_level=object_level,
            idempotent=idempotent,
        )
    except ContractError:
        built = problem_details("internal", request_id=request_id)
    headers = dict(built["headers"])
    headers["Cache-Control"] = "no-store"
    body = canonicalize(built["body"])
    return RenderedResponse(
        status=int(built["body"]["status"]),
        headers=_headers_tuple(headers),
        body=body,
    )


def success_response(*, revision: str, request_id: str, replayed: bool = False) -> RenderedResponse:
    headers = {
        "Cache-Control": "no-store",
        "Content-Type": "application/json",
        "X-Contract-Version": CONTRACT_VERSION,
        "X-Request-Id": request_id,
        "X-Revision": revision,
    }
    if replayed:
        headers["Idempotency-Replayed"] = "true"
    return RenderedResponse(
        status=200,
        headers=_headers_tuple(headers),
        body=b'{"status":"ok"}',
    )


def json_response(
    status: int,
    payload: dict[str, Any],
    *,
    request_id: str,
    extra_headers: dict[str, str] | None = None,
) -> RenderedResponse:
    headers = {
        "Cache-Control": "no-store",
        "Content-Type": "application/json",
        "X-Contract-Version": CONTRACT_VERSION,
        "X-Request-Id": request_id,
    }
    if extra_headers:
        headers.update(extra_headers)
    return RenderedResponse(
        status=status,
        headers=_headers_tuple(headers),
        body=canonicalize(payload),
    )


__all__ = [
    "CONTRACT_VERSION",
    "REQUEST_ID",
    "RenderedResponse",
    "RequestIdError",
    "generate_request_id",
    "json_response",
    "lenient_request_id",
    "problem_response",
    "request_id_values",
    "resolve_request_id",
    "success_response",
]
