"""Frozen ``POST /v1/foundation/sessions/{session_id}:revoke`` semantics.

The operation revokes an existing Foundation session inside one tenant
transaction, advances ``session_epoch``/``revision`` exactly once, revokes the
matching T10 ``portal_sessions`` row and enqueues a ``SESSION_LOGOUT`` pending
RFC 7009 revocation record for the existing T10 maintenance worker. Idempotency
reuses the append-only ``foundation_identity.command_receipts`` table and the
frozen Contract ``IdempotencyRecord`` helpers; no new migration is added.
"""

from __future__ import annotations

import base64
import json
import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import psycopg

from foundation_contract.errors import ContractError
from foundation_contract.http_events import (
    create_idempotency_record,
    evaluate_idempotency,
    http_request_digest,
    replay_headers,
)
from foundation_contract.jsonio import parse_json

from .config import ApiConfig
from .db import db_connection, tenant_transaction
from .problems import RenderedResponse, problem_response, success_response


OPERATION_ID = "session_revoke"
SESSION_REVOKE_ACTION = "urn:omni:action:foundation.session:revoke"
SESSION_ID = re.compile(r"^[a-z][a-z0-9_-]{0,127}$", re.ASCII)
MAX_BODY_BYTES = 16_384
IDEMPOTENCY_TTL = timedelta(hours=72)
REVOCATION_REASON_CODE = "SESSION_LOGOUT"
PORTAL_REVOCATION_REASON = "SESSION_REVOKE"
_MAX_ATTEMPTS = 3


class RequestValidationError(ValueError):
    """Deterministic 400 ``invalid_request`` condition."""


class UnavailableError(RuntimeError):
    """Storage failure; callers map it to a fail-closed 503."""


class _Conflict(Exception):
    pass


@dataclass(frozen=True)
class RevokeRequest:
    session_id: str
    path: str
    content_type: str
    content_type_valid: bool
    query_ok: bool
    raw_body: bytes
    body_truncated: bool
    request_id: str
    idempotency_key: str
    caller_id: str
    now: datetime


def canonical_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def validate_session_id(session_id: str) -> str:
    if not isinstance(session_id, str) or SESSION_ID.fullmatch(session_id) is None:
        raise RequestValidationError("session_id is not a canonical id")
    return session_id


def normalize_content_type(values: Sequence[str]) -> tuple[str, bool]:
    """Return ``(normalized_or_raw_value, valid)`` for the Content-Type header."""

    if len(values) != 1:
        return ("", False)
    raw = values[0]
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 256:
        return ("", False)
    stripped = raw.strip()
    parts = [part.strip() for part in stripped.split(";")]
    if parts[0].lower() != "application/json":
        return (stripped, False)
    charset: str | None = None
    for param in parts[1:]:
        if not param:
            return (stripped, False)
        key, sep, value = param.partition("=")
        if not sep or key.strip().lower() != "charset" or charset is not None:
            return (stripped, False)
        candidate = value.strip().strip('"').lower()
        if candidate != "utf-8":
            return (stripped, False)
        charset = candidate
    return ("application/json; charset=utf-8" if charset else "application/json", True)


def parse_revoke_body(raw: bytes, *, truncated: bool = False) -> None:
    if truncated or len(raw) > MAX_BODY_BYTES:
        raise RequestValidationError("request body exceeds the maximum size")
    if not raw:
        raise RequestValidationError("request body is required")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise RequestValidationError("request body must not contain a BOM")
    try:
        value = parse_json(raw)
    except ContractError:
        raise RequestValidationError("request body is not strict UTF-8 JSON") from None
    if not isinstance(value, dict) or set(value) != {"request"}:
        raise RequestValidationError('request body must be exactly {"request": {}}')
    inner = value["request"]
    if not isinstance(inner, dict) or inner:
        raise RequestValidationError('request body must be exactly {"request": {}}')


def validate_request_inputs(request: RevokeRequest) -> None:
    if not request.query_ok:
        raise RequestValidationError("query parameters are not accepted")
    if not request.content_type_valid:
        raise RequestValidationError("Content-Type must be application/json")
    validate_session_id(request.session_id)
    parse_revoke_body(request.raw_body, truncated=request.body_truncated)


def build_request_digest(*, path: str, content_type: str, raw_body: bytes) -> str:
    return http_request_digest(
        {
            "method": "POST",
            "path": path,
            "query": {},
            "semantic_headers": [{"name": "content-type", "values": [content_type]}],
            "body_digest": None,
            "action": SESSION_REVOKE_ACTION,
        },
        body=raw_body,
    )


def _replay_response(record: dict[str, Any]) -> RenderedResponse:
    try:
        headers = replay_headers(record)
    except ContractError:
        raise UnavailableError("stored idempotency record is invalid") from None
    status = record.get("response_status")
    body_b64 = record.get("response_body_base64")
    if not isinstance(status, int) or isinstance(status, bool) or not isinstance(body_b64, str):
        raise UnavailableError("stored idempotency record is incomplete")
    try:
        body = base64.b64decode(body_b64.encode("ascii"), validate=True)
    except (ValueError, UnicodeError):
        raise UnavailableError("stored idempotency body is invalid") from None
    return RenderedResponse(status=status, headers=tuple(sorted(headers.items())), body=body)


class SessionRevoker:
    def __init__(self, config: ApiConfig) -> None:
        self._config = config

    def revoke(self, request: RevokeRequest) -> RenderedResponse:
        request_digest = build_request_digest(
            path=request.path,
            content_type=request.content_type,
            raw_body=request.raw_body,
        )
        validation_failed = False
        try:
            validate_request_inputs(request)
        except RequestValidationError:
            validation_failed = True
        record_now = request.now.astimezone(timezone.utc)
        created_at = canonical_time(record_now)
        expires_at = canonical_time(record_now + IDEMPOTENCY_TTL)
        for _attempt in range(_MAX_ATTEMPTS):
            try:
                return self._execute_attempt(
                    request=request,
                    request_digest=request_digest,
                    validation_failed=validation_failed,
                    created_at=created_at,
                    expires_at=expires_at,
                )
            except _Conflict:
                replayed = self._replay_stored(request=request, request_digest=request_digest)
                if replayed is not None:
                    return replayed
        raise UnavailableError("idempotency conflict could not be resolved")

    def _execute_attempt(
        self,
        *,
        request: RevokeRequest,
        request_digest: str,
        validation_failed: bool,
        created_at: str,
        expires_at: str,
    ) -> RenderedResponse:
        config = self._config
        try:
            with db_connection(config.db) as connection:
                with tenant_transaction(connection, config.tenant_id) as tx:
                    if validation_failed:
                        resolved = problem_response("invalid_request", request_id=request.request_id)
                    else:
                        resolved = self._apply_revoke(tx, request)
                    record = create_idempotency_record(
                        tenant_id=config.tenant_id,
                        caller_id=request.caller_id,
                        operation_id=OPERATION_ID,
                        idempotency_key=request.idempotency_key,
                        request_digest=request_digest,
                        state="COMPLETED",
                        created_at=created_at,
                        expires_at=expires_at,
                        response_status=resolved.status,
                        response_headers=dict(resolved.headers),
                        response_body_base64=base64.b64encode(resolved.body).decode("ascii"),
                    )
                    inserted = tx.execute(
                        """
                        INSERT INTO foundation_identity.command_receipts
                          (tenant_id, caller_id, operation_id, idempotency_key, request_digest, result_body)
                        VALUES (%s, %s, %s, %s, %s, %s::jsonb)
                        ON CONFLICT (tenant_id, caller_id, operation_id, idempotency_key) DO NOTHING
                        RETURNING 1
                        """,
                        (
                            config.tenant_id,
                            request.caller_id,
                            OPERATION_ID,
                            request.idempotency_key,
                            request_digest,
                            json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":")),
                        ),
                    ).fetchone()
                    if inserted is not None:
                        return resolved
                    raise _Conflict()
        except _Conflict:
            raise
        except psycopg.Error:
            raise UnavailableError("database is unavailable") from None

    def _replay_stored(self, *, request: RevokeRequest, request_digest: str) -> RenderedResponse | None:
        config = self._config
        try:
            with db_connection(config.db) as connection:
                with tenant_transaction(connection, config.tenant_id, read_only=True) as tx:
                    row = tx.execute(
                        """
                        SELECT result_body::text
                          FROM foundation_identity.command_receipts
                         WHERE tenant_id = %s AND caller_id = %s AND operation_id = %s AND idempotency_key = %s
                        """,
                        (
                            config.tenant_id,
                            request.caller_id,
                            OPERATION_ID,
                            request.idempotency_key,
                        ),
                    ).fetchone()
        except psycopg.Error:
            raise UnavailableError("database is unavailable") from None
        if row is None or not isinstance(row[0], str):
            return None
        try:
            stored = parse_json(row[0].encode("utf-8"))
        except ContractError:
            raise UnavailableError("stored idempotency record is invalid") from None
        if not isinstance(stored, dict):
            raise UnavailableError("stored idempotency record is invalid")
        try:
            decision = evaluate_idempotency(
                stored,
                tenant_id=config.tenant_id,
                caller_id=request.caller_id,
                operation_id=OPERATION_ID,
                idempotency_key=request.idempotency_key,
                request_digest=request_digest,
            )
        except ContractError as error:
            if error.error_code == "idempotency_conflict":
                return problem_response("idempotency_conflict", request_id=request.request_id)
            raise UnavailableError("stored idempotency record is invalid") from None
        if decision.action != "REPLAY" or decision.record is None:
            raise UnavailableError("stored idempotency record is invalid")
        return _replay_response(decision.record)

    def _apply_revoke(
        self,
        connection: psycopg.Connection[Any],
        request: RevokeRequest,
    ) -> RenderedResponse:
        config = self._config
        row = connection.execute(
            """
            SELECT state::text AS state, session_epoch::text AS session_epoch, revision::text AS revision
              FROM foundation_identity.sessions
             WHERE tenant_id = %s AND session_id = %s
             FOR UPDATE
            """,
            (config.tenant_id, request.session_id),
        ).fetchone()
        if row is None:
            return problem_response("not_found", request_id=request.request_id, object_level=True)
        state = str(row[0])
        revision_text = str(row[2])
        if state == "REVOKED":
            return success_response(revision=revision_text, request_id=request.request_id)
        if state not in {"ACTIVE", "DISABLED"}:
            raise UnavailableError("session state is not revocable")
        now = request.now.astimezone(timezone.utc)
        updated = connection.execute(
            """
            UPDATE foundation_identity.sessions
               SET state = 'REVOKED',
                   session_epoch = session_epoch + 1,
                   revision = revision + 1,
                   revoked_at = %s,
                   updated_at = %s
             WHERE tenant_id = %s AND session_id = %s AND state IN ('ACTIVE', 'DISABLED')
         RETURNING revision::text AS revision
            """,
            (now, now, config.tenant_id, request.session_id),
        ).fetchone()
        if updated is None:
            return problem_response("not_found", request_id=request.request_id, object_level=True)
        new_revision = str(updated[0])
        portal = connection.execute(
            """
            UPDATE foundation_identity.portal_sessions
               SET state = 'REVOKED',
                   revoked_at = %s,
                   revocation_reason = %s,
                   updated_at = %s
             WHERE tenant_id = %s AND session_id = %s AND state = 'ACTIVE'
         RETURNING 1
            """,
            (now, PORTAL_REVOCATION_REASON, now, config.tenant_id, request.session_id),
        ).fetchone()
        if portal is not None:
            revocation_id = "rev_" + secrets.token_hex(16)
            connection.execute(
                """
                INSERT INTO foundation_identity.portal_session_revocations
                  (tenant_id, revocation_id, session_id, reason_code, state, attempts,
                   next_attempt_at, created_at, updated_at)
                VALUES (%s, %s, %s, %s, 'PENDING', 0, %s, %s, %s)
                ON CONFLICT (tenant_id, session_id, reason_code) DO NOTHING
                """,
                (
                    config.tenant_id,
                    revocation_id,
                    request.session_id,
                    REVOCATION_REASON_CODE,
                    now,
                    now,
                    now,
                ),
            )
        return success_response(revision=new_revision, request_id=request.request_id)


__all__ = [
    "IDEMPOTENCY_TTL",
    "MAX_BODY_BYTES",
    "OPERATION_ID",
    "PORTAL_REVOCATION_REASON",
    "REVOCATION_REASON_CODE",
    "SESSION_REVOKE_ACTION",
    "RequestValidationError",
    "RevokeRequest",
    "SessionRevoker",
    "UnavailableError",
    "build_request_digest",
    "canonical_time",
    "normalize_content_type",
    "parse_revoke_body",
    "validate_request_inputs",
    "validate_session_id",
]
