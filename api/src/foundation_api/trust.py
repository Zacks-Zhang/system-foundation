"""GLOBAL TrustBundle and six-field pin readiness checks for the Foundation API."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import psycopg

from foundation_contract.errors import ContractError
from foundation_contract.jsonio import parse_json
from foundation_core.trust import TrustError, validate_pin_value, validate_trust_bundle_value

from .config import ApiConfig
from .db import db_connection, tenant_transaction


_TRUST_SQL = """
SELECT h.trust_revision::text AS trust_revision, b.canonical_bytes
  FROM foundation_trust.trust_heads h
  JOIN foundation_trust.trust_bundles b
    ON b.trust_domain = h.trust_domain
   AND b.trust_scope = h.trust_scope
   AND b.scope_key = h.scope_key
   AND b.trust_revision = h.trust_revision
   AND b.content_digest = h.content_digest
 WHERE h.trust_domain = %s
   AND h.trust_scope = 'GLOBAL'
   AND h.tenant_id IS NULL
"""
_UINT64 = re.compile(r"(?:0|[1-9][0-9]{0,19})", re.ASCII)


class TrustUnavailable(RuntimeError):
    """Trust readiness failed closed without exposing pin or bundle material."""


@dataclass(frozen=True)
class TrustState:
    trust_revision: int
    content_digest: str
    verified_kid: str


def load_trust_state(config: ApiConfig, *, effective_now: datetime) -> TrustState:
    try:
        with db_connection(config.db, application_name="foundation-api-trust") as connection:
            with tenant_transaction(connection, config.tenant_id, read_only=True):
                rows = connection.execute(_TRUST_SQL, (config.trust_domain,)).fetchall()
    except psycopg.Error:
        raise TrustUnavailable("trust store is unavailable") from None
    if len(rows) != 1:
        raise TrustUnavailable("global trust head is unavailable")
    row = rows[0]
    revision_text = row[0]
    if not isinstance(revision_text, str) or _UINT64.fullmatch(revision_text) is None:
        raise TrustUnavailable("trust head revision is malformed")
    revision = int(revision_text)
    if revision < config.min_trust_revision:
        raise TrustUnavailable("trust revision is below the configured minimum")
    raw = row[1]
    if isinstance(raw, memoryview):
        raw = raw.tobytes()
    if not isinstance(raw, (bytes, bytearray)):
        raise TrustUnavailable("trust bundle bytes are unavailable")
    try:
        bundle: Any = parse_json(bytes(raw))
    except ContractError:
        raise TrustUnavailable("trust bundle is not strict JSON") from None
    if not isinstance(bundle, dict) or bundle.get("trust_revision") != revision_text:
        raise TrustUnavailable("trust bundle revision mismatch")
    try:
        validated = validate_trust_bundle_value(bundle, effective_now=effective_now)
        pin_validation = validate_pin_value(config.root_pin, bundle, effective_now=effective_now)
    except (TrustError, ContractError, ValueError, TypeError, KeyError):
        raise TrustUnavailable("trust bundle or pin validation failed") from None
    if pin_validation.trust_domain != config.trust_domain:
        raise TrustUnavailable("pinned trust domain does not match configuration")
    return TrustState(
        trust_revision=revision,
        content_digest=validated.content_digest,
        verified_kid=validated.verified_kid,
    )


__all__ = ["TrustState", "TrustUnavailable", "load_trust_state"]
