#!/usr/bin/env python3
"""Resolve a Keycloak access token to an allowlisted Foundation principal."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from typing import NoReturn

from foundation_core.config import ConfigError, load_config
from foundation_core.identity.config import OidcConfigurationError, load_oidc_config
from foundation_core.identity.models import (
    IdentityError,
    TrustedTenantScope,
)
from foundation_core.identity.oidc import OidcTokenVerifier, OidcVerificationError
from foundation_core.identity.service import IdentityService


_MAX_TOKEN_BYTES = 65_536


def _fail(code: str, exit_code: int = 1) -> NoReturn:
    sys.stderr.write(json.dumps({"status": "error", "code": code}, separators=(",", ":")) + "\n")
    raise SystemExit(exit_code)


def _required_env(name: str) -> str:
    value = os.environ.get(name)
    if value is None or not value or value != value.strip():
        _fail("configuration_error", 2)
    return value


def _read_token() -> str:
    raw = sys.stdin.buffer.read(_MAX_TOKEN_BYTES + 1)
    if not raw or len(raw) > _MAX_TOKEN_BYTES:
        _fail("invalid_token_input")
    raw = raw.rstrip(b"\r\n")
    if not raw or any(byte <= 0x20 or byte == 0x7F for byte in raw):
        _fail("invalid_token_input")
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        _fail("invalid_token_input")


def main() -> int:
    if len(sys.argv) != 1:
        _fail("invalid_arguments", 2)

    token = _read_token()
    try:
        core_config = load_config()
        oidc_config = load_oidc_config()
    except (ConfigError, OidcConfigurationError):
        _fail("configuration_error", 2)

    tenant_id = _required_env("FOUNDATION_IDENTITY_TENANT_ID")
    expected_audience = _required_env("FOUNDATION_IDENTITY_AUDIENCE")
    actor_kind = os.environ.get("FOUNDATION_IDENTITY_ACTOR_KIND", "END_USER")
    if actor_kind not in {"CALLER_ONLY", "END_USER"}:
        _fail("configuration_error", 2)
    membership_id = os.environ.get("FOUNDATION_IDENTITY_MEMBERSHIP_ID") or None

    now = datetime.now(timezone.utc)
    try:
        scope = TrustedTenantScope(tenant_id=tenant_id, issuer=oidc_config.issuer)
        verifier = OidcTokenVerifier(oidc_config)
        verified = verifier.verify(
            tenant_scope=scope,
            access_token=token,
            expected_audience=expected_audience,
            now=now,
        )
        service = IdentityService(
            core_config,
            expected_issuer=oidc_config.issuer,
            clock=lambda: now,
        )
        resolved = service.resolve_principal(
            tenant_scope=scope,
            verified_identity=verified,
            expected_actor_kind=actor_kind,
            membership_id=membership_id,
        )
    except IdentityError as error:
        _fail(error.code)
    except OidcVerificationError as error:
        _fail(error.code)

    output = {
        "principal": dict(resolved.principal),
        "principal_digest": resolved.principal_digest,
        "identity_revision": resolved.identity_revision,
        "identity_epoch": resolved.identity_epoch,
        "org_units": [dict(unit) for unit in resolved.org_units],
        "external_subject_digest": resolved.external_subject_digest,
    }
    sys.stdout.write(json.dumps(output, sort_keys=True, separators=(",", ":")) + "\n")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:
        _fail("internal_error")
