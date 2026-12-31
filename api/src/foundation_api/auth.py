"""Admin caller authentication for the Foundation API session revoke operation.

A single ``Authorization: Bearer`` OIDC access token (Keycloak client_credentials)
is verified by the real T07 ``OidcTokenVerifier``, resolved to a CALLER_ONLY
principal by the real T07 ``IdentityService.resolve_principal``, and finally
checked against the deployment allowlist ``FOUNDATION_API_ADMIN_CLIENT_IDS``.
The allowlist is a minimal local admission control, not a Policy/RBAC decision.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

import psycopg

from foundation_core.identity.models import (
    IdentityError,
    IdentityResolutionError,
    IdentityStateError,
    TrustedTenantScope,
)
from foundation_core.identity.oidc import OidcTokenVerifier, OidcVerificationError
from foundation_core.identity.service import IdentityService

from .config import ApiConfig


_UNAVAILABLE_OIDC_CODES = frozenset(
    {
        "oidc_endpoint_unavailable",
        "oidc_http_failure",
        "oidc_response_too_large",
        "oidc_discovery_invalid",
        "oidc_redirect_rejected",
        "invalid_jwks",
    }
)


class AuthFailure(Exception):
    """Stable authentication/authorization classification; never echoes tokens."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Caller:
    caller_id: str
    client_id: str
    principal_digest: str
    identity_revision: int
    identity_epoch: int
    expires_at: datetime


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def parse_bearer(values: Sequence[str], *, max_token_bytes: int) -> str:
    if len(values) != 1:
        raise AuthFailure("unauthenticated")
    value = values[0]
    if not isinstance(value, str) or len(value) > max_token_bytes + 16:
        raise AuthFailure("unauthenticated")
    parts = value.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise AuthFailure("unauthenticated")
    token = parts[1]
    if (
        not token
        or len(token) > max_token_bytes
        or any(char.isspace() or ord(char) < 0x21 or ord(char) == 0x7F for char in token)
    ):
        raise AuthFailure("unauthenticated")
    return token


class AdminAuthenticator:
    def __init__(
        self,
        *,
        config: ApiConfig,
        verifier: OidcTokenVerifier,
        identity_service: IdentityService,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._config = config
        self._verifier = verifier
        self._identity_service = identity_service
        self._clock = clock or _utc_now

    def authenticate(self, authorization_values: Sequence[str]) -> Caller:
        token = parse_bearer(authorization_values, max_token_bytes=self._config.oidc.max_token_bytes)
        now = self._clock().astimezone(timezone.utc)
        scope = TrustedTenantScope(tenant_id=self._config.tenant_id, issuer=self._config.oidc.issuer)
        try:
            verified = self._verifier.verify(
                tenant_scope=scope,
                access_token=token,
                expected_audience=self._config.api_audience,
                now=now,
            )
        except OidcVerificationError as error:
            if error.code in _UNAVAILABLE_OIDC_CODES:
                raise AuthFailure("unavailable") from None
            raise AuthFailure("unauthenticated") from None
        if verified.client_id not in self._config.admin_client_ids:
            raise AuthFailure("forbidden")
        try:
            resolved = self._identity_service.resolve_principal(
                tenant_scope=scope,
                verified_identity=verified,
                expected_actor_kind="CALLER_ONLY",
            )
        except IdentityStateError:
            raise AuthFailure("unavailable") from None
        except psycopg.Error:
            raise AuthFailure("unavailable") from None
        except IdentityResolutionError:
            raise AuthFailure("unauthenticated") from None
        except IdentityError:
            raise AuthFailure("unauthenticated") from None
        caller_id = resolved.principal.get("caller_id")
        if not isinstance(caller_id, str):
            raise AuthFailure("unauthenticated")
        return Caller(
            caller_id=caller_id,
            client_id=verified.client_id,
            principal_digest=resolved.principal_digest,
            identity_revision=resolved.identity_revision,
            identity_epoch=resolved.identity_epoch,
            expires_at=verified.expires_at,
        )


__all__ = ["AdminAuthenticator", "AuthFailure", "Caller", "parse_bearer"]
