from __future__ import annotations

from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from conftest import base_env, protected_file
from foundation_api.auth import AdminAuthenticator, AuthFailure, parse_bearer
from foundation_api.config import load_api_config
from foundation_core.identity.models import (
    IdentityResolutionError,
    IdentityStateError,
    TrustedTenantScope,
)
from foundation_core.identity.oidc import OidcVerificationError


NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)


class StubVerifier:
    def __init__(self, result=None, error: Exception | None = None) -> None:
        self.result = result
        self.error = error
        self.calls: list[dict[str, object]] = []

    def verify(self, **kwargs):
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return self.result


class StubIdentityService:
    def __init__(self, result=None, error: Exception | None = None) -> None:
        self.result = result
        self.error = error
        self.calls: list[dict[str, object]] = []

    def resolve_principal(self, **kwargs):
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return self.result


class VerifiedIdentity:
    def __init__(self, client_id: str) -> None:
        self.client_id = client_id
        self.expires_at = NOW + timedelta(minutes=5)


class ResolvedPrincipal:
    def __init__(self, caller_id: str) -> None:
        self.principal = {"caller_id": caller_id}
        self.principal_digest = "sha256:" + "1" * 64
        self.identity_revision = 4
        self.identity_epoch = 2


def make_config(tmp_path):
    env = base_env(tmp_path)
    del env["FOUNDATION_API_PROFILE"]
    env["FOUNDATION_API_PROFILE"] = "isolated-test"
    return load_api_config(env)


def test_parse_bearer_accepts_exactly_one_bearer_token() -> None:
    assert parse_bearer(["Bearer abc.def.ghi"], max_token_bytes=1024) == "abc.def.ghi"
    assert parse_bearer(["bearer token"], max_token_bytes=1024) == "token"
    for values in ([], ["Bearer"], ["Basic abc"], ["Bearer a b"], ["Bearer "], ["Bearer  a"], ["Bearer a", "Bearer b"]):
        with pytest.raises(AuthFailure) as error:
            parse_bearer(values, max_token_bytes=1024)
        assert error.value.code == "unauthenticated"
    with pytest.raises(AuthFailure):
        parse_bearer(["Bearer " + "a" * 1025], max_token_bytes=1024)


def test_authenticate_resolves_allowlisted_caller(tmp_path) -> None:
    config = make_config(tmp_path)
    verifier = StubVerifier(result=VerifiedIdentity("admin-client"))
    identity = StubIdentityService(result=ResolvedPrincipal("caller_admin"))
    authenticator = AdminAuthenticator(
        config=config, verifier=verifier, identity_service=identity, clock=lambda: NOW
    )
    caller = authenticator.authenticate(["Bearer token-value"])
    assert caller.caller_id == "caller_admin"
    assert caller.client_id == "admin-client"
    assert caller.identity_revision == 4
    assert caller.identity_epoch == 2
    verify_call = verifier.calls[0]
    assert verify_call["tenant_scope"] == TrustedTenantScope(
        tenant_id="tenant-t15-test", issuer=config.oidc.issuer
    )
    assert verify_call["expected_audience"] == config.api_audience
    assert verify_call["now"] == NOW
    resolve_call = identity.calls[0]
    assert resolve_call["expected_actor_kind"] == "CALLER_ONLY"


def test_authenticate_rejects_non_allowlisted_client_before_mapping(tmp_path) -> None:
    config = make_config(tmp_path)
    verifier = StubVerifier(result=VerifiedIdentity("other-client"))
    identity = StubIdentityService(result=ResolvedPrincipal("caller_portal"))
    authenticator = AdminAuthenticator(
        config=config, verifier=verifier, identity_service=identity, clock=lambda: NOW
    )
    with pytest.raises(AuthFailure) as error:
        authenticator.authenticate(["Bearer token-value"])
    assert error.value.code == "forbidden"
    assert identity.calls == []


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        (OidcVerificationError("invalid_signature", "bad"), "unauthenticated"),
        (OidcVerificationError("token_expired", "expired"), "unauthenticated"),
        (OidcVerificationError("unknown_kid", "unknown"), "unauthenticated"),
        (OidcVerificationError("oidc_endpoint_unavailable", "down"), "unavailable"),
        (OidcVerificationError("oidc_http_failure", "500"), "unavailable"),
    ],
)
def test_oidc_failures_map_to_stable_codes(tmp_path, failure, expected) -> None:
    config = make_config(tmp_path)
    authenticator = AdminAuthenticator(
        config=config,
        verifier=StubVerifier(error=failure),
        identity_service=StubIdentityService(result=ResolvedPrincipal("caller_admin")),
        clock=lambda: NOW,
    )
    with pytest.raises(AuthFailure) as error:
        authenticator.authenticate(["Bearer token-value"])
    assert error.value.code == expected


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        (IdentityResolutionError("client_mapping_unavailable", "no mapping"), "unauthenticated"),
        (IdentityResolutionError("caller_unavailable", "no caller"), "unauthenticated"),
        (IdentityStateError("storage_failure", "db"), "unavailable"),
        (psycopg.OperationalError("connection failed"), "unavailable"),
    ],
)
def test_mapping_failures_map_to_stable_codes(tmp_path, failure, expected) -> None:
    config = make_config(tmp_path)
    authenticator = AdminAuthenticator(
        config=config,
        verifier=StubVerifier(result=VerifiedIdentity("admin-client")),
        identity_service=StubIdentityService(error=failure),
        clock=lambda: NOW,
    )
    with pytest.raises(AuthFailure) as error:
        authenticator.authenticate(["Bearer token-value"])
    assert error.value.code == expected


def test_missing_authorization_is_unauthenticated(tmp_path) -> None:
    config = make_config(tmp_path)
    authenticator = AdminAuthenticator(
        config=config,
        verifier=StubVerifier(result=VerifiedIdentity("admin-client")),
        identity_service=StubIdentityService(result=ResolvedPrincipal("caller_admin")),
        clock=lambda: NOW,
    )
    with pytest.raises(AuthFailure) as error:
        authenticator.authenticate([])
    assert error.value.code == "unauthenticated"
