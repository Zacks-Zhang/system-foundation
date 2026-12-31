from __future__ import annotations

import asyncio
import copy
import functools
import json
from datetime import timedelta

import pytest

from foundation_sdk import ContractError, canonicalize, external_subject_digest, parse_time

from foundation_sdk.runtime import (
    IdentityVerifier,
    JwksHttpResponse,
    OidcCredential,
    OidcIdentityExpectation,
    OidcTrustConfig,
)

from .fs02_support import (
    AUDIENCE,
    EFFECTIVE_NOW,
    OIDC_IDP_SUBJECT_ISSUER,
    TOKEN_NOW,
    LoopbackJwksFetcher,
    LoopbackJwksServer,
    ManualClock,
    ScriptedJwksFetcher,
    ScriptedMappingSource,
    StaticJwksFetcher,
    b64url,
    jwks_response,
    load_oidc_fixture,
    make_cancellation,
    make_deadline,
    make_mapping,
    make_oidc_config,
    oidc_claims,
    rsa_key_material,
    sign_rs256,
)


def async_test(function):
    @functools.wraps(function)
    def run(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return run


async def _expect_error(config: OidcTrustConfig, fetcher, token, *, code: str, expectation_overrides=None, clock=None, mapping=None, expected_actor_kind="END_USER"):
    if True:
        clock = clock or ManualClock()
        clock.wall = TOKEN_NOW
        verifier = IdentityVerifier(clock=clock, jwks_fetcher=fetcher, oidc_configs=(config,))
        source = ScriptedMappingSource(mapping or make_mapping(actor_kind=expected_actor_kind))
        values = dict(
            issuer=config.issuer,
            audience=config.allowed_audiences[0],
            tenant_id="tenant-foundation",
            expected_actor_kind=expected_actor_kind,
            effective_now=TOKEN_NOW,
            mapping_source=source,
            source_request_id="request-fs02-1",
        )
        values.update(expectation_overrides or {})
        credential = OidcCredential(token) if isinstance(token, str) else token
        with pytest.raises(ContractError) as caught:
            await verifier.verify(
                credential,
                OidcIdentityExpectation(**values),
                deadline=make_deadline(clock),
                cancellation=make_cancellation(),
            )
        assert caught.value.error_code == code
        return caught.value


def _runtime_config(**overrides):
    issuer = "https://idp.example.test/realms/foundation"
    values = dict(
        issuer=issuer,
        allowed_audiences=(AUDIENCE,),
        jwks_url=f"{issuer}/protocol/openid-connect/certs",
        allowed_client_ids=("client-portal",),
    )
    values.update(overrides)
    return OidcTrustConfig(**values)


def _token(rsa_key, issuer: str, **claims_overrides) -> str:
    claims = oidc_claims(issuer=issuer, extra=claims_overrides.pop("extra", None))
    claims.update(claims_overrides)
    return sign_rs256(claims, rsa_key=rsa_key)


def test_oidc_config_validates_closed_safe_configuration() -> None:
    config = _runtime_config()
    assert config.allowed_algorithms == ("RS256",)
    assert config.timeout_seconds == 5.0
    assert config.cache_ttl_seconds == 300
    assert config.refresh_cooldown_seconds == 5
    assert config.max_unknown_kid_refreshes == 3
    assert config.refresh_window_seconds == 60
    assert config.max_clock_skew_seconds == 30
    assert config.max_token_bytes == 16_384
    assert config.max_jwks_bytes == 1_048_576
    assert config.max_keys == 128
    assert config.allow_loopback_http_for_tests is False

    loopback = OidcTrustConfig(
        issuer="http://127.0.0.1:8080/realms/foundation",
        allowed_audiences=("foundation-api",),
        jwks_url="http://127.0.0.1:8080/realms/foundation/certs",
        allow_loopback_http_for_tests=True,
    )
    assert loopback.issuer.startswith("http://127.0.0.1")

    issuer = "https://idp.example.test/realms/foundation"
    base = dict(
        issuer=issuer,
        allowed_audiences=("foundation-api",),
        jwks_url=f"{issuer}/certs",
    )
    invalid: list[dict] = [
        {**base, "issuer": "http://idp.example.test/realms/foundation"},
        {**base, "issuer": "http://127.0.0.1:8080/realms/foundation", "jwks_url": "http://127.0.0.1:8080/certs"},
        {**base, "issuer": "https://idp.example.test/realms/foundation/"},
        {**base, "issuer": "https://idp.example.test/"},
        {**base, "issuer": "https://user@idp.example.test/realms/foundation"},
        {**base, "issuer": "https://idp.example.test/realms/foundation?x=1"},
        {**base, "issuer": "https://idp.example.test/realms/foundation#frag"},
        {**base, "jwks_url": "https://other.example.test/certs"},
        {**base, "jwks_url": f"{issuer}/certs?query=1"},
        {**base, "jwks_url": None},
        {**base, "allowed_algorithms": ("HS256",)},
        {**base, "allowed_algorithms": ("RS256", "HS256")},
        {**base, "allowed_audiences": ()},
        {**base, "allowed_audiences": ("a", "a")},
        {**base, "allowed_audiences": tuple(f"aud-{index}" for index in range(65))},
        {**base, "allowed_audiences": ("has space",)},
        {**base, "allowed_client_ids": ()},
        {**base, "allowed_client_ids": ("BadClient",)},
        {**base, "allowed_client_ids": ("client-a", "client-a")},
        {**base, "allowed_client_ids": tuple(f"client-{index}" for index in range(257))},
        {**base, "timeout_seconds": 0.4},
        {**base, "timeout_seconds": 31.0},
        {**base, "cache_ttl_seconds": 0},
        {**base, "cache_ttl_seconds": 3601},
        {**base, "refresh_cooldown_seconds": 0},
        {**base, "refresh_cooldown_seconds": 61},
        {**base, "max_unknown_kid_refreshes": 0},
        {**base, "max_unknown_kid_refreshes": 6},
        {**base, "refresh_window_seconds": 0},
        {**base, "refresh_window_seconds": 3601},
        {**base, "max_clock_skew_seconds": -1},
        {**base, "max_clock_skew_seconds": 121},
        {**base, "max_token_bytes": 255},
        {**base, "max_token_bytes": 65_537},
        {**base, "max_jwks_bytes": 1023},
        {**base, "max_jwks_bytes": 4_194_305},
        {**base, "max_keys": 0},
        {**base, "max_keys": 513},
        {**base, "cache_ttl_seconds": True},
        {**base, "allow_loopback_http_for_tests": "yes"},
    ]
    for overrides in invalid:
        with pytest.raises(ContractError) as caught:
            OidcTrustConfig(**overrides)
        assert caught.value.error_code == "invalid_configuration", overrides


@async_test
async def test_offline_fixture_rs256_tokens_verify_and_cache_key_per_issuer() -> None:
    fixture = load_oidc_fixture()
    jwks_url = f"{fixture['issuer']}/protocol/openid-connect/certs"
    config = make_oidc_config(jwks_url)
    fetcher = StaticJwksFetcher(fixture["jwks"])
    clock = ManualClock()
    clock.wall = TOKEN_NOW
    verifier = IdentityVerifier(clock=clock, jwks_fetcher=fetcher, oidc_configs=(config,))
    end_user_source = ScriptedMappingSource(make_mapping(actor_kind="END_USER"))
    expectation = OidcIdentityExpectation(
        issuer=fixture["issuer"],
        audience=fixture["audience"],
        tenant_id="tenant-foundation",
        expected_actor_kind="END_USER",
        effective_now=TOKEN_NOW,
        mapping_source=end_user_source,
        source_request_id="request-fs02-1",
    )
    identity = await verifier.verify(
        OidcCredential(fixture["tokens"]["end_user"]["credential"]),
        expectation,
        deadline=make_deadline(clock),
        cancellation=make_cancellation(),
    )
    claims = fixture["tokens"]["end_user"]["claims"]
    expected_subject_digest = external_subject_digest({"issuer": claims["iss"], "subject": claims["sub"]})
    assert identity.actor_kind == "END_USER"
    assert identity.method == "OIDC_USER"
    assert identity.issuer == fixture["issuer"]
    assert identity.verified_kid == fixture["kid"]
    assert identity.key_thumbprint == fixture["key_thumbprint"]
    assert identity.external_subject_digest == expected_subject_digest
    assert identity.principal_digest == end_user_source.result.principal_digest
    assert identity.execution is None
    assert identity.actor_context is None
    assert identity.assertion_reference is None
    assert identity.assertion_digest is None
    assert identity.execution_context_digest is None
    assert identity.expires_at == parse_time("2026-12-31T12:10:00.000Z")
    evidence = identity.verification_evidence
    assert evidence["method"] == "OIDC_USER"
    assert evidence["verified_at"] == "2026-12-31T12:00:30.000Z"
    assert evidence["issuer"] == fixture["issuer"]
    assert evidence["subject_digest"] == expected_subject_digest
    assert evidence["key_thumbprint"] == fixture["key_thumbprint"]
    assert evidence["source_request_id"] == "request-fs02-1"
    assert evidence["evidence_extensions"] == {}
    external, _ = end_user_source.calls[0]
    assert external.client_id == "client-portal"
    assert external.audiences == (fixture["audience"],)
    assert external.subject_digest == expected_subject_digest
    assert external.key_thumbprint == fixture["key_thumbprint"]
    assert not hasattr(external, "groups")
    assert not hasattr(external, "roles")
    assert "eyJ" not in repr(identity)
    assert fixture["tokens"]["end_user"]["credential"] not in repr(identity)

    caller_source = ScriptedMappingSource(
        make_mapping(actor_kind="CALLER_ONLY", client_id="client-service", caller_id="caller-service")
    )
    caller_identity = await verifier.verify(
        OidcCredential(fixture["tokens"]["caller_only"]["credential"]),
        OidcIdentityExpectation(
            issuer=fixture["issuer"],
            audience=fixture["audience"],
            tenant_id="tenant-foundation",
            expected_actor_kind="CALLER_ONLY",
            effective_now=TOKEN_NOW,
            mapping_source=caller_source,
        ),
        deadline=make_deadline(clock),
        cancellation=make_cancellation(),
    )
    assert caller_identity.method == "OAUTH_CLIENT"
    assert caller_identity.actor_kind == "CALLER_ONLY"
    assert len(fetcher.calls) == 1, "second verification must hit the issuer-isolated JWKS cache"
    assert fetcher.calls[0][0] == jwks_url

    # A second issuer configuration keeps a separate cache and fetcher call.
    other_issuer = "https://other-idp.example.test/realms/foundation"
    other_config = make_oidc_config(f"{other_issuer}/certs", issuer=other_issuer)
    other_fetcher = StaticJwksFetcher(fixture["jwks"])
    other_verifier = IdentityVerifier(clock=clock, jwks_fetcher=other_fetcher, oidc_configs=(other_config,))
    other_key = rsa_key_material(fixture["kid"])
    other_token = sign_rs256(oidc_claims(issuer=other_issuer, audience=(fixture["audience"],)), rsa_key=other_key)
    with pytest.raises(ContractError) as caught:
        await other_verifier.verify(
            OidcCredential(other_token),
            OidcIdentityExpectation(
                issuer=other_issuer,
                audience=fixture["audience"],
                tenant_id="tenant-foundation",
                expected_actor_kind="END_USER",
                effective_now=TOKEN_NOW,
                mapping_source=ScriptedMappingSource(make_mapping()),
            ),
            deadline=make_deadline(clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "unauthenticated"
    assert len(other_fetcher.calls) == 1


@async_test
async def test_fixture_token_time_window_edges_and_raw_credential_shape() -> None:
    fixture = load_oidc_fixture()
    jwks_url = f"{fixture['issuer']}/protocol/openid-connect/certs"
    config = make_oidc_config(jwks_url)
    token = fixture["tokens"]["end_user"]["credential"]

    await _expect_error(config, StaticJwksFetcher(fixture["jwks"]), token, code="unauthenticated", expectation_overrides={"effective_now": parse_time("2026-12-31T12:10:00.000Z")})
    await _expect_error(config, StaticJwksFetcher(fixture["jwks"]), token, code="unauthenticated", expectation_overrides={"effective_now": parse_time("2026-12-31T11:59:00.000Z")})
    await _expect_error(config, StaticJwksFetcher(fixture["jwks"]), token, code="invalid_request", expectation_overrides={"effective_now": "2026-12-31T12:00:30.000Z"})

    async def raw_string_rejected():
        clock = ManualClock()
        clock.wall = TOKEN_NOW
        verifier = IdentityVerifier(clock=clock, jwks_fetcher=StaticJwksFetcher(fixture["jwks"]), oidc_configs=(config,))
        with pytest.raises(ContractError) as caught:
            await verifier.verify(
                token,  # raw string is not an OidcCredential wrapper
                OidcIdentityExpectation(
                    issuer=fixture["issuer"],
                    audience=fixture["audience"],
                    tenant_id="tenant-foundation",
                    expected_actor_kind="END_USER",
                    effective_now=TOKEN_NOW,
                    mapping_source=ScriptedMappingSource(make_mapping()),
                ),
                deadline=make_deadline(clock),
                cancellation=make_cancellation(),
            )
        assert caught.value.error_code == "invalid_request"

    await raw_string_rejected()
    with pytest.raises(ContractError) as caught:
        OidcCredential(123)  # type: ignore[arg-type]
    assert caught.value.error_code == "invalid_request"
    credential = OidcCredential(token)
    assert token not in repr(credential)
    assert token not in str(credential)


@async_test
async def test_loopback_http_jwks_serves_real_rs256_tokens_and_unknown_kid_refresh() -> None:
    first = rsa_key_material("oidc-key-1")
    second = rsa_key_material("oidc-key-2")
    with LoopbackJwksServer({"keys": [first.jwks_entry]}) as server:
        issuer = server.url.removesuffix("/protocol/openid-connect/certs")
        config = OidcTrustConfig(
            issuer=issuer,
            allowed_audiences=(AUDIENCE,),
            jwks_url=server.url,
            allowed_client_ids=("client-portal",),
            allow_loopback_http_for_tests=True,
        )
        fetcher = LoopbackJwksFetcher()
        clock = ManualClock()
        clock.wall = TOKEN_NOW
        verifier = IdentityVerifier(clock=clock, jwks_fetcher=fetcher, oidc_configs=(config,))
        source = ScriptedMappingSource(make_mapping())
        expectation = OidcIdentityExpectation(
            issuer=issuer,
            audience=AUDIENCE,
            tenant_id="tenant-foundation",
            expected_actor_kind="END_USER",
            effective_now=TOKEN_NOW,
            mapping_source=source,
        )
        token = sign_rs256(oidc_claims(issuer=issuer, extra={"groups": ["admin"]}), rsa_key=first)
        identity = await verifier.verify(
            OidcCredential(token),
            expectation,
            deadline=make_deadline(clock),
            cancellation=make_cancellation(),
        )
        assert identity.verified_kid == "oidc-key-1"
        assert identity.key_thumbprint == first.thumbprint
        assert server.requests == 1
        assert fetcher.calls == 1

        cached_token = sign_rs256(oidc_claims(issuer=issuer, subject="user-bob"), rsa_key=first)
        clock.wall = TOKEN_NOW + timedelta(seconds=1)
        second_identity = await verifier.verify(
            OidcCredential(cached_token),
            OidcIdentityExpectation(**{**expectation.__dict__, "effective_now": clock.wall}),
            deadline=make_deadline(clock),
            cancellation=make_cancellation(),
        )
        assert second_identity.verified_kid == "oidc-key-1"
        assert server.requests == 1, "cache hit must not refetch"

        # Unknown kid triggers exactly one bounded singleflight refresh.
        server.jwks = {"keys": [first.jwks_entry, second.jwks_entry]}
        clock.wall = TOKEN_NOW + timedelta(seconds=6)
        new_token = sign_rs256(oidc_claims(issuer=issuer), rsa_key=second)
        third_identity = await verifier.verify(
            OidcCredential(new_token),
            OidcIdentityExpectation(**{**expectation.__dict__, "effective_now": clock.wall}),
            deadline=make_deadline(clock),
            cancellation=make_cancellation(),
        )
        assert third_identity.verified_kid == "oidc-key-2"
        assert server.requests == 2


@async_test
async def test_loopback_http_errors_map_to_stable_codes() -> None:
    key = rsa_key_material("oidc-key-1")

    async def attempt(server: LoopbackJwksServer, **config_overrides):
        issuer = server.url.removesuffix("/protocol/openid-connect/certs")
        values = dict(
            issuer=issuer,
            allowed_audiences=(AUDIENCE,),
            jwks_url=server.url,
            allowed_client_ids=("client-portal",),
            allow_loopback_http_for_tests=True,
        )
        values.update(config_overrides)
        config = OidcTrustConfig(**values)
        clock = ManualClock()
        clock.wall = TOKEN_NOW
        verifier = IdentityVerifier(clock=clock, jwks_fetcher=LoopbackJwksFetcher(), oidc_configs=(config,))
        token = sign_rs256(oidc_claims(issuer=issuer), rsa_key=key)
        with pytest.raises(ContractError) as caught:
            await verifier.verify(
                OidcCredential(token),
                OidcIdentityExpectation(
                    issuer=issuer,
                    audience=AUDIENCE,
                    tenant_id="tenant-foundation",
                    expected_actor_kind="END_USER",
                    effective_now=TOKEN_NOW,
                    mapping_source=ScriptedMappingSource(make_mapping()),
                ),
                deadline=make_deadline(clock),
                cancellation=make_cancellation(),
            )
        return caught.value.error_code

    with LoopbackJwksServer({"keys": [key.jwks_entry]}) as server:
        server.status = 500
        assert await attempt(server) == "unavailable"
        server.status = 200
        server.content_type = "text/plain"
        assert await attempt(server) == "integrity_error"
        server.content_type = "application/json"
        server.body_override = b"{not-json"
        assert await attempt(server) == "integrity_error"
        server.body_override = b""
        assert await attempt(server) == "integrity_error"
        server.body_override = None
        server.location = "https://other.example.test/jwks"
        assert await attempt(server) == "integrity_error"
        server.location = None
        server.body_override = b"x" * 2048
        assert await attempt(server, max_jwks_bytes=1024) == "limit_exceeded"
        server.body_override = None
        server.delay_seconds = 0.9
        assert await attempt(server, timeout_seconds=0.5) == "timeout"
        server.delay_seconds = 0.0


@async_test
async def test_jwks_document_rejects_private_fields_wrong_kty_weak_rsa_and_limits() -> None:
    key = rsa_key_material("oidc-key-1")
    config = _runtime_config()
    token = sign_rs256(oidc_claims(issuer=config.issuer), rsa_key=key)
    good = {"keys": [key.jwks_entry]}

    def fetcher_for(document):
        return ScriptedJwksFetcher(
            [lambda url: jwks_response(document, url=url)],
        )

    weak_key = rsa_key_material("weak-key", bits=1024)
    even_exp = copy.deepcopy(key.jwks_entry)
    even_exp["e"] = b64url(b"\x04")
    small_exp = copy.deepcopy(key.jwks_entry)
    small_exp["e"] = b64url(b"\x01")
    private_entry = copy.deepcopy(key.jwks_entry)
    private_entry["d"] = "AAAA"
    wrong_kty = copy.deepcopy(key.jwks_entry)
    wrong_kty["kty"] = "EC"
    wrong_use = copy.deepcopy(key.jwks_entry)
    wrong_use["use"] = "enc"
    wrong_alg = copy.deepcopy(key.jwks_entry)
    wrong_alg["alg"] = "RS512"
    extra_field = copy.deepcopy(key.jwks_entry)
    extra_field["custom"] = "x"
    missing_kid = {k: v for k, v in key.jwks_entry.items() if k != "kid"}
    documents = {
        "private": {"keys": [private_entry]},
        "kty": {"keys": [wrong_kty]},
        "use": {"keys": [wrong_use]},
        "alg": {"keys": [wrong_alg]},
        "extra": {"keys": [extra_field]},
        "weak": {"keys": [weak_key.jwks_entry]},
        "even": {"keys": [even_exp]},
        "small": {"keys": [small_exp]},
        "missing-kid": {"keys": [missing_kid]},
        "duplicate": {"keys": [key.jwks_entry, key.jwks_entry]},
        "empty": {"keys": []},
        "extra-top": {"keys": [key.jwks_entry], "other": []},
        "not-object": [],
    }
    for name, document in documents.items():
        await _expect_error(config, fetcher_for(document), token, code="integrity_error")
    # Explicit key-count limit case.
    async def too_many_keys():
        narrow = _runtime_config(max_keys=1)
        fetcher = ScriptedJwksFetcher(
            [lambda url: jwks_response({"keys": [key.jwks_entry, rsa_key_material("oidc-key-2").jwks_entry]}, url=url)]
        )
        clock = ManualClock()
        clock.wall = TOKEN_NOW
        verifier = IdentityVerifier(clock=clock, jwks_fetcher=fetcher, oidc_configs=(narrow,))
        with pytest.raises(ContractError) as caught:
            await verifier.verify(
                OidcCredential(token),
                OidcIdentityExpectation(
                    issuer=narrow.issuer,
                    audience=AUDIENCE,
                    tenant_id="tenant-foundation",
                    expected_actor_kind="END_USER",
                    effective_now=TOKEN_NOW,
                    mapping_source=ScriptedMappingSource(make_mapping()),
                ),
                deadline=make_deadline(clock),
                cancellation=make_cancellation(),
            )
        assert caught.value.error_code == "limit_exceeded"


@async_test
async def test_refresh_cooldown_unknown_kid_budget_and_clock_regression() -> None:
    key = rsa_key_material("oidc-key-1")
    other = rsa_key_material("oidc-key-2")
    good = {"keys": [key.jwks_entry]}
    config = _runtime_config(refresh_cooldown_seconds=5, max_unknown_kid_refreshes=2)
    clock = ManualClock()
    clock.wall = TOKEN_NOW
    fetcher = ScriptedJwksFetcher([lambda url: jwks_response(good, url=url)], default=lambda url: jwks_response(good, url=url))
    verifier = IdentityVerifier(clock=clock, jwks_fetcher=fetcher, oidc_configs=(config,))
    source = ScriptedMappingSource(make_mapping())

    async def verify(token, now):
        return await verifier.verify(
            OidcCredential(token),
            OidcIdentityExpectation(
                issuer=config.issuer,
                audience=AUDIENCE,
                tenant_id="tenant-foundation",
                expected_actor_kind="END_USER",
                effective_now=now,
                mapping_source=source,
            ),
            deadline=make_deadline(clock),
            cancellation=make_cancellation(),
        )

    token1 = sign_rs256(oidc_claims(issuer=config.issuer), rsa_key=key)
    await verify(token1, TOKEN_NOW)
    assert len(fetcher.calls) == 1

    unknown = sign_rs256(oidc_claims(issuer=config.issuer), rsa_key=other)
    # Within cooldown and with a fresh cache, an unknown kid is unauthenticated without refresh.
    with pytest.raises(ContractError) as caught:
        await verify(unknown, TOKEN_NOW + timedelta(seconds=1))
    assert caught.value.error_code == "unauthenticated"
    assert len(fetcher.calls) == 1

    # First unknown-kid refresh consumes budget 1/2.
    clock.wall = TOKEN_NOW + timedelta(seconds=6)
    with pytest.raises(ContractError) as caught:
        await verify(unknown, clock.wall)
    assert caught.value.error_code == "unauthenticated"
    assert len(fetcher.calls) == 2

    # Second refresh consumes budget 2/2.
    clock.wall = TOKEN_NOW + timedelta(seconds=12)
    with pytest.raises(ContractError) as caught:
        await verify(unknown, clock.wall)
    assert caught.value.error_code == "unauthenticated"
    assert len(fetcher.calls) == 3

    # Third refresh inside the window exhausts the budget.
    clock.wall = TOKEN_NOW + timedelta(seconds=18)
    with pytest.raises(ContractError) as caught:
        await verify(unknown, clock.wall)
    assert caught.value.error_code == "rate_limited"
    assert len(fetcher.calls) == 3

    # Clock regression relative to the last refresh attempt.
    with pytest.raises(ContractError) as caught:
        await verify(token1, TOKEN_NOW + timedelta(seconds=10))
    assert caught.value.error_code == "clock_regression"

    # A cache miss inside cooldown without a fresh cache is rate limited.
    fetcher2 = ScriptedJwksFetcher([lambda url: JwksHttpResponse(500, "application/json", b"{}", url)])
    clock2 = ManualClock()
    clock2.wall = TOKEN_NOW
    verifier2 = IdentityVerifier(clock=clock2, jwks_fetcher=fetcher2, oidc_configs=(config,))
    with pytest.raises(ContractError) as caught:
        await verifier2.verify(
            OidcCredential(token1),
            OidcIdentityExpectation(
                issuer=config.issuer,
                audience=AUDIENCE,
                tenant_id="tenant-foundation",
                expected_actor_kind="END_USER",
                effective_now=clock2.wall,
                mapping_source=source,
            ),
            deadline=make_deadline(clock2),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "unavailable"
    with pytest.raises(ContractError) as caught:
        await verifier2.verify(
            OidcCredential(token1),
            OidcIdentityExpectation(
                issuer=config.issuer,
                audience=AUDIENCE,
                tenant_id="tenant-foundation",
                expected_actor_kind="END_USER",
                effective_now=clock2.wall + timedelta(seconds=1),
                mapping_source=source,
            ),
            deadline=make_deadline(clock2),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "rate_limited"
    assert len(fetcher2.calls) == 1


@async_test
async def test_concurrent_unknown_kid_refresh_is_bounded_singleflight() -> None:
    key = rsa_key_material("oidc-key-1")
    other = rsa_key_material("oidc-key-2")
    good = {"keys": [key.jwks_entry]}
    config = _runtime_config()
    clock = ManualClock()
    clock.wall = TOKEN_NOW
    fetcher = ScriptedJwksFetcher([lambda url: jwks_response(good, url=url)])
    fetcher.gate = asyncio.Event()
    verifier = IdentityVerifier(clock=clock, jwks_fetcher=fetcher, oidc_configs=(config,))
    source = ScriptedMappingSource(make_mapping())

    def expectation(now):
        return OidcIdentityExpectation(
            issuer=config.issuer,
            audience=AUDIENCE,
            tenant_id="tenant-foundation",
            expected_actor_kind="END_USER",
            effective_now=now,
            mapping_source=source,
        )

    token1 = sign_rs256(oidc_claims(issuer=config.issuer), rsa_key=key)
    first_task = asyncio.create_task(
        verifier.verify(OidcCredential(token1), expectation(TOKEN_NOW), deadline=make_deadline(clock), cancellation=make_cancellation())
    )
    await fetcher.started.wait()
    second_task = asyncio.create_task(
        verifier.verify(OidcCredential(token1), expectation(TOKEN_NOW), deadline=make_deadline(clock), cancellation=make_cancellation())
    )
    await asyncio.sleep(0.05)
    fetcher.gate.set()
    first, second = await asyncio.gather(first_task, second_task)
    assert first.verified_kid == second.verified_kid == "oidc-key-1"
    assert len(fetcher.calls) == 1, "concurrent warm-up must share one fetch"

    # Concurrent unknown-kid lookups after a cache hit: one refresh, the waiter shares the result/error.
    fetcher.gate = None
    fetcher.default = lambda url: jwks_response({"keys": [key.jwks_entry, other.jwks_entry]}, url=url)
    unknown = sign_rs256(oidc_claims(issuer=config.issuer), rsa_key=other)
    later = TOKEN_NOW + timedelta(seconds=10)
    results = await asyncio.gather(
        verifier.verify(OidcCredential(unknown), expectation(later), deadline=make_deadline(clock), cancellation=make_cancellation()),
        verifier.verify(OidcCredential(unknown), expectation(later), deadline=make_deadline(clock), cancellation=make_cancellation()),
    )
    assert all(item.verified_kid == "oidc-key-2" for item in results)
    assert len(fetcher.calls) == 2


@async_test
async def test_token_negative_validation_matrix_and_hint_invariance() -> None:
    key = rsa_key_material("oidc-key-1")
    other = rsa_key_material("oidc-key-2")
    config = _runtime_config()
    fetcher = StaticJwksFetcher({"keys": [key.jwks_entry]})
    issuer = config.issuer

    async def expect(token_value, code, *, overrides=None, config_value=None, fetcher_value=None):
        return await _expect_error(
            config_value or config,
            fetcher_value or fetcher,
            token_value,
            code=code,
            expectation_overrides=overrides,
        )

    valid = sign_rs256(oidc_claims(issuer=issuer), rsa_key=key)
    header_seg, payload_seg, sig_seg = valid.split(".")
    tampered = f"{header_seg}.{payload_seg}.{sig_seg[:-2]}{'AA' if sig_seg[-2:] != 'AA' else 'BB'}"
    await expect(OidcCredential(tampered), "unauthenticated")

    for alg in ("HS256", "none", "RS384"):
        header = b64url(canonicalize({"alg": alg, "typ": "JWT", "kid": key.kid}))
        token_value = f"{header}.{payload_seg}.{sig_seg}"
        await expect(OidcCredential(token_value), "unauthenticated")

    await expect(sign_rs256(oidc_claims(issuer=issuer), rsa_key=key, header={"alg": "RS256", "typ": "JOSE", "kid": key.kid}), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer="https://other.example.test/realms/foundation"), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, audience=("other-aud",)), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, audience=(AUDIENCE, AUDIENCE)), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, audience=7), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, audience=[]), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, token_type="ID"), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, client="BadClient"), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, client="client-other"), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, extra={"client_id": "client-other"}), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, extra={"clientId": "client-other"}), rsa_key=key), "unauthenticated")

    for forbidden_header in (
        {"jku": "https://attacker.example.test/jwks"},
        {"x5u": "https://attacker.example.test/certs"},
        {"jwk": {"kty": "RSA"}},
        {"crit": ["b64"], "b64": True},
        {"b64": True},
    ):
        header = {"alg": "RS256", "typ": "JWT", "kid": key.kid, **forbidden_header}
        await expect(OidcCredential(sign_rs256(oidc_claims(issuer=issuer), rsa_key=key, header=header)), "invalid_request")

    missing_kid_header = b64url(canonicalize({"alg": "RS256", "typ": "JWT"}))
    await expect(OidcCredential(f"{missing_kid_header}.{payload_seg}.{sig_seg}"), "invalid_request")
    long_kid_header = b64url(canonicalize({"alg": "RS256", "typ": "JWT", "kid": "k" * 257}))
    await expect(OidcCredential(f"{long_kid_header}.{payload_seg}.{sig_seg}"), "invalid_request")

    # Non-canonical base64url, padding, impossible length, duplicate keys, BOM, invalid UTF-8.
    await expect(OidcCredential(f"{header_seg}=.{payload_seg}.{sig_seg}"), "invalid_request")
    await expect(OidcCredential(f"abcde.{payload_seg}.{sig_seg}"), "invalid_request")
    duplicate_key_claims = b'{"iss":"' + issuer.encode() + b'","iss":"' + issuer.encode() + b'"}'
    duplicate_header = b64url(b'{"alg":"RS256","alg":"RS256","kid":"oidc-key-1"}')
    await expect(OidcCredential(f"{duplicate_header}.{b64url(duplicate_key_claims)}.{sig_seg}"), "invalid_request")
    bom_header = b64url(b"\xef\xbb\xbf" + canonicalize({"alg": "RS256", "typ": "JWT", "kid": key.kid}))
    await expect(OidcCredential(f"{bom_header}.{payload_seg}.{sig_seg}"), "invalid_request")
    invalid_utf8_header = b64url(b"\xff\xfe")
    await expect(OidcCredential(f"{invalid_utf8_header}.{payload_seg}.{sig_seg}"), "invalid_request")
    await expect(OidcCredential(sign_rs256(oidc_claims(issuer=issuer), rsa_key=key)), "unauthenticated", fetcher_value=StaticJwksFetcher({"keys": [other.jwks_entry]}))

    now = int(TOKEN_NOW.timestamp())
    await expect(sign_rs256(oidc_claims(issuer=issuer, iat=now + 31, nbf=now - 10, exp=now + 300), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, iat=now - 10, nbf=now + 31, exp=now + 300), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, iat=now - 10, exp=now - 10), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, iat=now - 10, nbf=now - 5, exp=now), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, iat=now - 10, nbf=now + 100, exp=now + 100), rsa_key=key), "unauthenticated")
    await expect(sign_rs256(oidc_claims(issuer=issuer, iat="12"), rsa_key=key), "invalid_request")
    await expect(sign_rs256(oidc_claims(issuer=issuer, exp=1e30), rsa_key=key), "invalid_request")
    await expect(sign_rs256(oidc_claims(issuer=issuer, subject=123), rsa_key=key), "invalid_request")
    await expect(sign_rs256(oidc_claims(issuer=issuer, subject="   "), rsa_key=key), "invalid_request")
    await expect(sign_rs256(oidc_claims(issuer=issuer, subject="Bearer raw-secret"), rsa_key=key), "invalid_request")

    small_token_config = _runtime_config(max_token_bytes=256)
    await expect(OidcCredential(valid), "limit_exceeded", config_value=small_token_config)

    await expect(valid, "invalid_request", overrides={"audience": "not-allowed"})
    await expect(valid, "invalid_request", overrides={"issuer": "https://unknown.example.test/realms/x"})

    # roles/groups/realm_access claims never change the verified identity projection.
    base_token = sign_rs256(oidc_claims(issuer=issuer), rsa_key=key)
    with_roles = sign_rs256(
        oidc_claims(
            issuer=issuer,
            extra={
                "groups": ["admins", "superusers"],
                "roles": ["platform-admin"],
                "realm_access": {"roles": ["escape"]},
                "resource_access": {"client-portal": {"roles": ["manager"]}},
            },
        ),
        rsa_key=key,
    )

    async def projection(token_value):
        clock = ManualClock()
        clock.wall = TOKEN_NOW
        verifier = IdentityVerifier(clock=clock, jwks_fetcher=StaticJwksFetcher({"keys": [key.jwks_entry]}), oidc_configs=(config,))
        identity = await verifier.verify(
            OidcCredential(token_value),
            OidcIdentityExpectation(
                issuer=issuer,
                audience=AUDIENCE,
                tenant_id="tenant-foundation",
                expected_actor_kind="END_USER",
                effective_now=TOKEN_NOW,
                mapping_source=ScriptedMappingSource(make_mapping()),
                source_request_id="request-fs02-1",
            ),
            deadline=make_deadline(clock),
            cancellation=make_cancellation(),
        )
        return (
            identity.principal_digest,
            identity.external_subject_digest,
            identity.key_thumbprint,
            identity.method,
            identity.actor_kind,
            identity.verification_evidence,
        )

    assert await projection(base_token) == await projection(with_roles)
    roles_identity = await projection(with_roles)
    dumped = json.dumps(roles_identity, default=str, sort_keys=True)
    for forbidden in ("superusers", "platform-admin", "escape", "groups", "roles"):
        assert forbidden not in dumped
    assert "eyJ" not in dumped
