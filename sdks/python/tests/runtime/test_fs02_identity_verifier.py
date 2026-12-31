from __future__ import annotations

import asyncio
import copy
import functools
import inspect
import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from foundation_sdk import (
    ACTOR_ASSERTION_DIGEST_DOMAIN,
    Cancellation,
    ContractError,
    Deadline,
    actor_assertion_digest,
    canonicalize,
    execution_context_digest,
    external_subject_digest,
    parse_time,
    principal_context_digest,
    public_key_thumbprint,
    validate_actor_context,
)
from foundation_sdk.runtime import (
    ActorAssertionCredential,
    ActorAssertionExpectation,
    IdentityVerifier,
    OidcCredential,
    OidcIdentityExpectation,
    TrustBundleMaterial,
    VerifiedIdentity,
    VerifiedIdentityMapping,
)

from .fs02_support import (
    ACTOR_ISSUER,
    AUDIENCE,
    EFFECTIVE_NOW,
    OIDC_IDP_SUBJECT_ISSUER,
    TOKEN_NOW,
    WORKLOAD_ISSUER,
    ManualClock,
    ScriptedMappingSource,
    StaticJwksFetcher,
    b64url,
    ed25519_sign,
    execution_from_facts,
    load_core_fixture,
    load_oidc_fixture,
    make_actor_assertion,
    make_actor_context,
    make_cancellation,
    make_deadline,
    make_execution_facts,
    make_mapping,
    make_oidc_config,
    make_principal,
    make_session,
    make_trust_fixture,
    oidc_claims,
    public_from_private,
    rsa_key_material,
    sign_rs256,
    verify_actor_identity,
)


def async_test(function):
    @functools.wraps(function)
    def run(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return run


def _raw_sign_assertion(body: dict, *, private_jwk, kid: str, payload_bytes: bytes | None = None) -> dict:
    header = {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": ACTOR_ASSERTION_DIGEST_DOMAIN,
        "kid": kid,
        "typ": "omni-actor-assertion+jws",
    }
    protected = b64url(canonicalize(header))
    raw_payload = canonicalize(body) if payload_bytes is None else payload_bytes
    payload = b64url(raw_payload)
    signature = ed25519_sign(private_jwk, f"{protected}.{payload}".encode("ascii"))
    return {**body, "signatures": [f"{protected}.{payload}.{b64url(signature)}"]}


def _oidc_verifier(source, *, config=None, fetcher=None, clock=None):
    fixture = load_oidc_fixture()
    config = config or make_oidc_config(f"{fixture['issuer']}/protocol/openid-connect/certs")
    fetcher = fetcher or StaticJwksFetcher(fixture["jwks"])
    clock = clock or ManualClock()
    clock.wall = TOKEN_NOW
    verifier = IdentityVerifier(clock=clock, jwks_fetcher=fetcher, oidc_configs=(config,))
    expectation = OidcIdentityExpectation(
        issuer=config.issuer,
        audience=config.allowed_audiences[0],
        tenant_id="tenant-foundation",
        expected_actor_kind="END_USER",
        effective_now=TOKEN_NOW,
        mapping_source=source,
        source_request_id="request-fs02-1",
    )
    return fixture, verifier, expectation, clock


@async_test
async def test_oidc_mapping_projects_core_fixture_shapes_and_evidence() -> None:
    core = load_core_fixture()
    fixture = load_oidc_fixture()
    end_user_mapping = make_mapping(
        principal=core["principal_contexts"]["end_user"],
        principal_digest=core["principal_digests"]["end_user"],
        identity_revision=core["identity"]["identity_revision"],
        identity_epoch=core["identity"]["identity_epoch"],
        org_units=(),
    )
    source = ScriptedMappingSource(end_user_mapping)
    fixture, verifier, expectation, clock = _oidc_verifier(source)
    identity = await verifier.verify(
        OidcCredential(fixture["tokens"]["end_user"]["credential"]),
        expectation,
        deadline=make_deadline(clock),
        cancellation=make_cancellation(),
    )
    assert identity.principal == core["principal_contexts"]["end_user"]
    assert identity.principal_digest == core["principal_digests"]["end_user"]
    assert identity.identity_revision == "17"
    assert identity.identity_epoch == "3"
    assert identity.actor_kind == "END_USER"
    assert identity.method == "OIDC_USER"
    assert identity.issuer == fixture["issuer"]
    assert identity.execution is None
    assert identity.actor_context is None
    assert identity.assertion_reference is None
    assert identity.assertion_digest is None
    assert identity.execution_context_digest is None
    assert identity.verification_evidence == {
        "method": "OIDC_USER",
        "verified_at": "2026-12-31T12:00:30.000Z",
        "issuer": fixture["issuer"],
        "subject_digest": external_subject_digest(
            {"issuer": fixture["issuer"], "subject": fixture["tokens"]["end_user"]["claims"]["sub"]}
        ),
        "key_thumbprint": fixture["key_thumbprint"],
        "evidence_extensions": {},
        "source_request_id": "request-fs02-1",
    }
    assert "org_units" not in identity.verification_evidence
    assert "org_units" not in identity.principal

    caller_mapping = make_mapping(
        principal=core["principal_contexts"]["caller_only"],
        principal_digest=core["principal_digests"]["caller_only"],
        identity_revision=core["identity"]["identity_revision"],
        identity_epoch=core["identity"]["identity_epoch"],
    )
    caller_source = ScriptedMappingSource(caller_mapping)
    caller_expectation = OidcIdentityExpectation(
        issuer=fixture["issuer"],
        audience=fixture["audience"],
        tenant_id="tenant-foundation",
        expected_actor_kind="CALLER_ONLY",
        effective_now=TOKEN_NOW,
        mapping_source=caller_source,
    )
    caller_identity = await verifier.verify(
        OidcCredential(fixture["tokens"]["caller_only"]["credential"]),
        caller_expectation,
        deadline=make_deadline(clock),
        cancellation=make_cancellation(),
    )
    assert caller_identity.principal == core["principal_contexts"]["caller_only"]
    assert caller_identity.principal_digest == core["principal_digests"]["caller_only"]
    assert caller_identity.method == "OAUTH_CLIENT"
    assert caller_identity.actor_kind == "CALLER_ONLY"


@async_test
async def test_oidc_hint_group_role_claims_never_change_projection() -> None:
    key = rsa_key_material("oidc-key-1")
    config = make_oidc_config_https(key)
    fetcher = StaticJwksFetcher({"keys": [key.jwks_entry]})
    base_claims = oidc_claims(issuer=config.issuer)
    role_claims = oidc_claims(
        issuer=config.issuer,
        extra={
            "groups": ["admins"],
            "roles": ["superuser"],
            "realm_access": {"roles": ["superuser"]},
            "resource_access": {"client-portal": {"roles": ["superuser"]}},
        },
    )
    base_token = sign_rs256(base_claims, rsa_key=key)
    role_token = sign_rs256(role_claims, rsa_key=key)

    async def verify(token):
        source = ScriptedMappingSource(make_mapping())
        clock = ManualClock()
        clock.wall = TOKEN_NOW
        verifier = IdentityVerifier(clock=clock, jwks_fetcher=fetcher, oidc_configs=(config,))
        identity = await verifier.verify(
            OidcCredential(token),
            OidcIdentityExpectation(
                issuer=config.issuer,
                audience=AUDIENCE,
                tenant_id="tenant-foundation",
                expected_actor_kind="END_USER",
                effective_now=TOKEN_NOW,
                mapping_source=source,
                source_request_id="request-fs02-1",
            ),
            deadline=make_deadline(clock),
            cancellation=make_cancellation(),
        )
        return identity, source

    base_identity, base_source = await verify(base_token)
    role_identity, role_source = await verify(role_token)
    for attribute in (
        "principal",
        "principal_digest",
        "identity_revision",
        "identity_epoch",
        "actor_kind",
        "method",
        "issuer",
        "external_subject_digest",
        "verified_kid",
        "key_thumbprint",
        "expires_at",
        "verification_evidence",
    ):
        assert getattr(base_identity, attribute) == getattr(role_identity, attribute), attribute
    base_external = base_source.calls[0][0]
    role_external = role_source.calls[0][0]
    assert base_external == role_external
    dumped = json.dumps(
        {
            "principal": role_identity.principal,
            "evidence": role_identity.verification_evidence,
            "repr": repr(role_identity),
        },
        default=str,
        sort_keys=True,
    )
    for marker in ("admins", "superuser", "groups", "roles", "realm_access", "resource_access"):
        assert marker not in dumped
    assert "eyJ" not in dumped
    assert role_token not in repr(role_identity)

    # A wrong tenant hint/expectation cannot widen or redirect the mapping.
    source = ScriptedMappingSource(make_mapping(tenant_id="tenant-foundation"))
    clock = ManualClock()
    clock.wall = TOKEN_NOW
    verifier = IdentityVerifier(clock=clock, jwks_fetcher=fetcher, oidc_configs=(config,))
    with pytest.raises(ContractError) as caught:
        await verifier.verify(
            OidcCredential(base_token),
            OidcIdentityExpectation(
                issuer=config.issuer,
                audience=AUDIENCE,
                tenant_id="tenant-other",
                expected_actor_kind="END_USER",
                effective_now=TOKEN_NOW,
                mapping_source=source,
            ),
            deadline=make_deadline(clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "integrity_error"
    with pytest.raises(ContractError) as caught:
        await verifier.verify(
            OidcCredential(base_token),
            OidcIdentityExpectation(
                issuer=config.issuer,
                audience=AUDIENCE,
                tenant_id="tenant-foundation",
                expected_actor_kind="END_USER",
                effective_now=TOKEN_NOW,
                mapping_source=ScriptedMappingSource(
                    make_mapping(actor_kind="CALLER_ONLY", client_id="client-service", caller_id="caller-service")
                ),
            ),
            deadline=make_deadline(clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "integrity_error"


def make_oidc_config_https(key: rsa_key_material) -> "OidcTrustConfig":
    from foundation_sdk.runtime import OidcTrustConfig

    issuer = "https://idp.example.test/realms/foundation"
    return OidcTrustConfig(
        issuer=issuer,
        allowed_audiences=(AUDIENCE,),
        jwks_url=f"{issuer}/protocol/openid-connect/certs",
        allowed_client_ids=("client-portal",),
    )


class _RealtimeClock(ManualClock):
    def __init__(self) -> None:
        super().__init__()
        self._started = time.monotonic()

    def monotonic(self) -> int:
        return self.mono + int((time.monotonic() - self._started) * 1_000_000_000)


@async_test
async def test_oidc_mapping_boundary_and_port_failures() -> None:
    fixture = load_oidc_fixture()
    config = make_oidc_config(f"{fixture['issuer']}/protocol/openid-connect/certs")

    async def run_mapping(source, *, clock=None, deadline_timeout=5_000, cancelled=False, overrides=None):
        clock = clock or ManualClock()
        clock.wall = TOKEN_NOW
        verifier = IdentityVerifier(
            clock=clock, jwks_fetcher=StaticJwksFetcher(fixture["jwks"]), oidc_configs=(config,)
        )
        values = dict(
            issuer=config.issuer,
            audience=config.allowed_audiences[0],
            tenant_id="tenant-foundation",
            expected_actor_kind="END_USER",
            effective_now=TOKEN_NOW,
            mapping_source=source,
        )
        values.update(overrides or {})
        cancellation = make_cancellation()
        if cancelled:
            cancellation.cancel()
        deadline = make_deadline(clock, timeout_ms=deadline_timeout)
        result = await verifier.verify(
            OidcCredential(fixture["tokens"]["end_user"]["credential"]),
            OidcIdentityExpectation(**values),
            deadline=deadline,
            cancellation=cancellation,
        )
        return result

    async def expect_error(source, code, **kwargs):
        with pytest.raises(ContractError) as caught:
            await run_mapping(source, **kwargs)
        assert caught.value.error_code == code

    base = make_mapping()
    await expect_error(ScriptedMappingSource({"principal": base.principal}), "integrity_error")
    await expect_error(ScriptedMappingSource(VerifiedIdentityMapping(**{**base.__dict__, "principal_digest": "sha256:" + "0" * 64})), "integrity_error")
    await expect_error(ScriptedMappingSource(VerifiedIdentityMapping(**{**base.__dict__, "principal": {**base.principal, "schema": "wrong"}})), "integrity_error")
    secret_principal = make_principal()
    secret_principal["extensions"] = {"acme.foundation": {"access_token": "secret"}}
    await expect_error(
        ScriptedMappingSource(
            VerifiedIdentityMapping(
                principal=secret_principal,
                principal_digest="sha256:" + "0" * 64,
                identity_revision="17",
                identity_epoch="3",
            )
        ),
        "integrity_error",
    )
    await expect_error(ScriptedMappingSource(make_mapping(tenant_id="tenant-other", principal=make_principal(tenant_id="tenant-other"))), "integrity_error")
    for bad_revision in ("01", "x", "18446744073709551616", 17):
        await expect_error(ScriptedMappingSource(VerifiedIdentityMapping(**{**base.__dict__, "identity_revision": bad_revision})), "integrity_error")
    await expect_error(ScriptedMappingSource(VerifiedIdentityMapping(**{**base.__dict__, "identity_epoch": "0x3"})), "integrity_error")
    await expect_error(ScriptedMappingSource(VerifiedIdentityMapping(**{**base.__dict__, "org_units": [1]})), "integrity_error")
    ok = await run_mapping(ScriptedMappingSource(make_mapping(org_units=(make_principal(),))), overrides={})
    assert ok.principal_digest == base.principal_digest

    await expect_error(ScriptedMappingSource(error=ContractError("forbidden", "mapping disabled")), "forbidden")
    await expect_error(ScriptedMappingSource(error=ContractError("unavailable", "mapping down")), "unavailable")
    await expect_error(ScriptedMappingSource(error=TimeoutError("slow")), "timeout")
    await expect_error(ScriptedMappingSource(error=RuntimeError("boom")), "unavailable")
    assert (await run_mapping(ScriptedMappingSource(make_mapping(), sync=True))).principal_digest == base.principal_digest
    await expect_error(ScriptedMappingSource(make_mapping(), delay=0.2), "timeout", clock=_RealtimeClock(), deadline_timeout=20)

    async def wait_and_cancel():
        clock = ManualClock()
        clock.wall = TOKEN_NOW
        verifier = IdentityVerifier(
            clock=clock, jwks_fetcher=StaticJwksFetcher(fixture["jwks"]), oidc_configs=(config,)
        )
        source = ScriptedMappingSource(make_mapping(), delay=0.2)
        cancellation = make_cancellation()
        task = asyncio.create_task(
            verifier.verify(
                OidcCredential(fixture["tokens"]["end_user"]["credential"]),
                OidcIdentityExpectation(
                    issuer=config.issuer,
                    audience=config.allowed_audiences[0],
                    tenant_id="tenant-foundation",
                    expected_actor_kind="END_USER",
                    effective_now=TOKEN_NOW,
                    mapping_source=source,
                ),
                deadline=make_deadline(clock),
                cancellation=cancellation,
            )
        )
        await asyncio.sleep(0.02)
        cancellation.cancel("test")
        with pytest.raises(ContractError) as caught:
            await task
        assert caught.value.error_code == "cancelled"

    await wait_and_cancel()
    await expect_error(ScriptedMappingSource(make_mapping()), "cancelled", cancelled=True)
    expired_clock = ManualClock()
    expired_clock.wall = TOKEN_NOW
    deadline = Deadline.from_timeout_ms(1, monotonic_now_ns=expired_clock.monotonic())
    expired_clock.advance(5)
    with pytest.raises(ContractError) as caught:
        verifier = IdentityVerifier(
            clock=expired_clock, jwks_fetcher=StaticJwksFetcher(fixture["jwks"]), oidc_configs=(config,)
        )
        await verifier.verify(
            OidcCredential(fixture["tokens"]["end_user"]["credential"]),
            OidcIdentityExpectation(
                issuer=config.issuer,
                audience=config.allowed_audiences[0],
                tenant_id="tenant-foundation",
                expected_actor_kind="END_USER",
                effective_now=TOKEN_NOW,
                mapping_source=ScriptedMappingSource(make_mapping()),
            ),
            deadline=deadline,
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "timeout"


@async_test
async def test_oidc_verifier_construction_and_expectation_shape_errors() -> None:
    fixture = load_oidc_fixture()
    config = make_oidc_config(f"{fixture['issuer']}/protocol/openid-connect/certs")
    good_clock = ManualClock()
    good_clock.wall = TOKEN_NOW
    fetcher = StaticJwksFetcher(fixture["jwks"])

    with pytest.raises(ContractError) as caught:
        IdentityVerifier(clock=object())  # type: ignore[arg-type]
    assert caught.value.error_code == "invalid_configuration"
    with pytest.raises(ContractError) as caught:
        IdentityVerifier(clock=good_clock, jwks_fetcher=fetcher, oidc_configs=(config, config))
    assert caught.value.error_code == "invalid_configuration"
    with pytest.raises(ContractError) as caught:
        IdentityVerifier(clock=good_clock, oidc_configs=(config,))
    assert caught.value.error_code == "invalid_configuration"
    with pytest.raises(ContractError) as caught:
        IdentityVerifier(clock=good_clock, jwks_fetcher=object(), oidc_configs=(config,))  # type: ignore[arg-type]
    assert caught.value.error_code == "invalid_configuration"
    with pytest.raises(ContractError) as caught:
        IdentityVerifier(clock=good_clock, jwks_fetcher=fetcher, oidc_configs=("not-config",))  # type: ignore[arg-type]
    assert caught.value.error_code == "invalid_configuration"

    async def expect_verify_error(verifier, values, code, *, deadline=None, cancellation=None):
        with pytest.raises(ContractError) as caught:
            await verifier.verify(
                OidcCredential(fixture["tokens"]["end_user"]["credential"]),
                OidcIdentityExpectation(**values),
                deadline=deadline or make_deadline(good_clock),
                cancellation=cancellation or make_cancellation(),
            )
        assert caught.value.error_code == code

    base_values = dict(
        issuer=config.issuer,
        audience=config.allowed_audiences[0],
        tenant_id="tenant-foundation",
        expected_actor_kind="END_USER",
        effective_now=TOKEN_NOW,
        mapping_source=ScriptedMappingSource(make_mapping()),
    )
    no_config_verifier = IdentityVerifier(clock=good_clock)
    await expect_verify_error(no_config_verifier, base_values, "invalid_request")
    verifier = IdentityVerifier(clock=good_clock, jwks_fetcher=fetcher, oidc_configs=(config,))
    await expect_verify_error(
        verifier, {**base_values, "mapping_source": None}, "invalid_configuration"
    )
    for overrides, code in (
        ({"issuer": ""}, "invalid_request"),
        ({"audience": ""}, "invalid_request"),
        ({"tenant_id": "Bad Tenant"}, "invalid_request"),
        ({"expected_actor_kind": "SERVER_SESSION"}, "invalid_request"),
        ({"effective_now": datetime(2026, 12, 31, 12, 0, 0)}, "invalid_request"),
        ({"effective_now": "2026-12-31T12:00:30.000Z"}, "invalid_request"),
        ({"source_request_id": "not a request id!"}, "invalid_request"),
        ({"audience": "not-whitelisted"}, "invalid_request"),
        ({"issuer": "https://unknown.example.test/realms/x"}, "invalid_request"),
    ):
        await expect_verify_error(verifier, {**base_values, **overrides}, code)
    await expect_verify_error(
        verifier, base_values, "invalid_request", deadline="deadline", cancellation=make_cancellation()
    )
    await expect_verify_error(
        verifier, base_values, "invalid_request", deadline=make_deadline(good_clock), cancellation="cancel"
    )
    with pytest.raises(ContractError) as caught:
        await verifier.verify({"raw": "dict"}, base_values, deadline=make_deadline(good_clock), cancellation=make_cancellation())
    assert caught.value.error_code == "invalid_request"
    with pytest.raises(ContractError) as caught:
        await verifier.verify(
            OidcCredential(fixture["tokens"]["end_user"]["credential"]),
            ActorAssertionExpectation(expected_issuer=ACTOR_ISSUER, expected_audiences=(AUDIENCE,), effective_now=EFFECTIVE_NOW, trust_material=TrustBundleMaterial(make_trust_fixture().bundle, effective_now=EFFECTIVE_NOW)),
            deadline=make_deadline(good_clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "invalid_request"


@async_test
async def test_actor_assertion_projection_digests_and_provenance() -> None:
    trust = make_trust_fixture()
    principal = make_principal(actor_kind="END_USER")
    identity, assertion, _ = await verify_actor_identity(trust, principal=principal)
    facts = make_execution_facts(
        principal_digest=principal_context_digest(principal),
        session=make_session(),
    )
    expected_reference = {
        "actor_issuer": ACTOR_ISSUER,
        "actor_issuer_key_thumbprint": public_key_thumbprint(
            public_from_private(trust.actor_private_jwk)
        ),
        "assertion_digest": actor_assertion_digest(assertion),
    }
    expected_execution = execution_from_facts(facts, expected_reference)
    expected_actor_context = make_actor_context(principal=principal, execution=expected_execution)
    assert identity.principal == principal
    assert identity.principal_digest == principal_context_digest(principal)
    assert identity.identity_revision == "17"
    assert identity.identity_epoch == "3"
    assert identity.actor_kind == "END_USER"
    assert identity.method == "OIDC_USER"
    assert identity.issuer == ACTOR_ISSUER
    assert identity.verified_kid == trust.actor_kid
    assert identity.key_thumbprint == expected_reference["actor_issuer_key_thumbprint"]
    assert identity.assertion_reference == expected_reference
    assert identity.assertion_digest == expected_reference["assertion_digest"]
    assert identity.execution == expected_execution
    assert identity.execution_context_digest == execution_context_digest(expected_execution)
    assert identity.actor_context == expected_actor_context
    assert identity.actor_context_digest == validate_actor_context(expected_actor_context).digest
    assert identity.expires_at == parse_time(assertion["expires_at"])
    assert identity.external_subject_digest == assertion["verification_evidence"]["subject_digest"]
    assert identity.external_subject_digest == external_subject_digest(
        {"issuer": OIDC_IDP_SUBJECT_ISSUER, "subject": "user-alice"}
    )
    assert identity.verification_evidence == assertion["verification_evidence"]

    signature = assertion["signatures"][0]
    assert signature not in repr(identity)
    assert signature not in str(identity)
    dumped = json.dumps(
        {
            "principal": identity.principal,
            "execution": identity.execution,
            "reference": identity.assertion_reference,
            "evidence": identity.verification_evidence,
            "repr": repr(identity),
        },
        default=str,
        sort_keys=True,
    )
    assert "eyJ" not in dumped
    assert signature not in dumped

    # Execution extension changes only the execution digest, never the principal digest.
    extended_facts = make_execution_facts(
        principal_digest=principal_context_digest(principal),
        session=make_session(),
        extensions={"acme.foundation": {"sequence": "1"}},
    )
    extended_assertion = make_actor_assertion(
        trust, principal=principal, execution_facts=extended_facts
    )
    # Same base principal digest; build the extended identity directly.
    from foundation_sdk.runtime import IdentityVerifier

    clock = ManualClock()
    clock.wall = EFFECTIVE_NOW
    verifier = IdentityVerifier(clock=clock)
    extended_identity = await verifier.verify(
        ActorAssertionCredential(extended_assertion),
        ActorAssertionExpectation(
            expected_issuer=ACTOR_ISSUER,
            expected_audiences=(AUDIENCE,),
            effective_now=EFFECTIVE_NOW,
            trust_material=TrustBundleMaterial(trust.bundle, effective_now=EFFECTIVE_NOW),
        ),
        deadline=make_deadline(clock),
        cancellation=make_cancellation(),
    )
    assert extended_identity.principal_digest == identity.principal_digest
    assert extended_identity.execution_context_digest != identity.execution_context_digest
    assert extended_identity.assertion_digest != identity.assertion_digest
    assert extended_identity.execution["extensions"] == {"acme.foundation": {"sequence": "1"}}

    # Evidence method carries into VerifiedIdentity.method.
    workload_assertion = make_actor_assertion(
        trust,
        principal=principal,
        execution_facts=facts,
        method="WORKLOAD",
    )
    workload_identity = await verifier.verify(
        ActorAssertionCredential(workload_assertion),
        ActorAssertionExpectation(
            expected_issuer=ACTOR_ISSUER,
            expected_audiences=(AUDIENCE,),
            effective_now=EFFECTIVE_NOW,
            trust_material=TrustBundleMaterial(trust.bundle, effective_now=EFFECTIVE_NOW),
        ),
        deadline=make_deadline(clock),
        cancellation=make_cancellation(),
    )
    assert workload_identity.method == "WORKLOAD"

    # Provenance seal: no public constructor, no forged instance, immutable copies.
    with pytest.raises(ContractError) as caught:
        VerifiedIdentity()
    assert caught.value.error_code == "invalid_request"
    forged = object.__new__(VerifiedIdentity)
    with pytest.raises(ContractError) as caught:
        from foundation_sdk.runtime.identity import _verified_identity_snapshot

        _verified_identity_snapshot(forged)
    assert caught.value.error_code == "invalid_request"
    mutable = identity.principal
    mutable["tenant_id"] = "tenant-evil"
    assert identity.principal["tenant_id"] == "tenant-foundation"
    parameters = list(inspect.signature(IdentityVerifier.verify).parameters)
    assert parameters == ["self", "credential", "expectation", "deadline", "cancellation"]


def test_actor_assertion_error_matrix() -> None:
    trust = make_trust_fixture()
    principal = make_principal(actor_kind="END_USER")
    facts = make_execution_facts(
        principal_digest=principal_context_digest(principal),
        session=make_session(),
    )
    base_assertion = make_actor_assertion(trust, principal=principal, execution_facts=facts)
    material = TrustBundleMaterial(trust.bundle, effective_now=EFFECTIVE_NOW)

    def verify(assertion, *, trust_fixture=None, material_override=None, expectation_overrides=None, effective_now=EFFECTIVE_NOW, clock=None):
        trust_fixture = trust_fixture or trust
        clock = clock or ManualClock()
        clock.wall = effective_now
        verifier = IdentityVerifier(clock=clock)
        values = dict(
            expected_issuer=trust_fixture.actor_issuer,
            expected_audiences=(trust_fixture.audience,),
            effective_now=effective_now,
            trust_material=material_override
            if material_override is not None
            else TrustBundleMaterial(trust_fixture.bundle, effective_now=EFFECTIVE_NOW),
        )
        values.update(expectation_overrides or {})
        return asyncio.run(
            verifier.verify(
                ActorAssertionCredential(assertion),
                ActorAssertionExpectation(**values),
                deadline=make_deadline(clock),
                cancellation=make_cancellation(),
            )
        )

    def expect(assertion, code, **kwargs):
        with pytest.raises(ContractError) as caught:
            verify(assertion, **kwargs)
        assert caught.value.error_code == code
        return caught.value

    # Fixed-bundle signature, issuer, audience, payload and time rejections keep S03 codes.
    tampered = copy.deepcopy(base_assertion)
    signature = tampered["signatures"][0]
    parts = signature.split(".")
    parts[2] = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
    tampered["signatures"][0] = ".".join(parts)
    expect(tampered, "integrity_error")

    wrong_issuer = make_actor_assertion(
        trust, principal=principal, execution_facts=facts, issuer="https://other.example.test"
    )
    expect(wrong_issuer, "integrity_error")

    wrong_audience = make_actor_assertion(
        trust,
        principal=principal,
        execution_facts=facts,
        audiences=("https://other.example.test",),
    )
    expect(wrong_audience, "integrity_error")

    wrong_signer = make_actor_assertion(
        trust,
        principal=principal,
        execution_facts=facts,
        kid=trust.actor_kid,
        signing_private_jwk=trust.workload_private_jwk,
    )
    expect(wrong_signer, "integrity_error")

    body = {key: copy.deepcopy(value) for key, value in base_assertion.items() if key != "signatures"}
    non_canonical = _raw_sign_assertion(
        body,
        private_jwk=trust.actor_private_jwk,
        kid=trust.actor_kid,
        payload_bytes=json.dumps(body, indent=1).encode("utf-8"),
    )
    expect(non_canonical, "integrity_error")

    two_signatures = copy.deepcopy(base_assertion)
    two_signatures["signatures"] = [signature, signature]
    expect(two_signatures, "invalid_request")
    no_signature = copy.deepcopy(base_assertion)
    no_signature["signatures"] = []
    expect(no_signature, "invalid_request")

    caller_only_principal = make_principal(actor_kind="CALLER_ONLY")
    caller_only_facts = make_execution_facts(
        principal_digest=principal_context_digest(caller_only_principal), session=None
    )
    caller_only_body = {
        "schema": "omni.foundation.actor-assertion.v1",
        "contract_version": "1.0",
        "assertion_id": "assertion-caller-only",
        "issuer": ACTOR_ISSUER,
        "audience": [AUDIENCE],
        "actor": {
            "schema": "omni.foundation.assertion-actor-context.v1",
            "contract_version": "1.0",
            "principal": caller_only_principal,
            "execution_facts": caller_only_facts,
            "principal_digest": principal_context_digest(caller_only_principal),
        },
        "issued_at": "2026-12-31T11:59:50.000Z",
        "not_before": "2026-12-31T11:59:50.000Z",
        "expires_at": "2026-12-31T12:01:00.000Z",
        "verification_evidence": {
            "method": "OAUTH_CLIENT",
            "verified_at": "2026-12-31T11:59:50.000Z",
            "issuer": OIDC_IDP_SUBJECT_ISSUER,
            "subject_digest": external_subject_digest(
                {"issuer": OIDC_IDP_SUBJECT_ISSUER, "subject": "service-account-1"}
            ),
            "key_thumbprint": public_key_thumbprint(
                public_from_private(trust.actor_private_jwk)
            ),
            "source_request_id": "request-fs02-1",
            "evidence_extensions": {},
        },
    }
    caller_only_assertion = _raw_sign_assertion(
        caller_only_body, private_jwk=trust.actor_private_jwk, kid=trust.actor_kid
    )
    expect(caller_only_assertion, "invalid_request")

    for extra_field, extra_value in (
        ("assertion_reference", {"actor_issuer": ACTOR_ISSUER, "actor_issuer_key_thumbprint": "A" * 43, "assertion_digest": "sha256:" + "a" * 64}),
        ("assertion_digest", "sha256:" + "a" * 64),
        ("execution_context_digest", "sha256:" + "a" * 64),
        ("session", make_session()),
        ("delegation", None),
    ):
        mutated = copy.deepcopy(body)
        mutated[extra_field] = extra_value
        expect({**mutated, "signatures": [signature]}, "invalid_request")
    for extra_field, extra_value in (
        ("assertion_reference", {"actor_issuer": ACTOR_ISSUER, "actor_issuer_key_thumbprint": "A" * 43, "assertion_digest": "sha256:" + "a" * 64}),
        ("execution_context_digest", "sha256:" + "a" * 64),
    ):
        mutated = copy.deepcopy(body)
        mutated["actor"]["execution_facts"][extra_field] = extra_value
        expect(_raw_sign_assertion(mutated, private_jwk=trust.actor_private_jwk, kid=trust.actor_kid), "invalid_request")

    lineage = copy.deepcopy(body)
    lineage["actor"]["execution_facts"]["principal_digest"] = "sha256:" + "0" * 64
    expect(_raw_sign_assertion(lineage, private_jwk=trust.actor_private_jwk, kid=trust.actor_kid), "integrity_error")

    # Time window failures are the frozen S03 invalid_request codes.
    expect(
        make_actor_assertion(
            trust,
            principal=principal,
            execution_facts=facts,
            issued_at=EFFECTIVE_NOW + timedelta(seconds=10),
        ),
        "invalid_request",
    )
    expect(
        make_actor_assertion(
            trust,
            principal=principal,
            execution_facts=facts,
            issued_at=EFFECTIVE_NOW - timedelta(seconds=10),
            not_before=EFFECTIVE_NOW + timedelta(seconds=5),
        ),
        "invalid_request",
    )
    expect(
        make_actor_assertion(
            trust,
            principal=principal,
            execution_facts=facts,
            issued_at=EFFECTIVE_NOW - timedelta(seconds=10),
            expires_at=EFFECTIVE_NOW - timedelta(seconds=1),
        ),
        "invalid_request",
    )
    expect(
        make_actor_assertion(
            trust,
            principal=principal,
            execution_facts=facts,
            issued_at=EFFECTIVE_NOW - timedelta(seconds=1),
            expires_at=EFFECTIVE_NOW + timedelta(seconds=120),
        ),
        "invalid_request",
    )

    # Extension credential material is rejected by the S03 secret guard.
    for extensions in (
        {"acme.foundation": {"access_token": "x"}},
        {"acme.foundation": {"note": "Bearer raw"}},
        {"acme.foundation": {"jwt": "eyJhbGciOiJub25lIn0.e30."}},
        {"acme.foundation": {"cookie": "session=raw"}},
        {"acme.foundation": {"key": "-----BEGIN PRIVATE KEY-----"}},
        {"acme.foundation": {"authorization": "raw"}},
    ):
        secret_facts = make_execution_facts(
            principal_digest=principal_context_digest(principal),
            session=make_session(),
            extensions=extensions,
        )
        secret_assertion = make_actor_assertion(
            trust, principal=principal, execution_facts=secret_facts
        )
        expect(secret_assertion, "invalid_request")

    secret_principal = make_principal(actor_kind="END_USER")
    secret_principal["extensions"] = {"acme.foundation": {"access_token": "x"}}
    with pytest.raises(ContractError) as caught:
        make_actor_assertion(
            trust,
            principal=secret_principal,
            execution_facts=make_execution_facts(
                principal_digest=principal_context_digest(principal), session=make_session()
            ),
        )
    assert caught.value.error_code in {"invalid_request", "integrity_error"}

    # Trust-view rejections map to unauthenticated / snapshot_stale.
    for fixture_kwargs in (
        {"actor_state": "REVOKED"},
        {"issuer_trust_state": "DISABLED"},
        {"actor_issuer_allowed_usages": ("WORKLOAD_ENVELOPE",)},
        {"actor_key_issuer": WORKLOAD_ISSUER},
        {"actor_allowed_actor_kinds": ("CALLER_ONLY",)},
    ):
        variant = make_trust_fixture(**fixture_kwargs)
        expect(
            make_actor_assertion(variant, principal=principal, execution_facts=facts),
            "unauthenticated",
            trust_fixture=variant,
        )
    unknown_kid = make_actor_assertion(
        trust, principal=principal, execution_facts=facts, kid="unknown-kid"
    )
    expect(unknown_kid, "unauthenticated")
    wrong_trust_audience = make_trust_fixture(
        audience_override_for_trust="https://other.example.test"
    )
    expect(
        make_actor_assertion(
            wrong_trust_audience, principal=principal, execution_facts=facts, audiences=(AUDIENCE,)
        ),
        "unauthenticated",
        trust_fixture=wrong_trust_audience,
    )
    expect(
        base_assertion,
        "snapshot_stale",
        effective_now=parse_time("2026-12-31T12:04:00.000Z"),
    )

    # RETIRING keys stay valid for materials inside the key window.
    retiring = make_trust_fixture(actor_state="RETIRING")
    identity = verify(
        make_actor_assertion(retiring, principal=principal, execution_facts=facts),
        trust_fixture=retiring,
    )
    assert identity.actor_kind == "END_USER"

    # Expectation shape and config errors.
    expect(base_assertion, "invalid_configuration", expectation_overrides={"trust_material": None})
    expect(base_assertion, "invalid_request", expectation_overrides={"expected_audiences": ()})
    expect(base_assertion, "invalid_request", expectation_overrides={"expected_issuer": ""})
    expect(base_assertion, "invalid_request", expectation_overrides={"effective_now": datetime(2026, 12, 31, 12, 0, 0)})
    expect(base_assertion, "invalid_request", expectation_overrides={"source_request_id": "bad!"})
    with pytest.raises(ContractError) as caught:
        verify(base_assertion, expectation_overrides={"expected_issuer": "https://other.example.test"})
    assert caught.value.error_code in {"integrity_error", "unauthenticated"}

    # Deadline, cancellation, and monotonic regression.
    class RegressingClock(ManualClock):
        def __init__(self) -> None:
            super().__init__()
            self.samples = iter([10, 100, 50])

        def monotonic(self) -> int:
            return next(self.samples, 50)

    assert expect(base_assertion, "clock_regression", clock=RegressingClock())

    expired_clock = ManualClock()
    expired_clock.wall = EFFECTIVE_NOW
    expired_deadline = make_deadline(expired_clock, timeout_ms=1)
    expired_clock.advance(100)
    with pytest.raises(ContractError) as caught:
        asyncio.run(
            IdentityVerifier(clock=expired_clock).verify(
                ActorAssertionCredential(base_assertion),
                ActorAssertionExpectation(
                    expected_issuer=ACTOR_ISSUER,
                    expected_audiences=(AUDIENCE,),
                    effective_now=EFFECTIVE_NOW,
                    trust_material=material,
                ),
                deadline=expired_deadline,
                cancellation=make_cancellation(),
            )
        )
    assert caught.value.error_code == "timeout"
    cancellation = make_cancellation()
    cancellation.cancel()
    with pytest.raises(ContractError) as caught:
        asyncio.run(
            IdentityVerifier(clock=ManualClock()).verify(
                ActorAssertionCredential(base_assertion),
                ActorAssertionExpectation(
                    expected_issuer=ACTOR_ISSUER,
                    expected_audiences=(AUDIENCE,),
                    effective_now=EFFECTIVE_NOW,
                    trust_material=material,
                ),
                deadline=make_deadline(ManualClock()),
                cancellation=cancellation,
            )
        )
    assert caught.value.error_code == "cancelled"
