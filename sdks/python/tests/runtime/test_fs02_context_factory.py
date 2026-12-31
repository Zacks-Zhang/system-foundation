from __future__ import annotations

import asyncio
import copy
import functools
import http.client
import json
import socket
import sqlite3
from dataclasses import replace
from datetime import timedelta

import pytest

from foundation_sdk import (
    ContractError,
    KeyPurpose,
    attenuate_authorization_scope,
    authorization_scope_digest,
    canonicalize,
    execution_context_digest,
    parse_time,
    principal_context_digest,
    raw_envelope_digest,
    sign_context_envelope,
    validate_actor_context,
)
from foundation_sdk.runtime import (
    ActorAssertionCredential,
    ActorAssertionExpectation,
    ContextFactory,
    ContextReduction,
    ContextVerifyExpectation,
    IdentityVerifier,
    OidcCredential,
    OidcIdentityExpectation,
    SigningKeyBinding,
    TrustBundleMaterial,
    VerifiedContextMaterial,
    VerifiedIdentity,
)

from .fs02_support import (
    ACTOR_ISSUER,
    ACTION,
    AUDIENCE,
    EFFECTIVE_NOW,
    INSTANCE_DIGEST,
    ManualClock,
    OPERATION_DIGEST,
    PAYLOAD_DIGEST,
    RESOURCE_TYPE,
    TOKEN_NOW,
    TRACEPARENT,
    WORKLOAD_ID,
    WORKLOAD_ISSUER,
    ScriptedMappingSource,
    StaticJwksFetcher,
    StaticMaterialSource,
    b64url,
    execution_from_facts,
    load_core_fixture,
    load_oidc_fixture,
    make_actor_context,
    make_actor_assertion,
    make_binding,
    make_cancellation,
    make_context_material,
    make_data_scope,
    make_deadline,
    make_effective_action,
    make_execution_facts,
    make_factory,
    make_mapping,
    make_oidc_config,
    make_principal,
    make_resource_descriptor,
    make_scope,
    make_session,
    make_sdk_env,
    make_signing_binding,
    make_trust_fixture,
    owner_data_scope_literal,
    public_from_private,
    resign_bundle,
    verify_actor_identity,
)


def async_test(function):
    @functools.wraps(function)
    def run(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return run


def _raw_sign_envelope(payload: dict, trust, *, payload_bytes: bytes | None = None) -> str:
    from .fs02_support import ed25519_sign

    header = {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": "omni.foundation.context-envelope.v1",
        "kid": trust.workload_kid,
        "typ": "omni-context-envelope+jws",
    }
    protected = b64url(canonicalize(header))
    raw = canonicalize(payload) if payload_bytes is None else payload_bytes
    payload_segment = b64url(raw)
    signature = ed25519_sign(trust.workload_private_jwk, f"{protected}.{payload_segment}".encode("ascii"))
    return f"{protected}.{payload_segment}.{b64url(signature)}"


def _and_expression(*args: dict) -> dict:
    return {"op": "AND", "args": sorted(args, key=lambda item: canonicalize(item))}


def _decode_payload(compact: str) -> dict:
    import base64

    middle = compact.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(middle + "=" * (-len(middle) % 4)))


async def _caller_identity():
    fixture = load_oidc_fixture()
    core = load_core_fixture()
    config = make_oidc_config(f"{fixture['issuer']}/protocol/openid-connect/certs")
    clock = ManualClock()
    clock.wall = TOKEN_NOW
    verifier = IdentityVerifier(
        clock=clock,
        jwks_fetcher=StaticJwksFetcher(fixture["jwks"]),
        oidc_configs=(config,),
    )
    mapping = make_mapping(
        principal=core["principal_contexts"]["caller_only"],
        principal_digest=core["principal_digests"]["caller_only"],
    )
    return await verifier.verify(
        OidcCredential(fixture["tokens"]["caller_only"]["credential"]),
        OidcIdentityExpectation(
            issuer=config.issuer,
            audience=config.allowed_audiences[0],
            tenant_id="tenant-foundation",
            expected_actor_kind="CALLER_ONLY",
            effective_now=TOKEN_NOW,
            mapping_source=ScriptedMappingSource(mapping),
        ),
        deadline=make_deadline(clock),
        cancellation=make_cancellation(),
    )


def _caller_execution(identity) -> dict:
    facts = make_execution_facts(
        principal_digest=identity.principal_digest,
        session=None,
        identity_revision=identity.identity_revision,
        identity_epoch=identity.identity_epoch,
    )
    return execution_from_facts(facts, None)


async def _caller_setup(*, trust=None, material=None, category="LOCAL_READ"):
    trust = trust or make_trust_fixture()
    material = material or make_context_material(trust.bundle, effective_category=category)
    factory, env, source = make_factory(trust=trust, material=material)
    identity = await _caller_identity()
    execution = _caller_execution(identity)
    return trust, material, factory, env, source, identity, execution


async def _create(factory, env, identity, execution, scope=None, binding=None, **overrides):
    values = dict(
        audience=AUDIENCE,
        ttl=60,
        traceparent=TRACEPARENT,
    )
    values.update(overrides)
    return await factory.create(
        identity,
        execution,
        make_scope() if scope is None else scope,
        make_binding() if binding is None else binding,
        deadline=values.pop("deadline", None) or make_deadline(env.clock),
        cancellation=values.pop("cancellation", None) or make_cancellation(),
        **values,
    )


async def _verify(factory, material, compact, *, parent=None, **overrides):
    values = dict(
        material=material,
        expected_issuer=WORKLOAD_ISSUER,
        expected_workload_id=WORKLOAD_ID,
        expected_audience=AUDIENCE,
        effective_now=EFFECTIVE_NOW,
        parent_context=parent,
    )
    values.update(overrides)
    return factory.verify(compact, ContextVerifyExpectation(**values))


@async_test
async def test_context_factory_construction_validation() -> None:
    trust = make_trust_fixture()
    material = make_context_material(trust.bundle)
    factory, env, source = make_factory(trust=trust, material=material)
    assert isinstance(factory, ContextFactory)
    signing = make_signing_binding(env, kid=trust.workload_kid, issuer=trust.workload_issuer)

    with pytest.raises(ContractError) as caught:
        ContextFactory(config=object(), signing_key=signing, material_source=source)  # type: ignore[arg-type]
    assert caught.value.error_code == "invalid_configuration"
    with pytest.raises(ContractError) as caught:
        ContextFactory(config=env.config, signing_key=object(), material_source=source)  # type: ignore[arg-type]
    assert caught.value.error_code == "invalid_configuration"
    with pytest.raises(ContractError) as caught:
        ContextFactory(config=env.config, signing_key=signing, material_source=object())  # type: ignore[arg-type]
    assert caught.value.error_code == "invalid_configuration"
    with pytest.raises(ContractError) as caught:
        ContextFactory(
            config=env.config,
            signing_key=replace(signing, workload_id="other_workload"),
            material_source=source,
        )
    assert caught.value.error_code == "invalid_configuration"

    lax_env = make_sdk_env(
        private_jwk=trust.workload_private_jwk,
        purposes=frozenset({KeyPurpose.CONTEXT_ENVELOPE, KeyPurpose.AUDIT_RECORD}),
        required_key_purposes=frozenset({KeyPurpose.AUDIT_RECORD}),
    )
    with pytest.raises(ContractError) as caught:
        ContextFactory(
            config=lax_env.config,
            signing_key=make_signing_binding(lax_env),
            material_source=source,
        )
    assert caught.value.error_code == "invalid_configuration"

    for overrides in (
        {"key_ref": ""},
        {"key_ref": "x" * 513},
        {"kid": "Bad Kid"},
        {"issuer": ""},
        {"workload_id": "Bad"},
        {"thumbprint": "short"},
    ):
        values = dict(
            key_ref=signing.key_ref,
            kid=signing.kid,
            issuer=signing.issuer,
            workload_id=signing.workload_id,
            thumbprint=signing.thumbprint,
        )
        values.update(overrides)
        with pytest.raises(ContractError) as caught:
            SigningKeyBinding(**values)
        assert caught.value.error_code == "invalid_configuration"


@async_test
async def test_create_caller_only_and_end_user_envelopes_and_verify() -> None:
    trust, material, factory, env, source, identity, execution = await _caller_setup()
    compact = await _create(factory, env, identity, execution)
    payload = _decode_payload(compact)
    iat = int(EFFECTIVE_NOW.timestamp())
    assert payload["schema"] == "omni.foundation.context-envelope.v1"
    assert payload["iss"] == WORKLOAD_ISSUER
    assert payload["sub"] == WORKLOAD_ID
    assert payload["aud"] == AUDIENCE
    assert payload["iat"] == iat and payload["nbf"] == iat
    assert payload["exp"] == iat + 60
    assert payload["not_after"] == "2026-12-31T12:01:00.000Z"
    assert payload["hop"] == 0
    assert payload["parent_envelope_digest"] is None
    assert payload["fence_epoch"] is None
    assert payload["policy_revision"] == "12"
    assert payload["trust_revision"] == "9"
    assert payload["identity_revision"] == "17"
    assert payload["assertion_digest"] is None
    assert payload["actor"]["principal_digest"] == identity.principal_digest
    assert payload["actor"]["principal"] == identity.principal
    assert payload["authorization_scope"]["operation_digest"] == OPERATION_DIGEST
    assert payload["request_binding"]["operation_digest"] == OPERATION_DIGEST
    assert payload["extensions"] == {}
    assert payload["jti"].startswith("jti_") and len(payload["jti"]) == 36
    assert env.key_provider.calls == 1
    assert env.key_provider.metadata_calls == 1

    verified = await _verify(factory, material, compact)
    assert verified.payload["jti"] == payload["jti"]
    assert verified.verified_kid == trust.workload_kid
    assert verified.effective_action == material.effective_action
    assert verified.raw_envelope_digest == raw_envelope_digest(compact)
    assert verified.request_binding_digest == verified.request_binding_digest

    second = await _create(factory, env, identity, execution)
    assert _decode_payload(second)["jti"] != payload["jti"]

    array_audience = await _create(factory, env, identity, execution, audience=[AUDIENCE])
    assert _decode_payload(array_audience)["aud"] == [AUDIENCE]
    assert (await _verify(factory, material, array_audience)).payload["aud"] == [AUDIENCE]

    extensions = {"acme.foundation": {"sequence": "1"}}
    with_extensions = await _create(factory, env, identity, execution, extensions=extensions)
    assert _decode_payload(with_extensions)["extensions"] == extensions
    assert (await _verify(factory, material, with_extensions)).payload["extensions"] == extensions

    scoped = make_scope(not_after="2026-12-31T12:00:30.000Z")
    explicit_not_after = await _create(
        factory,
        env,
        identity,
        execution,
        scope=scoped,
        not_after="2026-12-31T12:00:45.000Z",
        ttl=timedelta(seconds=45),
    )
    assert _decode_payload(explicit_not_after)["not_after"] == "2026-12-31T12:00:45.000Z"
    assert _decode_payload(explicit_not_after)["exp"] == iat + 45
    await _verify(factory, material, explicit_not_after)

    # END_USER identity from a real ActorAssertion: non-null reference and ACTIVE session.
    actor_trust = make_trust_fixture()
    actor_material = make_context_material(actor_trust.bundle)
    actor_factory, actor_env, _ = make_factory(trust=actor_trust, material=actor_material)
    actor_identity, assertion, _ = await verify_actor_identity(actor_trust)
    actor_compact = await _create(
        actor_factory, actor_env, actor_identity, actor_identity.execution
    )
    actor_payload = _decode_payload(actor_compact)
    assert actor_payload["assertion_digest"] == actor_identity.assertion_digest
    assert actor_payload["actor"]["execution"]["assertion_reference"] == actor_identity.assertion_reference
    assert assertion["signatures"][0] not in actor_compact
    assert "eyJ" not in json.dumps(actor_payload, sort_keys=True)
    actor_verified = await _verify(actor_factory, actor_material, actor_compact)
    assert actor_verified.payload["actor"]["principal"]["actor_kind"] == "END_USER"
    assert actor_verified.payload["assertion_digest"] == actor_identity.assertion_digest

    # Caller-only envelope carries no raw OIDC token or assertion material.
    fixture = load_oidc_fixture()
    assert fixture["tokens"]["caller_only"]["credential"] not in compact
    assert "eyJ" not in json.dumps(payload, sort_keys=True)


@async_test
async def test_create_identity_execution_scope_binding_validation() -> None:
    trust, material, factory, env, source, identity, execution = await _caller_setup()

    async def expect(code, *, id_=None, ex=None, scope=None, binding=None, **overrides):
        with pytest.raises(ContractError) as caught:
            await _create(
                factory,
                env,
                identity if id_ is None else id_,
                execution if ex is None else ex,
                scope=scope,
                binding=binding,
                **overrides,
            )
        assert caught.value.error_code == code
        return caught.value

    await expect("invalid_request", id_={"principal": identity.principal})
    forged = object.__new__(VerifiedIdentity)
    await expect("invalid_request", id_=forged)

    bad_digest = copy.deepcopy(execution)
    bad_digest["principal_digest"] = "sha256:" + "0" * 64
    await expect("integrity_error", ex=bad_digest)

    with_session = copy.deepcopy(execution)
    with_session["session"] = make_session()
    await expect("invalid_request", ex=with_session)
    with_delegation = copy.deepcopy(execution)
    with_delegation["delegation"] = {
        "root_delegation_id": "delegation-root",
        "leaf_delegation_id": "delegation-leaf",
        "leaf_grant_digest": "sha256:" + "6" * 64,
        "remaining_depth": 1,
        "chain_digest": "sha256:" + "7" * 64,
        "chain_refs": [
            {"delegation_id": "delegation-root", "delegation_revision": "1", "state": "ACTIVE"}
        ],
    }
    await expect("invalid_request", ex=with_delegation)
    with_reference = copy.deepcopy(execution)
    with_reference["assertion_reference"] = {
        "actor_issuer": ACTOR_ISSUER,
        "actor_issuer_key_thumbprint": "A" * 43,
        "assertion_digest": "sha256:" + "c" * 64,
    }
    await expect("integrity_error", ex=with_reference)
    wrong_revision = copy.deepcopy(execution)
    wrong_revision["identity_revision"] = "18"
    await expect("integrity_error", ex=wrong_revision)
    wrong_epoch = copy.deepcopy(execution)
    wrong_epoch["identity_epoch"] = "4"
    await expect("integrity_error", ex=wrong_epoch)
    bad_schema = copy.deepcopy(execution)
    bad_schema["extra"] = "x"
    await expect("invalid_request", ex=bad_schema)
    await expect("invalid_request", ex={})

    # END_USER execution invariants.
    actor_trust = make_trust_fixture()
    actor_material = make_context_material(actor_trust.bundle)
    actor_factory, actor_env, _ = make_factory(trust=actor_trust, material=actor_material)
    actor_identity, _, _ = await verify_actor_identity(actor_trust)

    async def actor_expect(code, ex):
        with pytest.raises(ContractError) as caught:
            await _create(
                actor_factory, actor_env, actor_identity, ex, scope=make_scope(), binding=make_binding()
            )
        assert caught.value.error_code == code

    revoked = copy.deepcopy(actor_identity.execution)
    revoked["session"]["state"] = "REVOKED"
    await actor_expect("forbidden", revoked)
    no_reference = copy.deepcopy(actor_identity.execution)
    no_reference["assertion_reference"] = None
    await actor_expect("integrity_error", no_reference)
    no_session = copy.deepcopy(actor_identity.execution)
    no_session["session"] = None
    await actor_expect("invalid_request", no_session)
    # Scope validation against the current VerifiedContextMaterial.
    await expect("invalid_request", scope=make_scope(action="urn:omni:action:documents:write"))
    await expect(
        "invalid_request",
        scope=make_scope(resource_type="urn:omni:resource:documents:folder"),
    )
    await expect("context_mismatch", scope=make_scope(selector_kind="COLLECTION", instance_digest=None))
    await expect("context_mismatch", scope=make_scope(instance_digest="sha256:" + "9" * 64))
    data_scope = make_data_scope(expression=owner_data_scope_literal("u1"))
    await expect(
        "integrity_error",
        scope=make_scope(data_scope=data_scope, data_scope_digest="sha256:" + "0" * 64),
    )
    await expect("invalid_request", scope=make_scope(field_projection=("secret",)))
    await expect(
        "invalid_request", scope=make_scope(parent_scope_digest="sha256:" + "1" * 64)
    )
    incomplete = make_scope()
    del incomplete["operation_digest"]
    await expect("invalid_request", scope=incomplete)
    await expect("invalid_request", scope="not-a-scope")

    critical_trust = make_trust_fixture()
    critical_material = make_context_material(
        critical_trust.bundle, effective_category="CRITICAL_APPROVAL"
    )
    critical_factory, critical_env, _ = make_factory(trust=critical_trust, material=critical_material)
    with pytest.raises(ContractError) as caught:
        await _create(
            critical_factory,
            critical_env,
            identity,
            execution,
            scope=make_scope(
                freshness_class="CRITICAL_APPROVAL", approval_required=False
            ),
        )
    assert caught.value.error_code == "invalid_request"

    # RequestBinding validation.
    await expect(
        "context_mismatch", binding=make_binding(operation_digest="sha256:" + "8" * 64)
    )
    bad_binding = make_binding()
    bad_binding["uri"] = "not-a-uri"
    await expect("invalid_request", binding=bad_binding)
    bad_method = make_binding()
    bad_method["method"] = "get"
    await expect("invalid_request", binding=bad_method)

    # Audience, ttl, not_after, traceparent, extensions.
    await expect("invalid_request", audience="")
    await expect("invalid_request", audience=[AUDIENCE, "https://other.example.test"])
    await expect("unauthenticated", audience="https://other.example.test")
    for bad_ttl in (0, 121, -1, True, 1.5, "60", timedelta(seconds=0), timedelta(milliseconds=500)):
        await expect("invalid_request", ttl=bad_ttl)
    await expect("forbidden", not_after="2026-12-31T12:00:50.000Z", scope=make_scope(not_after="2026-12-31T12:01:00.000Z"), ttl=30)
    await expect("forbidden", not_after="2026-12-31T12:01:01.000Z")
    await expect("forbidden", not_after="2026-12-31T11:59:59.000Z")
    await expect("invalid_request", not_after="2026-12-31 12:00:30")
    for bad_traceparent in (
        "00-" + "0" * 32 + "-" + "2" * 16 + "-01",
        "00-" + "1" * 32 + "-" + "0" * 16 + "-01",
        "01-" + "1" * 32 + "-" + "2" * 16 + "-01",
        "00-" + "A" * 32 + "-" + "2" * 16 + "-01",
        123,
    ):
        await expect("invalid_request", traceparent=bad_traceparent)
    await expect("invalid_request", extensions={"acme.foundation": {"access_token": "x"}})
    await expect(
        "invalid_request", extensions={"acme.foundation": {"note": "eyJhbGciOiJub25lIn0.e30."}}
    )
    await expect("invalid_request", extensions={"BadNamespace": {"x": "1"}})
    await expect("invalid_request", extensions="not-an-object")

    # Identity expiry bounds ttl/exp.
    short_trust = make_trust_fixture()
    short_material = make_context_material(short_trust.bundle)
    short_factory, short_env, _ = make_factory(trust=short_trust, material=short_material)
    short_identity, _, _ = await verify_actor_identity(
        short_trust,
        issued_at=EFFECTIVE_NOW - timedelta(seconds=10),
        expires_at=EFFECTIVE_NOW + timedelta(seconds=40),
    )
    with pytest.raises(ContractError) as caught:
        await _create(
            short_factory,
            short_env,
            short_identity,
            short_identity.execution,
            scope=make_scope(not_after="2026-12-31T12:00:40.000Z"),
            ttl=60,
            not_after="2026-12-31T12:00:40.000Z",
        )
    assert caught.value.error_code == "forbidden"

    # Deadline, cancellation, monotonic regression.
    deadline = make_deadline(env.clock, timeout_ms=1)
    env.clock.advance(10)
    try:
        with pytest.raises(ContractError) as caught:
            await _create(factory, env, identity, execution, deadline=deadline)
        assert caught.value.error_code == "timeout"
    finally:
        env.clock.monotonic_back(10)
        env.clock.wall_back(10)
    cancellation = make_cancellation()
    cancellation.cancel()
    with pytest.raises(ContractError) as caught:
        await _create(factory, env, identity, execution, cancellation=cancellation)
    assert caught.value.error_code == "cancelled"

    class RegressingClock(ManualClock):
        def __init__(self) -> None:
            super().__init__()
            self._counter = 1000

        def monotonic(self) -> int:
            self._counter -= 1
            return self._counter

    regressing_env = make_sdk_env(
        private_jwk=trust.workload_private_jwk, clock=RegressingClock()
    )
    regressing_factory = ContextFactory(
        config=regressing_env.config,
        signing_key=make_signing_binding(regressing_env, kid=trust.workload_kid, issuer=trust.workload_issuer),
        material_source=source,
    )
    with pytest.raises(ContractError) as caught:
        await _create(regressing_factory, regressing_env, identity, execution)
    assert caught.value.error_code == "clock_regression"


@async_test
async def test_create_key_provider_and_signing_key_failures() -> None:
    trust, material, factory, env, source, identity, execution = await _caller_setup()

    async def expect(code, **provider_overrides):
        for attribute, value in provider_overrides.pop("provider", {}).items():
            setattr(env.key_provider, attribute, value)
        try:
            with pytest.raises(ContractError) as caught:
                await _create(factory, env, identity, execution)
            assert caught.value.error_code == code, provider_overrides
        finally:
            env.key_provider.fail_sign = None
            env.key_provider.fail_metadata = None

    await expect("timeout", provider={"fail_sign": "timeout"})
    await expect("unavailable", provider={"fail_sign": "unavailable"})
    await expect("forbidden", provider={"fail_sign": "forbidden"})
    await expect("integrity_error", provider={"fail_sign": "wrong_key_ref"})
    await expect("integrity_error", provider={"fail_sign": "wrong_purpose"})
    await expect("integrity_error", provider={"fail_sign": "not_signature"})
    await expect("integrity_error", provider={"fail_sign": "short_signature"})
    await expect("unavailable", provider={"fail_metadata": "unavailable"})
    await expect("invalid_configuration", provider={"fail_metadata": "wrong_key"})
    await expect("invalid_configuration", provider={"fail_metadata": "no_purpose"})

    bad_binding = ContextFactory(
        config=env.config,
        signing_key=make_signing_binding(
            env, kid=trust.workload_kid, issuer=trust.workload_issuer, thumbprint="A" * 43
        ),
        material_source=source,
    )
    with pytest.raises(ContractError) as caught:
        await _create(bad_binding, env, identity, execution)
    assert caught.value.error_code == "invalid_configuration"

    unknown_kid_factory = ContextFactory(
        config=env.config,
        signing_key=make_signing_binding(
            env, kid="unknown-kid", issuer=trust.workload_issuer
        ),
        material_source=source,
    )
    with pytest.raises(ContractError) as caught:
        await _create(unknown_kid_factory, env, identity, execution)
    assert caught.value.error_code == "unauthenticated"

    wrong_issuer_factory = ContextFactory(
        config=env.config,
        signing_key=make_signing_binding(
            env, kid=trust.workload_kid, issuer="https://other-issuer.example.test"
        ),
        material_source=source,
    )
    with pytest.raises(ContractError) as caught:
        await _create(wrong_issuer_factory, env, identity, execution)
    assert caught.value.error_code == "unauthenticated"

    other_key_trust = make_trust_fixture()
    other_env = make_sdk_env(private_jwk=trust.workload_private_jwk)
    mismatched_factory = ContextFactory(
        config=other_env.config,
        signing_key=make_signing_binding(
            other_env,
            kid=other_key_trust.workload_kid,
            issuer=other_key_trust.workload_issuer,
        ),
        material_source=StaticMaterialSource(make_context_material(other_key_trust.bundle)),
    )
    with pytest.raises(ContractError) as caught:
        await _create(mismatched_factory, other_env, identity, execution)
    assert caught.value.error_code == "invalid_configuration"

    class BrokenSource:
        def __init__(self, outcome):
            self.outcome = outcome

        def material(self, *, effective_now):
            if isinstance(self.outcome, BaseException):
                raise self.outcome
            return self.outcome

    for outcome, code in (
        (RuntimeError("boom"), "unavailable"),
        (TimeoutError("slow"), "timeout"),
        (object(), "integrity_error"),
    ):
        broken_env = make_sdk_env(private_jwk=trust.workload_private_jwk)
        broken_factory = ContextFactory(
            config=broken_env.config,
            signing_key=make_signing_binding(
                broken_env, kid=trust.workload_kid, issuer=trust.workload_issuer
            ),
            material_source=BrokenSource(outcome),
        )
        with pytest.raises(ContractError) as caught:
            await _create(broken_factory, broken_env, identity, execution)
        assert caught.value.error_code == code


class _ExplodingClock:
    def wall_time(self):
        raise AssertionError("verify must not read the clock")

    def monotonic(self):
        raise AssertionError("verify must not read the clock")


class _ExplodingKeyProvider:
    def __init__(self, binding, purposes):
        self.binding = binding
        self.purposes = purposes
        self.production_backed = False

    async def sign(self, *_args, **_kwargs):
        raise AssertionError("verify must not call KeyProvider")

    async def public_metadata(self, *_args, **_kwargs):
        raise AssertionError("verify must not call KeyProvider")


@async_test
async def test_verify_is_pure_local_and_rejects_tamper_and_invariants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    trust, material, factory, env, source, identity, execution = await _caller_setup()
    compact = await _create(factory, env, identity, execution)
    payload = _decode_payload(compact)

    def explode(*_args, **_kwargs):
        raise AssertionError("ContextFactory.verify must not perform I/O")

    monkeypatch.setattr(socket.socket, "connect", explode)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", explode)
    monkeypatch.setattr(sqlite3, "connect", explode)
    pure_env = make_sdk_env(private_jwk=trust.workload_private_jwk)
    pure_config = replace(
        pure_env.config,
        clock=_ExplodingClock(),
        key_provider=_ExplodingKeyProvider(pure_env.binding, pure_env.key_provider.purposes),
    )
    pure_source = StaticMaterialSource(material, explode=True)
    pure_factory = ContextFactory(
        config=pure_config,
        signing_key=make_signing_binding(env, kid=trust.workload_kid, issuer=trust.workload_issuer),
        material_source=pure_source,
    )
    verified = await _verify(pure_factory, material, compact)
    assert verified.payload["jti"] == payload["jti"]
    assert pure_source.calls == 0

    async def expect(code, compact_value=None, *, material_value=None, **overrides):
        with pytest.raises(ContractError) as caught:
            await _verify(
                factory,
                material if material_value is None else material_value,
                compact if compact_value is None else compact_value,
                **overrides,
            )
        assert caught.value.error_code == code

    await expect("unauthenticated", expected_issuer="https://other-issuer.example.test")
    await expect("unauthenticated", expected_workload_id="other_workload")
    await expect("unauthenticated", expected_audience="https://other.example.test")

    header, body, signature = compact.split(".")
    tampered_signature = f"{header}.{body}.{('A' if signature[0] != 'A' else 'B') + signature[1:]}"
    await expect("integrity_error", tampered_signature)

    raw_payload = copy.deepcopy(payload)
    raw_payload["jti"] = "jti_tampered"
    non_canonical = _raw_sign_envelope(
        raw_payload, trust, payload_bytes=json.dumps(raw_payload, indent=1).encode("utf-8")
    )
    await expect("integrity_error", non_canonical)

    raw_signed = sign_context_envelope
    # scope_digest is derived, never a signed payload field.
    with_scope_digest = copy.deepcopy(payload)
    with_scope_digest["authorization_scope"]["scope_digest"] = "sha256:" + "a" * 64
    await expect("invalid_request", _raw_sign_envelope(with_scope_digest, trust))
    with_secret = copy.deepcopy(payload)
    with_secret["extensions"] = {"acme.foundation": {"access_token": "x"}}
    await expect("invalid_request", _raw_sign_envelope(with_secret, trust))

    # NumericDate overflow stays a stable invalid_request.
    overflow = copy.deepcopy(payload)
    overflow["exp"] = 253402300800
    overflow["nbf"] = payload["iat"]
    await expect("invalid_request", _raw_sign_envelope(overflow, trust))

    # Time boundaries: expired -> unauthenticated; not_after -> forbidden; before nbf -> unauthenticated.
    exp_time = parse_time("2026-12-31T12:01:00.000Z")
    await expect("unauthenticated", effective_now=exp_time)
    await expect("unauthenticated", effective_now=EFFECTIVE_NOW - timedelta(seconds=1))
    timed_scope = make_scope(not_after="2026-12-31T12:00:40.000Z")
    timed = await _create(
        factory,
        env,
        identity,
        execution,
        scope=timed_scope,
        not_after="2026-12-31T12:00:40.000Z",
        traceparent=TRACEPARENT,
    )
    await expect(
        "forbidden",
        timed,
        effective_now=parse_time("2026-12-31T12:00:40.000Z"),
    )
    await _verify(factory, material, timed, effective_now=parse_time("2026-12-31T12:00:39.999Z"))

    # END_USER assertion_digest mismatch is rejected by frozen S04 validation.
    actor_trust = make_trust_fixture()
    actor_material = make_context_material(actor_trust.bundle)
    actor_factory, actor_env, _ = make_factory(trust=actor_trust, material=actor_material)
    actor_identity, _, _ = await verify_actor_identity(actor_trust)
    actor_compact = await _create(
        actor_factory, actor_env, actor_identity, actor_identity.execution
    )
    actor_payload = _decode_payload(actor_compact)
    mismatched = copy.deepcopy(actor_payload)
    mismatched["assertion_digest"] = "sha256:" + "e" * 64
    with pytest.raises(ContractError) as caught:
        await _verify(
            actor_factory,
            actor_material,
            sign_context_envelope(
                mismatched, private_key_jwk=actor_trust.workload_private_jwk, kid=actor_trust.workload_kid
            ),
        )
    assert caught.value.error_code == "integrity_error"

    # D2 invariant: CALLER_ONLY with a non-null assertion reference is integrity_error.
    caller_payload = copy.deepcopy(payload)
    caller_principal = make_principal(actor_kind="CALLER_ONLY")
    caller_reference = {
        "actor_issuer": ACTOR_ISSUER,
        "actor_issuer_key_thumbprint": "A" * 43,
        "assertion_digest": "sha256:" + "c" * 64,
    }
    caller_execution = execution_from_facts(
        make_execution_facts(
            principal_digest=principal_context_digest(caller_principal),
            session=None,
            identity_revision=payload["identity_revision"],
            identity_epoch="3",
        ),
        caller_reference,
    )
    caller_actor = make_actor_context(principal=caller_principal, execution=caller_execution)
    caller_payload["actor"] = caller_actor
    caller_payload["assertion_digest"] = caller_reference["assertion_digest"]
    await expect(
        "integrity_error",
        raw_signed(caller_payload, private_key_jwk=trust.workload_private_jwk, kid=trust.workload_kid),
    )

    # D2 invariant: END_USER with a null assertion reference is integrity_error.
    end_user_principal = make_principal(actor_kind="END_USER")
    end_user_execution = execution_from_facts(
        make_execution_facts(
            principal_digest=principal_context_digest(end_user_principal),
            session=make_session(),
            identity_revision=payload["identity_revision"],
            identity_epoch="3",
        ),
        None,
    )
    end_user_actor = make_actor_context(principal=end_user_principal, execution=end_user_execution)
    null_reference_payload = copy.deepcopy(payload)
    null_reference_payload["actor"] = end_user_actor
    null_reference_payload["assertion_digest"] = None
    await expect(
        "integrity_error",
        raw_signed(
            null_reference_payload,
            private_key_jwk=trust.workload_private_jwk,
            kid=trust.workload_kid,
        ),
    )

    # END_USER assertion reference must resolve in the current TrustBundle.
    bad_reference_execution = execution_from_facts(
        make_execution_facts(
            principal_digest=principal_context_digest(end_user_principal),
            session=make_session(),
            identity_revision=payload["identity_revision"],
            identity_epoch="3",
        ),
        {
            "actor_issuer": ACTOR_ISSUER,
            "actor_issuer_key_thumbprint": "B" * 43,
            "assertion_digest": "sha256:" + "d" * 64,
        },
    )
    bad_reference_actor = make_actor_context(
        principal=end_user_principal, execution=bad_reference_execution
    )
    bad_reference_payload = copy.deepcopy(payload)
    bad_reference_payload["actor"] = bad_reference_actor
    bad_reference_payload["assertion_digest"] = "sha256:" + "d" * 64
    await expect(
        "unauthenticated",
        raw_signed(
            bad_reference_payload,
            private_key_jwk=trust.workload_private_jwk,
            kid=trust.workload_kid,
        ),
    )

    # Actor kind disallowed by the TrustBundle issuer trust is unauthenticated.
    limited = make_trust_fixture(actor_allowed_actor_kinds=("CALLER_ONLY",))
    limited_material = make_context_material(limited.bundle)
    limited_factory, limited_env, _ = make_factory(trust=limited, material=limited_material)
    valid_reference = {
        "actor_issuer": ACTOR_ISSUER,
        "actor_issuer_key_thumbprint": __import__(
            "foundation_sdk"
        ).public_key_thumbprint(public_from_private(limited.actor_private_jwk)),
        "assertion_digest": "sha256:" + "d" * 64,
    }
    reference_execution = execution_from_facts(
        make_execution_facts(
            principal_digest=principal_context_digest(end_user_principal),
            session=make_session(),
            identity_revision=payload["identity_revision"],
            identity_epoch="3",
        ),
        valid_reference,
    )
    reference_actor = make_actor_context(
        principal=end_user_principal, execution=reference_execution
    )
    reference_payload = copy.deepcopy(payload)
    reference_payload["actor"] = reference_actor
    reference_payload["assertion_digest"] = valid_reference["assertion_digest"]
    reference_compact = sign_context_envelope(
        reference_payload,
        private_key_jwk=limited.workload_private_jwk,
        kid=limited.workload_kid,
    )
    with pytest.raises(ContractError) as caught:
        await _verify(limited_factory, limited_material, reference_compact)
    assert caught.value.error_code == "unauthenticated"

    # Continuation: child requires the verified parent; first hop forbids a parent.
    hop_zero = await _create(factory, env, identity, execution)
    await expect("invalid_request", hop_zero, parent_context=verified)

    # TrustBundle staleness at verify time propagates snapshot_stale.
    with pytest.raises(ContractError) as caught:
        await _verify(factory, material, compact, effective_now=parse_time("2026-12-31T12:04:00.000Z"))
    assert caught.value.error_code == "snapshot_stale"

    # Expectation shape errors.
    with pytest.raises(ContractError) as caught:
        factory.verify(compact, {"material": material})
    assert caught.value.error_code == "invalid_request"
    with pytest.raises(ContractError) as caught:
        factory.verify(
            compact,
            ContextVerifyExpectation(
                material=object(),  # type: ignore[arg-type]
                expected_issuer=WORKLOAD_ISSUER,
                expected_workload_id=WORKLOAD_ID,
                expected_audience=AUDIENCE,
                effective_now=EFFECTIVE_NOW,
            ),
        )
    assert caught.value.error_code == "invalid_configuration"
    for overrides in (
        {"expected_issuer": ""},
        {"expected_workload_id": "Bad Workload"},
        {"expected_audience": ""},
        {"effective_now": parse_time("2026-12-31T12:00:00.000Z").replace(tzinfo=None)},
        {"enforce_time": "yes"},
        {"parent_context": {"not": "verified"}},
    ):
        values = dict(
            material=material,
            expected_issuer=WORKLOAD_ISSUER,
            expected_workload_id=WORKLOAD_ID,
            expected_audience=AUDIENCE,
            effective_now=EFFECTIVE_NOW,
        )
        values.update(overrides)
        with pytest.raises(ContractError) as caught:
            factory.verify(compact, ContextVerifyExpectation(**values))
        assert caught.value.error_code in {"invalid_request"}, overrides


@async_test
async def test_attenuate_chain_mechanical_reduction_and_limits() -> None:
    trust, material, factory, env, source, identity, execution = await _caller_setup()
    parent_compact = await _create(factory, env, identity, execution)
    parent = await _verify(factory, material, parent_compact)
    parent_payload = parent.payload

    child_scope = make_scope(
        parent_scope_digest=parent.scope.digest,
        field_projection=("title",),
        freshness_class="LOCAL_WRITE",
        approval_required=True,
        not_after="2026-12-31T12:00:25.000Z",
    )
    child_binding = make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&hop=2")
    child_compact = await factory.attenuate(
        parent,
        ContextReduction(scope=child_scope),
        child_binding,
        audience=AUDIENCE,
        ttl=30,
        traceparent=TRACEPARENT,
        not_after="2026-12-31T12:00:25.000Z",
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    child_payload = _decode_payload(child_compact)
    assert child_payload["hop"] == 1
    assert child_payload["parent_envelope_digest"] == raw_envelope_digest(parent.raw_jws)
    assert child_payload["jti"] != parent_payload["jti"]
    assert child_payload["actor"]["principal"] == parent_payload["actor"]["principal"]
    assert child_payload["authorization_scope"]["parent_scope_digest"] == parent.scope.digest
    assert child_payload["authorization_scope"]["field_projection"] == {"fields": ["title"]}
    assert child_payload["authorization_scope"]["effective_freshness_class"] == "LOCAL_WRITE"
    assert child_payload["authorization_scope"]["approval_required"] is True
    assert child_payload["exp"] <= parent_payload["exp"]
    assert child_payload["not_after"] == "2026-12-31T12:00:25.000Z"
    child = await _verify(factory, material, child_compact, parent=parent)
    assert child.payload["hop"] == 1

    grandchild_scope = make_scope(
        parent_scope_digest=child.scope.digest,
        field_projection=(),
        freshness_class="LOCAL_WRITE",
        approval_required=True,
        not_after="2026-12-31T12:00:20.000Z",
    )
    grandchild_compact = await factory.attenuate(
        child,
        {"scope": grandchild_scope},
        make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=3&hop=3"),
        audience=AUDIENCE,
        ttl=25,
        traceparent=TRACEPARENT,
        not_after="2026-12-31T12:00:20.000Z",
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    grandchild = await _verify(factory, material, grandchild_compact, parent=child)
    assert grandchild.payload["hop"] == 2
    assert grandchild.payload["authorization_scope"]["field_projection"] == {"fields": []}
    with pytest.raises(ContractError) as caught:
        await _verify(factory, material, grandchild_compact)
    assert caught.value.error_code == "invalid_request"

    # DataScope mechanical attenuation (wire-contract §5.1.2): equality or
    # AND[canonical parent, valid extra]; a null parent may narrow to any valid scope.
    data_scope = make_data_scope(expression=owner_data_scope_literal("u1"))
    ds_scope = make_scope(
        data_scope=data_scope,
        data_scope_digest=data_scope["scope_digest"],
        not_after="2026-12-31T12:00:50.000Z",
    )
    ds_parent_compact = await _create(
        factory,
        env,
        identity,
        execution,
        scope=ds_scope,
        not_after="2026-12-31T12:00:50.000Z",
    )
    ds_parent = await _verify(factory, material, ds_parent_compact)
    ds_child_scope = make_scope(
        parent_scope_digest=ds_parent.scope.digest,
        data_scope=data_scope,
        data_scope_digest=data_scope["scope_digest"],
        not_after="2026-12-31T12:00:30.000Z",
    )
    ds_child = await factory.attenuate(
        ds_parent,
        {"scope": ds_child_scope},
        make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&ds=2"),
        audience=AUDIENCE,
        ttl=30,
        traceparent=TRACEPARENT,
        not_after="2026-12-31T12:00:30.000Z",
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    assert _decode_payload(ds_child)["authorization_scope"]["data_scope"] == data_scope
    await _verify(factory, material, ds_child, parent=ds_parent)

    parent_expression = owner_data_scope_literal("u1")
    extra_expression = {
        "op": "NE",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "blocked"},
        ],
    }
    and_expression = _and_expression(parent_expression, extra_expression)
    and_data_scope = make_data_scope(expression=and_expression, scope_id="data-scope-child-1")
    and_child_scope = make_scope(
        parent_scope_digest=ds_parent.scope.digest,
        data_scope=and_data_scope,
        data_scope_digest=and_data_scope["scope_digest"],
        not_after="2026-12-31T12:00:30.000Z",
    )
    and_child = await factory.attenuate(
        ds_parent,
        {"scope": and_child_scope},
        make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&ds=4"),
        audience=AUDIENCE,
        ttl=30,
        traceparent=TRACEPARENT,
        not_after="2026-12-31T12:00:30.000Z",
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    and_child_payload = _decode_payload(and_child)
    assert and_child_payload["authorization_scope"]["data_scope"]["expression"] == and_expression
    and_child_verified = await _verify(factory, material, and_child, parent=ds_parent)
    assert (
        and_child_verified.payload["authorization_scope"]["data_scope"]["scope_id"]
        == "data-scope-child-1"
    )

    # A second AND narrowing composes from the already narrowed child envelope.
    second_extra = {
        "op": "NOT",
        "args": [
            {
                "op": "EQ",
                "args": [
                    {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
                    {"kind": "LITERAL", "type": "STRING", "value": "blocked"},
                ],
            }
        ],
    }
    second_and_expression = _and_expression(and_expression, second_extra)
    second_data_scope = make_data_scope(
        expression=second_and_expression, scope_id="data-scope-child-2"
    )
    second_child_scope = make_scope(
        parent_scope_digest=and_child_verified.scope.digest,
        data_scope=second_data_scope,
        data_scope_digest=second_data_scope["scope_digest"],
        not_after="2026-12-31T12:00:20.000Z",
    )
    second_child = await factory.attenuate(
        and_child_verified,
        {"scope": second_child_scope},
        make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&ds=5"),
        audience=AUDIENCE,
        ttl=25,
        traceparent=TRACEPARENT,
        not_after="2026-12-31T12:00:20.000Z",
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    await _verify(factory, material, second_child, parent=and_child_verified)

    # A parent without DataScope may narrow to any valid DataScope.
    null_parent_compact = await _create(
        factory,
        env,
        identity,
        execution,
        scope=make_scope(not_after="2026-12-31T12:00:50.000Z"),
        not_after="2026-12-31T12:00:50.000Z",
    )
    null_parent = await _verify(factory, material, null_parent_compact)
    narrowed_scope = make_scope(
        parent_scope_digest=null_parent.scope.digest,
        data_scope=data_scope,
        data_scope_digest=data_scope["scope_digest"],
        not_after="2026-12-31T12:00:30.000Z",
    )
    narrowed = await factory.attenuate(
        null_parent,
        {"scope": narrowed_scope},
        make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&ds=6"),
        audience=AUDIENCE,
        ttl=30,
        traceparent=TRACEPARENT,
        not_after="2026-12-31T12:00:30.000Z",
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    await _verify(factory, material, narrowed, parent=null_parent)

    negative_scopes = {
        "changed": make_data_scope(expression=owner_data_scope_literal("u2")),
        "or-wrapped": make_data_scope(
            expression={
                "op": "OR",
                "args": sorted([parent_expression, extra_expression], key=canonicalize),
            }
        ),
        "not-parent": make_data_scope(expression={"op": "NOT", "args": [parent_expression]}),
        "and-missing-parent": make_data_scope(expression=_and_expression(extra_expression)),
        "and-rewritten-parent": make_data_scope(
            expression=_and_expression(owner_data_scope_literal("u9"), extra_expression)
        ),
        "and-not-parent": make_data_scope(
            expression=_and_expression(parent_expression, {"op": "NOT", "args": [parent_expression]})
        ),
        "and-duplicate-parent": make_data_scope(
            expression={"op": "AND", "args": [parent_expression, parent_expression]}
        ),
        "and-unsorted": make_data_scope(
            expression={
                "op": "AND",
                "args": list(reversed(sorted([parent_expression, extra_expression], key=canonicalize))),
            }
        ),
        "and-changed-revision": make_data_scope(
            expression=and_expression, scope_id="data-scope-child-1", policy_revision="13"
        ),
        "and-changed-schema": make_data_scope(
            expression=and_expression,
            scope_id="data-scope-child-1",
            attribute_schema_digest="sha256:" + "6" * 64,
        ),
        "and-changed-scope-id": make_data_scope(
            expression=parent_expression, scope_id="data-scope-other"
        ),
    }
    for name, negative_data_scope in negative_scopes.items():
        negative_scope = make_scope(
            parent_scope_digest=ds_parent.scope.digest,
            data_scope=negative_data_scope,
            data_scope_digest=negative_data_scope["scope_digest"],
            not_after="2026-12-31T12:00:30.000Z",
        )
        with pytest.raises(ContractError) as caught:
            await factory.attenuate(
                ds_parent,
                {"scope": negative_scope},
                make_binding(
                    uri=f"https://api.example.test/v1/documents/document-1?z=1&a=2&neg={name}"
                ),
                audience=AUDIENCE,
                ttl=30,
                traceparent=TRACEPARENT,
                not_after="2026-12-31T12:00:30.000Z",
                deadline=make_deadline(env.clock),
                cancellation=make_cancellation(),
            )
        assert caught.value.error_code == "invalid_request", name
    with pytest.raises(ContractError) as caught:
        await factory.attenuate(
            ds_parent,
            {
                "scope": make_scope(
                    parent_scope_digest=ds_parent.scope.digest,
                    data_scope=None,
                    data_scope_digest=None,
                    not_after="2026-12-31T12:00:30.000Z",
                )
            },
            make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&ds=7"),
            audience=AUDIENCE,
            ttl=30,
            traceparent=TRACEPARENT,
            not_after="2026-12-31T12:00:30.000Z",
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "invalid_request"

    # Parent extensions may be retained unchanged or dropped, never added or modified.
    ext_parent_compact = await _create(
        factory,
        env,
        identity,
        execution,
        extensions={"acme.foundation": {"sequence": "1"}},
    )
    ext_parent = await _verify(factory, material, ext_parent_compact)
    retained = await factory.attenuate(
        ext_parent,
        {
            "scope": make_scope(
                parent_scope_digest=ext_parent.scope.digest,
                not_after="2026-12-31T12:00:30.000Z",
            )
        },
        make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&e=2"),
        audience=AUDIENCE,
        ttl=30,
        traceparent=TRACEPARENT,
        not_after="2026-12-31T12:00:30.000Z",
        extensions={"acme.foundation": {"sequence": "1"}},
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    assert _decode_payload(retained)["extensions"] == {"acme.foundation": {"sequence": "1"}}
    await _verify(factory, material, retained, parent=ext_parent)
    for bad_extensions, code in (
        ({"acme.foundation": {"sequence": "2"}}, "forbidden"),
        ({"other.namespace": {"x": "1"}}, "forbidden"),
        ({"acme.foundation": {"access_token": "x"}}, "invalid_request"),
    ):
        with pytest.raises(ContractError) as caught:
            await factory.attenuate(
                ext_parent,
                {
                    "scope": make_scope(
                        parent_scope_digest=ext_parent.scope.digest,
                        not_after="2026-12-31T12:00:30.000Z",
                    )
                },
                make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&e=3"),
                audience=AUDIENCE,
                ttl=30,
                traceparent=TRACEPARENT,
                not_after="2026-12-31T12:00:30.000Z",
                extensions=bad_extensions,
                deadline=make_deadline(env.clock),
                cancellation=make_cancellation(),
            )
        assert caught.value.error_code == code

    # A continuation may advance identity_revision but never reduce it or change epoch.
    advanced = copy.deepcopy(parent.payload["actor"]["execution"])
    advanced["identity_revision"] = "18"
    advanced_compact = await factory.attenuate(
        parent,
        {
            "scope": make_scope(
                parent_scope_digest=parent.scope.digest,
                not_after="2026-12-31T12:00:30.000Z",
            ),
            "execution": advanced,
        },
        make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&r=2"),
        audience=AUDIENCE,
        ttl=30,
        traceparent=TRACEPARENT,
        not_after="2026-12-31T12:00:30.000Z",
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    advanced_child = await _verify(factory, material, advanced_compact, parent=parent)
    assert advanced_child.payload["identity_revision"] == "18"

    # Delegation depth may only decrease.
    delegation = {
        "root_delegation_id": "delegation-root",
        "leaf_delegation_id": "delegation-leaf",
        "leaf_grant_digest": "sha256:" + "6" * 64,
        "remaining_depth": 2,
        "chain_digest": "sha256:" + "7" * 64,
        "chain_refs": [
            {"delegation_id": "delegation-root", "delegation_revision": "1", "state": "ACTIVE"}
        ],
    }
    del_trust = make_trust_fixture()
    del_material = make_context_material(del_trust.bundle)
    del_factory, del_env, _ = make_factory(trust=del_trust, material=del_material)
    del_principal = make_principal(actor_kind="END_USER")
    del_facts = make_execution_facts(
        principal_digest=principal_context_digest(del_principal),
        session=make_session(),
        delegation=delegation,
    )
    del_assertion = make_actor_assertion(del_trust, principal=del_principal, execution_facts=del_facts)
    del_identity = await IdentityVerifier(clock=ManualClock()).verify(
        ActorAssertionCredential(del_assertion),
        ActorAssertionExpectation(
            expected_issuer=ACTOR_ISSUER,
            expected_audiences=(AUDIENCE,),
            effective_now=EFFECTIVE_NOW,
            trust_material=TrustBundleMaterial(del_trust.bundle, effective_now=EFFECTIVE_NOW),
        ),
        deadline=make_deadline(del_env.clock),
        cancellation=make_cancellation(),
    )
    del_parent_compact = await _create(
        del_factory, del_env, del_identity, del_identity.execution
    )
    del_parent = await _verify(del_factory, del_material, del_parent_compact)
    del_execution = copy.deepcopy(del_parent.payload["actor"]["execution"])
    del_execution["delegation"]["remaining_depth"] = 1
    del_child_compact = await del_factory.attenuate(
        del_parent,
        {
            "scope": make_scope(
                parent_scope_digest=del_parent.scope.digest,
                not_after="2026-12-31T12:00:30.000Z",
            ),
            "execution": del_execution,
        },
        make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&d=2"),
        audience=AUDIENCE,
        ttl=30,
        traceparent=TRACEPARENT,
        not_after="2026-12-31T12:00:30.000Z",
        deadline=make_deadline(del_env.clock),
        cancellation=make_cancellation(),
    )
    del_child = await _verify(del_factory, del_material, del_child_compact, parent=del_parent)
    assert del_child.payload["actor"]["execution"]["delegation"]["remaining_depth"] == 1
    for mutation, code in (
        ({"remaining_depth": 3}, "forbidden"),
        ({"chain_digest": "sha256:" + "8" * 64}, "forbidden"),
    ):
        bad_delegation = copy.deepcopy(del_execution)
        bad_delegation["delegation"].update(mutation)
        with pytest.raises(ContractError) as caught:
            await del_factory.attenuate(
                del_parent,
                {
                    "scope": make_scope(
                        parent_scope_digest=del_parent.scope.digest,
                        not_after="2026-12-31T12:00:30.000Z",
                    ),
                    "execution": bad_delegation,
                },
                make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&d=3"),
                audience=AUDIENCE,
                ttl=30,
                traceparent=TRACEPARENT,
                not_after="2026-12-31T12:00:30.000Z",
                deadline=make_deadline(del_env.clock),
                cancellation=make_cancellation(),
            )
        assert caught.value.error_code == code


@async_test
async def test_attenuate_rejects_expansion_expiry_and_input_tamper() -> None:
    trust, material, factory, env, source, identity, execution = await _caller_setup()
    parent_scope = make_scope(
        not_after="2026-12-31T12:00:40.000Z", field_projection=("title",), approval_required=True
    )
    parent_compact = await _create(
        factory, env, identity, execution, scope=parent_scope, not_after="2026-12-31T12:00:40.000Z"
    )
    parent = await _verify(factory, material, parent_compact)
    base_child = make_scope(
        parent_scope_digest=parent.scope.digest,
        not_after="2026-12-31T12:00:30.000Z",
        field_projection=("title",),
        approval_required=True,
    )

    async def expect(code, reduction, **overrides):
        binding = overrides.pop("binding", None) or make_binding(
            uri="https://api.example.test/v1/documents/document-1?z=1&a=2&c=2"
        )
        values = dict(
            audience=AUDIENCE,
            ttl=30,
            traceparent=TRACEPARENT,
            not_after="2026-12-31T12:00:30.000Z",
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
        values.update(overrides)
        with pytest.raises(ContractError) as caught:
            await factory.attenuate(parent, reduction, binding, **values)
        assert caught.value.error_code == code, reduction
        return caught.value

    def mutated_scope(**changes):
        value = copy.deepcopy(base_child)
        value.update(changes)
        return value

    await expect("invalid_request", {"scope": mutated_scope(action="urn:omni:action:documents:write")})
    await expect("invalid_request", {"scope": mutated_scope(resource_type="urn:omni:resource:documents:folder")})
    await expect(
        "context_mismatch",
        {"scope": mutated_scope(resource={"resource_type": RESOURCE_TYPE, "selector": {"kind": "COLLECTION", "resource_instance_digest": None}})},
    )
    await expect(
        "context_mismatch",
        {"scope": mutated_scope(resource={"resource_type": RESOURCE_TYPE, "selector": {"kind": "INSTANCE", "resource_instance_digest": "sha256:" + "9" * 64}})},
    )
    await expect("invalid_request", {"scope": mutated_scope(operation_digest="sha256:" + "8" * 64)})
    await expect("invalid_request", {"scope": mutated_scope(request_payload_digest="sha256:" + "8" * 64)})
    await expect("invalid_request", {"scope": mutated_scope(resource_attribute_digest="sha256:" + "8" * 64)})
    await expect(
        "invalid_request",
        {"scope": make_scope(parent_scope_digest=parent.scope.digest, field_projection=("title", "owner_id"), not_after="2026-12-31T12:00:30.000Z")},
    )
    await expect(
        "invalid_request",
        {"scope": make_scope(parent_scope_digest=parent.scope.digest, field_projection=None, not_after="2026-12-31T12:00:30.000Z")},
    )
    await expect("invalid_request", {"scope": mutated_scope(effective_freshness_class="PUBLIC_NONSECURITY")})
    await expect("invalid_request", {"scope": mutated_scope(not_after="2026-12-31T12:00:41.000Z")})
    await expect("integrity_error", {"scope": mutated_scope(parent_scope_digest="sha256:" + "1" * 64)})
    await expect("invalid_request", {"scope": mutated_scope(approval_required=False)})
    await expect("forbidden", {"scope": base_child}, not_after="2026-12-31T12:00:45.000Z")
    await expect("forbidden", {"scope": base_child}, ttl=61)
    await expect("forbidden", {"scope": base_child}, audience="https://other.example.test")
    await expect("context_mismatch", {"scope": base_child}, binding=make_binding(operation_digest="sha256:" + "8" * 64, uri="https://api.example.test/v1/documents/document-1?v=x"))
    await expect("invalid_request", {"scope": base_child, "extra": 1})
    await expect("invalid_request", {"execution": "not-an-execution", "scope": base_child})
    await expect("invalid_request", "not-a-reduction")

    # Principal/session/reference/epoch/revision immutability.
    for field, value, code in (
        ("session", make_session(session_id="session-other"), "forbidden"),
        (
            "assertion_reference",
            {
                "actor_issuer": ACTOR_ISSUER,
                "actor_issuer_key_thumbprint": "A" * 43,
                "assertion_digest": "sha256:" + "c" * 64,
            },
            "forbidden",
        ),
        ("identity_epoch", "4", "forbidden"),
        ("identity_revision", "16", "forbidden"),
    ):
        child_execution = copy.deepcopy(parent.payload["actor"]["execution"])
        child_execution[field] = value
        await expect(code, {"scope": base_child, "execution": child_execution})

    # Non-VerifiedContext inputs and malformed expectation objects.
    for forged in ({"payload": {}}, object(), object.__new__(type(parent))):
        with pytest.raises(ContractError) as caught:
            await factory.attenuate(
                forged,
                {"scope": base_child},
                make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&f=2"),
                audience=AUDIENCE,
                ttl=30,
                traceparent=TRACEPARENT,
                not_after="2026-12-31T12:00:30.000Z",
                deadline=make_deadline(env.clock),
                cancellation=make_cancellation(),
            )
        assert caught.value.error_code == "invalid_request"

    # Parent expiry boundaries: not_after equality -> forbidden; exp equality -> unauthenticated.
    env.clock.wall = parse_time("2026-12-31T12:00:40.000Z")
    await expect("forbidden", {"scope": base_child}, deadline=make_deadline(env.clock))
    env.clock.wall = parse_time("2026-12-31T12:01:00.000Z")
    await expect("unauthenticated", {"scope": base_child}, deadline=make_deadline(env.clock))
    env.clock.wall = EFFECTIVE_NOW - timedelta(seconds=1)
    await expect("unauthenticated", {"scope": base_child}, deadline=make_deadline(env.clock))
    env.clock.wall = EFFECTIVE_NOW

    # Deadline and cancellation paths.
    deadline = make_deadline(env.clock, timeout_ms=1)
    env.clock.advance(10)
    try:
        with pytest.raises(ContractError) as caught:
            await factory.attenuate(
                parent,
                {"scope": base_child},
                make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&g=2"),
                audience=AUDIENCE,
                ttl=30,
                traceparent=TRACEPARENT,
                not_after="2026-12-31T12:00:30.000Z",
                deadline=deadline,
                cancellation=make_cancellation(),
            )
        assert caught.value.error_code == "timeout"
    finally:
        env.clock.monotonic_back(10)
        env.clock.wall_back(10)
    cancellation = make_cancellation()
    cancellation.cancel()
    with pytest.raises(ContractError) as caught:
        await factory.attenuate(
            parent,
            {"scope": base_child},
            make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&g=3"),
            audience=AUDIENCE,
            ttl=30,
            traceparent=TRACEPARENT,
            not_after="2026-12-31T12:00:30.000Z",
            deadline=make_deadline(env.clock),
            cancellation=cancellation,
        )
    assert caught.value.error_code == "cancelled"

    # Signing failures during attenuation surface with the port error code.
    env.key_provider.fail_sign = "timeout"
    try:
        with pytest.raises(ContractError) as caught:
            await factory.attenuate(
                parent,
                {"scope": base_child},
                make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&g=4"),
                audience=AUDIENCE,
                ttl=30,
                traceparent=TRACEPARENT,
                not_after="2026-12-31T12:00:30.000Z",
                deadline=make_deadline(env.clock),
                cancellation=make_cancellation(),
            )
        assert caught.value.error_code == "timeout"
    finally:
        env.key_provider.fail_sign = None


@async_test
async def test_attenuate_audience_narrowing_and_hop_limit() -> None:
    second_audience = "https://second.example.test"
    trust = make_trust_fixture()

    def two_audiences(body):
        for item in body["issuer_trusts"]:
            item["audiences"] = [AUDIENCE, second_audience]

    trust = resign_bundle(trust, two_audiences)
    material = make_context_material(trust.bundle)
    factory, env, _ = make_factory(trust=trust, material=material)
    identity = await _caller_identity()
    execution = _caller_execution(identity)
    single_compact = await _create(factory, env, identity, execution)
    single_parent = await _verify(factory, material, single_compact)

    # Widening from a single audience to a different audience is forbidden.
    with pytest.raises(ContractError) as caught:
        await factory.attenuate(
            single_parent,
            {
                "scope": make_scope(
                    parent_scope_digest=single_parent.scope.digest,
                    not_after="2026-12-31T12:00:30.000Z",
                )
            },
            make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&au=2"),
            audience=second_audience,
            ttl=30,
            traceparent=TRACEPARENT,
            not_after="2026-12-31T12:00:30.000Z",
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "forbidden"

    # A parent with two audiences can be narrowed to either allowed audience.
    payload = _decode_payload(single_compact)
    payload["aud"] = [AUDIENCE, second_audience]
    payload["jti"] = "jti_multi_audience_1"
    payload["not_after"] = "2026-12-31T12:00:50.000Z"
    payload["authorization_scope"]["not_after"] = "2026-12-31T12:00:50.000Z"
    payload["authorization_scope"]["parent_scope_digest"] = None
    multi_compact = sign_context_envelope(
        payload, private_key_jwk=trust.workload_private_jwk, kid=trust.workload_kid
    )
    multi_parent = await _verify(factory, material, multi_compact)
    child_scope = make_scope(
        parent_scope_digest=multi_parent.scope.digest,
        not_after="2026-12-31T12:00:30.000Z",
    )
    narrowed = await factory.attenuate(
        multi_parent,
        {"scope": child_scope},
        make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&au=3"),
        audience=second_audience,
        ttl=30,
        traceparent=TRACEPARENT,
        not_after="2026-12-31T12:00:30.000Z",
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    assert _decode_payload(narrowed)["aud"] == second_audience
    narrowed_verified = await _verify(
        factory, material, narrowed, parent=multi_parent, expected_audience=second_audience
    )
    assert narrowed_verified.audience == second_audience
    # A subset audience that the TrustBundle issuer trust does not allow is rejected.
    third_audience = "https://third.example.test"
    third_payload = copy.deepcopy(payload)
    third_payload["aud"] = [AUDIENCE, third_audience]
    third_payload["jti"] = "jti_multi_audience_2"
    third_compact = sign_context_envelope(
        third_payload, private_key_jwk=trust.workload_private_jwk, kid=trust.workload_kid
    )
    third_parent = await _verify(factory, material, third_compact)
    third_child_scope = make_scope(
        parent_scope_digest=third_parent.scope.digest,
        not_after="2026-12-31T12:00:30.000Z",
    )
    with pytest.raises(ContractError) as caught:
        await factory.attenuate(
            third_parent,
            {"scope": third_child_scope},
            make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&au=4"),
            audience=third_audience,
            ttl=30,
            traceparent=TRACEPARENT,
            not_after="2026-12-31T12:00:30.000Z",
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "unauthenticated"

    # 32-hop upper bound: 32 attenuations succeed; the 33rd is rejected.
    chain_trust = make_trust_fixture()
    chain_material = make_context_material(chain_trust.bundle)
    chain_factory, chain_env, _ = make_factory(trust=chain_trust, material=chain_material)
    chain_scope_not_after = "2026-12-31T12:00:50.000Z"
    current = await _verify(
        chain_factory,
        chain_material,
        await _create(
            chain_factory,
            chain_env,
            identity,
            execution,
            scope=make_scope(not_after=chain_scope_not_after),
            not_after=chain_scope_not_after,
            ttl=60,
            traceparent=TRACEPARENT,
        ),
    )
    for hop in range(1, 33):
        next_scope = make_scope(
            parent_scope_digest=current.scope.digest,
            not_after=chain_scope_not_after,
        )
        little = await chain_factory.attenuate(
            current,
            {"scope": next_scope},
            make_binding(uri=f"https://api.example.test/v1/documents/document-1?hop={hop}"),
            audience=AUDIENCE,
            ttl=60,
            traceparent=TRACEPARENT,
            not_after=chain_scope_not_after,
            deadline=make_deadline(chain_env.clock),
            cancellation=make_cancellation(),
        )
        current = await _verify(chain_factory, chain_material, little, parent=current)
        assert current.payload["hop"] == hop
        assert current.payload["jti"] != "jti_" + "0" * 32
    final_scope = make_scope(
        parent_scope_digest=current.scope.digest,
        not_after=chain_scope_not_after,
    )
    with pytest.raises(ContractError) as caught:
        await chain_factory.attenuate(
            current,
            {"scope": final_scope},
            make_binding(uri="https://api.example.test/v1/documents/document-1?hop=33"),
            audience=AUDIENCE,
            ttl=60,
            traceparent=TRACEPARENT,
            not_after=chain_scope_not_after,
            deadline=make_deadline(chain_env.clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "invalid_request"


def test_s04_attenuate_authorization_scope_data_scope_narrowing() -> None:
    arguments = dict(
        effective_action=make_effective_action(),
        resource_descriptor=make_resource_descriptor(),
        declared_fields=("title", "owner_id"),
        expected_resource_instance_digest=INSTANCE_DIGEST,
    )
    parent_expression = owner_data_scope_literal("u1")
    extra_expression = {
        "op": "NE",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "blocked"},
        ],
    }
    parent_data_scope = make_data_scope(expression=parent_expression)
    parent_scope = make_scope(
        data_scope=parent_data_scope,
        data_scope_digest=parent_data_scope["scope_digest"],
        not_after="2026-12-31T12:00:40.000Z",
    )
    parent_digest = authorization_scope_digest(parent_scope, **arguments)

    equal_child = make_scope(
        parent_scope_digest=parent_digest,
        data_scope=parent_data_scope,
        data_scope_digest=parent_data_scope["scope_digest"],
        not_after="2026-12-31T12:00:30.000Z",
    )
    assert attenuate_authorization_scope(parent_scope, equal_child, **arguments).value["data_scope"] == parent_data_scope

    and_data_scope = make_data_scope(
        expression=_and_expression(parent_expression, extra_expression),
        scope_id="data-scope-and-child",
    )
    and_child = make_scope(
        parent_scope_digest=parent_digest,
        data_scope=and_data_scope,
        data_scope_digest=and_data_scope["scope_digest"],
        not_after="2026-12-31T12:00:30.000Z",
    )
    narrowed = attenuate_authorization_scope(parent_scope, and_child, **arguments)
    assert narrowed.value["data_scope"] == and_data_scope

    # Existing refusal paths stay unchanged for non-DataScope fields.
    changed_action = copy.deepcopy(equal_child)
    changed_action["action"] = "urn:omni:action:documents:write"
    with pytest.raises(ContractError) as caught:
        attenuate_authorization_scope(parent_scope, changed_action, **arguments)
    assert caught.value.error_code == "invalid_request"
    changed_operation = copy.deepcopy(equal_child)
    changed_operation["operation_digest"] = "sha256:" + "8" * 64
    with pytest.raises(ContractError) as caught:
        attenuate_authorization_scope(parent_scope, changed_operation, **arguments)
    assert caught.value.error_code == "invalid_request"

    # Parent DataScope null may narrow to any valid DataScope.
    null_parent = make_scope(not_after="2026-12-31T12:00:40.000Z")
    null_parent_digest = authorization_scope_digest(null_parent, **arguments)
    from_null = make_scope(
        parent_scope_digest=null_parent_digest,
        data_scope=parent_data_scope,
        data_scope_digest=parent_data_scope["scope_digest"],
        not_after="2026-12-31T12:00:30.000Z",
    )
    assert attenuate_authorization_scope(null_parent, from_null, **arguments).value["data_scope"] == parent_data_scope

    for expression in (
        {"op": "OR", "args": sorted([parent_expression, extra_expression], key=canonicalize)},
        {"op": "NOT", "args": [parent_expression]},
        _and_expression(owner_data_scope_literal("u2"), extra_expression),
    ):
        negative_scope = make_scope(
            parent_scope_digest=parent_digest,
            data_scope=make_data_scope(expression=expression),
            data_scope_digest=None,
            not_after="2026-12-31T12:00:30.000Z",
        )
        negative_scope["data_scope_digest"] = negative_scope["data_scope"]["scope_digest"]
        with pytest.raises(ContractError) as caught:
            attenuate_authorization_scope(parent_scope, negative_scope, **arguments)
        assert caught.value.error_code == "invalid_request"
