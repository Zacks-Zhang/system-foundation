from __future__ import annotations

import asyncio
import base64
import copy
import functools
import hashlib
import inspect
import json
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from foundation_sdk import (
    ContractError,
    InMemoryReplayStore,
    PortBinding,
    canonicalize,
    parse_time,
    raw_envelope_digest,
    sign_context_envelope,
)
from foundation_sdk import VerifiedContext
from foundation_sdk.runtime import ContextVerifyExpectation, ReplayGuard, ReplayReceipt

from .fs02_support import (
    AUDIENCE,
    EFFECTIVE_NOW,
    TOKEN_NOW,
    WORKLOAD_ID,
    WORKLOAD_ISSUER,
    ManualClock,
    ScriptedMappingSource,
    StaticJwksFetcher,
    SqliteReplayStore,
    execution_from_facts,
    load_core_fixture,
    load_oidc_fixture,
    make_binding,
    make_cancellation,
    make_context_material,
    make_deadline,
    make_execution_facts,
    make_factory,
    make_mapping,
    make_oidc_config,
    make_scope,
    make_trust_fixture,
    replay_subprocess_probe,
    verify_actor_identity,
)
from foundation_sdk.runtime import IdentityVerifier, OidcCredential, OidcIdentityExpectation

TESTS_DIR = Path(__file__).resolve().parents[1]
NAMESPACE = "context_envelope_jti"
OWNER_DOMAIN = "omni.foundation.replay-owner.v1"


def async_test(function):
    @functools.wraps(function)
    def run(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return run


def _owner_key(iss: str, aud: str, jti: str) -> str:
    digest = hashlib.sha256(
        OWNER_DOMAIN.encode("ascii") + b"\x00" + canonicalize([iss, aud, jti])
    ).digest()
    return f"{OWNER_DOMAIN}:" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _decode_payload(compact: str) -> dict:
    middle = compact.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(middle + "=" * (-len(middle) % 4)))


async def _caller_identity():
    fixture = load_oidc_fixture()
    core = load_core_fixture()
    config = make_oidc_config(f"{fixture['issuer']}/protocol/openid-connect/certs")
    clock = ManualClock()
    clock.wall = TOKEN_NOW
    verifier = IdentityVerifier(
        clock=clock, jwks_fetcher=StaticJwksFetcher(fixture["jwks"]), oidc_configs=(config,)
    )
    return await verifier.verify(
        OidcCredential(fixture["tokens"]["caller_only"]["credential"]),
        OidcIdentityExpectation(
            issuer=config.issuer,
            audience=config.allowed_audiences[0],
            tenant_id="tenant-foundation",
            expected_actor_kind="CALLER_ONLY",
            effective_now=TOKEN_NOW,
            mapping_source=ScriptedMappingSource(
                make_mapping(
                    principal=core["principal_contexts"]["caller_only"],
                    principal_digest=core["principal_digests"]["caller_only"],
                )
            ),
        ),
        deadline=make_deadline(clock),
        cancellation=make_cancellation(),
    )


def _caller_execution(identity) -> dict:
    return execution_from_facts(
        make_execution_facts(
            principal_digest=identity.principal_digest,
            session=None,
            identity_revision=identity.identity_revision,
            identity_epoch=identity.identity_epoch,
        ),
        None,
    )


async def _protected_context(
    *,
    trust=None,
    effective_category: str = "LOCAL_READ",
    scope_freshness: str | None = None,
    approval_required: bool | None = None,
    not_after: str = "2026-12-31T12:00:40.000Z",
    ttl: int = 60,
    jti: str | None = None,
    binding_uri: str = "https://api.example.test/v1/documents/document-1?z=1&a=2",
):
    trust = trust or make_trust_fixture()
    material = make_context_material(trust.bundle, effective_category=effective_category)
    factory, env, _ = make_factory(trust=trust, material=material)
    identity = await _caller_identity()
    execution = _caller_execution(identity)
    freshness = scope_freshness or effective_category
    approval = (
        effective_category == "CRITICAL_APPROVAL" if approval_required is None else approval_required
    )
    scope = make_scope(
        freshness_class=freshness,
        approval_required=approval,
        not_after=not_after,
    )
    binding = make_binding(uri=binding_uri)
    compact = await factory.create(
        identity,
        execution,
        scope,
        binding,
        audience=AUDIENCE,
        ttl=ttl,
        traceparent="00-" + "1" * 32 + "-" + "2" * 16 + "-01",
        not_after=not_after,
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    if jti is not None:
        payload = _decode_payload(compact)
        payload["jti"] = jti
        compact = sign_context_envelope(
            payload,
            private_key_jwk=trust.workload_private_jwk,
            kid=trust.workload_kid,
        )
    context = factory.verify(
        compact,
        ContextVerifyExpectation(
            material=material,
            expected_issuer=WORKLOAD_ISSUER,
            expected_workload_id=WORKLOAD_ID,
            expected_audience=AUDIENCE,
            effective_now=EFFECTIVE_NOW,
        ),
    )
    return trust, material, env, context


def _payload_for_probe(env, context, db_path: Path) -> dict:
    key = _owner_key(context.payload["iss"], context.audience, context.payload["jti"])
    ttl_seconds = (context.expires_at - EFFECTIVE_NOW).total_seconds() + 120.0
    return {
        "db_path": str(db_path),
        "binding": [env.binding.trust_domain, env.binding.service_id, env.binding.workload_id],
        "namespace": NAMESPACE,
        "key": key,
        "binding_digest": context.request_binding_digest,
        "ttl_seconds": ttl_seconds,
    }


@async_test
async def test_replay_guard_consumes_protected_classes_with_exact_receipt(tmp_path: Path) -> None:
    assert _owner_key(WORKLOAD_ISSUER, AUDIENCE, "context-request-one") == (
        "omni.foundation.replay-owner.v1:VKSqI2KrxwcLMiw7aHaaQrn50te4S8wD6Ak0LUX-6tE"
    )
    pinned = _owner_key(WORKLOAD_ISSUER, AUDIENCE, "context-request-one")
    assert len(pinned) <= 512 and "\x00" not in pinned

    for category in ("LOCAL_READ", "LOCAL_WRITE", "FRESH_SENSITIVE", "CRITICAL_APPROVAL"):
        trust, material, env, context = await _protected_context(effective_category=category)
        db = tmp_path / f"{category.lower()}.sqlite"
        store = SqliteReplayStore(db, binding=env.binding)
        guard = ReplayGuard(store, binding=env.binding, clock=env.clock)
        receipt = await guard.consume(
            context,
            context.request_binding,
            effective_now=EFFECTIVE_NOW,
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
        assert isinstance(receipt, ReplayReceipt)
        assert receipt.iss == WORKLOAD_ISSUER
        assert receipt.aud == AUDIENCE
        assert receipt.jti == context.payload["jti"]
        assert receipt.request_binding_digest == context.request_binding_digest
        assert receipt.first_consumed_at == "2026-12-31T12:00:00.000Z"
        assert receipt.expires_at == "2026-12-31T12:01:00.000Z"
        assert receipt.retain_until == "2026-12-31T12:03:00.000Z"
        assert receipt.as_dict() == {
            "iss": receipt.iss,
            "aud": receipt.aud,
            "jti": receipt.jti,
            "request_binding_digest": receipt.request_binding_digest,
            "first_consumed_at": receipt.first_consumed_at,
            "expires_at": receipt.expires_at,
            "retain_until": receipt.retain_until,
        }
        assert len(store.calls) == 1
        call = store.calls[0]
        assert call["namespace"] == NAMESPACE
        assert call["key"] == _owner_key(WORKLOAD_ISSUER, AUDIENCE, context.payload["jti"])
        assert call["binding_digest"] == context.request_binding_digest
        assert call["ttl_seconds"] == (context.expires_at - EFFECTIVE_NOW).total_seconds() + 120.0
        assert store.rows() == [
            (NAMESPACE, call["key"], context.request_binding_digest, call["ttl_seconds"])
        ]

        # Replay of the same jti/binding fails closed.
        with pytest.raises(ContractError) as caught:
            await guard.consume(
                context,
                context.request_binding,
                effective_now=EFFECTIVE_NOW,
                deadline=make_deadline(env.clock),
                cancellation=make_cancellation(),
            )
        assert caught.value.error_code == "replay_detected"
        # A restarted adapter on the same persistent file still rejects.
        restarted_store = SqliteReplayStore(db, binding=env.binding)
        restarted_guard = ReplayGuard(restarted_store, binding=env.binding, clock=env.clock)
        with pytest.raises(ContractError) as caught:
            await restarted_guard.consume(
                context,
                context.request_binding,
                effective_now=EFFECTIVE_NOW,
                deadline=make_deadline(env.clock),
                cancellation=make_cancellation(),
            )
        assert caught.value.error_code == "replay_detected"

    # Business retries use a fresh jti and a different physical request binding;
    # both are NEW while the same operation digest is retained.
    trust, material, env, context_a = await _protected_context()
    db = tmp_path / "retry.sqlite"
    store = SqliteReplayStore(db, binding=env.binding)
    guard = ReplayGuard(store, binding=env.binding, clock=env.clock)
    receipt_a = await guard.consume(
        context_a,
        context_a.request_binding,
        effective_now=EFFECTIVE_NOW,
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    assert receipt_a is not None
    # Build a second physical retry with a new binding/jti through the factory.
    material_b = make_context_material(trust.bundle)
    factory_b, env_b, _ = make_factory(trust=trust, material=material_b)
    identity = await _caller_identity()
    execution = _caller_execution(identity)
    scope_b = make_scope(not_after="2026-12-31T12:00:40.000Z")
    compact_b = await factory_b.create(
        identity,
        execution,
        scope_b,
        make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&retry=2"),
        audience=AUDIENCE,
        ttl=60,
        traceparent="00-" + "1" * 32 + "-" + "2" * 16 + "-01",
        not_after="2026-12-31T12:00:40.000Z",
        deadline=make_deadline(env_b.clock),
        cancellation=make_cancellation(),
    )
    context_b = factory_b.verify(
        compact_b,
        ContextVerifyExpectation(
            material=material_b,
            expected_issuer=WORKLOAD_ISSUER,
            expected_workload_id=WORKLOAD_ID,
            expected_audience=AUDIENCE,
            effective_now=EFFECTIVE_NOW,
        ),
    )
    assert context_b.payload["jti"] != context_a.payload["jti"]
    receipt_b = await guard.consume(
        context_b,
        context_b.request_binding,
        effective_now=EFFECTIVE_NOW,
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    assert receipt_b is not None and receipt_b.jti != receipt_a.jti
    assert len(store.rows()) == 2


@async_test
async def test_public_exemption_requires_all_verified_conditions(tmp_path: Path) -> None:
    # All PUBLIC_NONSECURITY facts hold: no store write, None receipt.
    trust = make_trust_fixture()
    public_material = make_context_material(trust.bundle, effective_category="PUBLIC_NONSECURITY")
    factory, env, _ = make_factory(trust=trust, material=public_material)
    identity = await _caller_identity()
    execution = _caller_execution(identity)
    public_scope = make_scope(
        freshness_class="PUBLIC_NONSECURITY",
        approval_required=False,
        not_after="2026-12-31T12:00:40.000Z",
    )
    compact = await factory.create(
        identity,
        execution,
        public_scope,
        make_binding(),
        audience=AUDIENCE,
        ttl=60,
        traceparent="00-" + "1" * 32 + "-" + "2" * 16 + "-01",
        not_after="2026-12-31T12:00:40.000Z",
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    public_context = factory.verify(
        compact,
        ContextVerifyExpectation(
            material=public_material,
            expected_issuer=WORKLOAD_ISSUER,
            expected_workload_id=WORKLOAD_ID,
            expected_audience=AUDIENCE,
            effective_now=EFFECTIVE_NOW,
        ),
    )
    store = SqliteReplayStore(tmp_path / "public.sqlite", binding=env.binding)
    guard = ReplayGuard(store, binding=env.binding, clock=env.clock)
    result = await guard.consume(
        public_context,
        public_context.request_binding,
        effective_now=EFFECTIVE_NOW,
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    assert result is None
    assert store.calls == []
    assert store.rows() == []
    # A second call still performs no store work.
    assert (
        await guard.consume(
            public_context,
            public_context.request_binding,
            effective_now=EFFECTIVE_NOW,
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
        is None
    )
    assert store.calls == []

    # LOCAL_READ scope is never exempt even when the effective category is PUBLIC.
    _, _, env2, local_read_context = await _protected_context(
        trust=trust,
        effective_category="PUBLIC_NONSECURITY",
        scope_freshness="LOCAL_READ",
        approval_required=False,
        not_after="2026-12-31T12:00:40.000Z",
    )
    store2 = SqliteReplayStore(tmp_path / "local-read.sqlite", binding=env2.binding)
    guard2 = ReplayGuard(store2, binding=env2.binding, clock=env2.clock)
    receipt = await guard2.consume(
        local_read_context,
        local_read_context.request_binding,
        effective_now=EFFECTIVE_NOW,
        deadline=make_deadline(env2.clock),
        cancellation=make_cancellation(),
    )
    assert receipt is not None and len(store2.calls) == 1

    # An END_USER context with session/assertion reference is never PUBLIC-exempt.
    actor_trust = make_trust_fixture()
    actor_material = make_context_material(
        actor_trust.bundle, effective_category="PUBLIC_NONSECURITY"
    )
    actor_factory, actor_env, _ = make_factory(trust=actor_trust, material=actor_material)
    actor_identity, _, _ = await verify_actor_identity(actor_trust)
    actor_compact = await actor_factory.create(
        actor_identity,
        actor_identity.execution,
        make_scope(
            freshness_class="PUBLIC_NONSECURITY",
            approval_required=False,
            not_after="2026-12-31T12:00:40.000Z",
        ),
        make_binding(),
        audience=AUDIENCE,
        ttl=60,
        traceparent="00-" + "1" * 32 + "-" + "2" * 16 + "-01",
        not_after="2026-12-31T12:00:40.000Z",
        deadline=make_deadline(actor_env.clock),
        cancellation=make_cancellation(),
    )
    actor_context = actor_factory.verify(
        actor_compact,
        ContextVerifyExpectation(
            material=actor_material,
            expected_issuer=WORKLOAD_ISSUER,
            expected_workload_id=WORKLOAD_ID,
            expected_audience=AUDIENCE,
            effective_now=EFFECTIVE_NOW,
        ),
    )
    actor_store = SqliteReplayStore(tmp_path / "end-user-public.sqlite", binding=actor_env.binding)
    actor_guard = ReplayGuard(actor_store, binding=actor_env.binding, clock=actor_env.clock)
    actor_receipt = await actor_guard.consume(
        actor_context,
        actor_context.request_binding,
        effective_now=EFFECTIVE_NOW,
        deadline=make_deadline(actor_env.clock),
        cancellation=make_cancellation(),
    )
    assert actor_receipt is not None and len(actor_store.calls) == 1

    # There is no caller exemption parameter on the public API.
    parameters = list(inspect.signature(ReplayGuard.consume).parameters)
    assert parameters == ["self", "context", "binding", "effective_now", "deadline", "cancellation"]
    assert set(inspect.signature(ReplayGuard.__init__).parameters) == {
        "self",
        "store",
        "binding",
        "clock",
    }


@async_test
async def test_conflict_replay_and_binding_mismatch(tmp_path: Path) -> None:
    trust, material, env, first = await _protected_context(
        jti="context_shared_jti", binding_uri="https://api.example.test/v1/documents/document-1?z=1&a=2"
    )
    factory2, env2, _ = make_factory(trust=trust, material=material)
    identity = await _caller_identity()
    execution = _caller_execution(identity)
    second_compact = await factory2.create(
        identity,
        execution,
        make_scope(not_after="2026-12-31T12:00:40.000Z"),
        make_binding(uri="https://api.example.test/v1/documents/document-1?z=1&a=2&conflict=2"),
        audience=AUDIENCE,
        ttl=60,
        traceparent="00-" + "1" * 32 + "-" + "2" * 16 + "-01",
        not_after="2026-12-31T12:00:40.000Z",
        deadline=make_deadline(env2.clock),
        cancellation=make_cancellation(),
    )
    payload = _decode_payload(second_compact)
    payload["jti"] = "context_shared_jti"
    second_compact = sign_context_envelope(
        payload,
        private_key_jwk=trust.workload_private_jwk,
        kid=trust.workload_kid,
    )
    second = factory2.verify(
        second_compact,
        ContextVerifyExpectation(
            material=material,
            expected_issuer=WORKLOAD_ISSUER,
            expected_workload_id=WORKLOAD_ID,
            expected_audience=AUDIENCE,
            effective_now=EFFECTIVE_NOW,
        ),
    )
    assert first.payload["jti"] == second.payload["jti"] == "context_shared_jti"
    assert first.request_binding_digest != second.request_binding_digest

    db = tmp_path / "conflict.sqlite"
    store = SqliteReplayStore(db, binding=env.binding)
    guard = ReplayGuard(store, binding=env.binding, clock=env.clock)
    receipt = await guard.consume(
        first,
        first.request_binding,
        effective_now=EFFECTIVE_NOW,
        deadline=make_deadline(env.clock),
        cancellation=make_cancellation(),
    )
    assert receipt is not None
    with pytest.raises(ContractError) as caught:
        await guard.consume(
            second,
            second.request_binding,
            effective_now=EFFECTIVE_NOW,
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "replay_conflict"
    with pytest.raises(ContractError) as caught:
        await guard.consume(
            first,
            first.request_binding,
            effective_now=EFFECTIVE_NOW,
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "replay_detected"
    assert len(store.rows()) == 1

    # A different RequestBinding for the verified context is context_mismatch before the store.
    mismatch_binding = make_binding(uri="https://api.example.test/v1/documents/document-1?other=1")
    before = len(store.calls)
    with pytest.raises(ContractError) as caught:
        await guard.consume(
            first,
            mismatch_binding,
            effective_now=EFFECTIVE_NOW,
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "context_mismatch"
    assert len(store.calls) == before

    bad_binding = make_binding()
    bad_binding["uri"] = "not-a-uri"
    with pytest.raises(ContractError) as caught:
        await guard.consume(
            first,
            bad_binding,
            effective_now=EFFECTIVE_NOW,
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "invalid_request"

    # Raw dicts and forged VerifiedContext instances are rejected.
    for forged in ({"payload": {}}, object(), object.__new__(VerifiedContext)):
        with pytest.raises(ContractError) as caught:
            await guard.consume(
                forged,
                first.request_binding,
                effective_now=EFFECTIVE_NOW,
                deadline=make_deadline(env.clock),
                cancellation=make_cancellation(),
            )
        assert caught.value.error_code == "invalid_request"


@async_test
async def test_time_window_deadline_and_cancellation_checks(tmp_path: Path) -> None:
    trust, material, env, context = await _protected_context(
        not_after="2026-12-31T12:00:40.000Z", ttl=60
    )
    store = SqliteReplayStore(tmp_path / "time.sqlite", binding=env.binding)
    guard = ReplayGuard(store, binding=env.binding, clock=env.clock)

    async def consume(now, *, deadline=None, cancellation=None, ctx=None, binding=None):
        return await guard.consume(
            context if ctx is None else ctx,
            context.request_binding if binding is None else binding,
            effective_now=now,
            deadline=deadline or make_deadline(env.clock),
            cancellation=cancellation or make_cancellation(),
        )

    with pytest.raises(ContractError) as caught:
        await consume(parse_time("2026-12-31T12:00:40.000Z"))
    assert caught.value.error_code == "forbidden"
    with pytest.raises(ContractError) as caught:
        await consume(parse_time("2026-12-31T12:01:00.000Z"))
    assert caught.value.error_code == "unauthenticated"
    with pytest.raises(ContractError) as caught:
        await consume(parse_time("2026-12-31T11:59:59.000Z"))
    assert caught.value.error_code == "unauthenticated"
    with pytest.raises(ContractError) as caught:
        await consume("2026-12-31T12:00:00.000Z")
    assert caught.value.error_code == "invalid_request"
    assert store.calls == []

    # nbf check: verify without time enforcement, then consume before nbf.
    early = parse_time("2026-12-31T11:59:30.000Z")
    factory_obj, env_obj, _ = make_factory(trust=trust, material=material)
    identity = await _caller_identity()
    execution = _caller_execution(identity)
    compact = await factory_obj.create(
        identity,
        execution,
        make_scope(not_after="2026-12-31T12:00:40.000Z"),
        make_binding(),
        audience=AUDIENCE,
        ttl=60,
        traceparent="00-" + "1" * 32 + "-" + "2" * 16 + "-01",
        not_after="2026-12-31T12:00:40.000Z",
        deadline=make_deadline(env_obj.clock),
        cancellation=make_cancellation(),
    )
    not_yet_valid = factory_obj.verify(
        compact,
        ContextVerifyExpectation(
            material=material,
            expected_issuer=WORKLOAD_ISSUER,
            expected_workload_id=WORKLOAD_ID,
            expected_audience=AUDIENCE,
            effective_now=early,
            enforce_time=False,
        ),
    )
    with pytest.raises(ContractError) as caught:
        await consume(early, ctx=not_yet_valid)
    assert caught.value.error_code == "unauthenticated"

    # Deadline expiry and cancellation fail closed.
    deadline = make_deadline(env.clock, timeout_ms=1)
    env.clock.advance(10)
    try:
        with pytest.raises(ContractError) as caught:
            await consume(EFFECTIVE_NOW, deadline=deadline)
        assert caught.value.error_code == "timeout"
    finally:
        env.clock.monotonic_back(10)
        env.clock.wall_back(10)
    cancellation = make_cancellation()
    cancellation.cancel()
    with pytest.raises(ContractError) as caught:
        await consume(EFFECTIVE_NOW, cancellation=cancellation)
    assert caught.value.error_code == "cancelled"
    with pytest.raises(ContractError) as caught:
        await guard.consume(
            context,
            context.request_binding,
            effective_now=EFFECTIVE_NOW,
            deadline="deadline",  # type: ignore[arg-type]
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "invalid_request"
    with pytest.raises(ContractError) as caught:
        await guard.consume(
            context,
            context.request_binding,
            effective_now=EFFECTIVE_NOW,
            deadline=make_deadline(env.clock),
            cancellation="cancel",  # type: ignore[arg-type]
        )
    assert caught.value.error_code == "invalid_request"

    # The protected context remains consumable at a valid time afterwards.
    receipt = await consume(parse_time("2026-12-31T12:00:39.999Z"))
    assert receipt is not None


@async_test
async def test_persistent_store_cross_instance_and_cross_process(tmp_path: Path) -> None:
    trust, material, env, context = await _protected_context()
    db = tmp_path / "shared-replay.sqlite"
    store_a = SqliteReplayStore(db, binding=env.binding)
    store_b = SqliteReplayStore(db, binding=env.binding)
    guard_a = ReplayGuard(store_a, binding=env.binding, clock=env.clock)
    guard_b = ReplayGuard(store_b, binding=env.binding, clock=env.clock)
    payload = _payload_for_probe(env, context, db)

    # Fresh process consumes the key first.
    probe_new = subprocess.run(
        [sys.executable, "-c", replay_subprocess_probe(), str(TESTS_DIR), json.dumps(payload)],
        capture_output=True,
        text=True,
        check=False,
        env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
    )
    assert probe_new.returncode == 0, probe_new.stderr
    assert json.loads(probe_new.stdout.strip()) == {"ok": True, "disposition": "new"}
    assert len(store_a.rows()) == 1

    # The in-process adapter sees the cross-process consumption and rejects the replay.
    with pytest.raises(ContractError) as caught:
        await guard_a.consume(
            context,
            context.request_binding,
            effective_now=EFFECTIVE_NOW,
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "replay_detected"
    with pytest.raises(ContractError) as caught:
        await guard_b.consume(
            context,
            context.request_binding,
            effective_now=EFFECTIVE_NOW,
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "replay_detected"

    # Process B consumes a fresh context; the second in-process instance rejects it.
    _, _, env2, fresh = await _protected_context()
    fresh_payload = _payload_for_probe(env2, fresh, db)
    probe_fresh = subprocess.run(
        [sys.executable, "-c", replay_subprocess_probe(), str(TESTS_DIR), json.dumps(fresh_payload)],
        capture_output=True,
        text=True,
        check=False,
        env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
    )
    assert probe_fresh.returncode == 0, probe_fresh.stderr
    assert json.loads(probe_fresh.stdout.strip()) == {"ok": True, "disposition": "new"}
    with pytest.raises(ContractError) as caught:
        await guard_b.consume(
            fresh,
            fresh.request_binding,
            effective_now=EFFECTIVE_NOW,
            deadline=make_deadline(env2.clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "replay_detected"
    # Same-process new adapter instance also rejects (restart simulation).
    restarted = ReplayGuard(
        SqliteReplayStore(db, binding=env.binding), binding=env.binding, clock=env.clock
    )
    with pytest.raises(ContractError) as caught:
        await restarted.consume(
            context,
            context.request_binding,
            effective_now=EFFECTIVE_NOW,
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "replay_detected"


@async_test
async def test_store_failures_and_configuration_fail_closed(tmp_path: Path) -> None:
    trust, material, env, context = await _protected_context()

    async def run_with(store):
        guard = ReplayGuard(store, binding=env.binding, clock=env.clock)
        with pytest.raises(ContractError) as caught:
            await guard.consume(
                context,
                context.request_binding,
                effective_now=EFFECTIVE_NOW,
                deadline=make_deadline(env.clock),
                cancellation=make_cancellation(),
            )
        return caught.value.error_code

    assert (
        await run_with(
            SqliteReplayStore(tmp_path / "unavailable.sqlite", binding=env.binding, unavailable=True)
        )
        == "unavailable"
    )
    assert (
        await run_with(SqliteReplayStore(tmp_path / "timeout.sqlite", binding=env.binding, timeout=True))
        == "timeout"
    )
    assert (
        await run_with(SqliteReplayStore(tmp_path / "error.sqlite", binding=env.binding, error=True))
        == "unavailable"
    )
    assert (
        await run_with(
            SqliteReplayStore(
                tmp_path / "regress.sqlite", binding=env.binding, clock=env.clock, mono_back_ms=100
            )
        )
        == "clock_regression"
    )
    env.clock.mono += 100 * 1_000_000

    class WeirdStore:
        def __init__(self, binding):
            self.binding = binding
            self.production_backed = False
            self.persistent_cross_instance = True
            self.atomic = True
            self.calls = 0

        async def consume(self, namespace, key, binding_digest, ttl, *, deadline, cancellation):
            self.calls += 1
            return "unexpected"

    weird = WeirdStore(env.binding)
    assert await run_with(weird) == "integrity_error"
    assert weird.calls == 1

    class ForbiddenStore(WeirdStore):
        async def consume(self, namespace, key, binding_digest, ttl, *, deadline, cancellation):
            self.calls += 1
            raise ContractError("forbidden", "store policy denied")

    assert await run_with(ForbiddenStore(env.binding)) == "forbidden"

    # Cancellation during a slow store call is observed after the port returns.
    slow = SqliteReplayStore(tmp_path / "slow.sqlite", binding=env.binding, delay_seconds=0.2)
    slow_guard = ReplayGuard(slow, binding=env.binding, clock=env.clock)
    cancellation = make_cancellation()
    task = asyncio.create_task(
        slow_guard.consume(
            context,
            context.request_binding,
            effective_now=EFFECTIVE_NOW,
            deadline=make_deadline(env.clock),
            cancellation=cancellation,
        )
    )
    await asyncio.sleep(0.02)
    cancellation.cancel("test")
    with pytest.raises(ContractError) as caught:
        await task
    assert caught.value.error_code == "cancelled"
    assert slow.rows() == []

    # A store whose binding drifts after construction is rejected.
    drifting = SqliteReplayStore(tmp_path / "drifting.sqlite", binding=env.binding)
    guard = ReplayGuard(drifting, binding=env.binding, clock=env.clock)
    drifting.binding = PortBinding(env.binding.trust_domain, env.binding.service_id, "other_workload")
    with pytest.raises(ContractError) as caught:
        await guard.consume(
            context,
            context.request_binding,
            effective_now=EFFECTIVE_NOW,
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )
    assert caught.value.error_code == "invalid_request"

    # Constructor validation: binding mismatch, malformed store, S04 store confusion.
    other_binding = PortBinding(env.binding.trust_domain, env.binding.service_id, "other_workload")
    with pytest.raises(ContractError) as caught:
        ReplayGuard(SqliteReplayStore(tmp_path / "binding.sqlite", binding=env.binding), binding=other_binding, clock=env.clock)
    assert caught.value.error_code == "invalid_request"
    with pytest.raises(ContractError) as caught:
        ReplayGuard(object(), binding=env.binding, clock=env.clock)  # type: ignore[arg-type]
    assert caught.value.error_code == "invalid_request"
    with pytest.raises(ContractError) as caught:
        ReplayGuard(SqliteReplayStore(tmp_path / "binding2.sqlite", binding=env.binding), binding="binding", clock=env.clock)  # type: ignore[arg-type]
    assert caught.value.error_code == "invalid_request"
    with pytest.raises(ContractError) as caught:
        ReplayGuard(
            SqliteReplayStore(tmp_path / "binding3.sqlite", binding=env.binding),
            binding=env.binding,
            clock=object(),  # type: ignore[arg-type]
        )
    assert caught.value.error_code == "invalid_request"
    # The S04 synchronous InMemoryReplayStore cannot be mixed into the FS-02 guard.
    with pytest.raises(ContractError) as caught:
        ReplayGuard(InMemoryReplayStore(), binding=env.binding, clock=env.clock)  # type: ignore[arg-type]
    assert caught.value.error_code == "invalid_request"

    # No fallback memory state: rows remain empty after every failure path.
    assert SqliteReplayStore(tmp_path / "unavailable.sqlite", binding=env.binding).rows() == []
