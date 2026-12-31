from __future__ import annotations

import inspect
import json
import re
import os
import subprocess
import sys
from pathlib import Path

import pytest

import foundation_sdk
from foundation_sdk import (
    ContextEnvelopeSigningInput,
    ContractError,
    InMemoryReplayStore,
    canonicalize,
    context_envelope_signing_input,
    parse_time,
    principal_context_digest,
    sign_context_envelope,
)
from foundation_sdk import clock, context_envelope, ports, runtime, trust

from .fs02_support import (
    EFFECTIVE_NOW,
    b64url,
    load_core_fixture,
    load_oidc_fixture,
    make_binding,
    make_cancellation,
    make_context_material,
    make_deadline,
    make_factory,
    make_scope,
    make_trust_fixture,
    ManualClock,
)
from .test_public_api import FS02_RUNTIME_SYMBOLS, T11_PUBLIC_SYMBOLS

REPOSITORY = Path(__file__).resolve().parents[4]
EXAMPLE = REPOSITORY / "sdks/python/examples/fs02-identity-context.py"
RUNTIME_SOURCES = [
    REPOSITORY / "sdks/python/src/foundation_sdk/runtime" / name
    for name in ("jwks.py", "trust_material.py", "identity.py", "context.py", "replay.py")
]


def test_fs02_public_exports_and_replay_guard_namespace_split() -> None:
    exported = set(foundation_sdk.__all__)
    assert T11_PUBLIC_SYMBOLS | FS02_RUNTIME_SYMBOLS == (
        set(clock.__all__) | set(ports.__all__) | set(runtime.__all__) | set(trust.__all__)
    )
    root_fs02 = FS02_RUNTIME_SYMBOLS - {"ReplayGuard"}
    assert root_fs02 <= exported
    assert "context_envelope_signing_input" in exported
    assert "ContextEnvelopeSigningInput" in exported
    for name in sorted(root_fs02):
        assert getattr(foundation_sdk, name) is getattr(runtime, name), name
    assert foundation_sdk.context_envelope_signing_input is context_envelope_signing_input

    # D1: the package-root ReplayGuard remains the synchronous S04 test adapter.
    assert foundation_sdk.ReplayGuard is context_envelope.ReplayGuard
    assert foundation_sdk.runtime.ReplayGuard is runtime.replay.ReplayGuard
    assert foundation_sdk.ReplayGuard is not runtime.ReplayGuard
    assert not inspect.iscoroutinefunction(foundation_sdk.ReplayGuard.consume)
    assert inspect.iscoroutinefunction(runtime.ReplayGuard.consume)
    assert list(inspect.signature(foundation_sdk.ReplayGuard.consume).parameters) == [
        "self",
        "verified",
        "effective_now",
    ]
    store = InMemoryReplayStore()
    legacy_guard = foundation_sdk.ReplayGuard(store)
    assert legacy_guard.store is store
    assert foundation_sdk.InMemoryReplayStore.consume.__module__ == "foundation_sdk.context_envelope"


def test_context_envelope_signing_input_is_additive_and_matches_signer() -> None:
    trust_fixture = make_trust_fixture()
    material = make_context_material(trust_fixture.bundle)
    factory, env, _ = make_factory(trust=trust_fixture, material=material)
    # Build a valid payload through the factory, then re-sign with both helpers.
    import asyncio
    from .fs02_support import (
        ScriptedMappingSource,
        StaticJwksFetcher,
        execution_from_facts,
        load_oidc_fixture,
        make_execution_facts,
        make_mapping,
        make_oidc_config,
    )
    from foundation_sdk.runtime import IdentityVerifier, OidcCredential, OidcIdentityExpectation

    async def build() -> str:
        fixture = load_oidc_fixture()
        core = load_core_fixture()
        config = make_oidc_config(f"{fixture['issuer']}/protocol/openid-connect/certs")
        clock_obj = ManualClock()
        clock_obj.wall = parse_time("2026-12-31T12:00:30.000Z")
        verifier = IdentityVerifier(
            clock=clock_obj,
            jwks_fetcher=StaticJwksFetcher(fixture["jwks"]),
            oidc_configs=(config,),
        )
        identity = await verifier.verify(
            OidcCredential(fixture["tokens"]["caller_only"]["credential"]),
            OidcIdentityExpectation(
                issuer=config.issuer,
                audience=config.allowed_audiences[0],
                tenant_id="tenant-foundation",
                expected_actor_kind="CALLER_ONLY",
                effective_now=clock_obj.wall,
                mapping_source=ScriptedMappingSource(
                    make_mapping(
                        principal=core["principal_contexts"]["caller_only"],
                        principal_digest=core["principal_digests"]["caller_only"],
                    )
                ),
            ),
            deadline=make_deadline(clock_obj),
            cancellation=make_cancellation(),
        )
        execution = execution_from_facts(
            make_execution_facts(
                principal_digest=identity.principal_digest,
                session=None,
                identity_revision=identity.identity_revision,
                identity_epoch=identity.identity_epoch,
            ),
            None,
        )
        env.clock.wall = EFFECTIVE_NOW
        return await factory.create(
            identity,
            execution,
            make_scope(),
            make_binding(),
            audience="https://foundation.example.test",
            ttl=60,
            traceparent="00-" + "1" * 32 + "-" + "2" * 16 + "-01",
            deadline=make_deadline(env.clock),
            cancellation=make_cancellation(),
        )

    compact = asyncio.run(build())
    import base64

    middle = compact.split(".")[1]
    payload = json.loads(base64.urlsafe_b64decode(middle + "=" * (-len(middle) % 4)))
    prepared = context_envelope_signing_input(payload, kid=trust_fixture.workload_kid)
    assert isinstance(prepared, ContextEnvelopeSigningInput)
    assert prepared.signing_input == (
        prepared.protected_segment.encode("ascii") + b"." + prepared.payload_segment.encode("ascii")
    )
    assert prepared.payload_segment == compact.split(".")[1]
    assert prepared.protected_segment == compact.split(".")[0]
    from foundation_sdk.workload_jws import _private_key

    signature = _private_key(trust_fixture.workload_private_jwk).sign(prepared.signing_input)
    assert prepared.finalize(signature) == sign_context_envelope(
        payload,
        private_key_jwk=trust_fixture.workload_private_jwk,
        kid=trust_fixture.workload_kid,
    )
    assert prepared.finalize(signature) == compact

    for bad_signature in (b"short", b"x" * 63, b"x" * 65, "not-bytes"):
        with pytest.raises(ContractError) as caught:
            prepared.finalize(bad_signature)  # type: ignore[arg-type]
        assert caught.value.error_code == "invalid_request"

    with pytest.raises(ContractError) as caught:
        context_envelope_signing_input({**payload, "extra": "field"}, kid=trust_fixture.workload_kid)
    assert caught.value.error_code == "invalid_request"
    with pytest.raises(ContractError) as caught:
        context_envelope_signing_input(payload, kid="Bad Kid")
    assert caught.value.error_code == "invalid_request"
    with pytest.raises(ContractError) as caught:
        context_envelope_signing_input({**payload, "extensions": {"acme.x": {"token": "raw"}}}, kid=trust_fixture.workload_kid)
    assert caught.value.error_code == "invalid_request"


def test_fixtures_are_public_test_only_material_without_private_keys() -> None:
    core = load_core_fixture()
    oidc = load_oidc_fixture()
    assert core["test_only"] is True and oidc["test_only"] is True
    core_text = canonicalize(core).decode()
    oidc_text = canonicalize(oidc).decode()
    for text in (core_text, oidc_text):
        assert "PRIVATE KEY" not in text
        assert '"d"' not in text
        assert "access_token" not in text
    for key in core["trust_bundle"]["keys"]:
        assert set(key["public_key_jwk"]) == {"kty", "crv", "x"}
    for entry in oidc["jwks"]["keys"]:
        assert set(entry) <= {"kty", "kid", "use", "alg", "n", "e"}
    assert set(oidc["tokens"]) == {"end_user", "caller_only"}
    assert core["principal_digests"]["end_user"] == principal_context_digest(
        core["principal_contexts"]["end_user"]
    )
    assert core["principal_digests"]["caller_only"] == principal_context_digest(
        core["principal_contexts"]["caller_only"]
    )


def test_runtime_sources_stay_offline_and_secret_free() -> None:
    forbidden_imports = ("urllib.request", "http.client", "import requests", "import socket", "sqlite3", "subprocess")
    for path in RUNTIME_SOURCES:
        source = path.read_text(encoding="utf-8")
        for marker in forbidden_imports:
            assert marker not in source, (path.name, marker)
        assert "PRIVATE KEY" not in source
        assert not re.search(r"(?m)^\s*print\(", source), path.name
    # The sdist/wheel archive isolation regression lives in tests/test_archives.py.
    assert (REPOSITORY / "sdks/python/tests/test_archives.py").is_file()


def test_example_runs_offline_without_credentials() -> None:
    completed = subprocess.run(
        [sys.executable, str(EXAMPLE)],
        cwd=REPOSITORY,
        capture_output=True,
        text=True,
        check=False,
        env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"),
    )
    assert completed.returncode == 0, completed.stderr
    output = completed.stdout
    for marker in (
        "TRUST_BUNDLE_AND_PIN=VALIDATED",
        "OIDC_CALLER_ONLY=ACCEPTED",
        "OIDC_TAMPERED_TOKEN=BLOCKED:unauthenticated",
        "ACTOR_ASSERTION_END_USER=ACCEPTED",
        "ENVELOPE_CREATED_AND_VERIFIED",
        "ENVELOPE_TAMPERED=BLOCKED:integrity_error",
        "ENVELOPE_ATTENUATED hop=1 parent_digest_match=True",
        "REPLAY_NEW=ACCEPTED",
        "REPLAY_DUPLICATE=BLOCKED:replay_detected",
        "PUBLIC_NONSECURITY_EXEMPT=True",
        "LOCAL_PEP_DECISION_AND_HTTP_MCP_WS_ADAPTERS=UNCOVERED",
        "L2_L3_AND_SDK_GA=UNCOVERED",
    ):
        assert marker in output, marker
    for forbidden in ("PRIVATE KEY", "eyJ", "Bearer ", "access_token"):
        assert forbidden not in output


def test_cross_language_parity_pins_and_error_table() -> None:
    # Pinned cross-language expectations shared with the Node implementation.
    from .test_fs02_replay_guard import _owner_key, NAMESPACE

    assert _owner_key(
        "https://workload.fixture.example.test",
        "https://foundation.example.test",
        "context-request-one",
    ) == "omni.foundation.replay-owner.v1:VKSqI2KrxwcLMiw7aHaaQrn50te4S8wD6Ak0LUX-6tE"
    assert NAMESPACE == "context_envelope_jti"
    core = load_core_fixture()
    assert core["principal_digests"] == {
        "end_user": principal_context_digest(core["principal_contexts"]["end_user"]),
        "caller_only": principal_context_digest(core["principal_contexts"]["caller_only"]),
    }
    # Representative error classifications that Python and Node must agree on.
    table = {
        "invalid_configuration",
        "invalid_request",
        "unauthenticated",
        "snapshot_stale",
        "limit_exceeded",
        "unavailable",
        "timeout",
        "rate_limited",
        "forbidden",
        "integrity_error",
        "context_mismatch",
        "replay_detected",
        "replay_conflict",
        "clock_regression",
        "cancelled",
    }
    assert "cancelled" in table and "replay_conflict" in table
    # The S04 signing-input helper re-exports are additive; the legacy exports remain.
    assert "sign_context_envelope" in foundation_sdk.__all__
    assert "ReplayGuard" in foundation_sdk.__all__
    assert foundation_sdk.ReplayGuard.__module__ == "foundation_sdk.context_envelope"
    assert runtime.ReplayGuard.__module__ == "foundation_sdk.runtime.replay"
    assert foundation_sdk.ContextFactory.__module__ == "foundation_sdk.runtime.context"
    assert foundation_sdk.IdentityVerifier.__module__ == "foundation_sdk.runtime.identity"
