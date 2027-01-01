"""FS-03 Python policy material acceptance, refresh and anti-rollback tests (T3/T4/T5/T9/T11/T12/T15/T16/T17)."""

from __future__ import annotations

import asyncio
import copy
import functools
import hashlib
from datetime import timedelta

import pytest

from foundation_sdk import (
    BootstrapAuthority,
    ContractError,
    LocalPep,
    PolicyMaterialConfig,
    PolicySnapshotAuthority,
    PolicySnapshotSource,
    RefreshReport,
    RuntimeState,
    SnapshotWatermark,
    VerifiedMaterialBundle,
    canonicalize,
    parse_snapshot_time,
)
from foundation_sdk import policy as policy_module
from foundation_sdk.policy import _validate_decision_bundle
from foundation_sdk.runtime.policy_materials import (
    ENVELOPE_SCHEMA,
    _parse_envelope,
)
from foundation_sdk.snapshot import (
    BOOTSTRAP_RESPONSE_DOMAIN,
    SNAPSHOT_CONTENT_DOMAIN,
    domain_separated_digest,
    validate_bootstrap_pin,
)

from . import fs03_support as fs
from .support import FakeSnapshotStore


@pytest.fixture(autouse=True)
def _frozen_policy_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep frozen sdk-core Policy operation deadlines host-load independent."""

    monkeypatch.setattr(policy_module, "_TEST_CLOCK", lambda: 0.0)


def async_test(function):
    @functools.wraps(function)
    def run(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return run


def _forge_persisted_envelope(fixture: fs.SnapshotFixture, envelope_bytes: bytes) -> VerifiedMaterialBundle:
    digest = "sha256:" + hashlib.sha256(envelope_bytes).hexdigest()
    watermark = SnapshotWatermark(
        policy_revision=int(fixture.policy_revision),
        policy_head_revision=int(fixture.policy_head_revision),
        identity_revision=int(fixture.identity_revision),
        identity_epoch=int(fixture.identity_epoch),
        trust_revision=int(fixture.trust_revision),
        trust_epoch=4,
        registration_revision=int(fixture.registration_revision),
        revocation_ordinal=int(fixture.revocation_page["next_cursor"].split(":")[-1]),
        digest=digest,
    )
    return VerifiedMaterialBundle(
        snapshot_bytes=envelope_bytes,
        snapshot_digest=digest,
        watermark=watermark,
        trust_domain=fs.TRUST_DOMAIN,
        service_id=fs.SERVICE_ID,
        workload_id=fs.WORKLOAD_ID,
        attestation_id="att-persisted",
        issued_at=parse_snapshot_time(fixture.issued_at),
        valid_until=parse_snapshot_time(fixture.valid_until),
        max_stale_ms=fixture.max_stale_ms,
        capabilities=frozenset(fixture.manifest["required_capabilities"]),
    )


async def _expect_bootstrap_error(harness: fs.Fs03Harness) -> ContractError:
    with pytest.raises(ContractError) as caught:
        await harness.runtime.bootstrap()
    assert harness.runtime.health().state in {RuntimeState.STALE, RuntimeState.BLOCKED}
    assert harness.runtime.health().readiness is False
    return caught.value


def _response_override(harness: fs.Fs03Harness, mutate, *, resign: bool = False) -> None:
    base = harness.fixture.build_bootstrap_response_for

    def build() -> dict:
        wire = harness.source.bootstrap_requests[-1] if harness.source.bootstrap_requests else None
        assert wire is not None
        response = base(wire)
        mutate(response)
        if resign:
            response = fs.resign_bootstrap_response(response)
        return response

    harness.source.bootstrap_outcomes.append(build)


@async_test
async def test_bootstrap_publishes_verified_material_and_closed_attestation_request() -> None:
    fixture = fs.build_fixture()
    harness = fs.build_runtime_harness(fixture)
    assert isinstance(harness.authority, PolicySnapshotAuthority)
    assert isinstance(harness.authority, BootstrapAuthority)
    assert isinstance(harness.source, PolicySnapshotSource)
    runtime = await harness.runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY
    assert runtime.health().reason_code == "online_bootstrap_ready"
    assert runtime.capabilities().values == frozenset(fixture.manifest["required_capabilities"])
    assert runtime.material is not None
    assert runtime.effective_now() == fs.NOW

    snapshot = harness.material_source.current()
    assert snapshot is not None
    assert snapshot.snapshot_id == "snap-1"
    assert snapshot.checkpoint.policy_revision == 1
    assert snapshot.checkpoint.policy_head_revision == 7
    assert snapshot.checkpoint.trust_revision == 13
    assert snapshot.checkpoint.rbac_compiler_owner == "rbac_fs03"
    assert snapshot.checkpoint.rbac_compiler_version == "rbac-to-policy.v1"
    assert snapshot.checkpoint.composition_digest == fixture.bundle["composition_digest"]
    assert snapshot.effective_now() == fs.NOW
    assert snapshot.materials()["policy_attestation_id"] == snapshot.attestation_id
    assert snapshot.materials()["content_digest"] == fixture.head["snapshot_digest"]

    # T11: the SDK built a closed AttestationRequest; request_digest is recomputed locally.
    requests = harness.source.attest_requests
    assert len(requests) == 1
    request = requests[0]
    assert set(request) == {
        "schema",
        "contract_version",
        "snapshot_id",
        "workload_id",
        "request_id",
        "nonce",
        "known_content_digest",
    }
    assert request["schema"] == "omni.foundation.attestation-request.v1"
    assert request["snapshot_id"] == "snap-1"
    assert request["workload_id"] == fs.WORKLOAD_ID
    assert request["known_content_digest"] == fixture.head["snapshot_digest"]
    assert request["request_id"].startswith("req_") and len(request["request_id"]) <= 128
    assert 22 <= len(request["nonce"]) <= 43
    # The bootstrap response was validated through the wire BootstrapRequest.
    wire_bootstrap = harness.source.bootstrap_requests[-1]
    assert set(wire_bootstrap) == {
        "schema",
        "contract_version",
        "request_id",
        "nonce",
        "workload_id",
        "trust_pin",
        "snapshot_scope",
    }
    assert wire_bootstrap["snapshot_scope"] == fs.SCOPE
    assert wire_bootstrap["trust_pin"] == fs.wire_pin(fixture.pin)
    # The persisted envelope is SDK-local, canonical and stores the recovery checkpoint.
    bundle = harness.store.bundle
    assert bundle is not None
    assert bundle.snapshot_bytes == runtime.material.snapshot_bytes
    envelope = __import__("json").loads(bundle.snapshot_bytes)
    assert set(envelope) == {
        "schema",
        "sdk_version",
        "snapshot_head",
        "snapshot_content",
        "policy_recovery_checkpoint",
    }
    assert envelope["schema"] == ENVELOPE_SCHEMA
    assert "policy_attestation" not in envelope and "attestation_request" not in envelope
    head, content, checkpoint = _parse_envelope(bundle.snapshot_bytes)
    assert checkpoint.snapshot_digest == fixture.head["snapshot_digest"]
    assert checkpoint.head_digest == fixture.head["head_digest"]
    await harness.close()


@async_test
async def test_bootstrap_policy_attestation_is_structural_only_and_never_ready_basis() -> None:
    # D-FS03-05: a bootstrap response policy_attestation is checked structurally but
    # readiness always derives from an explicit AttestationRequest round trip.
    fixture = fs.build_fixture()
    harness = fs.build_runtime_harness(fixture)

    def break_bootstrap_attestation_signature(response: dict) -> None:
        attestation = response["policy_attestation"]
        header, payload, signature = attestation["signatures"][0].split(".")
        raw = bytearray(fs._decode_base64url_for_tests(signature))
        raw[0] ^= 0x01
        attestation["signatures"] = [f"{header}.{payload}.{fs._b64u(bytes(raw))}"]

    _response_override(harness, break_bootstrap_attestation_signature, resign=True)
    error = await _expect_bootstrap_error(harness)
    assert error.error_code == "unauthenticated"

    # A fresh attestation that does not echo the closed request is rejected.
    bad_request_attestation = fs.build_fixture()
    harness2 = fs.build_runtime_harness(bad_request_attestation)

    def wrong_nonce(request: dict) -> dict:
        forged = copy.deepcopy(request)
        forged["nonce"] = "B" * 24
        return bad_request_attestation.build_attestation_for(
            forged, attestation_id="att-wrong", issued_at=fs.BASE_ISSUED_AT
        )

    harness2.source.attest_outcomes.append(
        lambda: wrong_nonce(harness2.source.attest_requests[-1])
    )
    error = await _expect_bootstrap_error(harness2)
    assert error.error_code == "context_mismatch"

    # The bootstrap response attestation cannot replace the fresh bound attestation.
    harness3 = fs.build_runtime_harness(fs.build_fixture())

    def missing_fresh_attestation() -> dict:
        return None

    harness3.source.attest_outcomes.append(missing_fresh_attestation)
    error = await _expect_bootstrap_error(harness3)
    assert error.error_code == "invalid_request"

    # A response attestation whose head diverges from snapshot_head is rejected.
    harness4 = fs.build_runtime_harness(fs.build_fixture())

    def divergent_head(response: dict) -> None:
        head = response["policy_attestation"]["head"]
        head["policy_head_revision"] = "8"

    _response_override(harness4, divergent_head, resign=True)
    error = await _expect_bootstrap_error(harness4)
    assert error.error_code in {"integrity_error", "invalid_request"}


@async_test
async def test_bootstrap_response_negative_matrix_t16() -> None:
    async def collect(mutate, expected_code: str, *, resign: bool = False) -> None:
        harness = fs.build_runtime_harness(fs.build_fixture())
        _response_override(harness, mutate, resign=resign)
        error = await _expect_bootstrap_error(harness)
        assert error.error_code == expected_code, (expected_code, error.error_code, str(error))

    def request_digest(response: dict) -> None:
        response["request_digest"] = "sha256:" + "0" * 64

    await collect(request_digest, "context_mismatch")

    def request_id_echo(response: dict) -> None:
        response["request_id"] = "req_other"

    await collect(request_id_echo, "context_mismatch")

    def nonce_echo(response: dict) -> None:
        response["nonce"] = "Z" * 24

    await collect(nonce_echo, "context_mismatch")

    def workload_echo(response: dict) -> None:
        response["workload_id"] = "wl_other"

    await collect(workload_echo, "context_mismatch")

    def divergent_trust_bundle(response: dict) -> None:
        response["trust_bundle"] = fs.build_trust_bundle(trust_revision="14")

    await collect(divergent_trust_bundle, "integrity_error")

    def incompatible_sdk(response: dict) -> None:
        response["sdk_min_version"] = "0.2.0"

    await collect(incompatible_sdk, "forbidden", resign=True)

    def response_digest_tamper(response: dict) -> None:
        response["response_digest"] = "sha256:" + "1" * 64

    await collect(response_digest_tamper, "integrity_error")

    def wrong_signature_key(response: dict) -> None:
        response["signatures"] = [
            fs._jws(
                fs.ATTEST_PRIVATE,
                fs.ATTEST_KID,
                fs.BOOTSTRAP_RESPONSE_TYP,
                None,
                response["response_digest"].encode("ascii"),
                extra={"response_digest": response["response_digest"]},
            )
        ]

    await collect(wrong_signature_key, "unauthenticated")

    def unknown_kid(response: dict) -> None:
        response["signatures"] = [
            fs._jws(
                fs.CONTENT_PRIVATE,
                "unknown-key-9",
                fs.BOOTSTRAP_RESPONSE_TYP,
                None,
                response["response_digest"].encode("ascii"),
                extra={"response_digest": response["response_digest"]},
            )
        ]

    await collect(unknown_kid, "unauthenticated")

    def wrong_typ(response: dict) -> None:
        response["signatures"] = [
            fs._jws(
                fs.CONTENT_PRIVATE,
                fs.CONTENT_KID,
                "omni-trust-bundle+jws",
                None,
                response["response_digest"].encode("ascii"),
                extra={"response_digest": response["response_digest"]},
            )
        ]

    await collect(wrong_typ, "unauthenticated")

    def future_issued_at(response: dict) -> None:
        response["issued_at"] = "2026-12-31T12:01:00.000Z"

    await collect(future_issued_at, "snapshot_stale", resign=True)

    def expired_window(response: dict) -> None:
        response["issued_at"] = "2026-12-31T11:50:00.000Z"
        response["valid_until"] = "2026-12-31T12:00:00.000Z"

    await collect(expired_window, "snapshot_stale", resign=True)

    def extra_field(response: dict) -> None:
        response["unexpected"] = True

    await collect(extra_field, "invalid_request")

    def missing_field(response: dict) -> None:
        del response["sdk_min_version"]

    await collect(missing_field, "invalid_request")


@async_test
async def test_bootstrap_pin_and_root_rotation_t15() -> None:
    fixture = fs.build_fixture()
    harness = fs.build_runtime_harness(fixture)

    # Unpinned / self-signed root: the response bundle names a different root.
    other_root_private = fs._private_key("fs03-other-root-v1")
    other_root_jwk = fs._public_jwk(other_root_private)
    unpinned_bundle = fs.build_trust_bundle(
        roots=[
            fs.root_record(
                root_id="root_other",
                public_jwk=other_root_jwk,
                usages=["CONTENT", "ATTESTATION"],
            )
        ],
        keys=[
            fs.key_record(fs.CONTENT_KID, fs.CONTENT_JWK, ["CONTENT"], root_id="root_other"),
            fs.key_record(fs.ATTEST_KID, fs.ATTEST_JWK, ["ATTESTATION"], root_id="root_other"),
        ],
    )
    unpinned_fixture = fs.build_fixture(trust_bundle=unpinned_bundle, trust_revision="13")
    harness_bad = fs.build_runtime_harness(unpinned_fixture)
    error = await _expect_bootstrap_error(harness_bad)
    assert error.error_code == "unauthenticated"

    # Pinned root revision below the configured minimum is a revision conflict.
    rolled_back_roots = [fs.root_record(root_revision="2")]
    rolled_back_bundle = fs.build_trust_bundle(roots=rolled_back_roots)
    harness_low = fs.build_runtime_harness(fs.build_fixture(trust_bundle=rolled_back_bundle))
    error = await _expect_bootstrap_error(harness_low)
    assert error.error_code == "revision_conflict"

    # Root key substitution with the same root_id fails pin digest/thumbprint binding.
    substituted_roots = [
        fs.root_record(public_jwk=other_root_jwk, usages=["CONTENT", "ATTESTATION"])
    ]
    substituted_bundle = fs.build_trust_bundle(
        roots=substituted_roots,
        keys=[
            fs.key_record(fs.CONTENT_KID, fs.CONTENT_JWK, ["CONTENT"], root_id=fs.ROOT_ID),
            fs.key_record(fs.ATTEST_KID, fs.ATTEST_JWK, ["ATTESTATION"], root_id=fs.ROOT_ID),
        ],
    )
    harness_sub = fs.build_runtime_harness(fs.build_fixture(trust_bundle=substituted_bundle))
    error = await _expect_bootstrap_error(harness_sub)
    assert error.error_code in {"integrity_error", "unauthenticated"}

    # Normal rotation from the pinned root to a newer root with a complete proof chain.
    new_root_private = fs._private_key("fs03-rotated-root-v1")
    new_root_jwk = fs._public_jwk(new_root_private)
    root1 = fs.root_record()
    root2 = fs.root_record(
        root_id="root_fs03_next",
        public_jwk=new_root_jwk,
        usages=["CONTENT", "ATTESTATION"],
        root_revision="4",
    )
    proof = fs.build_rotation_proof(
        old_root_id=fs.ROOT_ID,
        old_root_revision=fs.ROOT_REVISION,
        old_root_digest=root1["root_digest"],
        old_public_jwk=fs.ROOT_JWK,
        old_private=fs.ROOT_PRIVATE,
        new_root_id="root_fs03_next",
        new_root_revision="4",
        new_root_digest=root2["root_digest"],
        new_public_jwk=new_root_jwk,
        new_private=new_root_private,
    )
    rotated_bundle = fs.build_trust_bundle(
        roots=[root1, root2],
        root_rotation_proofs=[proof],
        keys=[
            fs.key_record(fs.CONTENT_KID, fs.CONTENT_JWK, ["CONTENT"], root_id="root_fs03_next"),
            fs.key_record(fs.ATTEST_KID, fs.ATTEST_JWK, ["ATTESTATION"], root_id="root_fs03_next"),
        ],
    )
    rotated_fixture = fs.build_fixture(trust_bundle=rotated_bundle)
    harness_rotated = fs.build_runtime_harness(rotated_fixture)
    runtime = await harness_rotated.runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY

    # Possession proof signed by the old root instead of the new root is rejected.
    bad_possession = copy.deepcopy(proof)
    payload = canonicalize(
        {
            "old_root_id": proof["old_root_id"],
            "old_root_revision": proof["old_root_revision"],
            "old_root_digest": proof["old_root_digest"],
            "new_root_id": proof["new_root_id"],
            "new_root_revision": proof["new_root_revision"],
            "new_root_digest": proof["new_root_digest"],
            "rotation_digest": proof["rotation_digest"],
        }
    )
    bad_possession["new_root_possession_proof"] = fs._jws(
        fs.ROOT_PRIVATE,
        "root_fs03_next",
        "omni-root-rotation-possession+jws",
        "omni.foundation.root-rotation-proof.v1",
        payload,
        extra={"rotation_digest": proof["rotation_digest"]},
    )
    bad_rotated_bundle = fs.build_trust_bundle(
        roots=[root1, root2],
        root_rotation_proofs=[bad_possession],
        keys=[
            fs.key_record(fs.CONTENT_KID, fs.CONTENT_JWK, ["CONTENT"], root_id="root_fs03_next"),
            fs.key_record(fs.ATTEST_KID, fs.ATTEST_JWK, ["ATTESTATION"], root_id="root_fs03_next"),
        ],
    )
    harness_bad_rot = fs.build_runtime_harness(fs.build_fixture(trust_bundle=bad_rotated_bundle))
    error = await _expect_bootstrap_error(harness_bad_rot)
    assert error.error_code == "unauthenticated"

    # An unpinned rotated root without any rotation proof is rejected.
    no_proof_bundle = fs.build_trust_bundle(
        roots=[root1, root2],
        root_rotation_proofs=[],
        keys=[
            fs.key_record(fs.CONTENT_KID, fs.CONTENT_JWK, ["CONTENT"], root_id="root_fs03_next"),
            fs.key_record(fs.ATTEST_KID, fs.ATTEST_JWK, ["ATTESTATION"], root_id="root_fs03_next"),
        ],
    )
    harness_no_proof = fs.build_runtime_harness(fs.build_fixture(trust_bundle=no_proof_bundle))
    error = await _expect_bootstrap_error(harness_no_proof)
    assert error.error_code == "unauthenticated"

    # Six-field self-contained pin: digest-only / missing field variants are rejected.
    pin = fs.wire_pin(fixture.pin)
    for broken in (
        {"kind": "SHA256_DIGEST", "root_digest": pin["root_digest"]},
        {key: value for key, value in pin.items() if key != "public_key_jwk"},
        {key: value for key, value in pin.items() if key != "public_key_thumbprint"},
    ):
        with pytest.raises(ContractError) as caught:
            validate_bootstrap_pin(broken, trust_bundle=fixture.trust_bundle, effective_now=fs.NOW)
        assert caught.value.error_code == "invalid_request"


@async_test
async def test_attestation_request_refresh_protocol_t11_t3() -> None:
    fixture = fs.build_fixture()
    harness = fs.build_runtime_harness(fixture)
    runtime = await harness.runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY
    first = harness.material_source.current()
    assert first is not None
    assert len(harness.source.attest_requests) == 1
    assert harness.source.snapshot_requests == []
    request_one = harness.source.attest_requests[0]

    report = await harness.refresh("unit-refresh")
    assert isinstance(report, RefreshReport)
    assert report.outcome == "PUBLISHED"
    assert report.reason == "unit-refresh"
    assert report.error_code is None
    assert report.attestation_id != first.attestation_id
    second = harness.material_source.current()
    assert second is not None
    assert second.issued_at > first.issued_at
    assert second.snapshot_id == first.snapshot_id
    assert second.envelope_digest == first.envelope_digest
    assert len(harness.source.attest_requests) == 2
    request_two = harness.source.attest_requests[1]
    assert request_two["request_id"] != request_one["request_id"]
    assert request_two["nonce"] != request_one["nonce"]
    assert request_two["known_content_digest"] == request_two["known_content_digest"]
    assert harness.source.snapshot_requests == []

    # A new snapshot_id downloads the SnapshotContent exactly once.
    advanced = fs.build_fixture(
        snapshot_id="snap-2",
        policy_revision="2",
        policy_head_revision="8",
        registration_revision="10",
    )
    harness.source.switch_fixture(advanced)
    report = await harness.refresh("new-snapshot")
    assert report.outcome == "PUBLISHED"
    assert harness.source.snapshot_requests == ["snap-2"]
    third = harness.material_source.current()
    assert third is not None
    assert third.snapshot_id == "snap-2"
    assert third.checkpoint.policy_revision == 2
    await harness.close()

    # Non-advancing or reused attestation identity is rejected.
    harness2 = fs.build_runtime_harness(fs.build_fixture())
    await harness2.runtime.bootstrap()
    prior_att = copy.deepcopy(harness2.authority._last_attestation)
    assert prior_att is not None
    # Reusing the exact prior attestation identity and issued_at for the refresh request fails.
    harness2.source.attest_outcomes.append(
        lambda: harness2.fixture.build_attestation_for(
            harness2.source.attest_requests[-1],
            attestation_id=prior_att["attestation_id"],
            issued_at=prior_att["issued_at"],
        )
    )
    report = await harness2.refresh("replay")
    assert report.outcome in {"BLOCKED", "DEGRADED"}
    assert report.error_code in {"snapshot_stale", "integrity_error"}

    # Fresh AttestationRequest schema rejects non-closed or malformed requests.
    from foundation_sdk.snapshot import attestation_request_digest

    valid_request = fs.build_attestation_request(
        snapshot_id="snap-1", known_content_digest=fixture.head["snapshot_digest"]
    )
    assert attestation_request_digest(valid_request).digest.startswith("sha256:")
    for broken in (
        {**valid_request, "issuer": "https://extra.example.test"},
        {**valid_request, "nonce": "short"},
        {**valid_request, "nonce": ""},
        {key: value for key, value in valid_request.items() if key != "known_content_digest"},
        {**valid_request, "request_digest": "sha256:" + "0" * 64},
    ):
        with pytest.raises(ContractError) as caught:
            attestation_request_digest(broken)
        assert caught.value.error_code == "invalid_request"


@async_test
async def test_restart_requires_online_attestation_t3() -> None:
    fixture = fs.build_fixture()
    store = FakeSnapshotStore(fs.PortBinding(fs.TRUST_DOMAIN, fs.SERVICE_ID, fs.WORKLOAD_ID))
    first = fs.build_runtime_harness(fixture, store=store)
    await first.runtime.bootstrap()
    persisted = store.bundle
    assert persisted is not None
    await first.close()

    # A fresh process with only persisted material is not READY and cannot go offline-ready.
    second = fs.build_runtime_harness(fixture, store=store)
    assert second.runtime.health().state is RuntimeState.EMPTY
    assert second.runtime.health().readiness is False
    assert second.material_source.current() is None
    second.source.bootstrap_outcomes.append(ContractError("unavailable", "control plane unreachable"))
    with pytest.raises(ContractError):
        await second.runtime.bootstrap()
    assert second.runtime.health().state is RuntimeState.STALE
    assert second.runtime.health().readiness is False
    assert second.material_source.current() is None

    # Online bootstrap with a fresh attestation becomes READY.
    fixture.clock.advance(1_000)
    third = fs.build_runtime_harness(fixture, store=store)
    runtime = await third.runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY
    snapshot = third.material_source.current()
    assert snapshot is not None
    assert snapshot.attestation_id != persisted.attestation_id
    assert snapshot.issued_at >= persisted.issued_at
    assert third.store.bundle is not None
    await third.close()


@async_test
async def test_rollback_and_checkpoint_matrix_t5_t12() -> None:
    # Warm start that advances all revisions and revocation cursor is accepted.
    fixture_a = fs.build_fixture(
        revocation_entries=[fs.build_revocation_entry(1), fs.build_revocation_entry(2)]
    )
    harness = fs.build_runtime_harness(fixture_a)
    await harness.runtime.bootstrap()
    snapshot_a = harness.material_source.current()
    assert snapshot_a is not None
    assert snapshot_a.checkpoint.revocation_cursor.endswith(":2")
    assert snapshot_a.checkpoint.revocation_digest is not None

    fixture_b = fs.build_fixture(
        snapshot_id="snap-2",
        policy_revision="2",
        policy_head_revision="8",
        identity_revision="13",
        identity_epoch="3",
        registration_revision="10",
        trust_revision="14",
        revocation_entries=[
            fs.build_revocation_entry(1),
            fs.build_revocation_entry(2),
            fs.build_revocation_entry(3),
        ],
        trust_bundle=fs.build_trust_bundle(trust_revision="14"),
    )
    harness.source.switch_fixture(fixture_b)
    report = await harness.refresh("advance")
    assert report.outcome == "PUBLISHED"
    snapshot_b = harness.material_source.current()
    assert snapshot_b is not None
    assert snapshot_b.checkpoint.policy_revision == 2
    assert snapshot_b.checkpoint.revocation_cursor.endswith(":3")
    await harness.close()

    async def persisted_then_candidate(first, second, expected_code: str) -> None:
        store = FakeSnapshotStore(fs.PortBinding(fs.TRUST_DOMAIN, fs.SERVICE_ID, fs.WORKLOAD_ID))
        setup = fs.build_runtime_harness(first, store=store)
        await setup.runtime.bootstrap()
        await setup.close()
        candidate = fs.build_runtime_harness(second, store=store)
        error = await _expect_bootstrap_error(candidate)
        assert error.error_code == expected_code

    # Revision regressions are rejected by the frozen persisted watermark check.
    base = fs.build_fixture(
        snapshot_id="snap-2",
        policy_revision="2",
        policy_head_revision="8",
        identity_revision="13",
        registration_revision="10",
        trust_revision="14",
        trust_bundle=fs.build_trust_bundle(trust_revision="14"),
    )
    lower = fs.build_fixture(snapshot_id="snap-3")
    await persisted_then_candidate(base, lower, "snapshot_stale")

    # Revocation cursor regression is rejected.
    cursor_two = fs.build_fixture(
        revocation_entries=[fs.build_revocation_entry(1), fs.build_revocation_entry(2)]
    )
    cursor_one = fs.build_fixture(snapshot_id="snap-2", revocation_entries=[fs.build_revocation_entry(1)])
    await persisted_then_candidate(cursor_two, cursor_one, "snapshot_stale")

    # Same policy revision with different content/compiler provenance is rejected.
    same_rev_a = fs.build_fixture()
    same_rev_b = fs.build_fixture(
        snapshot_id="snap-2",
        bundle_kwargs={"rbac_compiler_owner": "rbac_other"},
    )
    await persisted_then_candidate(same_rev_a, same_rev_b, "integrity_error")

    # Same snapshot_id reused for different head bytes is rejected.
    reuse_a = fs.build_fixture()
    reuse_b = fs.build_fixture(policy_revision="2", policy_head_revision="8", snapshot_id="snap-1")
    await persisted_then_candidate(reuse_a, reuse_b, "integrity_error")

    # A persisted corrupted or unsupported SDK-local envelope fails closed.
    fixture = fs.build_fixture()
    good_harness = fs.build_runtime_harness(fixture)
    await good_harness.runtime.bootstrap()
    envelope_bytes = good_harness.store.bundle.snapshot_bytes
    await good_harness.close()

    corrupted = bytearray(envelope_bytes)
    corrupted[len(corrupted) // 2] ^= 0xFF
    for bad_bytes in (bytes(corrupted), envelope_bytes.replace(b"envelope.v1", b"envelope.v9")):
        store = FakeSnapshotStore(fs.PortBinding(fs.TRUST_DOMAIN, fs.SERVICE_ID, fs.WORKLOAD_ID))
        store.bundle = _forge_persisted_envelope(fixture, bad_bytes)
        harness_bad = fs.build_runtime_harness(fixture, store=store)
        error = await _expect_bootstrap_error(harness_bad)
        assert error.error_code == "persistent_state_conflict"


@async_test
async def test_cold_start_tombstone_after_1001_revocations_t4() -> None:
    # 1001+ revocations across pages: the snapshot carries the latest gap page starting at
    # sequence 1001 and the complete RegistrationSnapshot keeps the REVOKED view tombstone.
    latest_entry = fs.build_revocation_entry(1001)
    page = fs.build_revocation_page(
        entries=[latest_entry],
        from_cursor=latest_entry["cursor"],
        next_cursor=latest_entry["cursor"],
        gap=True,
    )
    fixture = fs.build_fixture(
        revocation_page=page,
        registration_kwargs={"view_state": "REVOKED", "view_revision": "1"},
    )
    harness = fs.build_runtime_harness(fixture)
    runtime = await harness.runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY
    snapshot = harness.material_source.current()
    assert snapshot is not None
    assert snapshot.checkpoint.revocation_cursor == "rev:caller:acme:portal:1001"
    assert snapshot.checkpoint.revocation_digest == latest_entry["revocation_digest"]
    registration = snapshot.registration_snapshot
    views = [entry for entry in registration["entries"] if entry["subject_type"] == "MICROFRONTEND"]
    assert len(views) == 1
    assert views[0]["state"] == "REVOKED"
    assert views[0]["subject_digest"] == fixture.manifest["microfrontends"][0]["artifact_digest"]
    # The API action remains allowed; the view tombstone only affects the portal projection.
    pep = LocalPep(harness.material_source)
    context, invocation = fs.build_verified_context(fixture, action=fs.READ_ACTION)
    decision = pep.authorize(context, invocation)
    assert decision.decision == "ALLOW"
    await harness.close()

    # A revocation that conflicts with an ACTIVE RegistrationSnapshot subject is rejected.
    manifest = fixture.manifest
    m_record = fs.build_revocation_entry(1002, subject_type="MANIFEST", subject_epoch=None)
    m_record["subject_id"] = "manifest-" + fixture.manifest_digest[7:]
    m_record["subject_digest"] = fixture.manifest_digest
    m_record["subject_revision"] = manifest["manifest_revision"]
    m_record["reason_code"] = "ADMIN_REVOKE"
    m_digest = domain_separated_digest("omni.foundation.revocation.v1", {k: v for k, v in m_record.items() if k not in {"revocation_digest", "signatures"}})
    m_record["revocation_digest"] = m_digest
    m_record["signatures"] = [
        fs._jws(
            fs.CONTENT_PRIVATE,
            fs.CONTENT_KID,
            "omni-revocation+jws",
            "omni.foundation.revocation.v1",
            fs.canonicalize({k: v for k, v in m_record.items() if k not in {"revocation_digest", "signatures"}}),
        )
    ]
    conflict_page = fs.build_revocation_page(
        entries=[fs.build_revocation_entry(1001), m_record],
        from_cursor="rev:caller:acme:portal:1001",
        next_cursor=m_record["cursor"],
        gap=False,
    )
    conflict_fixture = fs.build_fixture(revocation_page=conflict_page)
    harness_conflict = fs.build_runtime_harness(conflict_fixture)
    error = await _expect_bootstrap_error(harness_conflict)
    assert error.error_code == "integrity_error"

    # A RegistrationSnapshot missing the view tombstone while coverage requires it is rejected.
    good_registration = fs.build_registration_snapshot(
        manifest=fixture.manifest,
        manifest_digest_value=fixture.manifest_digest,
        workload_descriptor=fixture.workload_descriptor,
    )
    trimmed = copy.deepcopy(good_registration)
    trimmed["entries"] = [
        entry for entry in trimmed["entries"] if entry["subject_type"] != "MICROFRONTEND"
    ]
    trimmed = fs.resign_registration_snapshot(trimmed)
    harness_missing = fs.build_runtime_harness(
        fs.build_fixture(
            registration_snapshot=trimmed,
            revocation_page=page,
        )
    )
    error = await _expect_bootstrap_error(harness_missing)
    assert error.error_code == "integrity_error"

    # A warm start page with gap=true is never applied.
    store = FakeSnapshotStore(fs.PortBinding(fs.TRUST_DOMAIN, fs.SERVICE_ID, fs.WORKLOAD_ID))
    warm = fs.build_fixture(
        revocation_entries=[fs.build_revocation_entry(1), fs.build_revocation_entry(2)]
    )
    first = fs.build_runtime_harness(warm, store=store)
    await first.runtime.bootstrap()
    await first.close()
    warm_clock = fs.ManualClock()
    warm_clock.wall = fs.NOW
    warm_clock.advance(1_000)
    gap_candidate = fs.build_fixture(
        now_clock=warm_clock,
        snapshot_id="snap-2",
        revocation_entries=[fs.build_revocation_entry(1), fs.build_revocation_entry(2)],
        revocation_gap=True,
    )
    second = fs.build_runtime_harness(gap_candidate, store=store)
    error = await _expect_bootstrap_error(second)
    assert error.error_code == "revocation_gap"


@async_test
async def test_effective_action_manifest_hook_and_datas_scope_cross_checks_t9_t17() -> None:
    async def reject_fixture(fixture: fs.SnapshotFixture, expected_code: str) -> None:
        harness = fs.build_runtime_harness(fixture)
        error = await _expect_bootstrap_error(harness)
        assert error.error_code == expected_code, (expected_code, error.error_code, str(error))

    # APPROVAL_REQUIRED rule without CRITICAL promotion is rejected at acceptance.
    descriptors = fs.default_descriptors(fs.build_fixture().manifest_digest)
    rules = [
        fs.build_rule("rule_read_approval", effect="APPROVAL_REQUIRED", actions=[fs.READ_ACTION]),
    ]
    fixture = fs.build_fixture(rules=rules, descriptors=descriptors)
    await reject_fixture(fixture, "invalid_request")

    # REQUIRE_APPROVAL Hook without CRITICAL promotion is rejected at acceptance.
    hooks = [
        {
            "hook_id": "hook_require_approval",
            "point": "REQUIRE_APPROVAL",
            "actions": [fs.READ_ACTION],
            "approval_template_id": fs.APPROVAL_TEMPLATE_ID,
            "approval_template_revision": fs.APPROVAL_TEMPLATE_REVISION,
            "expression": {"operator": "TRUE"},
            "output_schema": {"fields": []},
        }
    ]
    hooked_manifest = fs.build_manifest(hooks=hooks)
    hooked_descriptors = fs.default_descriptors(fs.manifest_digest(hooked_manifest))
    fixture = fs.build_fixture(manifest=hooked_manifest, descriptors=hooked_descriptors)
    await reject_fixture(fixture, "invalid_request")

    # CRITICAL_APPROVAL without template/OA/approval_request_action is rejected.
    md = fs.build_fixture().manifest_digest
    missing_bindings = (
        (
            fs.build_effective_descriptor(
                fs.APPROVE_ACTION,
                declared_category="CRITICAL_APPROVAL",
                effective_max_stale_ms=0,
                manifest_digest_value=md,
                oa_capability=fs.OA_CAPABILITY,
                approval_request_action=fs.REQUEST_APPROVAL_ACTION,
                approval_request_field_projection={"fields": ["document_id", "owner_id"]},
            ),
            "invalid_request",
        ),
        (
            fs.build_effective_descriptor(
                fs.APPROVE_ACTION,
                declared_category="CRITICAL_APPROVAL",
                effective_max_stale_ms=0,
                manifest_digest_value=md,
                approval_template_id=fs.APPROVAL_TEMPLATE_ID,
                approval_template_revision=fs.APPROVAL_TEMPLATE_REVISION,
                oa_capability=fs.OA_CAPABILITY,
                approval_request_field_projection={"fields": ["document_id", "owner_id"]},
            ),
            "integrity_error",
        ),
        (
            fs.build_effective_descriptor(
                fs.APPROVE_ACTION,
                declared_category="CRITICAL_APPROVAL",
                effective_max_stale_ms=0,
                manifest_digest_value=md,
                approval_template_id=fs.APPROVAL_TEMPLATE_ID,
                approval_template_revision=fs.APPROVAL_TEMPLATE_REVISION,
                approval_request_action=fs.REQUEST_APPROVAL_ACTION,
                approval_request_field_projection={"fields": ["document_id", "owner_id"]},
            ),
            "invalid_request",
        ),
    )
    for replacement, expected_code in missing_bindings:
        descriptors = fs.default_descriptors(md)
        descriptors = [replacement if d["action"] == fs.APPROVE_ACTION else d for d in descriptors]
        fixture = fs.build_fixture(descriptors=descriptors)
        await reject_fixture(fixture, expected_code)

    # effective_category lower than declared_category is rejected.
    descriptors = fs.default_descriptors(md)
    lowered = fs.build_effective_descriptor(
        fs.WRITE_ACTION,
        declared_category="LOCAL_WRITE",
        effective_category="LOCAL_READ",
        effective_max_stale_ms=60_000,
        manifest_digest_value=md,
    )
    descriptors = [lowered if d["action"] == fs.WRITE_ACTION else d for d in descriptors]
    fixture = fs.build_fixture(descriptors=descriptors)
    await reject_fixture(fixture, "invalid_request")

    # Descriptor referencing an uncovered Manifest digest is rejected.
    descriptors = fs.default_descriptors(md)
    unknown_manifest = "sha256:" + "9" * 64
    descriptors = [
        (
            fs.build_effective_descriptor(
                fs.READ_ACTION,
                declared_category="LOCAL_READ",
                effective_max_stale_ms=300_000,
                manifest_digest_value=unknown_manifest,
            )
            if d["action"] == fs.READ_ACTION
            else d
        )
        for d in descriptors
    ]
    fixture = fs.build_fixture(descriptors=descriptors)
    await reject_fixture(fixture, "integrity_error")

    # Undeclared RESOURCE_ATTRIBUTE in a rule condition is rejected.
    rules = [
        fs.build_rule("rule_read", effect="ALLOW", actions=[fs.READ_ACTION]),
        fs.build_rule(
            "rule_bad_attr",
            effect="ALLOW",
            actions=[fs.READ_ACTION],
            conditions=fs.expr("EQ", fs.attr("RESOURCE_ATTRIBUTE", "missing_attr"), fs.lit("STRING", "x")),
        ),
    ]
    fixture = fs.build_fixture(rules=rules)
    await reject_fixture(fixture, "integrity_error")

    # DataScope attribute outside ResourceDescriptor.data_scope_features is rejected.
    data_scope = fs.build_data_scope(
        fs.expr("EQ", fs.attr("RESOURCE_ATTRIBUTE", "risk_score"), fs.lit("NUMBER", 1))
    )
    rules = [
        fs.build_rule("rule_read", effect="ALLOW", actions=[fs.READ_ACTION], data_scope=data_scope),
    ]
    fixture = fs.build_fixture(rules=rules)
    await reject_fixture(fixture, "integrity_error")

    # RESOURCE_INSTANCE requires resource-instance-digest-v1 in data_scope_features.
    resources = fs.default_manifest_resources()
    resources[0]["data_scope_features"] = ["document_id", "owner_id", "tags"]
    manifest_no_instance = fs.build_manifest(resources=resources)
    md2 = fs.manifest_digest(manifest_no_instance)
    instance_scope = fs.build_data_scope(
        fs.expr("EQ", fs.attr("RESOURCE_INSTANCE", "digest"), fs.lit("STRING", fs.INSTANCE_DIGEST))
    )
    rules = [
        fs.build_rule("rule_read", effect="ALLOW", actions=[fs.READ_ACTION], data_scope=instance_scope),
    ]
    fixture = fs.build_fixture(
        manifest=manifest_no_instance, rules=rules, descriptors=fs.default_descriptors(md2)
    )
    await reject_fixture(fixture, "integrity_error")

    # Unknown feature is rejected before any digest or relation work.
    bad_rule = fs.build_rule("rule_read", effect="ALLOW", actions=[fs.READ_ACTION])
    bad_rule["required_features"] = ["unknown-feature-v1"]
    with pytest.raises(ContractError) as caught:
        fs.build_policy_bundle(manifest_digest_value=md, rules=[bad_rule])
    assert caught.value.error_code == "invalid_request"

    # A valid promoted CRITICAL_APPROVAL descriptor is accepted; effective risk never
    # depends on whether rule conditions currently match.
    positive = fs.build_fixture()
    harness = fs.build_runtime_harness(positive)
    runtime = await harness.runtime.bootstrap()
    assert runtime.health().state is RuntimeState.READY
    await harness.close()


@async_test
async def test_compiler_provenance_and_checkpoint_t12() -> None:
    fixture = fs.build_fixture()
    harness = fs.build_runtime_harness(fixture)
    await harness.runtime.bootstrap()
    snapshot = harness.material_source.current()
    assert snapshot is not None
    checkpoint = snapshot.checkpoint
    bundle = fixture.bundle
    assert checkpoint.rbac_compiler_owner == bundle["rbac_compiler_owner"] == "rbac_fs03"
    assert checkpoint.rbac_compiler_revision == int(bundle["rbac_compiler_revision"])
    assert checkpoint.rbac_compiler_version == "rbac-to-policy.v1"
    assert checkpoint.rbac_input_digest == bundle["rbac_input_digest"]
    assert checkpoint.composition_digest == bundle["composition_digest"]
    assert [dict(item) for item in checkpoint.policy_dependencies] == bundle["policy_dependencies"]
    assert checkpoint.schema == "omni.foundation.sdk-policy-recovery-checkpoint.v1"
    assert checkpoint.version == 1
    # Different compiler owner changes the composition digest and signed bundle.
    other_owner = fs.build_fixture(
        bundle_kwargs={"rbac_compiler_owner": "rbac_other_fs03"}
    )
    assert other_owner.bundle["composition_digest"] != bundle["composition_digest"]
    assert other_owner.bundle["content_digest"] != bundle["content_digest"]
    assert other_owner.content["registration_snapshot"]["snapshot_digest"] == (
        fixture.content["registration_snapshot"]["snapshot_digest"]
    )
    # rbac_compiler_version is closed to rbac-to-policy.v1: tampering the signed bundle
    # breaks the composition digest, and an otherwise self-consistent v2 bundle is
    # rejected by the recovery checkpoint at acceptance.
    compromised = copy.deepcopy(bundle)
    compromised["rbac_compiler_version"] = "rbac-to-policy.v2"
    with pytest.raises(ContractError) as caught:
        policy_module._policy_bundle_self_validate(compromised, clock=lambda: 0.0)
    assert caught.value.error_code == "integrity_error"
    harness_v2 = fs.build_runtime_harness(
        fs.build_fixture(
            bundle_kwargs={"rbac_compiler_version": "rbac-to-policy.v2"},
            policy_revision="2",
            policy_head_revision="8",
            snapshot_id="snap-2",
        )
    )
    error = await _expect_bootstrap_error(harness_v2)
    assert error.error_code == "invalid_request"
    # composition_digest tamper is rejected.
    tampered = copy.deepcopy(bundle)
    tampered["composition_digest"] = "sha256:" + "0" * 64
    with pytest.raises(ContractError) as caught:
        policy_module._policy_bundle_self_validate(tampered, clock=lambda: 0.0)
    assert caught.value.error_code == "integrity_error"
    # A rule action without a descriptor is rejected.
    rules = [fs.build_rule("rule_unknown", effect="ALLOW", actions=["urn:omni:action:acme.docs:missing"])]
    with pytest.raises(ContractError) as caught:
        fs.build_policy_bundle(
            manifest_digest_value=fixture.manifest_digest, rules=rules, descriptors=fs.default_descriptors(fixture.manifest_digest)
        )
    assert caught.value.error_code == "integrity_error"
    await harness.close()


@async_test
async def test_cross_tenant_bundle_boundaries_t6() -> None:
    md = fs.build_fixture().manifest_digest
    other_tenant = {
        "scope_type": "TENANT",
        "tenant_id": "other",
        "caller_id": None,
        "scope_key": "tenant:other",
    }
    other_caller = {
        "scope_type": "CALLER",
        "tenant_id": "other",
        "caller_id": "portal",
        "scope_key": "caller:other:portal",
    }
    deps = fs.default_dependencies()
    deps.append(
        {
            "scope": other_tenant,
            "revision": "1",
            "digest": "sha256:" + "b" * 64,
            "rbac_input_digest": "sha256:" + "c" * 64,
        }
    )
    with pytest.raises(ContractError) as caught:
        fs.build_policy_bundle(manifest_digest_value=md, dependencies=deps)
    assert caught.value.error_code == "integrity_error"

    with pytest.raises(ContractError) as caught:
        fs.build_policy_bundle(
            manifest_digest_value=md,
            dependencies=fs.default_dependencies(),
            rules=[
                fs.build_rule(
                    "rule_other_tenant",
                    effect="ALLOW",
                    actions=[fs.READ_ACTION],
                    source_scope=other_caller,
                )
            ],
            descriptors=fs.default_descriptors(md),
        )
    assert caught.value.error_code == "integrity_error"

    # composition_digest tamper fails self validation.
    bundle = fs.build_policy_bundle(manifest_digest_value=md)
    tampered = copy.deepcopy(bundle)
    tampered["composition_digest"] = "sha256:" + "d" * 64
    with pytest.raises(ContractError) as caught:
        policy_module._policy_bundle_self_validate(tampered, clock=lambda: 0.0)
    assert caught.value.error_code == "integrity_error"


def test_snapshot_recipes_from_conformance_vectors_are_enforced() -> None:
    from pathlib import Path
    import json

    repository = Path(__file__).resolve().parents[4]
    path = repository / "conformance" / "local_pep" / "vectors" / "snapshots.json"
    assert path.is_file(), "snapshots.json must be generated before tests run"
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["test_only"] is True
    assert document["source_id"] == "conformance.local_pep.snapshots.v1"
    assert document["production_trust_bundle"] == "UNCOVERED"
    vectors = document["vectors"]
    assert len(vectors) >= 20

    async def run() -> None:
        seen: set[str] = set()
        for vector in vectors:
            assert vector["vector_id"] not in seen
            seen.add(vector["vector_id"])
            outcome = await fs.run_snapshot_recipe(vector)
            for field, value in vector["expected"].items():
                assert outcome.get(field) == value, (
                    vector["vector_id"],
                    field,
                    outcome.get(field),
                    value,
                )

    asyncio.run(run())
