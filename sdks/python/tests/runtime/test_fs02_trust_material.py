from __future__ import annotations

import copy
import http.client
import sqlite3
import socket

import pytest

from foundation_sdk import (
    ContractError,
    parse_time,
    principal_context_digest,
    public_key_thumbprint,
    validate_bootstrap_pin,
    validate_trust_bundle,
)

from foundation_sdk.runtime import TrustBundleMaterial

from .fs02_support import (
    ACTOR_ISSUER,
    AUDIENCE,
    EFFECTIVE_NOW,
    WORKLOAD_ISSUER,
    make_trust_fixture,
    public_from_private,
    resign_bundle,
)


def _error_code(callable_, *args, **kwargs) -> str:
    with pytest.raises(ContractError) as caught:
        callable_(*args, **kwargs)
    return caught.value.error_code


def _material(bundle, effective_now=EFFECTIVE_NOW) -> TrustBundleMaterial:
    return TrustBundleMaterial(bundle, effective_now=effective_now)


def test_core_fixture_trust_bundle_and_pin_validate_with_existing_primitives() -> None:
    from .fs02_support import load_core_fixture

    fixture = load_core_fixture()
    assert fixture["test_only"] is True
    assert fixture["principal_digests"]["end_user"] == principal_context_digest(
        fixture["principal_contexts"]["end_user"]
    )
    assert fixture["principal_digests"]["caller_only"] == principal_context_digest(
        fixture["principal_contexts"]["caller_only"]
    )
    now = parse_time(fixture["effective_now"])
    bundle_material = validate_trust_bundle(fixture["trust_bundle"], effective_now=now)
    pin_material = validate_bootstrap_pin(
        fixture["bootstrap_trust_pin"], trust_bundle=fixture["trust_bundle"], effective_now=now
    )
    assert bundle_material.verified_kid == fixture["kids"]["content"]
    assert pin_material.digest == fixture["trust_bundle"]["roots"][0]["root_digest"]
    material = _material(fixture["trust_bundle"], now)
    assert material.trust_bundle == fixture["trust_bundle"]
    # The fixture carries no private key material.
    encoded = __import__("json").dumps(fixture)
    assert "-----BEGIN PRIVATE KEY-----" not in encoded
    for key in fixture["trust_bundle"]["keys"]:
        assert set(key["public_key_jwk"]) == {"kty", "crv", "x"}


def test_trust_views_resolve_fixture_actor_workload_and_issuer_trust() -> None:
    from .fs02_support import load_core_fixture

    fixture = load_core_fixture()
    material = _material(fixture["trust_bundle"])
    actor_key = next(k for k in fixture["trust_bundle"]["keys"] if k["kid"] == fixture["kids"]["actor"])
    workload_key = next(k for k in fixture["trust_bundle"]["keys"] if k["kid"] == fixture["kids"]["workload"])
    assert material.get_actor_assertion_key(
        fixture["kids"]["actor"], issuer=ACTOR_ISSUER, effective_now=EFFECTIVE_NOW
    ) == actor_key["public_key_jwk"]
    assert material.get_context_envelope_key(
        fixture["kids"]["workload"],
        issuer=WORKLOAD_ISSUER,
        workload_id="wl_docs",
        effective_now=EFFECTIVE_NOW,
    ) == workload_key["public_key_jwk"]
    trust = material.require_issuer_trust(
        ACTOR_ISSUER,
        usage="ACTOR_ASSERTION",
        effective_now=EFFECTIVE_NOW,
        audiences=(AUDIENCE,),
        actor_kind="END_USER",
    )
    assert trust["issuer"] == ACTOR_ISSUER
    view = material.context_envelope_trust_view(
        expected_issuer=WORKLOAD_ISSUER,
        expected_workload_id="wl_docs",
        expected_audience=AUDIENCE,
    )
    assert view.get_context_envelope_key(
        fixture["kids"]["workload"],
        issuer=WORKLOAD_ISSUER,
        workload_id="wl_docs",
        effective_now=EFFECTIVE_NOW,
    ) == workload_key["public_key_jwk"]

    other_audience_view = material.context_envelope_trust_view(
        expected_issuer=WORKLOAD_ISSUER,
        expected_workload_id="wl_docs",
        expected_audience="https://other.example.test",
    )
    assert (
        _error_code(
            other_audience_view.get_context_envelope_key,
            fixture["kids"]["workload"],
            issuer=WORKLOAD_ISSUER,
            workload_id="wl_docs",
            effective_now=EFFECTIVE_NOW,
        )
        == "unauthenticated"
    )
    actor_view = material.actor_assertion_trust_view(
        expected_issuer=ACTOR_ISSUER, expected_audiences=(AUDIENCE,)
    )
    assert actor_view.get_actor_assertion_key(
        fixture["kids"]["actor"], issuer=ACTOR_ISSUER, effective_now=EFFECTIVE_NOW
    ) == actor_key["public_key_jwk"]
    wrong_audience_actor_view = material.actor_assertion_trust_view(
        expected_issuer=ACTOR_ISSUER, expected_audiences=("https://other.example.test",)
    )
    assert (
        _error_code(
            wrong_audience_actor_view.get_actor_assertion_key,
            fixture["kids"]["actor"],
            issuer=ACTOR_ISSUER,
            effective_now=EFFECTIVE_NOW,
        )
        == "unauthenticated"
    )
    assert (
        _error_code(
            view.get_context_envelope_key,
            fixture["kids"]["workload"],
            issuer=ACTOR_ISSUER,
            workload_id="wl_docs",
            effective_now=EFFECTIVE_NOW,
        )
        == "unauthenticated"
    )
    assert (
        _error_code(
            view.get_context_envelope_key,
            fixture["kids"]["workload"],
            issuer=WORKLOAD_ISSUER,
            workload_id="other_workload",
            effective_now=EFFECTIVE_NOW,
        )
        == "unauthenticated"
    )
    assert (
        _error_code(
            material.get_context_envelope_key,
            fixture["kids"]["workload"],
            issuer=WORKLOAD_ISSUER,
            workload_id="Bad Workload",
            effective_now=EFFECTIVE_NOW,
        )
        == "invalid_request"
    )


def test_trust_material_window_and_staleness_boundaries() -> None:
    from .fs02_support import load_core_fixture

    bundle = load_core_fixture()["trust_bundle"]
    # Before not_before: rejected with the frozen snapshot_stale code.
    assert _error_code(_material, bundle, parse_time("2026-12-31T10:59:59.000Z")) == "snapshot_stale"
    # Exactly at issued_at/not_before: accepted.
    _material(bundle, parse_time("2026-12-31T11:59:00.000Z"))
    # Exact max_stale_ms boundary: age == 300000ms is stale; one millisecond earlier is fine.
    _material(bundle, parse_time("2026-12-31T12:03:59.999Z"))
    assert _error_code(_material, bundle, parse_time("2026-12-31T12:04:00.000Z")) == "snapshot_stale"
    # At valid_until equality the bundle is expired.
    assert _error_code(_material, bundle, parse_time("2027-01-01T00:00:00.000Z")) == "snapshot_stale"
    # Bundle age is computed against issued_at, not not_before.
    _material(bundle, parse_time("2026-12-31T12:03:00.000Z"))

    trust = make_trust_fixture()

    def future_issued(body):
        body["issued_at"] = "2026-12-31T12:00:10.000Z"

    future = resign_bundle(trust, future_issued)
    assert _error_code(_material, future.bundle, EFFECTIVE_NOW) == "snapshot_stale"

    def expired_window(body):
        body["valid_until"] = "2026-12-31T11:59:30.000Z"

    # Window empty/inverted is rejected by validate_trust_bundle schema/window checks.
    assert _error_code(_material, resign_bundle(trust, expired_window).bundle, EFFECTIVE_NOW) in {
        "snapshot_stale",
        "integrity_error",
    }

    view_material = _material(trust.bundle)
    # A view call re-validates at its own effective_now, so advancing time past
    # the bundle window fails closed even on an already-constructed material.
    assert (
        _error_code(
            view_material.get_actor_assertion_key,
            trust.actor_kid,
            issuer=trust.actor_issuer,
            effective_now=parse_time("2026-12-31T12:04:00.000Z"),
        )
        == "snapshot_stale"
    )


def test_trust_material_rejects_tampered_bundle_root_digest_key_usage_and_schema() -> None:
    from .fs02_support import load_core_fixture

    fixture = load_core_fixture()
    bundle = fixture["trust_bundle"]
    tampered = copy.deepcopy(bundle)
    signature = tampered["content_signatures"][0]
    replacement = "A" if signature[-1] != "A" else "B"
    tampered["content_signatures"][0] = signature[:-1] + replacement
    assert _error_code(_material, tampered) == "unauthenticated"

    mutated = copy.deepcopy(bundle)
    mutated["trust_revision"] = "10"
    assert _error_code(_material, mutated) == "integrity_error"

    trust = make_trust_fixture()

    def bad_root_digest(body):
        body["roots"][0]["root_digest"] = "sha256:" + "f" * 64

    assert _error_code(_material, resign_bundle(trust, bad_root_digest).bundle) == "integrity_error"

    def over_usage(body):
        body["keys"][1]["usages"] = ["ACTOR", "RESTORE"]

    assert _error_code(_material, resign_bundle(trust, over_usage).bundle) == "integrity_error"

    def missing_root(body):
        body["keys"][1]["root_id"] = "root_missing"

    assert _error_code(_material, resign_bundle(trust, missing_root).bundle) == "integrity_error"

    def duplicate_kid(body):
        body["keys"][1]["kid"] = body["keys"][0]["kid"]

    assert _error_code(_material, resign_bundle(trust, duplicate_kid).bundle) == "integrity_error"

    def duplicate_issuer_trust(body):
        body["issuer_trusts"].append(copy.deepcopy(body["issuer_trusts"][0]))

    assert _error_code(_material, resign_bundle(trust, duplicate_issuer_trust).bundle) == "integrity_error"

    def missing_field(body):
        del body["trust_domain"]

    assert _error_code(_material, resign_bundle(trust, missing_field).bundle) == "invalid_request"

    def tenant_scope_mismatch(body):
        body["trust_scope"] = "TENANT"
        body["tenant_id"] = None

    assert _error_code(_material, resign_bundle(trust, tenant_scope_mismatch).bundle) == "invalid_request"

    def bad_private_key_public(body):
        body["keys"][1]["public_key_jwk"] = {**body["keys"][1]["public_key_jwk"], "d": "AAAA"}

    assert _error_code(_material, resign_bundle(trust, bad_private_key_public).bundle) == "invalid_request"


def test_trust_views_reject_unknown_revoked_disabled_wrong_usage_issuer_and_actor_kind() -> None:
    trust = make_trust_fixture()
    material = _material(trust.bundle)
    assert (
        _error_code(
            material.get_actor_assertion_key,
            "unknown-kid",
            issuer=ACTOR_ISSUER,
            effective_now=EFFECTIVE_NOW,
        )
        == "unauthenticated"
    )
    assert (
        _error_code(
            material.get_actor_assertion_key,
            trust.actor_kid,
            issuer="https://other.fixture.example.test",
            effective_now=EFFECTIVE_NOW,
        )
        == "unauthenticated"
    )

    for fixture_kwargs in (
        {"actor_state": "REVOKED"},
        {"actor_usages": ("WORKLOAD",)},
        {"actor_key_issuer": WORKLOAD_ISSUER},
        {"issuer_trust_state": "DISABLED"},
        {"actor_issuer_allowed_usages": ("WORKLOAD_ENVELOPE",)},
    ):
        variant = make_trust_fixture(**fixture_kwargs)
        variant_material = _material(variant.bundle)
        assert (
            _error_code(
                variant_material.get_actor_assertion_key,
                variant.actor_kid,
                issuer=ACTOR_ISSUER,
                effective_now=EFFECTIVE_NOW,
            )
            == "unauthenticated"
        ), fixture_kwargs
    revoked_root = make_trust_fixture(root_state="REVOKED")
    assert _error_code(_material, revoked_root.bundle) == "unauthenticated"

    retiring = make_trust_fixture(actor_state="RETIRING")
    retiring_material = _material(retiring.bundle)
    assert retiring_material.get_actor_assertion_key(
        retiring.actor_kid, issuer=ACTOR_ISSUER, effective_now=EFFECTIVE_NOW
    ) == public_from_private(retiring.actor_private_jwk)

    limited_kinds = make_trust_fixture(actor_allowed_actor_kinds=("CALLER_ONLY",))
    limited_material = _material(limited_kinds.bundle)
    assert limited_material.require_issuer_trust(
        ACTOR_ISSUER,
        usage="ACTOR_ASSERTION",
        effective_now=EFFECTIVE_NOW,
        actor_kind="CALLER_ONLY",
    )["issuer"] == ACTOR_ISSUER
    assert (
        _error_code(
            limited_material.require_issuer_trust,
            ACTOR_ISSUER,
            usage="ACTOR_ASSERTION",
            effective_now=EFFECTIVE_NOW,
            actor_kind="END_USER",
        )
        == "unauthenticated"
    )

    other_audience = make_trust_fixture(audience_override_for_trust="https://other.example.test")
    other_material = _material(other_audience.bundle)
    assert (
        _error_code(
            other_material.require_issuer_trust,
            ACTOR_ISSUER,
            usage="ACTOR_ASSERTION",
            effective_now=EFFECTIVE_NOW,
            audiences=(AUDIENCE,),
        )
        == "unauthenticated"
    )

    def expired_issuer_trust(body):
        body["issuer_trusts"][0]["valid_until"] = "2026-12-31T11:59:59.000Z"

    expired_trust = resign_bundle(trust, expired_issuer_trust)
    expired_material = _material(expired_trust.bundle)
    assert (
        _error_code(
            expired_material.require_issuer_trust,
            ACTOR_ISSUER,
            usage="ACTOR_ASSERTION",
            effective_now=EFFECTIVE_NOW,
        )
        == "unauthenticated"
    )

    for fixture_kwargs in (
        {"workload_state": "REVOKED"},
        {"workload_usages": ("ACTOR",)},
        {"issuer_trust_state": "DISABLED"},
        {"workload_issuer_allowed_usages": ("ACTOR_ASSERTION",)},
    ):
        variant = make_trust_fixture(**fixture_kwargs)
        variant_material = _material(variant.bundle)
        assert (
            _error_code(
                variant_material.get_context_envelope_key,
                variant.workload_kid,
                issuer=WORKLOAD_ISSUER,
                workload_id="wl_docs",
                effective_now=EFFECTIVE_NOW,
            )
            == "unauthenticated"
        ), fixture_kwargs
    assert _error_code(_material, revoked_root.bundle) == "unauthenticated"
    assert (
        _error_code(
            material.get_context_envelope_key,
            "unknown-kid",
            issuer=WORKLOAD_ISSUER,
            workload_id="wl_docs",
            effective_now=EFFECTIVE_NOW,
        )
        == "unauthenticated"
    )


def test_assertion_reference_recheck_matrix() -> None:
    trust = make_trust_fixture()
    material = _material(trust.bundle)
    actor_thumbprint = public_key_thumbprint(public_from_private(trust.actor_private_jwk))
    reference = {
        "actor_issuer": ACTOR_ISSUER,
        "actor_issuer_key_thumbprint": actor_thumbprint,
        "assertion_digest": "sha256:" + "a" * 64,
    }
    assert material.check_assertion_reference(
        reference, effective_now=EFFECTIVE_NOW, actor_kind="END_USER"
    ) == reference

    wrong_thumbprint = {**reference, "actor_issuer_key_thumbprint": "A" * 43}
    assert (
        _error_code(
            material.check_assertion_reference,
            wrong_thumbprint,
            effective_now=EFFECTIVE_NOW,
            actor_kind="END_USER",
        )
        == "unauthenticated"
    )
    unknown_issuer = {**reference, "actor_issuer": "https://unknown.fixture.example.test"}
    assert (
        _error_code(
            material.check_assertion_reference,
            unknown_issuer,
            effective_now=EFFECTIVE_NOW,
            actor_kind="END_USER",
        )
        == "unauthenticated"
    )
    missing = {key: value for key, value in reference.items() if key != "assertion_digest"}
    assert (
        _error_code(
            material.check_assertion_reference,
            missing,
            effective_now=EFFECTIVE_NOW,
            actor_kind="END_USER",
        )
        == "invalid_request"
    )
    assert (
        _error_code(
            material.check_assertion_reference,
            "not-a-reference",
            effective_now=EFFECTIVE_NOW,
            actor_kind="END_USER",
        )
        == "invalid_request"
    )

    limited_kinds = make_trust_fixture(actor_allowed_actor_kinds=("CALLER_ONLY",))
    limited_material = _material(limited_kinds.bundle)
    limited_reference = {
        **reference,
        "actor_issuer_key_thumbprint": public_key_thumbprint(
            public_from_private(limited_kinds.actor_private_jwk)
        ),
    }
    assert (
        _error_code(
            limited_material.check_assertion_reference,
            limited_reference,
            effective_now=EFFECTIVE_NOW,
            actor_kind="END_USER",
        )
        == "unauthenticated"
    )
    assert limited_material.check_assertion_reference(
        limited_reference, effective_now=EFFECTIVE_NOW, actor_kind="CALLER_ONLY"
    ) == limited_reference

    revoked = make_trust_fixture(actor_state="REVOKED")
    revoked_material = _material(revoked.bundle)
    assert (
        _error_code(
            revoked_material.check_assertion_reference,
            reference,
            effective_now=EFFECTIVE_NOW,
            actor_kind="END_USER",
        )
        == "unauthenticated"
    )
    workload_thumbprint = public_key_thumbprint(public_from_private(trust.workload_private_jwk))
    wrong_key_family = {**reference, "actor_issuer_key_thumbprint": workload_thumbprint}
    assert (
        _error_code(
            material.check_assertion_reference,
            wrong_key_family,
            effective_now=EFFECTIVE_NOW,
            actor_kind="END_USER",
        )
        == "unauthenticated"
    )


def test_trust_material_views_do_no_network_or_store_io(monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(*_args, **_kwargs):
        raise AssertionError("trust material views must not perform I/O")

    monkeypatch.setattr(socket.socket, "connect", explode)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", explode)
    monkeypatch.setattr(sqlite3, "connect", explode)

    trust = make_trust_fixture()
    material = _material(trust.bundle)
    assert material.get_actor_assertion_key(
        trust.actor_kid, issuer=ACTOR_ISSUER, effective_now=EFFECTIVE_NOW
    )
    assert material.get_context_envelope_key(
        trust.workload_kid,
        issuer=WORKLOAD_ISSUER,
        workload_id="wl_docs",
        effective_now=EFFECTIVE_NOW,
    )
    material.require_issuer_trust(
        ACTOR_ISSUER, usage="ACTOR_ASSERTION", effective_now=EFFECTIVE_NOW, audiences=(AUDIENCE,)
    )
    reference = {
        "actor_issuer": ACTOR_ISSUER,
        "actor_issuer_key_thumbprint": public_key_thumbprint(public_from_private(trust.actor_private_jwk)),
        "assertion_digest": "sha256:" + "b" * 64,
    }
    material.check_assertion_reference(reference, effective_now=EFFECTIVE_NOW, actor_kind="END_USER")
