from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from foundation_core.identity.models import (
    CLOCK_SKEW_SECONDS,
    CommandContext,
    IdentityConflictError,
    IdentityState,
    IdentityValidationError,
    MutationResult,
    UINT64_MAX,
    VerifiedOidcIdentity,
    canonical_time,
    check_revision,
    external_subject_digest,
    frozen_principal_digest,
    org_unit_record,
    principal_context,
)


NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)


def test_verified_identity_repr_does_not_expose_subject_or_token_material() -> None:
    subject = "opaque-subject-value-that-must-not-leak"
    identity = VerifiedOidcIdentity(
        issuer="https://issuer.example.test/realms/foundation",
        subject=subject,
        client_id="foundation-user",
        audiences=("foundation-user",),
        issued_at=NOW,
        not_before=NOW - timedelta(seconds=10),
        expires_at=NOW + timedelta(minutes=5),
        token_type="Bearer",
    )
    assert subject not in repr(identity)
    assert identity.subject_digest == external_subject_digest(identity.issuer, subject)
    assert identity.subject_digest.startswith("sha256:")


def test_principal_digest_reuses_frozen_contract_and_is_stable_across_org_lifecycle() -> None:
    values = dict(
        tenant_id="acme",
        caller_id="caller-a",
        actor_kind="END_USER",
        client_id="foundation-user",
        mapping_id="client-map-a",
        user_id="user-a",
        membership_id="membership-a",
        org_unit_ids=["unit-b", "unit-a"],
    )
    first = principal_context(**values)
    second = principal_context(**values)
    assert first["end_user"]["org_unit_ids"] == ["unit-a", "unit-b"]
    assert frozen_principal_digest(first) == frozen_principal_digest(second)

    records = [
        org_unit_record(
            "acme",
            "unit-a",
            state=state,
            revision=revision,
            not_before=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=1),
        )
        for state, revision in ((IdentityState.ACTIVE, 1), (IdentityState.DISABLED, 2), (IdentityState.ACTIVE, 3))
    ]
    assert [item["state"] for item in records] == ["ACTIVE", "DISABLED", "ACTIVE"]
    assert [item["revision"] for item in records] == ["1", "2", "3"]
    assert frozen_principal_digest(first) == frozen_principal_digest(second)


def test_principal_context_rejects_incomplete_end_user_and_unknown_actor_kind() -> None:
    with pytest.raises(IdentityValidationError):
        principal_context(
            tenant_id="acme",
            caller_id="caller-a",
            actor_kind="END_USER",
            client_id="foundation-user",
            mapping_id="client-map-a",
        )
    with pytest.raises(IdentityValidationError):
        principal_context(
            tenant_id="acme",
            caller_id="caller-a",
            actor_kind="OTHER",  # type: ignore[arg-type]
            client_id="foundation-user",
            mapping_id="client-map-a",
        )


def test_command_context_and_uint64_validation_are_strict() -> None:
    context = CommandContext("acme", "caller-a", "put_org_unit", "key-1", NOW)
    assert context.now == NOW
    assert canonical_time(NOW) == "2026-12-30T12:00:00.000Z"
    assert check_revision(UINT64_MAX) == UINT64_MAX
    with pytest.raises(IdentityValidationError):
        check_revision(UINT64_MAX + 1)
    with pytest.raises(IdentityValidationError):
        CommandContext("acme", "caller-a", "op", "key", datetime(2026, 12, 30))
    assert CLOCK_SKEW_SECONDS > 0


def test_corrupted_persisted_receipt_raises_receipt_corrupt() -> None:
    body = {
        "entity_kind": "CALLER",
        "entity_id": "caller-a",
        "revision": 1,
        "state": "ACTIVE",
        "identity_revision": 2,
        "identity_epoch": 1,
        "canonical_digest": "sha256:" + "a" * 64,
    }
    result = MutationResult.from_persisted(body)
    assert result.replayed is True
    assert result.revision == 1
    for field_name in ("revision", "identity_revision", "identity_epoch"):
        for corrupted in (UINT64_MAX + 1, -1, "not-an-int", True):
            broken = dict(body)
            broken[field_name] = corrupted
            with pytest.raises(IdentityConflictError) as captured:
                MutationResult.from_persisted(broken)
            if captured.value.code != "receipt_corrupt":
                pytest.fail("corrupted persisted receipt did not fail as receipt_corrupt")
            if captured.value.__cause__ is None:
                pytest.fail("corrupted persisted receipt did not retain its root cause")
