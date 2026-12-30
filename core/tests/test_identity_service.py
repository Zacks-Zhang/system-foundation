from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Any

import pytest

from foundation_core.identity.models import (
    CLOCK_SKEW_SECONDS,
    UINT64_MAX,
    ClientVerificationEvidence,
    CommandContext,
    IdempotencyConflictError,
    IdentityConflictError,
    IdentityNotFoundError,
    IdentityResolutionError,
    IdentityState,
    IdentityStateError,
    IdentityValidationError,
    TrustedTenantScope,
    VerifiedOidcIdentity,
)
from foundation_core.identity.repository import IdentityRepository
from identity_support import CONFIG_DIGEST, ISSUER, NOW, seed_identity, service_for


OTHER_ISSUER = "https://other-keycloak.foundation.test/realms/other"


def _db_counts(real_database: Any, tenant_id: str) -> dict[str, int]:
    connection = real_database.connect_app()
    try:
        with connection.transaction():
            connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (tenant_id,))
            return {
                table: int(
                    connection.execute(f"SELECT count(*) FROM foundation_identity.{table}").fetchone()[0]
                )
                for table in (
                    "command_receipts",
                    "identity_record_history",
                    "identity_outbox",
                )
            }
    finally:
        connection.close()


def _head(real_database: Any, tenant_id: str) -> tuple[int, int]:
    connection = real_database.connect_app()
    try:
        with connection.transaction():
            connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (tenant_id,))
            row = connection.execute(
                "SELECT identity_revision, identity_epoch FROM foundation_identity.identity_heads WHERE tenant_id=%s",
                (tenant_id,),
            ).fetchone()
            assert row is not None
            return int(row[0]), int(row[1])
    finally:
        connection.close()


def _evidence(
    fixture: Any,
    *,
    issuer: str = ISSUER,
    client_id: str | None = None,
    caller_id: str | None = None,
    mapping_id: str | None = None,
    config_digest: str = CONFIG_DIGEST,
    observed_at: Any = None,
    observer: str = "t08-control-plane",
) -> ClientVerificationEvidence:
    return ClientVerificationEvidence(
        issuer=issuer,
        client_id=client_id or fixture.client_id,
        caller_id=caller_id or fixture.caller_id,
        mapping_id=mapping_id or fixture.client_mapping_id,
        config_digest=config_digest,
        observed_at=observed_at or NOW - timedelta(seconds=10),
        observer=observer,
    )


def test_real_mapping_lifecycle_resolves_with_frozen_digest_and_disables_atomically(real_database: Any) -> None:
    fixture = seed_identity(real_database)
    scope = TrustedTenantScope(fixture.tenant_id, ISSUER)
    identity = fixture.verified_user()

    resolved = fixture.service.resolve_principal(
        tenant_scope=scope,
        verified_identity=identity,
        expected_actor_kind="END_USER",
    )
    assert resolved.principal["tenant_id"] == fixture.tenant_id
    assert resolved.principal["actor_kind"] == "END_USER"
    assert resolved.principal["end_user"] == {
        "user_id": fixture.user_id,
        "membership_id": fixture.membership_id,
        "org_unit_ids": [fixture.org_unit_id],
    }
    assert resolved.principal_digest.startswith("sha256:")
    assert resolved.external_subject_digest == identity.subject_digest
    assert identity.subject not in repr(resolved)
    initial_revision, initial_epoch = resolved.identity_revision, resolved.identity_epoch

    disable_context = fixture.context("put_org_unit", "disable-org")
    disabled = fixture.service.put_org_unit(
        disable_context,
        fixture.org_unit_id,
        state=IdentityState.DISABLED,
        not_before=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=1),
        expected_revision=1,
    )
    assert disabled.revision == 2
    assert disabled.identity_revision == initial_revision + 1
    assert disabled.identity_epoch == initial_epoch + 1
    with pytest.raises(IdentityResolutionError) as denied:
        fixture.service.resolve_principal(
            tenant_scope=scope,
            verified_identity=identity,
            expected_actor_kind="END_USER",
        )
    assert denied.value.code == "org_unit_unavailable"

    restored = fixture.service.put_org_unit(
        fixture.context("put_org_unit", "restore-org"),
        fixture.org_unit_id,
        state=IdentityState.ACTIVE,
        not_before=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=1),
        expected_revision=2,
    )
    assert restored.identity_epoch == initial_epoch + 2
    recovered = fixture.service.resolve_principal(
        tenant_scope=scope,
        verified_identity=identity,
        expected_actor_kind="END_USER",
    )
    assert recovered.principal_digest == resolved.principal_digest
    assert recovered.identity_revision > resolved.identity_revision
    assert recovered.identity_epoch == restored.identity_epoch


def test_caller_only_mapping_prepare_evidence_activate_and_disable_fail_closed(real_database: Any) -> None:
    fixture = seed_identity(real_database, activate_client=False)
    scope = TrustedTenantScope(fixture.tenant_id, ISSUER)
    identity = fixture.verified_user(subject="service-account-subject")
    with pytest.raises(IdentityResolutionError) as disabled:
        fixture.service.resolve_principal(
            tenant_scope=scope,
            verified_identity=identity,
            expected_actor_kind="CALLER_ONLY",
        )

    assert disabled.value.code == "client_mapping_unavailable"
    before = _head(real_database, fixture.tenant_id)
    wrong = ClientVerificationEvidence(
        issuer=ISSUER,
        client_id=fixture.client_id,
        caller_id=fixture.caller_id,
        mapping_id=fixture.client_mapping_id,
        config_digest="sha256:" + "b" * 64,
        observed_at=NOW,
        observer="t08-control-plane",
    )
    with pytest.raises(IdentityStateError) as mismatch:
        fixture.service.activate_client_mapping(
            fixture.context("activate_client_mapping", "bad-evidence"),
            fixture.client_mapping_id,
            evidence=wrong,
            expected_revision=1,
        )
    assert mismatch.value.code == "evidence_mismatch"
    assert _head(real_database, fixture.tenant_id) == before

    stale = ClientVerificationEvidence(
        issuer=ISSUER,
        client_id=fixture.client_id,
        caller_id=fixture.caller_id,
        mapping_id=fixture.client_mapping_id,
        config_digest=CONFIG_DIGEST,
        observed_at=NOW - timedelta(seconds=301),
        observer="t08-control-plane",
    )
    with pytest.raises(IdentityStateError) as expired:
        fixture.service.activate_client_mapping(
            fixture.context("activate_client_mapping", "stale-evidence"),
            fixture.client_mapping_id,
            evidence=stale,
            expected_revision=1,
        )
    assert expired.value.code == "evidence_expired"

    good = ClientVerificationEvidence(
        issuer=ISSUER,
        client_id=fixture.client_id,
        caller_id=fixture.caller_id,
        mapping_id=fixture.client_mapping_id,
        config_digest=CONFIG_DIGEST,
        observed_at=NOW - timedelta(seconds=CLOCK_SKEW_SECONDS),
        observer="t08-control-plane",
    )
    activated = fixture.service.activate_client_mapping(
        fixture.context("activate_client_mapping", "good-evidence"),
        fixture.client_mapping_id,
        evidence=good,
        expected_revision=1,
    )
    assert activated.state is IdentityState.ACTIVE
    caller = fixture.service.resolve_principal(
        tenant_scope=scope,
        verified_identity=identity,
        expected_actor_kind="CALLER_ONLY",
    )
    assert caller.principal["end_user"] is None
    assert caller.principal["caller_id"] == fixture.caller_id
    assert caller.external_subject_digest is None

    disabled = fixture.service.disable_client_mapping(
        fixture.context("disable_client_mapping", "disable-client"),
        fixture.client_mapping_id,
        expected_revision=activated.revision,
    )
    assert disabled.state is IdentityState.DISABLED
    with pytest.raises(IdentityResolutionError):
        fixture.service.resolve_principal(
            tenant_scope=scope,
            verified_identity=identity,
            expected_actor_kind="CALLER_ONLY",
        )


def test_activation_requires_configured_trusted_observer_and_checks_every_evidence_binding(
    real_database: Any,
) -> None:
    fixture = seed_identity(real_database, activate_client=False)
    before = _head(real_database, fixture.tenant_id)

    for invalid_observers in ((), ("trusted-control", "trusted-control"), ("bad\nname",)):
        with pytest.raises(IdentityValidationError) as invalid_config:
            service_for(
                real_database,
                trusted_evidence_observers=invalid_observers,
            )
        assert invalid_config.value.code == "invalid_configuration"

    no_allowlist = service_for(real_database, trusted_evidence_observers=None)
    with pytest.raises(IdentityStateError) as unconfigured:
        no_allowlist.activate_client_mapping(
            fixture.context("activate_client_mapping", "no-observer-allowlist"),
            fixture.client_mapping_id,
            evidence=_evidence(fixture, observer="trusted-control"),
            expected_revision=1,
        )
    assert unconfigured.value.code == "observer_allowlist_not_configured"

    restricted = service_for(real_database, trusted_evidence_observers=("trusted-control",))
    with pytest.raises(IdentityStateError) as unknown:
        restricted.activate_client_mapping(
            fixture.context("activate_client_mapping", "unknown-observer"),
            fixture.client_mapping_id,
            evidence=_evidence(fixture, observer="rogue-control"),
            expected_revision=1,
        )
    assert unknown.value.code == "untrusted_observer"

    with pytest.raises(IdentityStateError) as future:
        restricted.activate_client_mapping(
            fixture.context("activate_client_mapping", "future-observation"),
            fixture.client_mapping_id,
            evidence=_evidence(
                fixture,
                observer="trusted-control",
                observed_at=NOW + timedelta(seconds=CLOCK_SKEW_SECONDS + 1),
            ),
            expected_revision=1,
        )
    assert future.value.code == "evidence_not_yet_valid"

    mismatches = (
        ("wrong-issuer", {"issuer": OTHER_ISSUER}),
        ("wrong-client", {"client_id": "other-client"}),
        ("wrong-caller", {"caller_id": "other-caller"}),
        ("wrong-mapping", {"mapping_id": "other-mapping"}),
        ("wrong-config", {"config_digest": "sha256:" + "c" * 64}),
    )
    for key, overrides in mismatches:
        values = {
            "fixture": fixture,
            "observer": "trusted-control",
        }
        values.update(overrides)
        with pytest.raises(IdentityStateError) as mismatch:
            restricted.activate_client_mapping(
                fixture.context("activate_client_mapping", key),
                fixture.client_mapping_id,
                evidence=_evidence(**values),
                expected_revision=1,
            )
        assert mismatch.value.code == "evidence_mismatch", key
    assert _head(real_database, fixture.tenant_id) == before


def test_resolver_requires_explicit_issuer_binding_and_rejects_second_issuer_same_client(
    real_database: Any,
) -> None:
    fixture = seed_identity(real_database)
    identity = fixture.verified_user()
    with pytest.raises(IdentityResolutionError) as configured:
        fixture.service.resolve_principal(
            tenant_scope=TrustedTenantScope(fixture.tenant_id, OTHER_ISSUER),
            verified_identity=identity,
            expected_actor_kind="END_USER",
        )
    assert configured.value.code == "issuer_mismatch"

    other_identity = VerifiedOidcIdentity(
        issuer=OTHER_ISSUER,
        subject="external-user-a",
        client_id=fixture.client_id,
        audiences=(fixture.client_id,),
        issued_at=NOW - timedelta(seconds=10),
        not_before=NOW - timedelta(seconds=30),
        expires_at=NOW + timedelta(minutes=5),
        token_type="Bearer",
    )
    with pytest.raises(IdentityResolutionError) as second_issuer:
        fixture.service.resolve_principal(
            tenant_scope=TrustedTenantScope(fixture.tenant_id, OTHER_ISSUER),
            verified_identity=other_identity,
            expected_actor_kind="END_USER",
        )
    assert second_issuer.value.code == "issuer_mismatch"

    unbound = service_for(real_database, expected_issuer=None)
    with pytest.raises(IdentityResolutionError) as missing_resolve:
        unbound.resolve_principal(
            tenant_scope=TrustedTenantScope(fixture.tenant_id, ISSUER),
            verified_identity=identity,
            expected_actor_kind="END_USER",
        )
    assert missing_resolve.value.code == "issuer_binding_not_configured"

    disabled_fixture = seed_identity(real_database, tenant_id="activation-unbound", activate_client=False)
    with pytest.raises(IdentityStateError) as missing_activate:
        unbound.activate_client_mapping(
            disabled_fixture.context("activate_client_mapping", "unbound-activation"),
            disabled_fixture.client_mapping_id,
            evidence=_evidence(disabled_fixture),
            expected_revision=1,
        )
    assert missing_activate.value.code == "verification_not_configured"


def test_client_mapping_updates_report_mapping_not_found_without_side_effects(
    real_database: Any,
) -> None:
    fixture = seed_identity(real_database)
    before_counts = _db_counts(real_database, fixture.tenant_id)
    before_head = _head(real_database, fixture.tenant_id)
    missing_id = "client-map-missing"
    evidence = ClientVerificationEvidence(
        issuer=ISSUER,
        client_id=fixture.client_id,
        caller_id=fixture.caller_id,
        mapping_id=missing_id,
        config_digest=CONFIG_DIGEST,
        observed_at=NOW,
        observer="t08-control-plane",
    )
    with pytest.raises(IdentityNotFoundError) as activate_missing:
        fixture.service.activate_client_mapping(
            fixture.context("activate_client_mapping", "activate-missing-mapping"),
            missing_id,
            evidence=evidence,
            expected_revision=1,
        )
    assert activate_missing.value.code == "mapping_not_found"
    with pytest.raises(IdentityNotFoundError) as disable_missing:
        fixture.service.disable_client_mapping(
            fixture.context("disable_client_mapping", "disable-missing-mapping"),
            missing_id,
            expected_revision=1,
        )
    assert disable_missing.value.code == "mapping_not_found"
    assert _db_counts(real_database, fixture.tenant_id) == before_counts
    assert _head(real_database, fixture.tenant_id) == before_head


def test_idempotent_replay_conflict_and_stale_cas_have_no_partial_state(real_database: Any) -> None:
    fixture = seed_identity(real_database)
    context = fixture.context("put_caller", "caller-disable-once", caller_id="operator")
    first = fixture.service.put_caller(
        context,
        fixture.caller_id,
        state=IdentityState.DISABLED,
        not_before=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=1),
        expected_revision=1,
    )
    counts = _db_counts(real_database, fixture.tenant_id)
    head = _head(real_database, fixture.tenant_id)
    replay = fixture.service.put_caller(
        context,
        fixture.caller_id,
        state=IdentityState.DISABLED,
        not_before=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=1),
        expected_revision=1,
    )
    assert first.replayed is False
    assert replay.replayed is True
    assert replay.revision == first.revision
    assert _db_counts(real_database, fixture.tenant_id) == counts
    assert _head(real_database, fixture.tenant_id) == head

    with pytest.raises(IdempotencyConflictError):
        fixture.service.put_caller(
            context,
            fixture.caller_id,
            state=IdentityState.DISABLED,
            not_before=NOW - timedelta(hours=2),
            valid_until=NOW + timedelta(hours=1),
            expected_revision=1,
        )
    with pytest.raises(IdentityConflictError) as stale:
        fixture.service.put_caller(
            fixture.context("put_caller", "stale-cas"),
            fixture.caller_id,
            state=IdentityState.ACTIVE,
            not_before=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=1),
            expected_revision=1,
        )
    assert stale.value.code == "revision_conflict"
    assert _db_counts(real_database, fixture.tenant_id) == counts
    assert _head(real_database, fixture.tenant_id) == head


def test_idempotency_requires_reusing_original_effective_now(real_database: Any) -> None:
    fixture = seed_identity(real_database)
    context = fixture.context("put_caller", "caller-disable-effective-now", caller_id="operator")
    first = fixture.service.put_caller(
        context,
        fixture.caller_id,
        state=IdentityState.DISABLED,
        not_before=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=1),
        expected_revision=1,
    )
    assert first.replayed is False
    counts = _db_counts(real_database, fixture.tenant_id)
    head = _head(real_database, fixture.tenant_id)
    retried = CommandContext(
        tenant_id=context.tenant_id,
        caller_id=context.caller_id,
        operation_id=context.operation_id,
        idempotency_key=context.idempotency_key,
        effective_now=NOW + timedelta(seconds=1),
    )
    with pytest.raises(IdempotencyConflictError) as conflict:
        fixture.service.put_caller(
            retried,
            fixture.caller_id,
            state=IdentityState.DISABLED,
            not_before=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=1),
            expected_revision=1,
        )
    assert conflict.value.code == "idempotency_conflict"
    assert _db_counts(real_database, fixture.tenant_id) == counts
    assert _head(real_database, fixture.tenant_id) == head


def test_concurrent_cas_allows_exactly_one_writer(real_database: Any) -> None:
    fixture = seed_identity(real_database)
    service = service_for(real_database)

    def mutate(index: int) -> str:
        try:
            service.put_org_unit(
                CommandContext(
                    fixture.tenant_id,
                    "operator",
                    "put_org_unit",
                    f"concurrent-{index}",
                    NOW,
                ),
                fixture.org_unit_id,
                state=IdentityState.DISABLED if index == 0 else IdentityState.ACTIVE,
                not_before=NOW - timedelta(hours=1),
                valid_until=NOW + timedelta(hours=2 + index),
                expected_revision=1,
            )
            return "ok"
        except IdentityConflictError as error:
            return error.code

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = sorted(executor.map(mutate, (0, 1)))
    assert outcomes == ["ok", "revision_conflict"]
    assert _head(real_database, fixture.tenant_id)[0] == 9


def test_membership_window_equality_ambiguity_and_trusted_selection(real_database: Any) -> None:
    fixture = seed_identity(real_database)
    scope = TrustedTenantScope(fixture.tenant_id, ISSUER)
    identity = fixture.verified_user()

    second = fixture.service.put_membership(
        fixture.context("put_membership", "membership-second"),
        "membership-b",
        user_id=fixture.user_id,
        org_unit_ids=(fixture.org_unit_id,),
        state=IdentityState.ACTIVE,
        not_before=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=1),
    )
    assert second.revision == 1
    with pytest.raises(IdentityResolutionError) as ambiguous:
        fixture.service.resolve_principal(
            tenant_scope=scope,
            verified_identity=identity,
            expected_actor_kind="END_USER",
        )
    assert ambiguous.value.code == "membership_ambiguous"
    selected = fixture.service.resolve_principal(
        tenant_scope=scope,
        verified_identity=identity,
        expected_actor_kind="END_USER",
        membership_id="membership-b",
    )
    assert selected.principal["end_user"]["membership_id"] == "membership-b"

    fixture.service.put_membership(
        fixture.context("put_membership", "membership-second-expire"),
        "membership-b",
        user_id=fixture.user_id,
        org_unit_ids=(fixture.org_unit_id,),
        state=IdentityState.ACTIVE,
        not_before=NOW - timedelta(hours=2),
        valid_until=NOW,
        expected_revision=1,
    )
    only = fixture.service.resolve_principal(
        tenant_scope=scope,
        verified_identity=identity,
        expected_actor_kind="END_USER",
    )
    assert only.principal["end_user"]["membership_id"] == fixture.membership_id


def test_existing_membership_holder_is_immutable_with_zero_side_effects(
    real_database: Any,
) -> None:
    fixture = seed_identity(real_database)
    fixture.service.put_user_principal(
        fixture.context("put_user_principal", "second-user"),
        "user-b",
        state=IdentityState.ACTIVE,
        not_before=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=1),
    )
    before_counts = _db_counts(real_database, fixture.tenant_id)
    before_head = _head(real_database, fixture.tenant_id)
    with pytest.raises(IdentityStateError) as immutable:
        fixture.service.put_membership(
            fixture.context("put_membership", "change-membership-user"),
            fixture.membership_id,
            user_id="user-b",
            org_unit_ids=(fixture.org_unit_id,),
            state=IdentityState.ACTIVE,
            not_before=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=1),
            expected_revision=1,
        )
    assert immutable.value.code == "membership_holder_immutable"
    assert _db_counts(real_database, fixture.tenant_id) == before_counts
    assert _head(real_database, fixture.tenant_id) == before_head
    connection = real_database.connect_app()
    try:
        with connection.transaction():
            connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (fixture.tenant_id,))
            assert connection.execute(
                "SELECT user_id FROM foundation_identity.memberships WHERE membership_id=%s",
                (fixture.membership_id,),
            ).fetchone() == (fixture.user_id,)
    finally:
        connection.close()


def test_resolver_rejects_disabled_expired_cross_tenant_and_unknown_client_records(
    real_database: Any,
) -> None:
    start = NOW - timedelta(hours=1)
    end = NOW + timedelta(hours=1)

    def expect(fixture: Any, code: str, identity: Any | None = None) -> None:
        with pytest.raises(IdentityResolutionError) as error:
            fixture.service.resolve_principal(
                tenant_scope=TrustedTenantScope(fixture.tenant_id, ISSUER),
                verified_identity=identity or fixture.verified_user(),
                expected_actor_kind="END_USER",
            )
        assert error.value.code == code

    unknown_client = seed_identity(real_database, tenant_id="unknown-client")
    expect(
        unknown_client,
        "client_mapping_unavailable",
        unknown_client.verified_user(client_id="client-not-mapped"),
    )

    disabled_user = seed_identity(real_database, tenant_id="disabled-user")
    disabled_user.service.put_user_principal(
        disabled_user.context("put_user_principal", "disable-user"),
        disabled_user.user_id,
        state=IdentityState.DISABLED,
        not_before=start,
        valid_until=end,
        expected_revision=1,
    )
    expect(disabled_user, "user_unavailable")

    expired_user = seed_identity(real_database, tenant_id="expired-user")
    expired_user.service.put_user_principal(
        expired_user.context("put_user_principal", "expire-user"),
        expired_user.user_id,
        state=IdentityState.ACTIVE,
        not_before=start,
        valid_until=NOW,
        expected_revision=1,
    )
    expect(expired_user, "user_unavailable")

    disabled_external = seed_identity(real_database, tenant_id="disabled-external")
    disabled_external.service.put_external_identity_mapping(
        disabled_external.context("put_external_identity_mapping", "disable-external"),
        disabled_external.mapping_id,
        user_id=disabled_external.user_id,
        issuer=ISSUER,
        subject="external-user-a",
        state=IdentityState.DISABLED,
        not_before=start,
        valid_until=end,
        expected_revision=1,
    )
    expect(disabled_external, "external_mapping_unavailable")

    expired_external = seed_identity(real_database, tenant_id="expired-external")
    expired_external.service.put_external_identity_mapping(
        expired_external.context("put_external_identity_mapping", "expire-external"),
        expired_external.mapping_id,
        user_id=expired_external.user_id,
        issuer=ISSUER,
        subject="external-user-a",
        state=IdentityState.ACTIVE,
        not_before=start,
        valid_until=NOW,
        expected_revision=1,
    )
    expect(expired_external, "external_mapping_unavailable")

    disabled_caller = seed_identity(real_database, tenant_id="disabled-caller")
    disabled_caller.service.put_caller(
        disabled_caller.context("put_caller", "disable-caller"),
        disabled_caller.caller_id,
        state=IdentityState.DISABLED,
        not_before=start,
        valid_until=end,
        expected_revision=1,
    )
    expect(disabled_caller, "caller_unavailable")

    expired_caller = seed_identity(real_database, tenant_id="expired-caller")
    expired_caller.service.put_caller(
        expired_caller.context("put_caller", "expire-caller"),
        expired_caller.caller_id,
        state=IdentityState.ACTIVE,
        not_before=start,
        valid_until=NOW,
        expected_revision=1,
    )
    expect(expired_caller, "caller_unavailable")

    disabled_client = seed_identity(real_database, tenant_id="disabled-client")
    disabled_client.service.disable_client_mapping(
        disabled_client.context("disable_client_mapping", "disable-client-resolver"),
        disabled_client.client_mapping_id,
        expected_revision=2,
    )
    expect(disabled_client, "client_mapping_unavailable")

    expired_client = seed_identity(real_database, tenant_id="expired-client")
    connection = real_database.connect_app()
    try:
        with connection.transaction():
            connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (expired_client.tenant_id,))
            connection.execute(
                "UPDATE foundation_identity.client_mappings SET valid_until=%s WHERE mapping_id=%s",
                (NOW, expired_client.client_mapping_id),
            )
    finally:
        connection.close()
    expect(expired_client, "client_mapping_unavailable")

    tenant_a = seed_identity(real_database, tenant_id="tenant-a")
    tenant_b = seed_identity(
        real_database,
        tenant_id="tenant-b",
        user_id="user-b",
        subject="external-user-b",
    )
    tenant_b_identity = tenant_b.verified_user(subject="external-user-b")
    with pytest.raises(IdentityResolutionError) as cross_tenant:
        tenant_a.service.resolve_principal(
            tenant_scope=TrustedTenantScope(tenant_a.tenant_id, ISSUER),
            verified_identity=tenant_b_identity,
            expected_actor_kind="END_USER",
        )
    assert cross_tenant.value.code == "external_mapping_unavailable"
    isolated = tenant_b.service.resolve_principal(
        tenant_scope=TrustedTenantScope(tenant_b.tenant_id, ISSUER),
        verified_identity=tenant_b_identity,
        expected_actor_kind="END_USER",
    )
    assert isolated.principal["tenant_id"] == "tenant-b"
    assert isolated.principal["end_user"]["user_id"] == "user-b"

    same_a = seed_identity(
        real_database,
        tenant_id="same-identity-a",
        user_id="user-same-a",
        subject="shared-external-subject",
    )
    same_b = seed_identity(
        real_database,
        tenant_id="same-identity-b",
        user_id="user-same-b",
        subject="shared-external-subject",
    )
    shared_identity = same_b.verified_user(subject="shared-external-subject")
    resolved_a = same_a.service.resolve_principal(
        tenant_scope=TrustedTenantScope(same_a.tenant_id, ISSUER),
        verified_identity=shared_identity,
        expected_actor_kind="END_USER",
    )
    resolved_b = same_b.service.resolve_principal(
        tenant_scope=TrustedTenantScope(same_b.tenant_id, ISSUER),
        verified_identity=shared_identity,
        expected_actor_kind="END_USER",
    )
    assert resolved_a.principal["tenant_id"] == "same-identity-a"
    assert resolved_a.principal["end_user"]["user_id"] == "user-same-a"
    assert resolved_b.principal["tenant_id"] == "same-identity-b"
    assert resolved_b.principal["end_user"]["user_id"] == "user-same-b"
    assert resolved_a.principal_digest != resolved_b.principal_digest


def test_resolver_rejects_revoked_entities_without_fallback(real_database: Any) -> None:
    start = NOW - timedelta(hours=1)
    end = NOW + timedelta(hours=1)

    def expect(fixture: Any, code: str) -> None:
        with pytest.raises(IdentityResolutionError) as error:
            fixture.service.resolve_principal(
                tenant_scope=TrustedTenantScope(fixture.tenant_id, ISSUER),
                verified_identity=fixture.verified_user(),
                expected_actor_kind="END_USER",
            )
        assert error.value.code == code

    revoked_user = seed_identity(real_database, tenant_id="revoked-user")
    revoked_user.service.put_user_principal(
        revoked_user.context("put_user_principal", "revoke-user"),
        revoked_user.user_id,
        state=IdentityState.REVOKED,
        not_before=start,
        valid_until=end,
        expected_revision=1,
    )
    expect(revoked_user, "user_unavailable")

    revoked_external = seed_identity(real_database, tenant_id="revoked-external")
    revoked_external.service.put_external_identity_mapping(
        revoked_external.context("put_external_identity_mapping", "revoke-external"),
        revoked_external.mapping_id,
        user_id=revoked_external.user_id,
        issuer=ISSUER,
        subject="external-user-a",
        state=IdentityState.REVOKED,
        not_before=start,
        valid_until=end,
        expected_revision=1,
    )
    expect(revoked_external, "external_mapping_unavailable")

    revoked_membership = seed_identity(real_database, tenant_id="revoked-membership")
    revoked_membership.service.put_membership(
        revoked_membership.context("put_membership", "revoke-membership"),
        revoked_membership.membership_id,
        user_id=revoked_membership.user_id,
        org_unit_ids=(revoked_membership.org_unit_id,),
        state=IdentityState.REVOKED,
        not_before=start,
        valid_until=end,
        expected_revision=1,
    )
    expect(revoked_membership, "membership_unavailable")

    revoked_caller = seed_identity(real_database, tenant_id="revoked-caller")
    revoked_caller.service.put_caller(
        revoked_caller.context("put_caller", "revoke-caller"),
        revoked_caller.caller_id,
        state=IdentityState.REVOKED,
        not_before=start,
        valid_until=end,
        expected_revision=1,
    )
    expect(revoked_caller, "caller_unavailable")

    revoked_org = seed_identity(real_database, tenant_id="revoked-org")
    revoked_org.service.put_org_unit(
        revoked_org.context("put_org_unit", "revoke-org"),
        revoked_org.org_unit_id,
        state=IdentityState.REVOKED,
        not_before=start,
        valid_until=end,
        expected_revision=1,
    )
    expect(revoked_org, "org_unit_unavailable")


def test_runtime_rejects_migrator_config_for_repository_and_service(real_database: Any) -> None:
    from foundation_core.identity.service import IdentityService

    with pytest.raises(IdentityStateError) as repository:
        IdentityRepository(real_database.migrator)
    assert repository.value.code == "unsafe_database_role"
    with pytest.raises(IdentityStateError) as service:
        IdentityService(
            real_database.migrator,
            expected_issuer=ISSUER,
            expected_config_digest=CONFIG_DIGEST,
            trusted_evidence_observers=("t08-control-plane",),
        )
    assert service.value.code == "unsafe_database_role"


def test_revoked_terminal_and_uint64_overflow_roll_back_entire_command(real_database: Any) -> None:
    fixture = seed_identity(real_database)
    fixture.service.put_org_unit(
        fixture.context("put_org_unit", "revoke-org"),
        fixture.org_unit_id,
        state=IdentityState.REVOKED,
        not_before=NOW - timedelta(hours=1),
        valid_until=NOW + timedelta(hours=1),
        expected_revision=1,
    )
    before_counts = _db_counts(real_database, fixture.tenant_id)
    before_head = _head(real_database, fixture.tenant_id)
    with pytest.raises(IdentityStateError) as revoked:
        fixture.service.put_org_unit(
            fixture.context("put_org_unit", "revive-revoked"),
            fixture.org_unit_id,
            state=IdentityState.ACTIVE,
            not_before=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=1),
            expected_revision=2,
        )
    assert revoked.value.code == "revoked_terminal"
    assert _db_counts(real_database, fixture.tenant_id) == before_counts
    assert _head(real_database, fixture.tenant_id) == before_head

    admin = real_database.admin_connection(real_database.db_name)
    try:
        admin.execute(
            "UPDATE foundation_identity.identity_heads SET identity_revision=%s WHERE tenant_id=%s",
            (UINT64_MAX, fixture.tenant_id),
        )
    finally:
        admin.close()
    with pytest.raises(IdentityConflictError) as overflow:
        fixture.service.put_caller(
            fixture.context("put_caller", "overflow-caller"),
            "caller-new",
            state=IdentityState.ACTIVE,
            not_before=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=1),
        )
    assert overflow.value.code == "revision_overflow"
    assert _db_counts(real_database, fixture.tenant_id) == before_counts
    connection = real_database.connect_app()
    try:
        with connection.transaction():
            connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (fixture.tenant_id,))
            assert connection.execute(
                "SELECT count(*) FROM foundation_identity.callers WHERE tenant_id=%s AND caller_id='caller-new'",
                (fixture.tenant_id,),
            ).fetchone() == (0,)
    finally:
        connection.close()
