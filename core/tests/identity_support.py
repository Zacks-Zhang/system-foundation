from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Sequence

from foundation_core import migrations
from foundation_core.identity.models import (
    ClientVerificationEvidence,
    CommandContext,
    IdentityState,
    VerifiedOidcIdentity,
)
from foundation_core.identity.service import IdentityService


NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
ISSUER = "https://keycloak.foundation.test/realms/foundation"
CONFIG_DIGEST = "sha256:" + "a" * 64


@dataclass(frozen=True)
class IdentityFixture:
    service: IdentityService
    tenant_id: str
    user_id: str
    org_unit_id: str
    mapping_id: str
    membership_id: str
    caller_id: str
    client_id: str
    client_mapping_id: str

    def context(self, operation_id: str, idempotency_key: str, *, caller_id: str = "operator") -> CommandContext:
        return CommandContext(
            tenant_id=self.tenant_id,
            caller_id=caller_id,
            operation_id=operation_id,
            idempotency_key=idempotency_key,
            effective_now=NOW,
        )

    def verified_user(self, *, subject: str = "external-user-a", client_id: str | None = None) -> VerifiedOidcIdentity:
        return VerifiedOidcIdentity(
            issuer=ISSUER,
            subject=subject,
            client_id=client_id or self.client_id,
            audiences=(self.client_id,),
            issued_at=NOW - timedelta(seconds=10),
            not_before=NOW - timedelta(seconds=30),
            expires_at=NOW + timedelta(minutes=5),
            token_type="Bearer",
        )


def service_for(
    real_database: Any,
    *,
    clock: Callable[[], datetime] | None = None,
    expected_issuer: str | None = ISSUER,
    expected_config_digest: str = CONFIG_DIGEST,
    trusted_evidence_observers: Sequence[str] | None = ("t08-control-plane",),
) -> IdentityService:
    migrations.migrate(real_database.migrator, real_database.migrations_dir)
    return IdentityService(
        real_database.app,
        expected_issuer=expected_issuer,
        expected_config_digest=expected_config_digest,
        trusted_evidence_observers=trusted_evidence_observers,
        clock=clock or (lambda: NOW),
    )


def seed_identity(
    real_database: Any,
    *,
    tenant_id: str = "acme",
    user_id: str = "user-a",
    org_unit_id: str = "unit-a",
    subject: str = "external-user-a",
    activate_client: bool = True,
) -> IdentityFixture:
    service = service_for(real_database)
    not_before = NOW - timedelta(hours=1)
    valid_until = NOW + timedelta(hours=1)

    def context(operation: str, key: str) -> CommandContext:
        return CommandContext(tenant_id, "operator", operation, key, NOW)

    service.put_tenant(context("put_tenant", "tenant-create"))
    service.put_org_unit(
        context("put_org_unit", "org-create"),
        org_unit_id,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    service.put_user_principal(
        context("put_user_principal", "user-create"),
        user_id,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    external_mapping_id = "external-user-a"
    service.put_external_identity_mapping(
        context("put_external_identity_mapping", "external-create"),
        external_mapping_id,
        user_id=user_id,
        issuer=ISSUER,
        subject=subject,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    membership_id = "membership-a"
    service.put_membership(
        context("put_membership", "membership-create"),
        membership_id,
        user_id=user_id,
        org_unit_ids=(org_unit_id,),
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    caller_id = "caller-a"
    service.put_caller(
        context("put_caller", "caller-create"),
        caller_id,
        state=IdentityState.ACTIVE,
        not_before=not_before,
        valid_until=valid_until,
    )
    client_id = "foundation-user"
    client_mapping_id = "client-map-a"
    prepared = service.prepare_client_mapping(
        context("prepare_client_mapping", "client-prepare"),
        client_mapping_id,
        client_id=client_id,
        caller_id=caller_id,
        not_before=not_before,
        valid_until=valid_until,
    )
    if activate_client:
        evidence = ClientVerificationEvidence(
            issuer=ISSUER,
            client_id=client_id,
            caller_id=caller_id,
            mapping_id=client_mapping_id,
            config_digest=CONFIG_DIGEST,
            observed_at=NOW - timedelta(seconds=10),
            observer="t08-control-plane",
        )
        service.activate_client_mapping(
            context("activate_client_mapping", "client-activate"),
            client_mapping_id,
            evidence=evidence,
            expected_revision=prepared.revision,
        )
    return IdentityFixture(
        service=service,
        tenant_id=tenant_id,
        user_id=user_id,
        org_unit_id=org_unit_id,
        mapping_id=external_mapping_id,
        membership_id=membership_id,
        caller_id=caller_id,
        client_id=client_id,
        client_mapping_id=client_mapping_id,
    )
