from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

import pytest

from foundation_contract.jsonio import canonicalize
from foundation_core.identity_saga.models import (
    STABLE_ERROR_CODES,
    FindingFact,
    KeycloakClientConfig,
    Readback,
    SagaError,
    SagaKind,
    SagaRecord,
    SagaRequest,
    SagaStage,
    SagaState,
    canonical_digest,
    canonical_time,
    derive_saga_id,
    disable_config,
    is_retryable,
)


ISSUER = "https://keycloak.foundation.test/realms/foundation"
NOW = datetime(2026, 12, 31, 12, 0, 0, 123000, tzinfo=timezone.utc)


def _config(**overrides: object) -> KeycloakClientConfig:
    values: dict[str, object] = {
        "issuer": ISSUER,
        "realm": "foundation",
        "client_id": "foundation-api",
        "audience": "foundation-api",
        "tenant_id": "acme",
        "mapping_id": "mapping-a",
    }
    values.update(overrides)
    return KeycloakClientConfig(**values)  # type: ignore[arg-type]


def _request(**overrides: object) -> SagaRequest:
    values: dict[str, object] = {
        "kind": "CREATE",
        "tenant_id": "acme",
        "idempotency_key": "create-1",
        "mapping_id": "mapping-a",
        "client_id": "foundation-api",
        "caller_id": "operator",
        "not_before": NOW - timedelta(hours=1),
        "valid_until": NOW + timedelta(hours=1),
        "audience": "foundation-api",
        "secret_output_path": "/run/secrets/foundation-api.secret",
    }
    values.update(overrides)
    return SagaRequest(**values)  # type: ignore[arg-type]


def test_keycloak_client_config_descriptor_canonical_digest_and_stability() -> None:
    config = _config()
    descriptor = config.descriptor()
    assert descriptor["schema"] == "foundation-core.keycloak-client-config.v1"
    assert descriptor["enabled"] is True
    assert descriptor["protocol"] == "openid-connect"
    assert descriptor["public_client"] is False
    assert descriptor["service_accounts_enabled"] is True
    assert descriptor["full_scope_allowed"] is False
    assert descriptor["attributes"] == {
        "foundation.managed_by": "foundation-saga",
        "foundation.mapping_id": "mapping-a",
        "foundation.tenant_id": "acme",
    }
    mapper = descriptor["audience_mapper"]
    assert mapper["name"] == "foundation-audience"
    assert mapper["protocol_mapper"] == "oidc-audience-mapper"
    assert mapper["consent_required"] is False
    assert mapper["config"] == {
        "included.client.audience": "foundation-api",
        "id.token.claim": "false",
        "access.token.claim": "true",
        "introspection.token.claim": "true",
    }
    canonical = canonicalize(descriptor)
    assert config.canonical_bytes() == canonical
    assert config.digest() == "sha256:" + hashlib.sha256(canonical).hexdigest()
    assert config.digest() == canonical_digest(descriptor)
    assert _config().digest() == config.digest()
    assert _config(audience="other-audience").digest() != config.digest()
    assert _config(mapping_id="mapping-b").digest() != config.digest()
    assert _config(tenant_id="globex").digest() != config.digest()
    assert _config(client_id="foundation-api-2").digest() != config.digest()


@pytest.mark.parametrize(
    "overrides",
    [
        {"issuer": "http://keycloak.foundation.test/realms/foundation"},
        {"issuer": "https://keycloak.foundation.test/realms/other"},
        {"issuer": ISSUER + "/"},
        {"realm": "Bad Realm"},
        {"client_id": "Upper"},
        {"client_id": ""},
        {"tenant_id": "Bad"},
        {"mapping_id": "bad id"},
        {"audience": "has space"},
        {"audience": "change_me"},
        {"audience": ""},
        {"issuer": "https://keycloak.foundation.test/realms/foundation?x=1"},
    ],
)
def test_keycloak_client_config_rejects_invalid_fields(overrides: dict[str, object]) -> None:
    with pytest.raises(SagaError) as error:
        _config(**overrides)
    assert error.value.code == "validation_error"


def test_disable_config_is_canonical_and_deterministic() -> None:
    raw, digest = disable_config(ISSUER, "foundation", "foundation-api")
    expected = canonicalize(
        {
            "schema": "foundation-core.keycloak-client-disable.v1",
            "issuer": ISSUER,
            "realm": "foundation",
            "client_id": "foundation-api",
            "enabled": False,
        }
    )
    assert raw == expected
    assert digest == "sha256:" + hashlib.sha256(expected).hexdigest()
    assert disable_config(ISSUER, "foundation", "foundation-api") == (raw, digest)
    with pytest.raises(SagaError) as error:
        disable_config(ISSUER, "foundation", "Bad")
    assert error.value.code == "validation_error"


def test_readback_matches_requires_managed_enabled_projection_and_digest() -> None:
    digest = _config().digest()
    assert Readback("foundation-api", "uuid", True, True, digest, True).matches(digest)
    assert not Readback("foundation-api", "uuid", False, True, digest, True).matches(digest)
    assert not Readback("foundation-api", "uuid", True, False, digest, True).matches(digest)
    assert not Readback("foundation-api", "uuid", True, True, None, False).matches(digest)
    assert not Readback("foundation-api", "uuid", True, True, "sha256:" + "0" * 64, True).matches(digest)


def test_saga_request_derives_deterministic_ids_and_digests() -> None:
    request = _request()
    assert request.normalized_kind is SagaKind.CREATE
    assert request.saga_id() == derive_saga_id("acme", SagaKind.CREATE, "create-1")
    assert request.saga_id().startswith("saga_")
    assert len(request.saga_id()) == len("saga_") + 32
    assert request.saga_id() == _request().saga_id()
    assert request.digest() == _request().digest()
    assert _request(idempotency_key="create-2").saga_id() != request.saga_id()
    assert _request(kind="ROTATE").saga_id() != request.saga_id()
    assert _request(caller_id="other").digest() != request.digest()
    assert _request(audience="other").digest() != request.digest()
    assert _request(secret_output_path="/run/secrets/other.secret").digest() != request.digest()
    assert _request(not_before=NOW - timedelta(minutes=30)).digest() != request.digest()
    disable = SagaRequest(
        kind=SagaKind.DISABLE,
        tenant_id="acme",
        idempotency_key="disable-1",
        client_id="foundation-api",
    )
    assert disable.saga_id() == derive_saga_id("acme", "DISABLE", "disable-1")
    assert disable.digest() == disable.digest()


@pytest.mark.parametrize(
    "overrides",
    [
        {"kind": "UNKNOWN"},
        {"tenant_id": "Bad"},
        {"tenant_id": "acme\n"},
        {"idempotency_key": ""},
        {"idempotency_key": "has space"},
        {"idempotency_key": "x" * 201},
        {"idempotency_key": "change_me"},
        {"client_id": "Bad"},
        {"client_id": None},
        {"mapping_id": None},
        {"mapping_id": "Bad"},
        {"caller_id": None},
        {"caller_id": "Bad"},
        {"not_before": None},
        {"valid_until": None},
        {"not_before": datetime(2026, 12, 31, 12, 0, tzinfo=timezone(timedelta(hours=8)))},
        {"valid_until": datetime(2026, 12, 31, 12, 0, tzinfo=timezone(timedelta(hours=8)))},
        {"not_before": datetime(2026, 12, 31, 12, 0, 0, 123456, tzinfo=timezone.utc)},
        {"valid_until": NOW - timedelta(hours=2)},
        {"valid_until": NOW - timedelta(hours=1)},
        {"audience": None},
        {"audience": "bad audience"},
        {"audience": "placeholder"},
        {"secret_output_path": None},
        {"secret_output_path": "relative/secret"},
        {"secret_output_path": "/tmp/bad\x01"},
    ],
)
def test_saga_request_rejects_invalid_create_fields(overrides: dict[str, object]) -> None:
    with pytest.raises(SagaError) as error:
        _request(**overrides)
    assert error.value.code == "validation_error"


@pytest.mark.parametrize(
    "overrides",
    [
        {"caller_id": "operator"},
        {"not_before": NOW},
        {"valid_until": NOW},
        {"audience": "foundation-api"},
        {"secret_output_path": "/run/secrets/x.secret"},
    ],
)
def test_saga_request_rejects_extra_disable_fields(overrides: dict[str, object]) -> None:
    with pytest.raises(SagaError) as error:
        SagaRequest(
            kind="DISABLE",
            tenant_id="acme",
            idempotency_key="disable-1",
            client_id="foundation-api",
            **overrides,  # type: ignore[arg-type]
        )
    assert error.value.code == "validation_error"


def test_saga_request_rejects_unknown_keyword_fields() -> None:
    with pytest.raises(TypeError):
        SagaRequest(
            kind="DISABLE",
            tenant_id="acme",
            idempotency_key="disable-1",
            client_id="foundation-api",
            extra="field",  # type: ignore[call-arg]
        )


def test_finding_fact_id_and_remediation_digest_are_deterministic() -> None:
    fact = FindingFact(
        tenant_id="acme",
        kind="MAPPING_ACTIVE_CONFIG_DRIFT",
        client_id="foundation-api",
        mapping_id="mapping-a",
        mapping_revision=3,
        observed_config_digest="sha256:" + "a" * 64,
        observed_enabled=True,
    )
    finding_id = fact.finding_id()
    assert finding_id.startswith("find_")
    assert len(finding_id) == len("find_") + 64
    assert finding_id == FindingFact(
        tenant_id="acme",
        kind="MAPPING_ACTIVE_CONFIG_DRIFT",
        client_id="foundation-api",
        mapping_id="mapping-a",
        mapping_revision=3,
        observed_config_digest="sha256:" + "a" * 64,
        observed_enabled=True,
    ).finding_id()
    assert fact.remediation_request_digest() == fact.remediation_request_digest()
    assert fact.remediation_request_digest().startswith("sha256:")
    assert FindingFact(
        tenant_id="acme",
        kind="MAPPING_ACTIVE_CLIENT_DISABLED",
        client_id="foundation-api",
        mapping_id="mapping-a",
        mapping_revision=3,
        observed_config_digest="sha256:" + "a" * 64,
        observed_enabled=True,
    ).finding_id() != finding_id
    assert FindingFact(
        tenant_id="globex",
        kind="MAPPING_ACTIVE_CONFIG_DRIFT",
        client_id="foundation-api",
        mapping_id="mapping-a",
        mapping_revision=3,
        observed_config_digest="sha256:" + "a" * 64,
        observed_enabled=True,
    ).finding_id() != finding_id


def test_error_codes_and_retryability_contract() -> None:
    assert all(STABLE_ERROR_CODES)
    for code in STABLE_ERROR_CODES:
        error = SagaError(code, "stable")
        assert error.code == code
        assert str(error) == "stable"
    with pytest.raises(ValueError):
        SagaError("not_a_real_code", "bad")
    assert is_retryable("keycloak_unavailable")
    assert is_retryable("database_error")
    assert is_retryable("secret_delivery_failed")
    assert not is_retryable("lease_lost")
    assert not is_retryable("client_state_mismatch")
    assert not is_retryable("secret_delivery_conflict")


def test_allowlisted_report_and_record_serialization() -> None:
    record = SagaRecord(
        tenant_id="acme",
        saga_id="saga_" + "a" * 32,
        kind=SagaKind.CREATE,
        state=SagaState.RUNNING,
        stage=SagaStage.CLIENT_APPLIED,
        revision=2,
        request_digest="sha256:" + "b" * 64,
        config_digest="sha256:" + "c" * 64,
        mapping_id="mapping-a",
        client_id="foundation-api",
        caller_id="operator",
        mapping_revision=None,
        attempts=1,
        last_error_code="keycloak_unavailable",
        lease_fencing=2,
    )
    body = record.as_dict()
    assert set(body) == {
        "tenant_id",
        "saga_id",
        "kind",
        "state",
        "stage",
        "revision",
        "request_digest",
        "config_digest",
        "mapping_id",
        "client_id",
        "caller_id",
        "mapping_revision",
        "attempts",
        "last_error_code",
        "lease_fencing",
        "replayed",
    }
    assert body["kind"] == "CREATE"
    assert body["state"] == "RUNNING"
    assert body["stage"] == "CLIENT_APPLIED"
    assert canonical_time(NOW) == "2026-12-31T12:00:00.123Z"
    with pytest.raises(SagaError):
        canonical_time(datetime(2026, 12, 31, 12, 0))
