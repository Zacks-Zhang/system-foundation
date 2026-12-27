from __future__ import annotations

from dataclasses import replace

import pytest

from foundation_sdk import ContractError, EndpointPurpose, KeyPurpose, SdkConfig

from .support import (
    REQUIRED_CAPABILITIES,
    FakeHttpTransport,
    FakeKeyProvider,
    FakeReplayStore,
    FakeSnapshotStore,
    make_harness,
)


def _error(config: SdkConfig, *, code: str = "invalid_configuration", **changes) -> None:
    with pytest.raises(ContractError) as caught:
        replace(config, **changes)
    assert caught.value.error_code == code


def test_production_configuration_cross_checks_the_injected_contract() -> None:
    harness = make_harness(production=True)
    config = harness.config
    assert config.binding() == harness.binding
    assert config.root_pin.trust_domain == config.trust_domain
    assert config.required_capabilities == REQUIRED_CAPABILITIES
    assert config.manifest_digest.startswith("sha256:")
    assert config.manifest_raw_digest == "sha256:" + __import__("hashlib").sha256(config.manifest_bytes).hexdigest()


def test_digest_only_and_cross_bound_pin_mismatches_are_rejected() -> None:
    harness = make_harness(production=True)
    _error(harness.config, root_pin=harness.pin.to_dict())
    _error(harness.config, trust_domain="other_trust")
    _error(harness.config, min_trust_revision=-1)


def test_identity_manifest_and_capability_mismatches_are_rejected() -> None:
    config = make_harness().config
    _error(config, workload_id="other_workload")
    _error(config, manifest_source_version="8")
    _error(config, required_capabilities=frozenset())
    _error(config, required_capabilities=frozenset({"invalid capability"}))
    _error(config, service_id="Invalid")
    _error(config, service_id="other_service")


def test_endpoint_uri_and_transport_purpose_mismatches_are_rejected() -> None:
    harness = make_harness(production=True)
    endpoints = harness.config.core_endpoints
    _error(harness.config, core_endpoints=endpoints[:2])
    _error(
        harness.config,
        core_endpoints=(*endpoints[:2], replace(endpoints[2], uri="http://core.example.test/snapshot")),
    )
    _error(harness.config, core_endpoints=(endpoints[0], endpoints[0], endpoints[2]))
    transport = replace(
        harness.http_transport,
        purposes=frozenset({EndpointPurpose.BOOTSTRAP, EndpointPurpose.ATTESTATION}),
    )
    _error(harness.config, http_transport=transport)


def test_missing_ports_and_wrong_bindings_are_rejected() -> None:
    harness = make_harness(production=True)
    _error(harness.config, key_provider=None)
    _error(harness.config, replay_store=None)
    wrong_key = replace(harness.key_provider, binding=replace(harness.binding, workload_id="other"))
    _error(harness.config, key_provider=wrong_key)
    wrong_transport = replace(
        harness.http_transport,
        binding=replace(harness.binding, trust_domain="other_trust"),
    )
    _error(harness.config, http_transport=wrong_transport)


def test_key_purpose_and_trust_purpose_must_be_restricted_and_supported() -> None:
    harness = make_harness(production=True)
    unsupported = replace(harness.key_provider, purposes=frozenset({KeyPurpose.ASYNC_CONTEXT_RECORD}))
    _error(harness.config, key_provider=unsupported)
    malformed = replace(harness.key_provider, purposes=frozenset({"root"}))
    _error(harness.config, key_provider=malformed)
    wrong_pin = replace(harness.pin, trust_domain="other_trust")
    _error(harness.config, root_pin=wrong_pin)


def test_finite_limits_are_required() -> None:
    harness = make_harness(production=True)
    with pytest.raises(ContractError):
        replace(harness.config.limits, bootstrap_timeout_ms=0)
    with pytest.raises(ContractError):
        replace(harness.config.limits, max_bootstrap_attempts=17)
    with pytest.raises(ContractError):
        replace(harness.config.http_limits, total_ms=10)


def test_production_rejects_test_only_and_memory_default_adapters() -> None:
    test_harness = make_harness()
    with pytest.raises(ContractError) as caught:
        replace(test_harness.config, _allow_test_adapters=False)
    assert caught.value.error_code == "invalid_configuration"

    production = make_harness(production=True)
    memory_replay = replace(production.replay_store, persistent_cross_instance=False)
    _error(production.config, replay_store=memory_replay)
    non_atomic_store = replace(production.snapshot_store, atomic_compare_and_save=False)
    _error(production.config, snapshot_store=non_atomic_store)
    fake_transport = replace(production.http_transport, production_backed=False)
    _error(production.config, http_transport=fake_transport)


def test_test_only_factory_owns_its_marker() -> None:
    with pytest.raises(ContractError):
        SdkConfig.for_tests_only(_allow_test_adapters=False)
