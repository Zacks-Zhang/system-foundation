from __future__ import annotations

import foundation_sdk
from foundation_sdk import clock, ports, runtime, trust


T11_PUBLIC_SYMBOLS = {
    "AnchoredClock",
    "ReceivedAnchor",
    "SystemClock",
    "Cancellation",
    "Clock",
    "CoreEndpoint",
    "Deadline",
    "EndpointPurpose",
    "HttpLimits",
    "HttpRequest",
    "HttpResponse",
    "HttpStageTimings",
    "HttpTransport",
    "KeyMetadata",
    "KeyProvider",
    "KeyPurpose",
    "PortBinding",
    "ReplayDisposition",
    "ReplayStore",
    "Signature",
    "SnapshotStore",
    "SnapshotWatermark",
    "VerifiedMaterialBundle",
    "call_http_transport",
    "consume_replay_once",
    "ensure_watermark_not_lower",
    "sign_with_key_provider",
    "validate_http_exchange",
    "validate_replay_arguments",
    "BootstrapAuthority",
    "BootstrapRequest",
    "CapabilitySet",
    "FoundationSdk",
    "HealthSnapshot",
    "Runtime",
    "RuntimeBootstrapError",
    "RuntimeLimits",
    "RuntimeState",
    "SdkConfig",
    "VerifiedBootstrap",
    "BootstrapTrustPin",
    "PIN_FIELDS",
    "public_key_thumbprint",
    "verify_bootstrap_pin",
}

FS02_RUNTIME_SYMBOLS = {
    "ActorAssertionCredential",
    "ActorAssertionExpectation",
    "ContextFactory",
    "ContextReduction",
    "ContextVerifyExpectation",
    "IdentityMappingSource",
    "IdentityVerificationError",
    "IdentityVerifier",
    "JwksFetchLimits",
    "JwksFetcher",
    "JwksHttpResponse",
    "OidcCredential",
    "OidcIdentityExpectation",
    "OidcTrustConfig",
    "ReplayGuard",
    "ReplayReceipt",
    "SigningKeyBinding",
    "TrustBundleMaterial",
    "VerifiedContextMaterial",
    "VerifiedExternalIdentity",
    "VerifiedIdentity",
    "VerifiedIdentityMapping",
    "VerifiedMaterialSource",
}


FS03_PUBLIC_SYMBOLS = {
    "Decision",
    "LocalPep",
    "PolicyMaterialConfig",
    "PolicyMaterialLimits",
    "PolicyMaterialSource",
    "PolicyRecoveryCheckpoint",
    "PolicyRefresher",
    "PolicySnapshotAuthority",
    "PolicySnapshotSource",
    "RefreshReport",
    "RuntimePolicyMaterialSource",
    "VerifiedPolicySnapshot",
}


def test_t11_public_symbols_are_complete_in_package_all() -> None:
    exported = set(foundation_sdk.__all__)
    module_exports = (
        set(clock.__all__) | set(ports.__all__) | set(runtime.__all__) | set(trust.__all__)
    )
    assert T11_PUBLIC_SYMBOLS | FS02_RUNTIME_SYMBOLS == module_exports
    assert T11_PUBLIC_SYMBOLS | FS02_RUNTIME_SYMBOLS <= exported
    # FS-03 symbols are exported at the package root and remain importable from
    # foundation_sdk.runtime; runtime.__all__ stays the frozen FS-01/FS-02 exact
    # set exercised by test_fs02_public_api (which is outside the FS-03 write set).
    assert FS03_PUBLIC_SYMBOLS <= exported
    assert not FS03_PUBLIC_SYMBOLS & module_exports
    for name in sorted(FS03_PUBLIC_SYMBOLS):
        assert getattr(foundation_sdk, name) is getattr(runtime, name), name
    assert len(foundation_sdk.__all__) == len(exported)
    assert not {
        "_AnchorState",
        "_CandidateRejected",
        "_CONTRACT_SUPPORTED_CAPABILITIES",
        "_FORCE_CLOSE_TIMEOUT_SECONDS",
        "_SDK_SUPPORTED_CAPABILITIES",
    } & exported


def test_package_root_star_import_matches_all_exactly() -> None:
    namespace: dict[str, object] = {}
    exec("from foundation_sdk import *", namespace)  # noqa: S102
    imported = {name for name in namespace if name != "__builtins__"}
    assert imported == set(foundation_sdk.__all__)
    assert T11_PUBLIC_SYMBOLS | FS02_RUNTIME_SYMBOLS | FS03_PUBLIC_SYMBOLS <= imported
