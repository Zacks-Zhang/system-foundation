"""Offline executable FS-02 Identity/Context/Replay demonstration.

It generates throwaway RSA-2048 and Ed25519 keys in memory, signs real
RS256 access tokens, an ActorAssertion, a TrustBundle, and Context Envelopes
with the injected KeyProvider, and exercises verification, attenuation, and
ReplayGuard positive/negative paths. It never prints private keys, raw tokens,
or assertion material.

Production JWKS HTTP/TLS adapters, Core/Keycloak mapping, PostgreSQL/Keycloak
joint acceptance, production ReplayStore, KMS/HSM, TLS/HA, PEP/Decision,
HTTP/MCP/WS adapters, L2/L3, and GA remain UNCOVERED.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from foundation_sdk import (
    HTTPBody,
    BootstrapTrustPin,
    ContractError,
    CoreEndpoint,
    EndpointPurpose,
    HttpLimits,
    KeyMetadata,
    KeyPurpose,
    PortBinding,
    ReplayDisposition,
    RuntimeLimits,
    SdkConfig,
    Signature,
    build_request_binding,
    canonicalize,
    effective_action_digest,
    external_subject_digest,
    field_projection_digest,
    parse_time,
    principal_context_digest,
    public_key_thumbprint,
    sign_actor_assertion,
    trust_root_digest,
    validate_bootstrap_pin,
    validate_resource_facts,
)
from foundation_sdk.runtime import (
    ActorAssertionCredential,
    ActorAssertionExpectation,
    ContextFactory,
    ContextReduction,
    ContextVerifyExpectation,
    IdentityVerifier,
    JwksFetchLimits,
    JwksHttpResponse,
    OidcCredential,
    OidcIdentityExpectation,
    OidcTrustConfig,
    ReplayGuard,
    SigningKeyBinding,
    TrustBundleMaterial,
    VerifiedContextMaterial,
    VerifiedIdentityMapping,
)
from foundation_sdk.snapshot import TRUST_BUNDLE_DOMAIN, TRUST_BUNDLE_TYP, domain_separated_digest

REPO_ROOT = Path(__file__).resolve().parents[3]
NOW = parse_time("2026-12-31T12:00:00.000Z")
TRUST_DOMAIN = "trust_prod"
SERVICE_ID = "docs"
WORKLOAD_ID = "wl_docs"
ACTOR_ISSUER = "https://actor.example.test"
WORKLOAD_ISSUER = "https://workload.example.test"
AUDIENCE = "https://foundation.example.test"
IDP_ISSUER = "https://idp.example.test/realms/foundation"
ACTION = "urn:omni:action:documents:read"
RESOURCE_TYPE = "urn:omni:resource:documents:document"
INSTANCE_DIGEST = "sha256:" + "1" * 64
OPERATION_DIGEST = "sha256:" + "2" * 64
PAYLOAD_DIGEST = "sha256:" + "3" * 64
MANIFEST_DIGEST = "sha256:" + "4" * 64
TRACEPARENT = "00-" + "1" * 32 + "-" + "2" * 16 + "-01"


def _wire(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _ed_private_jwk() -> dict[str, str]:
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": _b64(public),
        "d": _b64(private.private_bytes_raw()),
    }


def _public(jwk: Mapping[str, str]) -> dict[str, str]:
    return {key: jwk[key] for key in ("kty", "crv", "x")}


def _ed_sign(private_jwk: Mapping[str, str], payload: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(_unb64(private_jwk["d"])).sign(payload)


class ExampleClock:
    def __init__(self, wall: datetime) -> None:
        self.wall = wall
        self.mono = 10_000_000_000

    def wall_time(self) -> datetime:
        return self.wall

    def monotonic(self) -> int:
        return self.mono


class ExampleKeyProvider:
    """Injected test-only KeyProvider wrapping a real in-memory Ed25519 key."""

    def __init__(self, binding: PortBinding, private_jwk: dict[str, str]) -> None:
        self.binding = binding
        self.purposes = frozenset({KeyPurpose.CONTEXT_ENVELOPE})
        self.production_backed = False
        self.key_ref = "example/context-envelope/key-1"
        self._private_jwk = private_jwk
        self.public_jwk = _public(private_jwk)
        self.thumbprint = public_key_thumbprint(self.public_jwk)

    async def sign(
        self, key_ref: str, payload: bytes, purpose: KeyPurpose, *, deadline, cancellation
    ) -> Signature:
        cancellation.raise_if_cancelled()
        return Signature(key_ref, purpose, "EdDSA", _ed_sign(self._private_jwk, payload))

    async def public_metadata(self, key_ref: str, *, deadline, cancellation) -> KeyMetadata:
        cancellation.raise_if_cancelled()
        return KeyMetadata(key_ref, self.public_jwk, self.thumbprint, self.purposes)


class ExampleSnapshotStore:
    binding: PortBinding
    production_backed = False
    persistent = False
    atomic_compare_and_save = False

    def __init__(self, binding: PortBinding) -> None:
        self.binding = binding

    async def load(self, *, deadline, cancellation):
        return None

    async def compare_and_save(self, expected_watermark, bundle, *, deadline, cancellation):
        raise ContractError("unavailable", "example snapshot store is test-only")


class ExampleReplayStore:
    """Example/test-only atomic in-memory ReplayStore; not a production store."""

    binding: PortBinding
    production_backed = False
    persistent_cross_instance = False
    atomic = False
    test_only = True

    def __init__(self, binding: PortBinding) -> None:
        self.binding = binding
        self.records: dict[tuple[str, str], str] = {}

    async def consume(
        self,
        namespace: str,
        key: str,
        binding_digest: str,
        ttl: timedelta,
        *,
        deadline,
        cancellation,
    ) -> ReplayDisposition:
        cancellation.raise_if_cancelled()
        existing = self.records.get((namespace, key))
        if existing is not None:
            return (
                ReplayDisposition.REPLAY
                if existing == binding_digest
                else ReplayDisposition.CONFLICT
            )
        self.records[(namespace, key)] = binding_digest
        return ReplayDisposition.NEW


class ExampleHttpTransport:
    binding: PortBinding
    production_backed = False
    purposes = frozenset(EndpointPurpose)

    def __init__(self, binding: PortBinding) -> None:
        self.binding = binding

    async def send(self, request, limits, *, deadline, cancellation):
        raise ContractError("unavailable", "example HTTP transport is test-only")


class ExampleAuthority:
    def __init__(self, binding: PortBinding, pin: BootstrapTrustPin) -> None:
        self.binding = binding
        self.pin = pin
        self.production_backed = False

    async def bootstrap(self, request, *, deadline, cancellation):
        raise ContractError("unavailable", "example bootstrap authority is test-only")

    async def refresh(self, request, *, deadline, cancellation):
        raise ContractError("unavailable", "example bootstrap authority is test-only")


class ExampleJwksFetcher:
    """Offline JwksFetcher returning one generated public JWKS document."""

    def __init__(self, jwks: dict[str, Any]) -> None:
        self._jwks = jwks

    async def fetch(self, jwks_url: str, limits: JwksFetchLimits, *, deadline, cancellation) -> JwksHttpResponse:
        cancellation.raise_if_cancelled()
        return JwksHttpResponse(200, "application/json", canonicalize(self._jwks), jwks_url)


class ExampleMappingSource:
    """Example IdentityMappingSource; real Core/IdentitySnapshot mapping is UNCOVERED."""

    async def resolve_mapping(self, verified_external, expectation, *, deadline, cancellation):
        cancellation.raise_if_cancelled()
        actor_kind = expectation.expected_actor_kind
        principal = {
            "schema": "omni.foundation.principal-context.v1",
            "contract_version": "1.0",
            "tenant_id": expectation.tenant_id,
            "caller_id": "caller-portal" if actor_kind == "END_USER" else "caller-service",
            "actor_kind": actor_kind,
            "client": {"client_id": verified_external.client_id, "mapping_id": "mapping-example"},
            "end_user": (
                {"user_id": "user-alice", "membership_id": "membership-alice", "org_unit_ids": ["org-alpha"]}
                if actor_kind == "END_USER"
                else None
            ),
            "extensions": {},
        }
        return VerifiedIdentityMapping(
            principal=principal,
            principal_digest=principal_context_digest(principal),
            identity_revision="17",
            identity_epoch="3",
        )


class ExampleMaterialSource:
    def __init__(self, material: VerifiedContextMaterial) -> None:
        self._material = material

    def material(self, *, effective_now: datetime) -> VerifiedContextMaterial:
        return self._material


def _error_code(operation) -> str:
    try:
        operation()
    except ContractError as error:
        return error.error_code
    raise AssertionError("operation unexpectedly passed")


async def _async_error_code(operation) -> str:
    try:
        await operation
    except ContractError as error:
        return error.error_code
    raise AssertionError("operation unexpectedly passed")


def _build_rs256_material() -> tuple[dict[str, Any], dict[str, str], str, str]:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.public_key().public_numbers()
    modulus = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    exponent = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    kid = "oidc-example-key-1"
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "kid": kid,
                "use": "sig",
                "alg": "RS256",
                "n": _b64(modulus),
                "e": _b64(exponent),
            }
        ]
    }
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    iat = int(NOW.timestamp()) - 10
    claims = {
        "iss": IDP_ISSUER,
        "sub": "service-account-1",
        "aud": [AUDIENCE],
        "azp": "client-service",
        "typ": "Bearer",
        "iat": iat,
        "nbf": iat,
        "exp": iat + 600,
    }
    signing_input = _b64(canonicalize(header)) + "." + _b64(canonicalize(claims))
    signature = private.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return jwks, header, f"{signing_input}.{_b64(signature)}", IDP_ISSUER


def _build_trust_bundle(workload_private_jwk: dict[str, str]) -> tuple[dict[str, Any], dict[str, Any], dict[str, str], dict[str, str]]:
    root_private = _ed_private_jwk()
    content_private = _ed_private_jwk()
    actor_private = _ed_private_jwk()
    root_public = _public(root_private)
    root_id = "root_example"
    root_usages = ["CONTENT", "ACTOR", "WORKLOAD"]
    root_digest = trust_root_digest(
        {"trust_domain": TRUST_DOMAIN, "root_id": root_id, "usages": root_usages, "public_key_jwk": root_public}
    )
    key_not_before = "2026-12-30T12:00:00.000Z"
    key_valid_until = "2027-01-15T12:00:00.000Z"
    body = {
        "schema": "omni.foundation.trust-bundle.v1",
        "contract_version": "1.0",
        "trust_domain": TRUST_DOMAIN,
        "trust_scope": "GLOBAL",
        "tenant_id": None,
        "trust_revision": "9",
        "issued_at": "2026-12-31T11:59:00.000Z",
        "not_before": "2026-12-31T11:00:00.000Z",
        "valid_until": "2027-01-01T00:00:00.000Z",
        "max_stale_ms": 300_000,
        "roots": [
            {
                "root_id": root_id,
                "root_revision": "5",
                "root_digest": root_digest,
                "usages": root_usages,
                "public_key_jwk": root_public,
                "not_before": key_not_before,
                "valid_until": key_valid_until,
                "state": "ACTIVE",
            }
        ],
        "root_rotation_proofs": [],
        "keys": [
            {
                "kid": "content-key-1",
                "root_id": root_id,
                "issuer": "https://content.example.test",
                "usages": ["CONTENT"],
                "public_key_jwk": _public(content_private),
                "not_before": key_not_before,
                "valid_until": key_valid_until,
                "state": "ACTIVE",
                "key_revision": "1",
            },
            {
                "kid": "actor-key-1",
                "root_id": root_id,
                "issuer": ACTOR_ISSUER,
                "usages": ["ACTOR"],
                "public_key_jwk": _public(actor_private),
                "not_before": key_not_before,
                "valid_until": key_valid_until,
                "state": "ACTIVE",
                "key_revision": "1",
            },
            {
                "kid": "workload-key-1",
                "root_id": root_id,
                "issuer": WORKLOAD_ISSUER,
                "usages": ["WORKLOAD"],
                "public_key_jwk": _public(workload_private_jwk),
                "not_before": key_not_before,
                "valid_until": key_valid_until,
                "state": "ACTIVE",
                "key_revision": "1",
            },
        ],
        "issuer_trusts": [
            {
                "issuer": ACTOR_ISSUER,
                "allowed_usages": ["ACTOR_ASSERTION"],
                "allowed_actor_kinds": ["CALLER_ONLY", "END_USER"],
                "audiences": [AUDIENCE],
                "state": "ACTIVE",
                "not_before": key_not_before,
                "valid_until": key_valid_until,
            },
            {
                "issuer": WORKLOAD_ISSUER,
                "allowed_usages": ["WORKLOAD_ENVELOPE"],
                "allowed_actor_kinds": [],
                "audiences": [AUDIENCE],
                "state": "ACTIVE",
                "not_before": key_not_before,
                "valid_until": key_valid_until,
            },
        ],
    }
    header = {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": TRUST_BUNDLE_DOMAIN,
        "kid": "content-key-1",
        "typ": TRUST_BUNDLE_TYP,
    }
    protected = _b64(canonicalize(header))
    payload = _b64(canonicalize(body))
    signature = _b64(_ed_sign(content_private, f"{protected}.{payload}".encode("ascii")))
    bundle = {
        **body,
        "content_digest": domain_separated_digest(TRUST_BUNDLE_DOMAIN, body),
        "content_signatures": [f"{protected}.{payload}.{signature}"],
    }
    pin = {
        "trust_domain": TRUST_DOMAIN,
        "root_id": root_id,
        "min_root_revision": "5",
        "root_digest": root_digest,
        "public_key_jwk": root_public,
        "public_key_thumbprint": public_key_thumbprint(root_public),
    }
    return bundle, pin, actor_private, _public(actor_private)


def _effective_action(effective_category: str = "LOCAL_READ") -> dict[str, Any]:
    value = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": ACTION,
        "resource_type": RESOURCE_TYPE,
        "declared_category": effective_category,
        "effective_category": effective_category,
        "effective_max_stale_ms": 120_000,
        "approval_template_id": None,
        "approval_template_revision": None,
        "oa_capability": None,
        "approval_request_action": None,
        "approval_request_field_projection": None,
        "action_descriptor_digest": "sha256:" + "0" * 64,
        "manifest_digest": MANIFEST_DIGEST,
        "effective_revision": "7",
    }
    value["action_descriptor_digest"] = effective_action_digest(value)
    return value


def _resource_descriptor() -> dict[str, Any]:
    return {
        "resource_type": RESOURCE_TYPE,
        "display_name": "Document",
        "attributes": [
            {"name": "owner_id", "type": "STRING", "required": True, "sensitive": False},
            {"name": "tags", "type": "STRING_SET", "required": False, "sensitive": False},
        ],
        "data_scope_features": ["owner_id", "resource-instance-digest-v1"],
    }


def _resource_attribute_digest(descriptor: Mapping[str, Any]) -> str:
    facts = {
        "resource_id": "document-1",
        "version": "3",
        "attributes": {"owner_id": "u1", "tags": ["zeta", "alpha"]},
    }
    return validate_resource_facts(facts, resource_descriptor=descriptor).digest


def _scope(
    *,
    freshness: str = "LOCAL_READ",
    approval_required: bool = False,
    not_after: str = "2026-12-31T12:00:50.000Z",
    projection: tuple[str, ...] = ("title", "owner_id"),
    parent_scope_digest: str | None = None,
) -> dict[str, Any]:
    descriptor = _resource_descriptor()
    projection_value = {"fields": list(projection)}
    return {
        "schema": "omni.foundation.authorization-scope.v1",
        "contract_version": "1.0",
        "action": ACTION,
        "resource": {
            "resource_type": RESOURCE_TYPE,
            "selector": {"kind": "INSTANCE", "resource_instance_digest": INSTANCE_DIGEST},
        },
        "data_scope": None,
        "data_scope_digest": None,
        "field_projection": projection_value,
        "field_projection_digest": field_projection_digest(projection_value),
        "effective_freshness_class": freshness,
        "approval_required": approval_required,
        "not_after": not_after,
        "operation_digest": OPERATION_DIGEST,
        "request_payload_digest": PAYLOAD_DIGEST,
        "resource_attribute_digest": _resource_attribute_digest(descriptor),
        "parent_scope_digest": parent_scope_digest,
    }


def _binding(uri: str = "https://api.example.test/v1/documents/document-1?z=1&a=2") -> dict[str, str]:
    return build_request_binding(
        method="GET",
        uri=uri,
        body=HTTPBody.create(b""),
        semantic_headers={"accept": ["application/json"], "idempotency-key": ["request-example-1"]},
        operation_digest=OPERATION_DIGEST,
    )


def _material(
    bundle: Mapping[str, Any],
    *,
    effective_category: str = "LOCAL_READ",
) -> VerifiedContextMaterial:
    return VerifiedContextMaterial(
        trust_bundle=bundle,
        effective_action=_effective_action(effective_category),
        resource_descriptor=_resource_descriptor(),
        declared_fields=("title", "owner_id"),
        policy_revision="12",
        trust_revision="9",
        expected_resource_instance_digest=INSTANCE_DIGEST,
    )


def _sdk_config(
    *,
    clock: ExampleClock,
    binding: PortBinding,
    key_provider: ExampleKeyProvider,
    pin: BootstrapTrustPin,
    manifest: dict[str, Any],
    replay_store: ExampleReplayStore,
) -> SdkConfig:
    return SdkConfig.for_tests_only(
        service_id=SERVICE_ID,
        workload_id=WORKLOAD_ID,
        manifest_bytes=canonicalize(manifest),
        manifest_source_version=manifest["manifest_revision"],
        core_endpoints=(
            CoreEndpoint(EndpointPurpose.BOOTSTRAP, "https://core.example.test/bootstrap"),
            CoreEndpoint(EndpointPurpose.ATTESTATION, "https://core.example.test/attest"),
            CoreEndpoint(EndpointPurpose.SNAPSHOT, "https://core.example.test/snapshot"),
        ),
        required_capabilities=frozenset(manifest["required_capabilities"]),
        required_key_purposes=frozenset({KeyPurpose.CONTEXT_ENVELOPE}),
        trust_domain=TRUST_DOMAIN,
        root_pin=pin,
        min_trust_revision=1,
        trust_epoch=1,
        clock=clock,
        key_provider=key_provider,
        snapshot_store=ExampleSnapshotStore(binding),
        replay_store=replay_store,
        http_transport=ExampleHttpTransport(binding),
        bootstrap_authority=ExampleAuthority(binding, pin),
        http_limits=HttpLimits(50, 100, 100, 100, 300, 1_000_000, 1_000_000),
        limits=RuntimeLimits(
            bootstrap_timeout_ms=1_000,
            refresh_timeout_ms=1_000,
            refresh_interval_ms=60_000,
            max_bootstrap_attempts=2,
            retry_backoff_ms=1,
            max_manifest_bytes=1_000_000,
            max_in_flight=2,
            max_waiters=4,
        ),
    )


def _manifest() -> dict[str, Any]:
    document = json.loads((REPO_ROOT / "contract/generated/vectors/manifest.json").read_bytes())
    return next(
        item["input"]["value"]
        for item in document["vectors"]
        if item["vector_id"] == "manifest.accept.base"
    )


async def main() -> None:
    manifest = _manifest()
    clock = ExampleClock(NOW)
    binding = PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID)
    workload_private = _ed_private_jwk()
    key_provider = ExampleKeyProvider(binding, workload_private)
    bundle, pin_mapping, actor_private, actor_public = _build_trust_bundle(workload_private)
    pin = BootstrapTrustPin.from_mapping(pin_mapping)
    validated_pin = validate_bootstrap_pin(pin_mapping, trust_bundle=bundle, effective_now=NOW)
    print(f"TRUST_BUNDLE_AND_PIN=VALIDATED kid={validated_pin.verified_kid}")

    # OIDC + Foundation mapping path with a real RS256 token and injected JWKS fetcher.
    jwks, _, token, idp_issuer = _build_rs256_material()
    oidc_config = OidcTrustConfig(
        issuer=idp_issuer,
        allowed_audiences=(AUDIENCE,),
        jwks_url=f"{idp_issuer}/protocol/openid-connect/certs",
        allowed_client_ids=("client-service", "client-portal"),
    )
    verifier = IdentityVerifier(
        clock=clock,
        jwks_fetcher=ExampleJwksFetcher(jwks),
        oidc_configs=(oidc_config,),
    )
    caller_identity = await verifier.verify(
        OidcCredential(token),
        OidcIdentityExpectation(
            issuer=idp_issuer,
            audience=AUDIENCE,
            tenant_id="tenant-example",
            expected_actor_kind="CALLER_ONLY",
            effective_now=NOW,
            mapping_source=ExampleMappingSource(),
            source_request_id="request-example-1",
        ),
        deadline=Deadline_now(clock),
        cancellation=Cancellation_new(),
    )
    print(
        "OIDC_CALLER_ONLY=ACCEPTED "
        f"method={caller_identity.method} kid={caller_identity.verified_kid} "
        f"principal_digest={caller_identity.principal_digest[:16]}"
    )
    token_header, token_body, token_signature = token.split(".")
    tampered_token = (
        f"{token_header}.{token_body}."
        f"{('A' if token_signature[0] != 'A' else 'B') + token_signature[1:]}"
    )
    tampered_code = await _async_error_code(
        verifier.verify(
            OidcCredential(tampered_token),
            OidcIdentityExpectation(
                issuer=idp_issuer,
                audience=AUDIENCE,
                tenant_id="tenant-example",
                expected_actor_kind="CALLER_ONLY",
                effective_now=NOW,
                mapping_source=ExampleMappingSource(),
            ),
            deadline=Deadline_now(clock),
            cancellation=Cancellation_new(),
        )
    )
    print(f"OIDC_TAMPERED_TOKEN=BLOCKED:{tampered_code}")

    # ActorAssertion path verified against the TrustBundle.
    trust_material = TrustBundleMaterial(bundle, effective_now=NOW)
    end_user_principal = {
        "schema": "omni.foundation.principal-context.v1",
        "contract_version": "1.0",
        "tenant_id": "tenant-example",
        "caller_id": "caller-portal",
        "actor_kind": "END_USER",
        "client": {"client_id": "client-portal", "mapping_id": "mapping-alice"},
        "end_user": {"user_id": "user-alice", "membership_id": "membership-alice", "org_unit_ids": ["org-alpha"]},
        "extensions": {},
    }
    execution_facts = {
        "schema": "omni.foundation.assertion-execution-facts.v1",
        "contract_version": "1.0",
        "principal_digest": principal_context_digest(end_user_principal),
        "session": {
            "session_id": "session-alice",
            "session_epoch": "3",
            "session_revision": "7",
            "state": "ACTIVE",
        },
        "delegation": None,
        "identity_revision": "17",
        "identity_epoch": "3",
        "extensions": {},
    }
    assertion = sign_actor_assertion(
        {
            "schema": "omni.foundation.actor-assertion.v1",
            "contract_version": "1.0",
            "assertion_id": "assertion-example-1",
            "issuer": ACTOR_ISSUER,
            "audience": [AUDIENCE],
            "actor": {
                "schema": "omni.foundation.assertion-actor-context.v1",
                "contract_version": "1.0",
                "principal": end_user_principal,
                "execution_facts": execution_facts,
                "principal_digest": execution_facts["principal_digest"],
            },
            "issued_at": _wire(NOW - timedelta(seconds=10)),
            "not_before": _wire(NOW - timedelta(seconds=10)),
            "expires_at": _wire(NOW + timedelta(seconds=100)),
            "verification_evidence": {
                "method": "OIDC_USER",
                "verified_at": _wire(NOW - timedelta(seconds=10)),
                "issuer": idp_issuer,
                "subject_digest": external_subject_digest(
                    {"issuer": idp_issuer, "subject": "user-alice"}
                ),
                "key_thumbprint": public_key_thumbprint(actor_public),
                "source_request_id": "request-example-1",
                "evidence_extensions": {},
            },
        },
        private_key_jwk=actor_private,
        kid="actor-key-1",
        typ="omni-actor-assertion+jws",
    )
    actor_identity = await IdentityVerifier(clock=clock).verify(
        ActorAssertionCredential(assertion),
        ActorAssertionExpectation(
            expected_issuer=ACTOR_ISSUER,
            expected_audiences=(AUDIENCE,),
            effective_now=NOW,
            trust_material=trust_material,
        ),
        deadline=Deadline_now(clock),
        cancellation=Cancellation_new(),
    )
    print(
        "ACTOR_ASSERTION_END_USER=ACCEPTED "
        f"method={actor_identity.method} kid={actor_identity.verified_kid} "
        f"assertion_digest={actor_identity.assertion_digest[:16]}"
    )

    # ContextFactory: create, verify, and attenuate with the injected KeyProvider.
    replay_store = ExampleReplayStore(binding)
    config = _sdk_config(
        clock=clock,
        binding=binding,
        key_provider=key_provider,
        pin=pin,
        manifest=manifest,
        replay_store=replay_store,
    )
    material = _material(bundle)
    factory = ContextFactory(
        config=config,
        signing_key=SigningKeyBinding(
            key_ref=key_provider.key_ref,
            kid="workload-key-1",
            issuer=WORKLOAD_ISSUER,
            workload_id=WORKLOAD_ID,
            thumbprint=key_provider.thumbprint,
        ),
        material_source=ExampleMaterialSource(material),
    )
    parent_compact = await factory.create(
        actor_identity,
        actor_identity.execution,
        _scope(),
        _binding(),
        audience=AUDIENCE,
        ttl=60,
        traceparent=TRACEPARENT,
        not_after="2026-12-31T12:00:50.000Z",
        deadline=Deadline_now(clock),
        cancellation=Cancellation_new(),
    )
    expectation = ContextVerifyExpectation(
        material=material,
        expected_issuer=WORKLOAD_ISSUER,
        expected_workload_id=WORKLOAD_ID,
        expected_audience=AUDIENCE,
        effective_now=NOW,
    )
    parent = factory.verify(parent_compact, expectation)
    print(
        f"ENVELOPE_CREATED_AND_VERIFIED len={len(parent_compact)} hop=0 kid={parent.verified_kid} "
        f"scope_digest={parent.scope.digest[:16]}"
    )
    env_header, env_body, env_signature = parent_compact.split(".")
    tampered_envelope = (
        f"{env_header}.{env_body}."
        f"{('A' if env_signature[0] != 'A' else 'B') + env_signature[1:]}"
    )
    print(f"ENVELOPE_TAMPERED=BLOCKED:{_error_code(lambda: factory.verify(tampered_envelope, expectation))}")

    child_scope = _scope(
        freshness="LOCAL_WRITE",
        not_after="2026-12-31T12:00:30.000Z",
        projection=("title",),
        parent_scope_digest=parent.scope.digest,
    )
    child_compact = await factory.attenuate(
        parent,
        ContextReduction(scope=child_scope),
        _binding("https://api.example.test/v1/documents/document-1?z=1&a=2&hop=2"),
        audience=AUDIENCE,
        ttl=30,
        traceparent=TRACEPARENT,
        not_after="2026-12-31T12:00:30.000Z",
        deadline=Deadline_now(clock),
        cancellation=Cancellation_new(),
    )
    child = factory.verify(child_compact, ContextVerifyExpectation(**{**expectation.__dict__, "parent_context": parent}))
    print(
        f"ENVELOPE_ATTENUATED hop={child.payload['hop']} "
        f"parent_digest_match={child.payload['parent_envelope_digest'] == parent.raw_envelope_digest}"
    )

    # ReplayGuard over the injected persistent-port contract (example store is test-only).
    guard = ReplayGuard(replay_store, binding=binding, clock=clock)
    receipt = await guard.consume(
        parent,
        parent.request_binding,
        effective_now=NOW,
        deadline=Deadline_now(clock),
        cancellation=Cancellation_new(),
    )
    print(
        f"REPLAY_NEW=ACCEPTED jti={receipt.jti} retain_until={receipt.retain_until}"
    )
    duplicate_code = await _async_error_code(
        guard.consume(
            parent,
            parent.request_binding,
            effective_now=NOW,
            deadline=Deadline_now(clock),
            cancellation=Cancellation_new(),
        )
    )
    print(f"REPLAY_DUPLICATE=BLOCKED:{duplicate_code}")

    # PUBLIC_NONSECURITY exemption is derived from verified facts only.
    public_material = _material(bundle, effective_category="PUBLIC_NONSECURITY")
    public_factory = ContextFactory(
        config=config,
        signing_key=SigningKeyBinding(
            key_ref=key_provider.key_ref,
            kid="workload-key-1",
            issuer=WORKLOAD_ISSUER,
            workload_id=WORKLOAD_ID,
            thumbprint=key_provider.thumbprint,
        ),
        material_source=ExampleMaterialSource(public_material),
    )
    caller_execution = {
        "schema": "omni.foundation.execution-context.v1",
        "contract_version": "1.0",
        "principal_digest": caller_identity.principal_digest,
        "session": None,
        "delegation": None,
        "assertion_reference": None,
        "identity_revision": caller_identity.identity_revision,
        "identity_epoch": caller_identity.identity_epoch,
        "extensions": {},
    }
    public_compact = await public_factory.create(
        caller_identity,
        caller_execution,
        _scope(
            freshness="PUBLIC_NONSECURITY",
            not_after="2026-12-31T12:00:50.000Z",
        ),
        _binding(),
        audience=AUDIENCE,
        ttl=60,
        traceparent=TRACEPARENT,
        not_after="2026-12-31T12:00:50.000Z",
        deadline=Deadline_now(clock),
        cancellation=Cancellation_new(),
    )
    public_context = public_factory.verify(
        public_compact,
        ContextVerifyExpectation(
            material=public_material,
            expected_issuer=WORKLOAD_ISSUER,
            expected_workload_id=WORKLOAD_ID,
            expected_audience=AUDIENCE,
            effective_now=NOW,
        ),
    )
    exempt = await guard.consume(
        public_context,
        public_context.request_binding,
        effective_now=NOW,
        deadline=Deadline_now(clock),
        cancellation=Cancellation_new(),
    )
    print(f"PUBLIC_NONSECURITY_EXEMPT={exempt is None}")

    print("PRODUCTION_JWKS_HTTP_ADAPTER=UNCOVERED")
    print("CORE_KEYCLOAK_MAPPING_AND_POSTGRESQL=UNCOVERED")
    print("PRODUCTION_PERSISTENT_REPLAYSTORE=UNCOVERED")
    print("KMS_HSM_TLS_HA_AND_DEPLOYMENT=UNCOVERED")
    print("LOCAL_PEP_DECISION_AND_HTTP_MCP_WS_ADAPTERS=UNCOVERED")
    print("L2_L3_AND_SDK_GA=UNCOVERED")


def Deadline_now(clock: ExampleClock):
    from foundation_sdk import Deadline

    return Deadline.from_timeout_ms(5_000, monotonic_now_ns=clock.monotonic())


def Cancellation_new():
    from foundation_sdk import Cancellation

    return Cancellation()


if __name__ == "__main__":
    asyncio.run(main())
