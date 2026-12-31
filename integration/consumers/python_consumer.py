#!/usr/bin/env python3
"""Python SDK (``foundation_sdk``) joint-acceptance consumer.

Exercises the real Python FS-02 public API against the real isolated
Keycloak/PostgreSQL/Trust/View API stack: OIDC RS256 verification through a
real loopback HTTP JWKS fetcher and the real T07 mapping service,
ActorAssertion verification against the published TrustBundle,
``ContextFactory`` create/verify with real 0600 key material, real HTTP
View API calls, and the real PostgreSQL ``ReplayGuard`` store shared with the
Node SDK and T10 ``PgReplayStore``.

The report contains only safe digests, counts and stable error codes; raw
tokens, cookies, private keys, secrets and raw subjects never enter reports,
logs or artifacts (envelopes are compact signed context objects written to a
separate 0600 artifact file for cross-language verification).
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from foundation_contract.errors import ContractError as CoreContractError
from foundation_contract.jsonio import parse_json
from foundation_sdk import (
    BootstrapTrustPin,
    ContractError as SdkContractError,
    Cancellation,
    Deadline,
    HTTPBody,
    KeyPurpose,
    PortBinding,
    ReplayDisposition,
    SigningKeyBinding,
    build_request_binding,
    canonicalize,
    external_subject_digest,
    parse_time,
    public_key_thumbprint,
    resource_facts_digest,
    sign_actor_assertion,
    validate_authorization_scope,
)
from foundation_sdk.runtime import (
    ActorAssertionCredential,
    ActorAssertionExpectation,
    ContextFactory,
    ContextVerifyExpectation,
    IdentityVerifier,
    JwksFetchLimits,
    OidcCredential,
    OidcIdentityExpectation,
    OidcTrustConfig,
    ReplayGuard,
    TrustBundleMaterial,
    VerifiedContextMaterial,
)
from foundation_core.identity.service import IdentityService

from support import portal_flow as pf
from support import python_ports as ports
from support.python_ports import (
    REPLAY_NAMESPACE,
    REPO_ROOT,
    AnchoredSystemClock,
    CoreMappingSource,
    FailClosedBootstrapAuthority,
    FileSnapshotStore,
    PgReplayStore,
    ProtectedFileKeyProvider,
    UrllibHttpTransport,
    UrllibJwksFetcher,
    build_sdk_config,
    load_ed25519_private_key_file,
    parse_utc_ms,
    read_protected_json,
    read_secret_file,
    utc_ms,
    write_protected,
)

API_AUDIENCE = "https://foundation-api.foundation.test"
WORKLOAD_ISSUER = "https://workloads.foundation.test/portal-bff"
WORKLOAD_ID = "portal-bff"
PORTAL_VIEW_ACTION = "urn:omni:action:foundation.portal:view.read"
PORTAL_VIEW_RESOURCE_TYPE = "urn:omni:resource:foundation.portal:view"
OPERATION_DIGEST_DOMAIN = "omni.foundation.portal-operation.v1"
PAYLOAD_DIGEST_DOMAIN = "omni.foundation.portal-payload.v1"
UNCOVERED = [
    "Policy/PEP/DataScope/Decision, PolicyBundle and EffectiveActionDescriptor compilation/signing",
    "real SDK Runtime bootstrap/attestation/snapshot/readiness (BootstrapAuthority fails closed)",
    "production KMS/HSM, remote signing, TLS, HA, PITR, deployment and GA",
    "production IdentitySnapshot and signed mapping snapshots",
    "delegation, ContextEnvelope attenuation/multi-hop and AsyncContextRecord",
    "production HTTP/MCP/WS transport adapters and Collector/OTel",
]


def _sdk_version() -> str:
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version("foundation-sdk")
    except PackageNotFoundError:
        return "unknown"


def _state_core_config(state: Mapping[str, Any]):
    return ports.state_core_config(state)


def _read_trust_bundle(state: Mapping[str, Any], core) -> dict[str, Any]:
    return ports.read_trust_bundle(state, core)


def _decode_jwt_segment(segment: str) -> dict[str, Any]:
    import base64

    raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    value = parse_json(raw)
    if not isinstance(value, dict):
        raise RuntimeError("JWT segment is not a JSON object")
    return value


def _state_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)
    return path


def _deadline(clock: AnchoredSystemClock, timeout_ms: int = 5000) -> Deadline:
    return Deadline.from_timeout_ms(timeout_ms, monotonic_now_ns=clock.monotonic())


def _scope(*, not_after: str, material: VerifiedContextMaterial) -> dict[str, Any]:
    resource_id = "portal-view-identity"
    resource_attribute_digest = resource_facts_digest(
        {"resource_id": resource_id, "version": "1", "attributes": {}},
        resource_descriptor=material.resource_descriptor,
    )
    operation_digest = "sha256:" + hashlib.sha256(
        OPERATION_DIGEST_DOMAIN.encode("utf-8")
        + b"\x00"
        + canonicalize(
            {
                "action": PORTAL_VIEW_ACTION,
                "resource_type": PORTAL_VIEW_RESOURCE_TYPE,
                "resource_id": resource_id,
                "view_id": "identity",
            }
        )
    ).hexdigest()
    payload_digest = "sha256:" + hashlib.sha256(
        PAYLOAD_DIGEST_DOMAIN.encode("utf-8") + b"\x00" + canonicalize({"view_id": "identity"})
    ).hexdigest()
    scope = {
        "schema": "omni.foundation.authorization-scope.v1",
        "contract_version": "1.0",
        "action": PORTAL_VIEW_ACTION,
        "resource": {
            "resource_type": PORTAL_VIEW_RESOURCE_TYPE,
            "selector": {"kind": "COLLECTION", "resource_instance_digest": None},
        },
        "data_scope": None,
        "data_scope_digest": None,
        "field_projection": None,
        "field_projection_digest": None,
        "effective_freshness_class": "LOCAL_READ",
        "approval_required": False,
        "not_after": not_after,
        "operation_digest": operation_digest,
        "request_payload_digest": payload_digest,
        "resource_attribute_digest": resource_attribute_digest,
        "parent_scope_digest": None,
    }
    validate_authorization_scope(
        scope,
        effective_action=material.effective_action,
        resource_descriptor=material.resource_descriptor,
        declared_fields=material.declared_fields,
        expected_resource_instance_digest=material.expected_resource_instance_digest,
    )
    return scope


def _request_binding(*, view_api_origin: str, operation_digest: str) -> tuple[dict[str, Any], str]:
    uri = f"{view_api_origin.rstrip('/')}/views/identity"
    binding = build_request_binding(
        method="GET",
        uri=uri,
        body=HTTPBody.create(b""),
        semantic_headers={"accept": ["application/json"]},
        operation_digest=operation_digest,
    )
    return dict(binding), uri


def _material(state: Mapping[str, Any], bundle: Mapping[str, Any]) -> VerifiedContextMaterial:
    document = read_protected_json(str(state["material_file"]), "portal view material")
    return VerifiedContextMaterial(
        trust_bundle=bundle,
        effective_action=document["effective_action"],
        resource_descriptor=document["resource_descriptor"],
        declared_fields=document["declared_fields"],
        policy_revision=str(document["policy_revision"]),
        trust_revision=str(document["trust_revision"]),
        expected_resource_instance_digest=None,
    )


class _MaterialSource:
    def __init__(self, material: VerifiedContextMaterial) -> None:
        self._material = material

    def material(self, *, effective_now: datetime) -> VerifiedContextMaterial:
        del effective_now
        return self._material


def _traceparent() -> str:
    trace_id = secrets.token_hex(16)
    parent_id = secrets.token_hex(8)
    while trace_id == "0" * 32:
        trace_id = secrets.token_hex(16)
    while parent_id == "0" * 16:
        parent_id = secrets.token_hex(8)
    return f"00-{trace_id}-{parent_id}-01"


def _jwks_rsa_thumbprint(jwks: Mapping[str, Any], kid: str) -> str:
    keys = jwks.get("keys") if isinstance(jwks, Mapping) else None
    if not isinstance(keys, list):
        raise RuntimeError("JWKS is malformed")
    matching = [key for key in keys if isinstance(key, dict) and key.get("kid") == kid]
    if len(matching) != 1:
        raise RuntimeError("ID token signing key is missing from the real JWKS")
    key = matching[0]
    canonical = canonicalize({"e": key["e"], "kty": "RSA", "n": key["n"]})
    return ports.b64url(hashlib.sha256(canonical).digest())


def run_trust_only(state: Mapping[str, Any]) -> dict[str, Any]:
    core = ports.state_core_config(state)
    bundle = ports.read_trust_bundle(state, core)
    pin_mapping = read_protected_json(str(state["root_pin_file"]), "root pin file")
    result = ports.verify_python_trust(
        trust_bundle=bundle,
        pin_mapping=pin_mapping,
        effective_now=datetime.now(timezone.utc),
        expected_issuer=WORKLOAD_ISSUER,
        expected_workload_id=WORKLOAD_ID,
        expected_audience=API_AUDIENCE,
    )
    return {
        "pin_fields": result["pin_fields"],
        "pin_valid": result["pin_valid"],
        "bundle_valid": result["bundle_valid"],
        "verified_kid": result["verified_kid"],
        "root_digest": result["root_digest"],
        "bundle_content_digest": result["bundle_content_digest"],
        "trust_revision": result["trust_revision"],
    }


def build_actor_assertion_body(
    *,
    state: Mapping[str, Any],
    inputs: Mapping[str, Any],
    principal: Mapping[str, Any],
    principal_digest: str,
    identity_revision: str,
    identity_epoch: str,
    subject_digest: str,
    key_thumbprint: str,
) -> dict[str, Any]:
    session = inputs["session"]
    return {
        "schema": "omni.foundation.actor-assertion.v1",
        "contract_version": "1.0",
        "assertion_id": inputs["assertion_id"],
        "issuer": state["actor_issuer"],
        "audience": [state["api_audience"]],
        "actor": {
            "schema": "omni.foundation.assertion-actor-context.v1",
            "contract_version": "1.0",
            "principal": dict(principal),
            "execution_facts": {
                "schema": "omni.foundation.assertion-execution-facts.v1",
                "contract_version": "1.0",
                "principal_digest": principal_digest,
                "session": {
                    "session_id": session["session_id"],
                    "session_epoch": str(session["session_epoch"]),
                    "session_revision": str(session["session_revision"]),
                    "state": "ACTIVE",
                },
                "delegation": None,
                "identity_revision": identity_revision,
                "identity_epoch": identity_epoch,
                "extensions": {},
            },
            "principal_digest": principal_digest,
        },
        "issued_at": inputs["assertion_issued_at"],
        "not_before": inputs["assertion_not_before"],
        "expires_at": inputs["assertion_expires_at"],
        "verification_evidence": {
            "method": "BFF_SESSION",
            "verified_at": inputs["assertion_verified_at"],
            "issuer": state["issuer"],
            "subject_digest": subject_digest,
            "key_thumbprint": key_thumbprint,
            "source_request_id": inputs["source_request_id"],
            "evidence_extensions": {},
        },
    }


def _tamper_compact(value: str) -> str:
    parts = value.split(".")
    if len(parts) != 3 or len(parts[2]) < 2:
        raise RuntimeError("compact JWS is malformed")
    signature = parts[2]
    index = len(signature) // 2
    replacement = "A" if signature[index] != "A" else "B"
    parts[2] = signature[:index] + replacement + signature[index + 1 :]
    return ".".join(parts)


_CONTRACT_ERRORS = (CoreContractError, SdkContractError)


async def _error_code(awaitable: Any) -> str:
    try:
        await awaitable
    except _CONTRACT_ERRORS as error:
        return str(error.error_code)
    raise AssertionError("operation unexpectedly passed")


def _sync_error_code(operation: Any) -> str:
    try:
        operation()
    except _CONTRACT_ERRORS as error:
        return str(error.error_code)
    raise AssertionError("operation unexpectedly passed")


async def run_report(state: Mapping[str, Any], inputs: Mapping[str, Any], *, skip_http: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
    sdk_version = _sdk_version()
    core = _state_core_config(state)
    bundle = _read_trust_bundle(state, core)
    base_time = parse_utc_ms(inputs["base_time"])
    clock = AnchoredSystemClock()
    issuer = str(state["issuer"])
    jwks_url = f"{issuer}/protocol/openid-connect/certs"
    consumer_client_id = str(state["consumer_client_id"])
    claims_scope = str(state["claims_scope_name"])
    password = read_secret_file(str(state["user_password_file"]))
    unmapped_password = read_secret_file(str(state["unmapped_user_password_file"]))
    identity_service = IdentityService(
        core,
        expected_issuer=issuer,
        clock=lambda: datetime.now(timezone.utc),
    )
    jwks_fetcher = UrllibJwksFetcher()
    oidc_config = OidcTrustConfig(
        issuer=issuer,
        allowed_audiences=(API_AUDIENCE,),
        jwks_url=jwks_url,
        allowed_client_ids=(consumer_client_id, str(state["no_audience_client_id"])),
        timeout_seconds=5.0,
        refresh_cooldown_seconds=1,
        allow_loopback_http_for_tests=True,
    )
    verifier = IdentityVerifier(clock=clock, jwks_fetcher=jwks_fetcher, oidc_configs=(oidc_config,))

    claims_token = pf.password_token(
        state,
        consumer_client_id,
        str(state["consumer_client_secret_file"]),
        str(state["username"]),
        password,
        scope=f"openid {claims_scope}",
    )
    no_claims_token = pf.password_token(
        state,
        consumer_client_id,
        str(state["consumer_client_secret_file"]),
        str(state["username"]),
        password,
        scope="openid",
    )

    def token_claims(token: Mapping[str, Any]) -> dict[str, bool]:
        payload = _decode_jwt_segment(str(token["access_token"]).split(".")[1])
        return {
            "groups": "groups" in payload,
            "realm_access": "realm_access" in payload,
            "resource_access": "resource_access" in payload,
        }

    async def verify_user_token(token: Mapping[str, Any], *, subject_override: str | None = None) -> Any:
        id_payload = _decode_jwt_segment(str(token["id_token"]).split(".")[1])
        subject = str(id_payload["sub"]) if subject_override is None else subject_override
        digest = external_subject_digest({"issuer": issuer, "subject": subject})
        mapping = CoreMappingSource(
            identity_service=identity_service,
            tenant_id=str(state["tenant_id"]),
            issuer=issuer,
            raw_subject=subject,
            subject_digest=digest,
            api_audience=API_AUDIENCE,
        )
        return await verifier.verify(
            OidcCredential(str(token["access_token"])),
            OidcIdentityExpectation(
                issuer=issuer,
                audience=API_AUDIENCE,
                tenant_id=str(state["tenant_id"]),
                expected_actor_kind="END_USER",
                effective_now=clock.wall_time(),
                mapping_source=mapping,
                source_request_id=inputs["source_request_id"],
            ),
            deadline=_deadline(clock),
            cancellation=Cancellation(),
        )

    oidc_claims = await verify_user_token(claims_token)
    oidc_no_claims = await verify_user_token(no_claims_token)
    claims_fields = {
        "accept": True,
        "method": oidc_claims.method,
        "actor_kind": oidc_claims.actor_kind,
        "principal_digest": oidc_claims.principal_digest,
        "external_subject_digest": oidc_claims.external_subject_digest,
        "identity_revision": oidc_claims.identity_revision,
        "identity_epoch": oidc_claims.identity_epoch,
        "verified_kid": oidc_claims.verified_kid,
        "key_thumbprint": oidc_claims.key_thumbprint,
        "claims": token_claims(claims_token),
    }
    no_claims_fields = {
        "accept": True,
        "method": oidc_no_claims.method,
        "actor_kind": oidc_no_claims.actor_kind,
        "principal_digest": oidc_no_claims.principal_digest,
        "external_subject_digest": oidc_no_claims.external_subject_digest,
        "identity_revision": oidc_no_claims.identity_revision,
        "identity_epoch": oidc_no_claims.identity_epoch,
        "verified_kid": oidc_no_claims.verified_kid,
        "key_thumbprint": oidc_no_claims.key_thumbprint,
        "claims": token_claims(no_claims_token),
    }

    tampered_token = _tamper_compact(str(claims_token["access_token"]))
    tampered_code = await _error_code(
        verifier.verify(
            OidcCredential(tampered_token),
            OidcIdentityExpectation(
                issuer=issuer,
                audience=API_AUDIENCE,
                tenant_id=str(state["tenant_id"]),
                expected_actor_kind="END_USER",
                effective_now=clock.wall_time(),
                mapping_source=CoreMappingSource(
                    identity_service=identity_service,
                    tenant_id=str(state["tenant_id"]),
                    issuer=issuer,
                    raw_subject=str(_decode_jwt_segment(str(claims_token["id_token"]).split(".")[1])["sub"]),
                    subject_digest=external_subject_digest(
                        {
                            "issuer": issuer,
                            "subject": str(_decode_jwt_segment(str(claims_token["id_token"]).split(".")[1])["sub"]),
                        }
                    ),
                    api_audience=API_AUDIENCE,
                ),
            ),
            deadline=_deadline(clock),
            cancellation=Cancellation(),
        )
    )
    wrong_audience_token = pf.client_credentials_token(
        state, str(state["no_audience_client_id"]), str(state["no_audience_client_secret_file"])
    )
    wrong_audience_code = await _error_code(
        verifier.verify(
            OidcCredential(wrong_audience_token),
            OidcIdentityExpectation(
                issuer=issuer,
                audience=API_AUDIENCE,
                tenant_id=str(state["tenant_id"]),
                expected_actor_kind="CALLER_ONLY",
                effective_now=clock.wall_time(),
                mapping_source=CoreMappingSource(
                    identity_service=identity_service,
                    tenant_id=str(state["tenant_id"]),
                    issuer=issuer,
                    raw_subject="unused",
                    subject_digest=external_subject_digest({"issuer": issuer, "subject": "unused"}),
                    api_audience=API_AUDIENCE,
                ),
            ),
            deadline=_deadline(clock),
            cancellation=Cancellation(),
        )
    )
    unmapped_token = pf.password_token(
        state,
        consumer_client_id,
        str(state["consumer_client_secret_file"]),
        str(state["unmapped_username"]),
        unmapped_password,
        scope="openid",
    )
    unmapped_code = await _error_code(verify_user_token(unmapped_token))

    # TrustBundleMaterial and ID token key thumbprint from the real JWKS.
    now = clock.wall_time()
    trust_material = TrustBundleMaterial(bundle, effective_now=now)
    jwks_response = await jwks_fetcher.fetch(
        jwks_url,
        JwksFetchLimits(max_jwks_bytes=1_048_576, timeout_seconds=5.0),
        deadline=_deadline(clock),
        cancellation=Cancellation(),
    )
    jwks_document = parse_json(jwks_response.body)
    id_header = _decode_jwt_segment(str(claims_token["id_token"]).split(".")[0])
    id_payload = _decode_jwt_segment(str(claims_token["id_token"]).split(".")[1])
    key_thumbprint = _jwks_rsa_thumbprint(jwks_document, str(id_header["kid"]))
    subject_digest = external_subject_digest({"issuer": issuer, "subject": str(id_payload["sub"])})

    actor_key = load_ed25519_private_key_file(str(state["actor_key_file"]), "actor key file")
    assertion_body = build_actor_assertion_body(
        state=state,
        inputs=inputs,
        principal=oidc_claims.principal,
        principal_digest=oidc_claims.principal_digest,
        identity_revision=oidc_claims.identity_revision,
        identity_epoch=oidc_claims.identity_epoch,
        subject_digest=subject_digest,
        key_thumbprint=key_thumbprint,
    )
    signed_assertion = sign_actor_assertion(
        assertion_body,
        private_key_jwk=actor_key.private_jwk,
        kid=str(state["actor_kid"]),
        typ="omni-foundation-actor-assertion+jws",
    )

    async def verify_assertion(assertion: Mapping[str, Any], *, effective_now: datetime | None = None) -> Any:
        return await IdentityVerifier(clock=clock).verify(
            ActorAssertionCredential(assertion),
            ActorAssertionExpectation(
                expected_issuer=str(state["actor_issuer"]),
                expected_audiences=(API_AUDIENCE,),
                effective_now=now if effective_now is None else effective_now,
                trust_material=TrustBundleMaterial(bundle, effective_now=now if effective_now is None else effective_now),
                source_request_id=inputs["source_request_id"],
            ),
            deadline=_deadline(clock),
            cancellation=Cancellation(),
        )

    actor_identity = await verify_assertion(signed_assertion)
    tampered_assertion = dict(signed_assertion)
    tampered_assertion["signatures"] = [_tamper_compact(signed_assertion["signatures"][0])]
    tampered_assertion_code = await _error_code(verify_assertion(tampered_assertion))

    wrong_issuer_body = json.loads(json.dumps(assertion_body))
    wrong_issuer_body["issuer"] = "https://actors.foundation.test/other"
    wrong_issuer_assertion = sign_actor_assertion(
        wrong_issuer_body,
        private_key_jwk=actor_key.private_jwk,
        kid=str(state["actor_kid"]),
        typ="omni-foundation-actor-assertion+jws",
    )
    wrong_issuer_assertion_code = await _error_code(verify_assertion(wrong_issuer_assertion))

    unknown_kid_assertion = sign_actor_assertion(
        assertion_body,
        private_key_jwk=actor_key.private_jwk,
        kid="unknown-actor-kid",
        typ="omni-foundation-actor-assertion+jws",
    )
    unknown_kid_code = await _error_code(verify_assertion(unknown_kid_assertion))

    # Real SDK production configuration with real local ports.
    trust_domain = str(state["trust_domain"])
    binding = PortBinding(trust_domain, WORKLOAD_ID, WORKLOAD_ID)
    workdir = Path(str(state["workdir"]))
    snapshot_dir = _state_dir(workdir / "python-consumer-snapshot")
    key_provider = ProtectedFileKeyProvider(binding, ports.PORTAL_WORKLOAD_KEY_REF, str(state["workload_key_file"]))
    snapshot_store = FileSnapshotStore(binding, snapshot_dir)
    replay_store = PgReplayStore(core, binding, str(state["tenant_id"]))
    http_transport = UrllibHttpTransport(binding)
    bootstrap_authority = FailClosedBootstrapAuthority(binding)
    manifest_document = read_protected_json(str(state["bff_manifest_file"]), "BFF manifest")
    manifest_bytes = canonicalize(manifest_document)
    pin_mapping = read_protected_json(str(state["root_pin_file"]), "root pin file")
    pin = BootstrapTrustPin.from_mapping(pin_mapping)
    sdk_config = build_sdk_config(
        service_id=WORKLOAD_ID,
        workload_id=WORKLOAD_ID,
        manifest=manifest_document,
        manifest_bytes=manifest_bytes,
        trust_domain=trust_domain,
        pin=pin,
        min_trust_revision=int(str(state["min_trust_revision"])),
        trust_epoch=int(str(state["trust_epoch"])),
        clock=clock,
        key_provider=key_provider,
        snapshot_store=snapshot_store,
        replay_store=replay_store,
        http_transport=http_transport,
        bootstrap_authority=bootstrap_authority,
    )
    bootstrap_error_code = await _error_code(bootstrap_authority.bootstrap(None, deadline=_deadline(clock), cancellation=Cancellation()))
    material = _material(state, bundle)
    signing_key = SigningKeyBinding(
        key_ref=ports.PORTAL_WORKLOAD_KEY_REF,
        kid=str(state["workload_kid"]),
        issuer=WORKLOAD_ISSUER,
        workload_id=WORKLOAD_ID,
        thumbprint=key_provider.thumbprint,
    )
    factory = ContextFactory(config=sdk_config, signing_key=signing_key, material_source=_MaterialSource(material))
    scope = _scope(not_after=str(inputs["not_after"]), material=material)
    binding_document, uri = _request_binding(view_api_origin=str(inputs["view_api_origin"]), operation_digest=str(scope["operation_digest"]))
    ttl = int(inputs["ttl"])
    traceparent = _traceparent()
    envelope = await factory.create(
        actor_identity,
        actor_identity.execution,
        scope,
        binding_document,
        audience=API_AUDIENCE,
        ttl=ttl,
        traceparent=traceparent,
        not_after=str(inputs["not_after"]),
        deadline=_deadline(clock),
        cancellation=Cancellation(),
    )
    def verify_expectation() -> ContextVerifyExpectation:
        return ContextVerifyExpectation(
            material=material,
            expected_issuer=WORKLOAD_ISSUER,
            expected_workload_id=WORKLOAD_ID,
            expected_audience=API_AUDIENCE,
            effective_now=clock.wall_time(),
        )

    verified = factory.verify(envelope, verify_expectation())
    envelope_payload = verified.payload
    envelope_fields = {
        "created": True,
        "verified": True,
        "iss": str(envelope_payload["iss"]),
        "aud": envelope_payload["aud"],
        "jti": str(envelope_payload["jti"]),
        "iat": int(envelope_payload["iat"]),
        "exp": int(envelope_payload["exp"]),
        "not_after": str(envelope_payload["not_after"]),
        "scope_digest": verified.scope.digest,
        "request_binding_digest": verified.request_binding_digest,
        "raw_digest": verified.raw_envelope_digest,
        "verified_kid": verified.verified_kid,
        "uri": uri,
    }

    guard = ReplayGuard(replay_store, binding=binding, clock=clock)
    if skip_http:
        http_view = {"status": None, "view": None}
        http_replay = {"status": None, "error_code": None}
        shared_code = None
        shared_owner_key = None
    else:
        # Real HTTP GET to the real T10 View API.
        parsed_view = __import__("urllib.parse", fromlist=["urlsplit"]).urlsplit(str(inputs["view_api_origin"]))
        view_response = pf.raw_http(
            parsed_view.hostname or "127.0.0.1",
            parsed_view.port or 80,
            "GET",
            "/views/identity",
            headers=[
                ("Omni-Foundation-Context", envelope),
                ("traceparent", traceparent),
                ("X-Request-Id", str(inputs["http_request_id"])),
                ("Accept", "application/json"),
            ],
        )
        view_document = json.loads(view_response.body.decode("utf-8")) if view_response.body else {}
        view_projection = view_document.get("view") if isinstance(view_document, dict) else None
        replay_response = pf.raw_http(
            parsed_view.hostname or "127.0.0.1",
            parsed_view.port or 80,
            "GET",
            "/views/identity",
            headers=[
                ("Omni-Foundation-Context", envelope),
                ("traceparent", traceparent),
                ("X-Request-Id", str(inputs["http_request_id"])),
                ("Accept", "application/json"),
            ],
        )
        replay_document = json.loads(replay_response.body.decode("utf-8")) if replay_response.body else {}
        http_view = {
            "status": view_response.status,
            "view": view_projection
            if isinstance(view_projection, dict)
            else None,
        }
        http_replay = {
            "status": replay_response.status,
            "error_code": replay_document.get("error_code") if isinstance(replay_document, dict) else None,
        }
        # Shared PG replay store: the View API (Node PgReplayStore) already consumed this jti.
        shared_code = await _error_code(
            guard.consume(
                verified,
                verified.request_binding,
                effective_now=clock.wall_time(),
                deadline=_deadline(clock),
                cancellation=Cancellation(),
            )
        )
        shared_owner_key = replay_store.recorded[-1]["key"] if replay_store.recorded else None

    # A second envelope exercises the local PG ReplayGuard for NEW/REPLAY receipts.
    envelope2 = await factory.create(
        actor_identity,
        actor_identity.execution,
        scope,
        binding_document,
        audience=API_AUDIENCE,
        ttl=ttl,
        traceparent=_traceparent(),
        not_after=str(inputs["not_after"]),
        deadline=_deadline(clock),
        cancellation=Cancellation(),
    )
    verified2 = factory.verify(envelope2, verify_expectation())
    receipt = await guard.consume(
        verified2,
        verified2.request_binding,
        effective_now=clock.wall_time(),
        deadline=_deadline(clock),
        cancellation=Cancellation(),
    )
    owner_key = replay_store.recorded[-1]["key"]
    duplicate_code = await _error_code(
        guard.consume(
            verified2,
            verified2.request_binding,
            effective_now=clock.wall_time(),
            deadline=_deadline(clock),
            cancellation=Cancellation(),
        )
    )

    trust_result = ports.verify_python_trust(
        trust_bundle=bundle,
        pin_mapping=pin_mapping,
        effective_now=clock.wall_time(),
        expected_issuer=WORKLOAD_ISSUER,
        expected_workload_id=WORKLOAD_ID,
        expected_audience=API_AUDIENCE,
    )
    report = {
        "schema": "foundation-integration.sdk-report.v1",
        "sdk": {"name": "foundation-sdk", "language": "python", "version": sdk_version},
        "cases": {
            "oidc_claims": claims_fields,
            "oidc_no_claims": no_claims_fields,
            "oidc_tampered": {"accept": False, "error_code": tampered_code},
            "oidc_wrong_audience": {"accept": False, "error_code": wrong_audience_code},
            "oidc_unmapped_user": {"accept": False, "error_code": unmapped_code},
            "actor_assertion": {
                "accept": True,
                "method": actor_identity.method,
                "actor_kind": actor_identity.actor_kind,
                "principal_digest": actor_identity.principal_digest,
                "execution_context_digest": actor_identity.execution_context_digest,
                "assertion_digest": actor_identity.assertion_digest,
                "verified_kid": actor_identity.verified_kid,
            },
            "actor_assertion_tampered": {"accept": False, "error_code": tampered_assertion_code},
            "actor_assertion_wrong_issuer": {"accept": False, "error_code": wrong_issuer_assertion_code},
            "actor_assertion_unknown_kid": {"accept": False, "error_code": unknown_kid_code},
            "envelope": envelope_fields,
            "http_view": http_view,
            "http_replay": http_replay,
            "view_api_replay_shared": {"accept": False, "error_code": shared_code},
            "replay_guard": {
                "first": {
                    "disposition": "new",
                    "receipt": receipt.as_dict(),
                },
                "duplicate": {"accept": False, "error_code": duplicate_code},
                "owner_key": owner_key,
                "namespace": REPLAY_NAMESPACE,
                "local_read_consumed": receipt is not None,
            },
            "trust": {
                "pin_fields": trust_result["pin_fields"],
                "pin_valid": trust_result["pin_valid"],
                "bundle_valid": trust_result["bundle_valid"],
                "verified_kid": trust_result["verified_kid"],
                "root_digest": trust_result["root_digest"],
                "bundle_content_digest": trust_result["bundle_content_digest"],
                "trust_revision": trust_result["trust_revision"],
            },
            "sdk_config": {
                "constructed": True,
                "production_ports": True,
                "runtime_bootstrap_attempted": False,
                "bootstrap_error_code": bootstrap_error_code,
            },
            "uncovered": UNCOVERED,
        },
    }
    artifacts = {
        "producer": "python",
        "envelope": envelope,
        "traceparent": traceparent,
        "jti": str(envelope_payload["jti"]),
        "scope_digest": verified.scope.digest,
        "request_binding_digest": verified.request_binding_digest,
        "request_binding": verified.request_binding,
        "not_after": str(envelope_payload["not_after"]),
        "exp": int(envelope_payload["exp"]),
        "owner_key": shared_owner_key,
    }
    return report, artifacts


async def run_cross(
    state: Mapping[str, Any],
    inputs: Mapping[str, Any],
    external: Mapping[str, Any],
) -> dict[str, Any]:
    core = _state_core_config(state)
    bundle = _read_trust_bundle(state, core)
    clock = AnchoredSystemClock()
    trust_domain = str(state["trust_domain"])
    binding = PortBinding(trust_domain, WORKLOAD_ID, WORKLOAD_ID)
    workdir = Path(str(state["workdir"]))
    snapshot_dir = _state_dir(workdir / "python-consumer-snapshot-cross")
    key_provider = ProtectedFileKeyProvider(binding, ports.PORTAL_WORKLOAD_KEY_REF, str(state["workload_key_file"]))
    replay_store = PgReplayStore(core, binding, str(state["tenant_id"]))
    manifest_document = read_protected_json(str(state["bff_manifest_file"]), "BFF manifest")
    pin = BootstrapTrustPin.from_mapping(read_protected_json(str(state["root_pin_file"]), "root pin file"))
    sdk_config = build_sdk_config(
        service_id=WORKLOAD_ID,
        workload_id=WORKLOAD_ID,
        manifest=manifest_document,
        manifest_bytes=canonicalize(manifest_document),
        trust_domain=trust_domain,
        pin=pin,
        min_trust_revision=int(str(state["min_trust_revision"])),
        trust_epoch=int(str(state["trust_epoch"])),
        clock=clock,
        key_provider=key_provider,
        snapshot_store=FileSnapshotStore(binding, snapshot_dir),
        replay_store=replay_store,
        http_transport=UrllibHttpTransport(binding),
        bootstrap_authority=FailClosedBootstrapAuthority(binding),
    )
    material = _material(state, bundle)
    factory = ContextFactory(
        config=sdk_config,
        signing_key=SigningKeyBinding(
            key_ref=ports.PORTAL_WORKLOAD_KEY_REF,
            kid=str(state["workload_kid"]),
            issuer=WORKLOAD_ISSUER,
            workload_id=WORKLOAD_ID,
            thumbprint=key_provider.thumbprint,
        ),
        material_source=_MaterialSource(material),
    )
    effective_now = clock.wall_time()
    envelope = str(external["envelope"])
    verified = factory.verify(
        envelope,
        ContextVerifyExpectation(
            material=material,
            expected_issuer=WORKLOAD_ISSUER,
            expected_workload_id=WORKLOAD_ID,
            expected_audience=API_AUDIENCE,
            effective_now=effective_now,
        ),
    )
    payload = verified.payload
    guard = ReplayGuard(replay_store, binding=binding, clock=clock)
    try:
        await guard.consume(
            verified,
            verified.request_binding,
            effective_now=clock.wall_time(),
            deadline=_deadline(clock),
            cancellation=Cancellation(),
        )
        replay_accept = True
        replay_code = None
    except _CONTRACT_ERRORS as error:
        replay_accept = False
        replay_code = str(error.error_code)
    owner_key = replay_store.recorded[-1]["key"] if replay_store.recorded else None
    return {
        "verifier": "python",
        "producer": external.get("producer"),
        "verified": True,
        "jti": str(payload["jti"]),
        "scope_digest": verified.scope.digest,
        "request_binding_digest": verified.request_binding_digest,
        "not_after": str(payload["not_after"]),
        "exp": int(payload["exp"]),
        "replay": {"accept": replay_accept, "error_code": replay_code},
        "owner_key": owner_key,
        "namespace": REPLAY_NAMESPACE,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python_consumer")
    parser.add_argument("--state", required=True)
    parser.add_argument("--input")
    parser.add_argument("--out")
    parser.add_argument("--artifacts")
    parser.add_argument("--verify-external")
    parser.add_argument("--cross-out")
    parser.add_argument("--skip-http", action="store_true")
    parser.add_argument("--trust-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        state = json.loads(Path(args.state).read_text(encoding="utf-8"))
        if args.trust_only:
            print(json.dumps({"trust": run_trust_only(state)}, ensure_ascii=True, sort_keys=True))
            return 0
        if not args.input:
            parser.error("--input is required")
        inputs = json.loads(Path(args.input).read_text(encoding="utf-8"))
        if args.verify_external:
            external = json.loads(Path(args.verify_external).read_text(encoding="utf-8"))
            cross = asyncio.run(run_cross(state, inputs, external))
            payload = json.dumps(cross, ensure_ascii=True, sort_keys=True)
            if args.cross_out:
                write_protected(Path(args.cross_out), payload + "\n")
            else:
                print(payload)
            return 0
        report, artifacts = asyncio.run(run_report(state, inputs, skip_http=args.skip_http))
        payload = json.dumps(report, ensure_ascii=True, sort_keys=True, indent=1)
        if args.out:
            write_protected(Path(args.out), payload + "\n")
        else:
            print(payload)
        if args.artifacts:
            write_protected(Path(args.artifacts), json.dumps(artifacts, ensure_ascii=True, sort_keys=True) + "\n")
        return 0
    except Exception as error:  # noqa: BLE001 - report only a safe error envelope
        print(
            json.dumps({"status": "error", "error": type(error).__name__, "detail": str(error)[:160]}, ensure_ascii=True),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
