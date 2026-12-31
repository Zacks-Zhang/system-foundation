"""T13 FS-02 test support with real cryptography, loopback HTTP, and SQLite persistence.

Every key, JWS, JWT, and TrustBundle here is produced by real cryptography at
test time; fixture JSON files hold only public material and signed tokens whose
private keys were discarded. Nothing in this module is a production adapter.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import http.client
import json
import sqlite3
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urljoin, urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from foundation_sdk import (
    Cancellation,
    ContractError,
    CoreEndpoint,
    Deadline,
    EndpointPurpose,
    HttpLimits,
    HTTPBody,
    KeyMetadata,
    KeyPurpose,
    PortBinding,
    ReplayDisposition,
    RuntimeLimits,
    SdkConfig,
    Signature,
    build_request_binding,
    canonicalize,
    execution_context_digest,
    external_subject_digest,
    field_projection_digest,
    parse_time,
    principal_context_digest,
    public_key_thumbprint,
    sign_actor_assertion,
    trust_root_digest,
    validate_resource_facts,
)
from foundation_sdk.manifest import effective_action_digest
from foundation_sdk.runtime import (
    ContextFactory,
    OidcTrustConfig,
    SigningKeyBinding,
    TrustBundleMaterial,
    VerifiedContextMaterial,
    VerifiedIdentityMapping,
    JwksHttpResponse,
    JwksFetchLimits,
    JwksFetcher,
    OidcCredential,
)
from foundation_sdk.snapshot import TRUST_BUNDLE_DOMAIN, TRUST_BUNDLE_TYP, domain_separated_digest

from .support import (
    MANIFEST,
    MANIFEST_BYTES,
    REQUIRED_CAPABILITIES,
    ROOT_PIN,
    SERVICE_ID,
    TRUST_DOMAIN,
    WORKLOAD_ID,
    FakeAuthority,
    FakeHttpTransport,
    FakeReplayStore,
    FakeSnapshotStore,
    ManualClock,
)

REPOSITORY = Path(__file__).resolve().parents[4]
FIXTURE_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "fs02"
CORE_FIXTURE_PATH = FIXTURE_DIR / "core-fixtures.json"
OIDC_FIXTURE_PATH = FIXTURE_DIR / "oidc-rs256-fixture.json"

EFFECTIVE_NOW = parse_time("2026-12-31T12:00:00.000Z")
TOKEN_NOW = parse_time("2026-12-31T12:00:30.000Z")
ACTION = "urn:omni:action:documents:read"
WRITE_ACTION = "urn:omni:action:documents:write"
RESOURCE_TYPE = "urn:omni:resource:documents:document"
INSTANCE_DIGEST = "sha256:" + "1" * 64
OPERATION_DIGEST = "sha256:" + "2" * 64
PAYLOAD_DIGEST = "sha256:" + "3" * 64
MANIFEST_DIGEST = "sha256:" + "4" * 64
TRACEPARENT = "00-" + "1" * 32 + "-" + "2" * 16 + "-01"
ACTOR_ISSUER = "https://actor.fixture.example.test"
WORKLOAD_ISSUER = "https://workload.fixture.example.test"
CONTENT_ISSUER = "https://content.fixture.example.test"
AUDIENCE = "https://foundation.example.test"
OIDC_IDP_SUBJECT_ISSUER = "https://idp.fixture.example.test/realms/foundation"
DEFAULT_KEY_REF = "kms://foundation/context-envelope-1"


def load_core_fixture() -> dict[str, Any]:
    return json.loads(CORE_FIXTURE_PATH.read_text(encoding="utf-8"))


def load_oidc_fixture() -> dict[str, Any]:
    return json.loads(OIDC_FIXTURE_PATH.read_text(encoding="utf-8"))


def wire_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


# ---- real cryptography -------------------------------------------------------


def ed25519_private_jwk() -> dict[str, str]:
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": b64url(public),
        "d": b64url(private.private_bytes_raw()),
    }


def public_from_private(private_jwk: Mapping[str, str]) -> dict[str, str]:
    return {key: private_jwk[key] for key in ("kty", "crv", "x")}


def ed25519_sign(private_jwk: Mapping[str, str], payload: bytes) -> bytes:
    from foundation_sdk.workload_jws import _private_key

    return _private_key(private_jwk).sign(payload)


@dataclass(frozen=True)
class RsaKeyMaterial:
    kid: str
    private_key: rsa.RSAPrivateKey
    public_jwk: dict[str, str]
    jwks_entry: dict[str, str]
    thumbprint: str


def rsa_key_material(kid: str = "oidc-fixture-key-1", *, bits: int = 2048) -> RsaKeyMaterial:
    private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    numbers = private.public_key().public_numbers()
    modulus = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    exponent = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    public = {"kty": "RSA", "n": b64url(modulus), "e": b64url(exponent)}
    thumbprint = b64url(
        hashlib.sha256(canonicalize({"e": public["e"], "kty": "RSA", "n": public["n"]})).digest()
    )
    return RsaKeyMaterial(
        kid=kid,
        private_key=private,
        public_jwk=public,
        jwks_entry={"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": public["n"], "e": public["e"]},
        thumbprint=thumbprint,
    )


def sign_rs256(
    claims: Mapping[str, Any],
    *,
    rsa_key: RsaKeyMaterial,
    header: Mapping[str, Any] | None = None,
    kid: str | None = None,
) -> str:
    protected_header = {"alg": "RS256", "typ": "JWT", "kid": kid or rsa_key.kid}
    if header is not None:
        protected_header = dict(header)
    protected = b64url(canonicalize(dict(protected_header)))
    payload = b64url(canonicalize(dict(claims)))
    signing_input = f"{protected}.{payload}".encode("ascii")
    signature = rsa_key.private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{protected}.{payload}.{b64url(signature)}"


def oidc_claims(
    *,
    issuer: str = OIDC_IDP_SUBJECT_ISSUER,
    subject: str = "user-alice-oidc",
    audience: Any = (AUDIENCE,),
    client: str = "client-portal",
    token_type: str = "Bearer",
    iat: int | None = None,
    nbf: int | None = None,
    exp: int | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    base_iat = int(TOKEN_NOW.timestamp()) - 30
    claims: dict[str, Any] = {
        "iss": issuer,
        "sub": subject,
        "aud": list(audience) if isinstance(audience, (list, tuple)) else audience,
        "azp": client,
        "typ": token_type,
        "iat": base_iat if iat is None else iat,
        "nbf": base_iat if nbf is None else nbf,
        "exp": base_iat + 600 if exp is None else exp,
    }
    if extra:
        claims.update(extra)
    return claims


# ---- TrustBundle construction (real Ed25519 signatures) ----------------------


@dataclass
class TrustFixture:
    bundle: dict[str, Any]
    actor_issuer: str
    workload_issuer: str
    content_issuer: str
    audience: str
    actor_kid: str
    workload_kid: str
    content_kid: str
    owner_root_id: str
    actor_private_jwk: dict[str, str]
    workload_private_jwk: dict[str, str]
    content_private_jwk: dict[str, str]
    root_private_jwk: dict[str, str]
    bootstrap_pin: dict[str, Any]


def _sign_bundle(
    body: dict[str, Any],
    *,
    content_private_jwk: Mapping[str, str],
    content_kid: str,
) -> dict[str, Any]:
    content_digest = domain_separated_digest(TRUST_BUNDLE_DOMAIN, body)
    header = {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": TRUST_BUNDLE_DOMAIN,
        "kid": content_kid,
        "typ": TRUST_BUNDLE_TYP,
    }
    protected = b64url(canonicalize(header))
    payload = b64url(canonicalize(body))
    signature = ed25519_sign(content_private_jwk, f"{protected}.{payload}".encode("ascii"))
    return {**body, "content_digest": content_digest, "content_signatures": [f"{protected}.{payload}.{b64url(signature)}"]}


def make_trust_fixture(
    *,
    actor_issuer: str = ACTOR_ISSUER,
    workload_issuer: str = WORKLOAD_ISSUER,
    content_issuer: str = CONTENT_ISSUER,
    audience: str = AUDIENCE,
    actor_kid: str = "actor-key-1",
    workload_kid: str = "workload-key-1",
    content_kid: str = "content-key-1",
    root_id: str = "root_main",
    actor_usages: Sequence[str] = ("ACTOR",),
    workload_usages: Sequence[str] = ("WORKLOAD",),
    actor_state: str = "ACTIVE",
    workload_state: str = "ACTIVE",
    root_state: str = "ACTIVE",
    issuer_trust_state: str = "ACTIVE",
    actor_key_issuer: str | None = None,
    actor_issuer_allowed_usages: Sequence[str] = ("ACTOR_ASSERTION",),
    workload_issuer_allowed_usages: Sequence[str] = ("WORKLOAD_ENVELOPE",),
    actor_allowed_actor_kinds: Sequence[str] = ("CALLER_ONLY", "END_USER"),
    audience_override_for_trust: str | None = None,
) -> TrustFixture:
    actor_private = ed25519_private_jwk()
    workload_private = ed25519_private_jwk()
    content_private = ed25519_private_jwk()
    root_private = ed25519_private_jwk()
    root_public = public_from_private(root_private)
    trust_domain = TRUST_DOMAIN
    root_usages = ["CONTENT", "ACTOR", "WORKLOAD"]
    root_digest = trust_root_digest(
        {
            "trust_domain": trust_domain,
            "root_id": root_id,
            "usages": root_usages,
            "public_key_jwk": root_public,
        }
    )
    not_before = "2026-12-31T00:00:00.000Z"
    valid_until = "2027-01-15T00:00:00.000Z"
    trust_audiences = [audience_override_for_trust or audience]
    body: dict[str, Any] = {
        "schema": "omni.foundation.trust-bundle.v1",
        "contract_version": "1.0",
        "trust_domain": trust_domain,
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
                "not_before": not_before,
                "valid_until": valid_until,
                "state": root_state,
            }
        ],
        "root_rotation_proofs": [],
        "keys": [
            {
                "kid": content_kid,
                "root_id": root_id,
                "issuer": content_issuer,
                "usages": ["CONTENT"],
                "public_key_jwk": public_from_private(content_private),
                "not_before": not_before,
                "valid_until": valid_until,
                "state": "ACTIVE",
                "key_revision": "1",
            },
            {
                "kid": actor_kid,
                "root_id": root_id,
                "issuer": actor_key_issuer or actor_issuer,
                "usages": list(actor_usages),
                "public_key_jwk": public_from_private(actor_private),
                "not_before": not_before,
                "valid_until": valid_until,
                "state": actor_state,
                "key_revision": "1",
            },
            {
                "kid": workload_kid,
                "root_id": root_id,
                "issuer": workload_issuer,
                "usages": list(workload_usages),
                "public_key_jwk": public_from_private(workload_private),
                "not_before": not_before,
                "valid_until": valid_until,
                "state": workload_state,
                "key_revision": "1",
            },
        ],
        "issuer_trusts": [
            {
                "issuer": actor_issuer,
                "allowed_usages": list(actor_issuer_allowed_usages),
                "allowed_actor_kinds": list(actor_allowed_actor_kinds),
                "audiences": trust_audiences,
                "state": issuer_trust_state,
                "not_before": not_before,
                "valid_until": valid_until,
            },
            {
                "issuer": workload_issuer,
                "allowed_usages": list(workload_issuer_allowed_usages),
                "allowed_actor_kinds": [],
                "audiences": trust_audiences,
                "state": issuer_trust_state,
                "not_before": not_before,
                "valid_until": valid_until,
            },
        ],
    }
    bundle = _sign_bundle(body, content_private_jwk=content_private, content_kid=content_kid)
    pin = {
        "trust_domain": trust_domain,
        "root_id": root_id,
        "min_root_revision": "5",
        "root_digest": root_digest,
        "public_key_jwk": root_public,
        "public_key_thumbprint": public_key_thumbprint(root_public),
    }
    return TrustFixture(
        bundle=bundle,
        actor_issuer=actor_issuer,
        workload_issuer=workload_issuer,
        content_issuer=content_issuer,
        audience=audience,
        actor_kid=actor_kid,
        workload_kid=workload_kid,
        content_kid=content_kid,
        owner_root_id=root_id,
        actor_private_jwk=actor_private,
        workload_private_jwk=workload_private,
        content_private_jwk=content_private,
        root_private_jwk=root_private,
        bootstrap_pin=pin,
    )


def resign_bundle(trust: TrustFixture, mutate: Callable[[dict[str, Any]], None] | None = None) -> TrustFixture:
    body = {
        key: copy.deepcopy(value)
        for key, value in trust.bundle.items()
        if key not in {"content_digest", "content_signatures"}
    }
    if mutate is not None:
        mutate(body)
    bundle = _sign_bundle(
        body,
        content_private_jwk=trust.content_private_jwk,
        content_kid=trust.content_kid,
    )
    return TrustFixture(**{**trust.__dict__, "bundle": bundle})


# ---- identity projections ----------------------------------------------------


def make_principal(
    *,
    actor_kind: str = "END_USER",
    tenant_id: str = "tenant-foundation",
    client_id: str = "client-portal",
    mapping_id: str = "mapping-alice",
    caller_id: str = "caller-portal",
    user_id: str = "user-alice",
    membership_id: str = "membership-alice",
    org_unit_ids: Sequence[str] = ("org-alpha", "org-beta"),
) -> dict[str, Any]:
    return {
        "schema": "omni.foundation.principal-context.v1",
        "contract_version": "1.0",
        "tenant_id": tenant_id,
        "caller_id": caller_id,
        "actor_kind": actor_kind,
        "client": {"client_id": client_id, "mapping_id": mapping_id},
        "end_user": (
            {
                "user_id": user_id,
                "membership_id": membership_id,
                "org_unit_ids": list(org_unit_ids),
            }
            if actor_kind == "END_USER"
            else None
        ),
        "extensions": {},
    }


def make_session(
    *,
    session_id: str = "session-alice",
    session_epoch: str = "3",
    session_revision: str = "7",
    state: str = "ACTIVE",
) -> dict[str, Any]:
    return {
        "session_id": session_id,
        "session_epoch": session_epoch,
        "session_revision": session_revision,
        "state": state,
    }


def make_execution_facts(
    *,
    principal_digest: str,
    session: dict[str, Any] | None = None,
    delegation: dict[str, Any] | None = None,
    identity_revision: str = "17",
    identity_epoch: str = "3",
    extensions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema": "omni.foundation.assertion-execution-facts.v1",
        "contract_version": "1.0",
        "principal_digest": principal_digest,
        "session": copy.deepcopy(session),
        "delegation": copy.deepcopy(delegation),
        "identity_revision": identity_revision,
        "identity_epoch": identity_epoch,
        "extensions": {} if extensions is None else copy.deepcopy(extensions),
    }


def execution_from_facts(facts: Mapping[str, Any], reference: Mapping[str, str] | None) -> dict[str, Any]:
    execution = {
        "schema": "omni.foundation.execution-context.v1",
        "contract_version": "1.0",
        "principal_digest": facts["principal_digest"],
        "session": copy.deepcopy(facts["session"]),
        "delegation": copy.deepcopy(facts["delegation"]),
        "assertion_reference": copy.deepcopy(dict(reference)) if reference is not None else None,
        "identity_revision": facts["identity_revision"],
        "identity_epoch": facts["identity_epoch"],
        "extensions": copy.deepcopy(facts["extensions"]),
    }
    return execution


def make_actor_context(
    *,
    principal: Mapping[str, Any],
    execution: Mapping[str, Any],
) -> dict[str, Any]:
    principal_digest = principal_context_digest(dict(principal))
    return {
        "schema": "omni.foundation.actor-context.v1",
        "contract_version": "1.0",
        "principal": copy.deepcopy(dict(principal)),
        "execution": copy.deepcopy(dict(execution)),
        "principal_digest": principal_digest,
        "execution_context_digest": execution_context_digest(dict(execution)),
    }


def make_actor_assertion(
    trust: TrustFixture,
    *,
    principal: dict[str, Any],
    execution_facts: dict[str, Any],
    assertion_id: str = "assertion-1",
    issuer: str | None = None,
    audiences: Sequence[str] | None = None,
    issued_at: datetime = EFFECTIVE_NOW - timedelta(seconds=10),
    not_before: datetime | None = None,
    expires_at: datetime = EFFECTIVE_NOW + timedelta(seconds=100),
    method: str = "OIDC_USER",
    source_request_id: str = "request-fs02-1",
    subject_issuer: str = OIDC_IDP_SUBJECT_ISSUER,
    subject: str = "user-alice",
    evidence_thumbprint: str | None = None,
    evidence_extensions: Mapping[str, Any] | None = None,
    kid: str | None = None,
    signing_private_jwk: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    subject_digest = external_subject_digest({"issuer": subject_issuer, "subject": subject})
    thumbprint = evidence_thumbprint or public_key_thumbprint(public_from_private(trust.actor_private_jwk))
    body = {
        "schema": "omni.foundation.actor-assertion.v1",
        "contract_version": "1.0",
        "assertion_id": assertion_id,
        "issuer": issuer or trust.actor_issuer,
        "audience": list(audiences or [trust.audience]),
        "actor": {
            "schema": "omni.foundation.assertion-actor-context.v1",
            "contract_version": "1.0",
            "principal": copy.deepcopy(principal),
            "execution_facts": copy.deepcopy(execution_facts),
            "principal_digest": principal_context_digest(principal),
        },
        "issued_at": wire_time(issued_at),
        "not_before": wire_time(issued_at if not_before is None else not_before),
        "expires_at": wire_time(expires_at),
        "verification_evidence": {
            "method": method,
            "verified_at": wire_time(issued_at),
            "issuer": subject_issuer,
            "subject_digest": subject_digest,
            "key_thumbprint": thumbprint,
            "source_request_id": source_request_id,
            "evidence_extensions": {} if evidence_extensions is None else copy.deepcopy(dict(evidence_extensions)),
        },
    }
    return sign_actor_assertion(
        body,
        private_key_jwk=signing_private_jwk or trust.actor_private_jwk,
        kid=kid or trust.actor_kid,
        typ="omni-actor-assertion+jws",
    )


def make_mapping(
    *,
    principal: dict[str, Any] | None = None,
    actor_kind: str = "END_USER",
    tenant_id: str = "tenant-foundation",
    principal_digest: str | None = None,
    identity_revision: str | None = None,
    identity_epoch: str | None = None,
    org_units: Sequence[Mapping[str, Any]] | None = None,
    client_id: str = "client-portal",
    caller_id: str = "caller-portal",
) -> VerifiedIdentityMapping:
    if principal is None:
        principal = make_principal(
            actor_kind=actor_kind,
            tenant_id=tenant_id,
            client_id=client_id,
            caller_id=caller_id,
        )
    digest = principal_context_digest(principal) if principal_digest is None else principal_digest
    return VerifiedIdentityMapping(
        principal=copy.deepcopy(principal),
        principal_digest=digest,
        identity_revision="17" if identity_revision is None else identity_revision,
        identity_epoch="3" if identity_epoch is None else identity_epoch,
        org_units=tuple(org_units) if org_units is not None else None,
    )


class ScriptedMappingSource:
    """Injected IdentityMappingSource with sync/async/error control."""

    def __init__(
        self,
        result: Any = None,
        *,
        error: BaseException | None = None,
        delay: float = 0.0,
        sync: bool = False,
        callback: Callable[[Any, Any], Any] | None = None,
    ) -> None:
        self.result = result
        self.error = error
        self.delay = delay
        self.sync = sync
        self.callback = callback
        self.calls: list[tuple[Any, Any]] = []

    def _resolve(self, verified_external: Any, expectation: Any) -> Any:
        self.calls.append((copy.deepcopy(verified_external), expectation))
        result = self.result if self.callback is None else self.callback(verified_external, expectation)
        if result is None:
            result = make_mapping()
        return result

    def resolve_mapping(self, verified_external: Any, expectation: Any, *, deadline: Deadline, cancellation: Cancellation) -> Any:
        if self.sync:
            if self.error is not None:
                raise self.error
            return self._resolve(verified_external, expectation)

        async def run() -> Any:
            if self.delay:
                await asyncio.sleep(self.delay)
            cancellation.raise_if_cancelled()
            if self.error is not None:
                raise self.error
            return self._resolve(verified_external, expectation)

        return run()


# ---- OIDC/JWKS test ports ----------------------------------------------------


class StaticJwksFetcher:
    """Offline JwksFetcher returning one supplied JWKS document."""

    def __init__(self, jwks: Mapping[str, Any], *, content_type: str = "application/json") -> None:
        self.jwks = copy.deepcopy(dict(jwks))
        self.content_type = content_type
        self.calls: list[tuple[str, JwksFetchLimits]] = []

    async def fetch(self, jwks_url: str, limits: JwksFetchLimits, *, deadline: Deadline, cancellation: Cancellation) -> JwksHttpResponse:
        cancellation.raise_if_cancelled()
        self.calls.append((jwks_url, limits))
        return JwksHttpResponse(
            status=200,
            content_type=self.content_type,
            body=canonicalize(self.jwks),
            final_url=jwks_url,
        )


class ScriptedJwksFetcher:
    """Queue-driven JwksFetcher for transport, limit, and singleflight tests."""

    def __init__(self, responses: Sequence[Any], *, default: Any = None) -> None:
        self.responses: deque[Any] = deque(responses)
        self.default = default
        self.calls: list[tuple[str, JwksFetchLimits]] = []
        self.started = asyncio.Event()
        self.gate: asyncio.Event | None = None

    async def fetch(self, jwks_url: str, limits: JwksFetchLimits, *, deadline: Deadline, cancellation: Cancellation) -> JwksHttpResponse:
        self.calls.append((jwks_url, limits))
        self.started.set()
        if self.gate is not None:
            await self.gate.wait()
        cancellation.raise_if_cancelled()
        item = self.responses.popleft() if self.responses else self.default
        if callable(item) and not isinstance(item, BaseException):
            item = item(jwks_url)
        if isinstance(item, BaseException):
            raise item
        if item is None:
            raise RuntimeError("scripted fetcher has no response")
        return item


def jwks_response(
    jwks: Mapping[str, Any] | bytes,
    *,
    url: str,
    status: int = 200,
    content_type: str | None = "application/json",
    final_url: str | None = None,
) -> JwksHttpResponse:
    body = jwks if isinstance(jwks, bytes) else canonicalize(dict(jwks))
    return JwksHttpResponse(
        status=status,
        content_type=content_type,
        body=body,
        final_url=url if final_url is None else final_url,
    )


class LoopbackJwksServer:
    """Real loopback HTTP server serving a JWKS over TCP on 127.0.0.1."""

    def __init__(self, jwks: Mapping[str, Any], *, path: str = "/realms/foundation/protocol/openid-connect/certs") -> None:
        self.jwks = jwks
        self.path = path
        self.status = 200
        self.content_type: str | None = "application/json"
        self.body_override: bytes | None = None
        self.location: str | None = None
        self.content_length_override: int | None = None
        self.delay_seconds = 0.0
        self.requests = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}{self.path}"

    def start(self) -> "LoopbackJwksServer":
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server API
                owner.requests += 1
                if self.path != owner.path:
                    self.send_response(404)
                    self.end_headers()
                    return
                if owner.delay_seconds:
                    time.sleep(owner.delay_seconds)
                if owner.location is not None:
                    self.send_response(302)
                    self.send_header("Location", owner.location)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = (
                    owner.body_override
                    if owner.body_override is not None
                    else json.dumps(owner.jwks).encode("utf-8")
                )
                self.send_response(owner.status)
                if owner.content_type is not None:
                    self.send_header("Content-Type", owner.content_type)
                declared = owner.content_length_override if owner.content_length_override is not None else len(body)
                self.send_header("Content-Length", str(declared))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> "LoopbackJwksServer":
        return self.start()

    def __exit__(self, *_exc: object) -> None:
        self.close()


class LoopbackJwksFetcher:
    """Real HTTP JwksFetcher over loopback; never follows redirects."""

    def __init__(self, *, timeout_seconds: float | None = None) -> None:
        self.timeout_seconds = timeout_seconds
        self.calls = 0

    async def fetch(self, jwks_url: str, limits: JwksFetchLimits, *, deadline: Deadline, cancellation: Cancellation) -> JwksHttpResponse:
        cancellation.raise_if_cancelled()
        self.calls += 1
        parts = urlsplit(jwks_url)
        timeout = limits.timeout_seconds if self.timeout_seconds is None else self.timeout_seconds
        connection: http.client.HTTPConnection | None = None
        try:
            connection = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=timeout)
            path = parts.path + (f"?{parts.query}" if parts.query else "")
            connection.request("GET", path, headers={"Accept": "application/json"})
            response = connection.getresponse()
            declared = response.getheader("Content-Length")
            if declared is not None and declared.isdigit() and int(declared) > limits.max_jwks_bytes:
                raw = response.read(limits.max_jwks_bytes + 1)
            else:
                raw = response.read(limits.max_jwks_bytes + 1)
            location = response.getheader("Location")
            final_url = urljoin(jwks_url, location) if location else jwks_url
            content_type = response.getheader("Content-Type")
            return JwksHttpResponse(
                status=response.status,
                content_type=content_type,
                body=raw,
                final_url=final_url,
            )
        except TimeoutError:
            raise
        except OSError as error:
            if isinstance(error, TimeoutError):
                raise
            raise TimeoutError("loopback JWKS request timed out") from error
        finally:
            if connection is not None:
                connection.close()


def make_oidc_config(jwks_url: str, **overrides: Any) -> OidcTrustConfig:
    fixture = load_oidc_fixture()
    values: dict[str, Any] = {
        "issuer": fixture["issuer"],
        "allowed_audiences": (fixture["audience"],),
        "jwks_url": jwks_url,
        "allowed_client_ids": tuple(fixture["allowed_client_ids"]),
        "allow_loopback_http_for_tests": jwks_url.startswith("http://"),
    }
    values.update(overrides)
    return OidcTrustConfig(**values)


def assert_no_markers(value: Any, markers: Sequence[str]) -> None:
    encoded = json.dumps(value, default=str, sort_keys=True)
    for marker in markers:
        assert marker not in encoded, f"credential marker leaked: {marker[:8]}..."


# ---- ContextFactory material and helpers ------------------------------------


def make_effective_action(
    *,
    action: str = ACTION,
    resource_type: str = RESOURCE_TYPE,
    effective_category: str = "LOCAL_READ",
    declared_category: str | None = None,
    effective_max_stale_ms: int = 120_000,
    manifest_digest: str = MANIFEST_DIGEST,
    effective_revision: str = "7",
) -> dict[str, Any]:
    value = {
        "schema": "omni.foundation.effective-action-descriptor.v1",
        "contract_version": "1.0",
        "action": action,
        "resource_type": resource_type,
        "declared_category": declared_category or effective_category,
        "effective_category": effective_category,
        "effective_max_stale_ms": effective_max_stale_ms,
        "approval_template_id": None,
        "approval_template_revision": None,
        "oa_capability": None,
        "approval_request_action": None,
        "approval_request_field_projection": None,
        "action_descriptor_digest": "sha256:" + "0" * 64,
        "manifest_digest": manifest_digest,
        "effective_revision": effective_revision,
    }
    value["action_descriptor_digest"] = effective_action_digest(value)
    return value


def make_resource_descriptor(*, instance_feature: bool = True) -> dict[str, Any]:
    return {
        "resource_type": RESOURCE_TYPE,
        "display_name": "Document",
        "attributes": [
            {"name": "owner_id", "type": "STRING", "required": True, "sensitive": False},
            {"name": "tags", "type": "STRING_SET", "required": False, "sensitive": False},
        ],
        "data_scope_features": ["owner_id", *(["resource-instance-digest-v1"] if instance_feature else [])],
    }


def make_resource_facts() -> dict[str, Any]:
    return {
        "resource_id": "document-1",
        "version": "3",
        "attributes": {"owner_id": "u1", "tags": ["zeta", "alpha"]},
    }


def make_scope(
    *,
    action: str = ACTION,
    resource_type: str = RESOURCE_TYPE,
    selector_kind: str = "INSTANCE",
    instance_digest: str | None = INSTANCE_DIGEST,
    freshness_class: str = "LOCAL_READ",
    approval_required: bool = False,
    not_after: str = "2026-12-31T12:01:00.000Z",
    operation_digest: str = OPERATION_DIGEST,
    payload_digest: str = PAYLOAD_DIGEST,
    field_projection: tuple[str, ...] | None = ("title", "owner_id"),
    parent_scope_digest: str | None = None,
    data_scope: dict[str, Any] | None = None,
    data_scope_digest: str | None = None,
    effective_action: Mapping[str, Any] | None = None,
    resource_descriptor: Mapping[str, Any] | None = None,
    resource_attribute_digest: str | None = None,
) -> dict[str, Any]:
    effective = make_effective_action(action=action, resource_type=resource_type) if effective_action is None else dict(effective_action)
    descriptor = make_resource_descriptor() if resource_descriptor is None else dict(resource_descriptor)
    if resource_attribute_digest is None:
        resource_attribute_digest = validate_resource_facts(
            make_resource_facts(), resource_descriptor=descriptor
        ).digest
    projection_value = None if field_projection is None else {"fields": list(field_projection)}
    projection_digest = None if projection_value is None else field_projection_digest(projection_value)
    return {
        "schema": "omni.foundation.authorization-scope.v1",
        "contract_version": "1.0",
        "action": action,
        "resource": {
            "resource_type": resource_type,
            "selector": (
                {"kind": "COLLECTION", "resource_instance_digest": None}
                if selector_kind == "COLLECTION"
                else {"kind": "INSTANCE", "resource_instance_digest": instance_digest}
            ),
        },
        "data_scope": copy.deepcopy(data_scope),
        "data_scope_digest": data_scope_digest,
        "field_projection": projection_value,
        "field_projection_digest": projection_digest,
        "effective_freshness_class": freshness_class,
        "approval_required": approval_required,
        "not_after": not_after,
        "operation_digest": operation_digest,
        "request_payload_digest": payload_digest,
        "resource_attribute_digest": resource_attribute_digest,
        "parent_scope_digest": parent_scope_digest,
    }


def make_data_scope(
    *,
    expression: Mapping[str, Any],
    required_features: Sequence[str] = ("resource-attributes-v1",),
    scope_id: str = "data-scope-1",
    resource_type: str = RESOURCE_TYPE,
    attribute_schema_digest: str = "sha256:" + "5" * 64,
    policy_revision: str = "12",
) -> dict[str, Any]:
    body = {
        "scope_id": scope_id,
        "resource_type": resource_type,
        "expression": copy.deepcopy(dict(expression)),
        "required_features": sorted(required_features),
        "attribute_schema_digest": attribute_schema_digest,
        "policy_revision": policy_revision,
    }
    digest = "sha256:" + hashlib.sha256(
        b"omni.foundation.data-scope.v1\x00" + canonicalize(body)
    ).hexdigest()
    return {**body, "scope_digest": digest}


def owner_data_scope_literal(value: str) -> dict[str, Any]:
    return {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
            {"kind": "LITERAL", "type": "STRING", "value": value},
        ],
    }


def make_binding(
    *,
    operation_digest: str = OPERATION_DIGEST,
    method: str = "GET",
    uri: str = "https://api.example.test/v1/documents/document-1?z=1&a=2",
    body: bytes = b"",
    semantic_headers: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, str]:
    headers = {"accept": ["application/json"], "idempotency-key": ["request-one"]}
    if semantic_headers is not None:
        headers = {key: list(value) for key, value in semantic_headers.items()}
    return build_request_binding(
        method=method,
        uri=uri,
        body=HTTPBody.create(body),
        semantic_headers=headers,
        operation_digest=operation_digest,
    )


def make_context_material(
    trust_bundle: Mapping[str, Any],
    *,
    effective_category: str = "LOCAL_READ",
    action: str = ACTION,
    resource_type: str = RESOURCE_TYPE,
    declared_fields: Sequence[str] = ("title", "owner_id"),
    policy_revision: str = "12",
    trust_revision: str = "9",
    expected_resource_instance_digest: str | None = INSTANCE_DIGEST,
    table_driven_action: Mapping[str, Any] | None = None,
    resource_descriptor: Mapping[str, Any] | None = None,
) -> VerifiedContextMaterial:
    effective_action = (
        dict(table_driven_action)
        if table_driven_action is not None
        else make_effective_action(
            action=action,
            resource_type=resource_type,
            effective_category=effective_category,
        )
    )
    return VerifiedContextMaterial(
        trust_bundle=trust_bundle,
        effective_action=effective_action,
        resource_descriptor=make_resource_descriptor()
        if resource_descriptor is None
        else dict(resource_descriptor),
        declared_fields=declared_fields,
        policy_revision=policy_revision,
        trust_revision=trust_revision,
        expected_resource_instance_digest=expected_resource_instance_digest,
    )


class StaticMaterialSource:
    def __init__(self, material: VerifiedContextMaterial, *, explode: bool = False) -> None:
        self._material = material
        self.explode = explode
        self.calls = 0

    def material(self, *, effective_now: datetime) -> VerifiedContextMaterial:
        self.calls += 1
        if self.explode:
            raise AssertionError("material source must not be called by pure verify")
        return self._material


# ---- real KeyProvider for ContextFactory ------------------------------------


@dataclass
class RealKeyProvider:
    binding: PortBinding
    private_jwk: dict[str, str]
    key_ref: str = DEFAULT_KEY_REF
    purposes: frozenset[KeyPurpose] = frozenset({KeyPurpose.CONTEXT_ENVELOPE})
    production_backed: bool = False
    calls: int = 0
    metadata_calls: int = 0
    fail_sign: str | None = None
    fail_metadata: str | None = None
    signing_purpose_override: KeyPurpose | None = None

    @property
    def public_jwk(self) -> dict[str, str]:
        return public_from_private(self.private_jwk)

    @property
    def thumbprint(self) -> str:
        return public_key_thumbprint(self.public_jwk)

    async def sign(
        self,
        key_ref: str,
        payload: bytes,
        purpose: KeyPurpose,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> Signature:
        cancellation.raise_if_cancelled()
        self.calls += 1
        if self.fail_sign == "timeout":
            raise TimeoutError("key provider timeout")
        if self.fail_sign == "unavailable":
            raise RuntimeError("key provider unavailable")
        if self.fail_sign == "forbidden":
            raise ContractError("forbidden", "key provider denied signing")
        if self.fail_sign == "wrong_key_ref":
            return Signature("kms://other/key", purpose, "EdDSA", ed25519_sign(self.private_jwk, payload))
        if self.fail_sign == "wrong_purpose":
            other = KeyPurpose.AUDIT_RECORD if purpose is not KeyPurpose.AUDIT_RECORD else KeyPurpose.USAGE_RECORD
            return Signature(key_ref, other, "EdDSA", ed25519_sign(self.private_jwk, payload))
        if self.fail_sign == "not_signature":
            return object()  # type: ignore[return-value]
        if self.fail_sign == "short_signature":
            return Signature(key_ref, purpose, "EdDSA", b"x" * 63)
        return Signature(
            key_ref,
            purpose,
            "EdDSA",
            ed25519_sign(self.private_jwk, payload),
        )

    async def public_metadata(
        self,
        key_ref: str,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> KeyMetadata:
        cancellation.raise_if_cancelled()
        self.metadata_calls += 1
        if self.fail_metadata == "unavailable":
            raise RuntimeError("metadata unavailable")
        if self.fail_metadata == "wrong_key":
            other = ed25519_private_jwk()
            other_public = public_from_private(other)
            return KeyMetadata(
                key_ref=key_ref,
                public_jwk=other_public,
                thumbprint=public_key_thumbprint(other_public),
                purposes=self.purposes,
            )
        if self.fail_metadata == "no_purpose":
            return KeyMetadata(
                key_ref=key_ref,
                public_jwk=self.public_jwk,
                thumbprint=self.thumbprint,
                purposes=frozenset({KeyPurpose.AUDIT_RECORD}),
            )
        return KeyMetadata(
            key_ref=key_ref,
            public_jwk=self.public_jwk,
            thumbprint=self.thumbprint,
            purposes=self.purposes,
        )


@dataclass
class SdkEnv:
    clock: ManualClock
    binding: PortBinding
    key_provider: RealKeyProvider
    config: SdkConfig


def make_sdk_env(
    *,
    private_jwk: Mapping[str, str] | None = None,
    key_ref: str = DEFAULT_KEY_REF,
    purposes: frozenset[KeyPurpose] = frozenset({KeyPurpose.CONTEXT_ENVELOPE}),
    clock: ManualClock | None = None,
    required_key_purposes: frozenset[KeyPurpose] | None = None,
) -> SdkEnv:
    clock = clock or ManualClock()
    clock.wall = EFFECTIVE_NOW
    binding = PortBinding(TRUST_DOMAIN, SERVICE_ID, WORKLOAD_ID)
    provider = RealKeyProvider(
        binding=binding,
        private_jwk=dict(private_jwk) if private_jwk is not None else ed25519_private_jwk(),
        key_ref=key_ref,
        purposes=purposes,
    )
    snapshot_store = FakeSnapshotStore(binding)
    replay_store = FakeReplayStore(binding)
    http_transport = FakeHttpTransport(binding)
    authority = FakeAuthority(clock=clock, binding=binding, pin=ROOT_PIN)
    config = SdkConfig.for_tests_only(
        service_id=SERVICE_ID,
        workload_id=WORKLOAD_ID,
        manifest_bytes=MANIFEST_BYTES,
        manifest_source_version=MANIFEST["manifest_revision"],
        core_endpoints=(
            CoreEndpoint(EndpointPurpose.BOOTSTRAP, "https://core.example.test/bootstrap"),
            CoreEndpoint(EndpointPurpose.ATTESTATION, "https://core.example.test/attest"),
            CoreEndpoint(EndpointPurpose.SNAPSHOT, "https://core.example.test/snapshot"),
        ),
        required_capabilities=REQUIRED_CAPABILITIES,
        required_key_purposes=(
            frozenset({KeyPurpose.CONTEXT_ENVELOPE})
            if required_key_purposes is None
            else required_key_purposes
        ),
        trust_domain=TRUST_DOMAIN,
        root_pin=ROOT_PIN,
        min_trust_revision=1,
        trust_epoch=4,
        clock=clock,
        key_provider=provider,
        snapshot_store=snapshot_store,
        replay_store=replay_store,
        http_transport=http_transport,
        bootstrap_authority=authority,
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
    return SdkEnv(clock=clock, binding=binding, key_provider=provider, config=config)


def make_signing_binding(
    env: SdkEnv,
    *,
    issuer: str = WORKLOAD_ISSUER,
    kid: str = "workload-key-1",
    key_ref: str | None = None,
    thumbprint: str | None = None,
) -> SigningKeyBinding:
    return SigningKeyBinding(
        key_ref=key_ref or env.key_provider.key_ref,
        kid=kid,
        issuer=issuer,
        workload_id=WORKLOAD_ID,
        thumbprint=thumbprint or env.key_provider.thumbprint,
    )


def make_factory(
    *,
    trust: TrustFixture,
    material: VerifiedContextMaterial | None = None,
    clock: ManualClock | None = None,
    key_provider_override: RealKeyProvider | None = None,
) -> tuple[ContextFactory, SdkEnv, StaticMaterialSource]:
    env = make_sdk_env(private_jwk=trust.workload_private_jwk, clock=clock)
    if key_provider_override is not None:
        env = SdkEnv(
            clock=env.clock,
            binding=env.binding,
            key_provider=key_provider_override,
            config=env.config,
        )
    if material is None:
        material = make_context_material(trust.bundle)
    source = StaticMaterialSource(material)
    factory = ContextFactory(
        config=env.config,
        signing_key=make_signing_binding(env, kid=trust.workload_kid, issuer=trust.workload_issuer),
        material_source=source,
    )
    return factory, env, source


def make_deadline(clock: ManualClock, *, timeout_ms: int = 5_000) -> Deadline:
    return Deadline.from_timeout_ms(timeout_ms, monotonic_now_ns=clock.monotonic())


def make_cancellation() -> Cancellation:
    return Cancellation()


async def verify_actor_identity(
    trust: TrustFixture,
    *,
    principal: dict[str, Any] | None = None,
    actor_kind: str = "END_USER",
    session: dict[str, Any] | None = None,
    identity_revision: str = "17",
    identity_epoch: str = "3",
    issued_at: datetime = EFFECTIVE_NOW - timedelta(seconds=10),
    expires_at: datetime = EFFECTIVE_NOW + timedelta(seconds=100),
    method: str = "OIDC_USER",
    trust_material: TrustBundleMaterial | None = None,
    assertion_overrides: Mapping[str, Any] | None = None,
    audiences: Sequence[str] | None = None,
    expected_audiences: Sequence[str] | None = None,
    effective_now: datetime = EFFECTIVE_NOW,
    clock: ManualClock | None = None,
) -> tuple[Any, dict[str, Any], TrustBundleMaterial]:
    from foundation_sdk.runtime import ActorAssertionCredential, ActorAssertionExpectation, IdentityVerifier

    if principal is None:
        principal = make_principal(actor_kind=actor_kind)
    if actor_kind == "END_USER" and session is None:
        session = make_session()
    if actor_kind == "CALLER_ONLY":
        session = None
    facts = make_execution_facts(
        principal_digest=principal_context_digest(principal),
        session=session,
        identity_revision=identity_revision,
        identity_epoch=identity_epoch,
    )
    assertion = make_actor_assertion(
        trust,
        principal=principal,
        execution_facts=facts,
        audiences=audiences,
        issued_at=issued_at,
        expires_at=expires_at,
        method=method,
    )
    for key, value in (assertion_overrides or {}).items():
        if callable(value):
            assertion = value(assertion)
        else:
            assertion[key] = value
    if trust_material is None:
        trust_material = TrustBundleMaterial(trust.bundle, effective_now=EFFECTIVE_NOW)
    clock = clock or ManualClock()
    clock.wall = effective_now
    verifier = IdentityVerifier(clock=clock)
    identity = await verifier.verify(
        ActorAssertionCredential(assertion),
        ActorAssertionExpectation(
            expected_issuer=trust.actor_issuer,
            expected_audiences=tuple(expected_audiences or audiences or (trust.audience,)),
            effective_now=effective_now,
            trust_material=trust_material,
        ),
        deadline=make_deadline(clock),
        cancellation=make_cancellation(),
    )
    return identity, assertion, trust_material


# ---- persistent cross-instance test ReplayStore ------------------------------


class SqliteReplayStore:
    """Persistent SQLite test adapter; test_only, never a production ReplayStore."""

    def __init__(
        self,
        path: str | Path,
        *,
        binding: PortBinding,
        unavailable: bool = False,
        timeout: bool = False,
        error: bool = False,
        delay_seconds: float = 0.0,
        clock: ManualClock | None = None,
        mono_back_ms: int | None = None,
    ) -> None:
        self.db_path = str(path)
        self.binding = binding
        self.production_backed = False
        self.persistent_cross_instance = True
        self.atomic = True
        self.test_only = True
        self.unavailable = unavailable
        self.timeout = timeout
        self.error = error
        self.delay_seconds = delay_seconds
        self.clock = clock
        self.mono_back_ms = mono_back_ms
        self.calls: list[dict[str, Any]] = []
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=5.0, isolation_level=None)
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def _init_db(self) -> None:
        connection = self._connect()
        try:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS replay_consumptions (
                    namespace TEXT NOT NULL,
                    key TEXT NOT NULL,
                    binding_digest TEXT NOT NULL,
                    ttl_seconds REAL NOT NULL,
                    consumed_at TEXT NOT NULL,
                    PRIMARY KEY (namespace, key)
                )
                """
            )
        finally:
            connection.close()

    def rows(self) -> list[tuple[str, str, str, float]]:
        connection = self._connect()
        try:
            return [
                (row[0], row[1], row[2], row[3])
                for row in connection.execute(
                    "SELECT namespace, key, binding_digest, ttl_seconds FROM replay_consumptions ORDER BY namespace, key"
                )
            ]
        finally:
            connection.close()

    async def consume(
        self,
        namespace: str,
        key: str,
        binding_digest: str,
        ttl: timedelta,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> ReplayDisposition:
        cancellation.raise_if_cancelled()
        self.calls.append(
            {
                "namespace": namespace,
                "key": key,
                "binding_digest": binding_digest,
                "ttl_seconds": ttl.total_seconds(),
            }
        )
        if self.delay_seconds:
            await asyncio.sleep(self.delay_seconds)
        cancellation.raise_if_cancelled()
        if self.unavailable:
            raise RuntimeError("test replay store unavailable")
        if self.timeout:
            raise TimeoutError("test replay store timeout")
        if self.error:
            raise RuntimeError("test replay store error")
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT binding_digest FROM replay_consumptions WHERE namespace = ? AND key = ?",
                (namespace, key),
            ).fetchone()
            if row is not None:
                connection.execute("COMMIT")
                return (
                    ReplayDisposition.REPLAY
                    if row[0] == binding_digest
                    else ReplayDisposition.CONFLICT
                )
            connection.execute(
                "INSERT INTO replay_consumptions(namespace, key, binding_digest, ttl_seconds, consumed_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    namespace,
                    key,
                    binding_digest,
                    ttl.total_seconds(),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            connection.execute("COMMIT")
            return ReplayDisposition.NEW
        except sqlite3.Error:
            try:
                connection.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise ContractError("unavailable", "test replay store commit failed") from None
        finally:
            connection.close()
            if self.clock is not None and self.mono_back_ms is not None:
                self.clock.monotonic_back(self.mono_back_ms)


def replay_subprocess_probe() -> str:
    """Probe source executed in a fresh interpreter to prove cross-process persistence."""

    return (
        "import asyncio, sys, json\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from datetime import timedelta\n"
        "from foundation_sdk import Cancellation, Deadline\n"
        "from foundation_sdk.ports.contracts import consume_replay_once\n"
        "from runtime.fs02_support import SqliteReplayStore\n"
        "from foundation_sdk import PortBinding\n"
        "payload = json.loads(sys.argv[2])\n"
        "store = SqliteReplayStore(payload['db_path'], binding=PortBinding(*payload['binding']))\n"
        "async def main():\n"
        "    try:\n"
        "        disposition = await consume_replay_once(\n"
        "            store, expected_binding=store.binding,\n"
        "            namespace=payload['namespace'], key=payload['key'],\n"
        "            binding_digest=payload['binding_digest'], ttl=timedelta(seconds=payload['ttl_seconds']),\n"
        "            clock=type('C', (), {'monotonic': lambda self: 1, 'wall_time': lambda self: None})(),\n"
        "            deadline=Deadline(10**12), cancellation=Cancellation())\n"
        "        print(json.dumps({'ok': True, 'disposition': disposition.value}))\n"
        "    except Exception as error:\n"
        "        print(json.dumps({'ok': False, 'error_code': getattr(error, 'error_code', type(error).__name__)}))\n"
        "asyncio.run(main())\n"
    )
