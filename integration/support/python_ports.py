"""Real local port implementations for the Python SDK joint-acceptance consumer.

These adapters are real local implementations wired to the real isolated
PostgreSQL/Keycloak/Trust stack (0600 protected key files, PostgreSQL
``portal_replay_records``, loopback HTTP JWKS fetcher, atomic file snapshot
store, fail-closed bootstrap authority). They are injected into the production
``SdkConfig`` constructor; the runtime bootstrap is never started.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import stat
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from foundation_contract.errors import ContractError
from foundation_sdk import (
    AnchoredClock,
    BootstrapTrustPin,
    Cancellation,
    ContractError as SdkContractError,
    CoreEndpoint,
    Deadline,
    EndpointPurpose,
    HttpLimits,
    HttpRequest,
    HttpResponse,
    HttpStageTimings,
    KeyMetadata,
    KeyPurpose,
    PortBinding,
    ReplayDisposition,
    RuntimeLimits,
    SdkConfig,
    Signature,
    SnapshotWatermark,
    SystemClock,
    VerifiedMaterialBundle,
    canonicalize,
    external_subject_digest,
    verify_bootstrap_pin,
)
from foundation_sdk.ports.contracts import validate_replay_arguments
from foundation_sdk.runtime import (
    IdentityMappingSource,
    IdentityVerificationError,
    JwksFetchLimits,
    JwksHttpResponse,
    TrustBundleMaterial,
    VerifiedIdentityMapping,
)
from foundation_core.config import CoreConfig
from foundation_core.identity.models import (
    IdentityError,
    TrustedTenantScope,
    VerifiedOidcIdentity,
)
from foundation_core.identity.service import IdentityService


REPO_ROOT = Path(__file__).resolve().parents[2]
PORTAL_WORKLOAD_KEY_REF = "portal-workload-context-key"
REPLAY_NAMESPACE = "context_envelope_jti"


def read_secret_file(path: str | Path) -> str:
    return Path(path).read_text(encoding="utf-8").rstrip("\n")


def utc_ms(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_utc_ms(value: str) -> datetime:
    if not isinstance(value, str) or len(value) != 24 or not value.endswith("Z"):
        raise ValueError("timestamp must use YYYY-MM-DDTHH:MM:SS.sssZ")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def write_protected(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        os.write(descriptor, data)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.chmod(path, 0o600)


def write_public_json(path: Path, value: Any) -> None:
    write_protected(path, json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")))


def read_protected_json(path: str | Path, label: str) -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise ValueError(f"{label} is unavailable or is a symbolic link") from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError(f"{label} must be a regular file")
        if stat.S_IMODE(metadata.st_mode) != 0o600:
            raise ValueError(f"{label} must have mode 0600")
        raw = os.read(descriptor, 1_048_576 + 1)
    finally:
        os.close(descriptor)
    if not raw or len(raw) > 1_048_576:
        raise ValueError(f"{label} size is outside the allowed range")
    value = json.loads(raw.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{label} must contain a JSON object")
    return value


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64url(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def public_jwk_of(private_jwk: Mapping[str, str]) -> dict[str, str]:
    return {"kty": private_jwk["kty"], "crv": private_jwk["crv"], "x": private_jwk["x"]}


@dataclass(frozen=True)
class LoadedEd25519Key:
    private_jwk: Mapping[str, str]
    public_jwk: Mapping[str, str]
    thumbprint: str
    private_key: Ed25519PrivateKey


def load_ed25519_private_key_file(path: str | Path, label: str) -> LoadedEd25519Key:
    document = read_protected_json(path, label)
    if set(document) != {"kty", "crv", "x", "d"}:
        raise ValueError(f"{label} must contain exactly kty, crv, x and d")
    if document["kty"] != "OKP" or document["crv"] != "Ed25519":
        raise ValueError(f"{label} must be an Ed25519 OKP JWK")
    x = document["x"]
    d = document["d"]
    for value in (x, d):
        if not isinstance(value, str) or len(_unb64url(value)) != 32 or b64url(_unb64url(value)) != value:
            raise ValueError(f"{label} contains a non-canonical 32-byte base64url value")
    raw = _unb64url(d)
    key = Ed25519PrivateKey.from_private_bytes(raw)
    derived = key.public_key().public_bytes_raw()
    if b64url(derived) != x:
        raise ValueError(f"{label} private key does not match its public member")
    from foundation_sdk import public_key_thumbprint

    public_jwk = {"kty": "OKP", "crv": "Ed25519", "x": x}
    return LoadedEd25519Key(
        private_jwk={"kty": "OKP", "crv": "Ed25519", "x": x, "d": d},
        public_jwk=public_jwk,
        thumbprint=public_key_thumbprint(public_jwk),
        private_key=key,
    )


class AnchoredSystemClock:
    """Real SystemClock + AnchoredClock backed Clock port."""

    def __init__(self, *, start: datetime | None = None) -> None:
        self._system = SystemClock()
        self._anchored = AnchoredClock(self._system)
        self._anchor = self._anchored.capture(received_wall=start) if start is not None else self._anchored.capture()

    def wall_time(self) -> datetime:
        return self._anchored.effective_now(self._anchor)

    def monotonic(self) -> int:
        return self._system.monotonic()


class ProtectedFileKeyProvider:
    """0600 Ed25519 JWK key provider limited to CONTEXT_ENVELOPE signing."""

    def __init__(self, binding: PortBinding, key_ref: str, key_file: str | Path) -> None:
        self.binding = binding
        self.purposes = frozenset({KeyPurpose.CONTEXT_ENVELOPE})
        self.production_backed = True
        self.key_ref = key_ref
        self._key = load_ed25519_private_key_file(key_file, "workload key file")
        self.public_jwk = dict(self._key.public_jwk)
        self.thumbprint = self._key.thumbprint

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
        if key_ref != self.key_ref:
            raise ContractError("invalid_request", "unknown key reference")
        if purpose != KeyPurpose.CONTEXT_ENVELOPE or purpose not in self.purposes:
            raise ContractError("forbidden", "key purpose is not authorized")
        if not isinstance(payload, bytes) or not payload or len(payload) > 16 * 1024 * 1024:
            raise ContractError("invalid_request", "signing payload is invalid")
        signature = self._key.private_key.sign(payload)
        cancellation.raise_if_cancelled()
        return Signature(self.key_ref, purpose, "EdDSA", signature)

    async def public_metadata(
        self,
        key_ref: str,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> KeyMetadata:
        cancellation.raise_if_cancelled()
        if key_ref != self.key_ref:
            raise ContractError("invalid_request", "unknown key reference")
        return KeyMetadata(self.key_ref, dict(self.public_jwk), self.thumbprint, self.purposes)


def _assert_state_dir(path: str | Path) -> None:
    metadata = os.stat(path)
    if not stat.S_ISDIR(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise ValueError("state directory must be a 0700 directory")


class FileSnapshotStore:
    """Atomic durable file snapshot store in a 0700 state directory."""

    def __init__(self, binding: PortBinding, directory: str | Path) -> None:
        self.binding = binding
        self.production_backed = True
        self.persistent = True
        self.atomic_compare_and_save = True
        self._directory = Path(directory)
        _assert_state_dir(self._directory)
        self._snapshot_path = self._directory / "snapshot.json"
        self._lock_path = self._directory / "snapshot.lock"

    def _read_current(self) -> VerifiedMaterialBundle | None:
        if not self._snapshot_path.exists():
            return None
        document = json.loads(self._snapshot_path.read_text(encoding="utf-8"))
        watermark = document["watermark"]
        bundle = VerifiedMaterialBundle(
            snapshot_bytes=base64.b64decode(document["snapshotBytes"]),
            snapshot_digest=str(document["snapshotDigest"]),
            watermark=SnapshotWatermark(
                policy_revision=int(watermark["policyRevision"]),
                policy_head_revision=int(watermark["policyHeadRevision"]),
                identity_revision=int(watermark["identityRevision"]),
                identity_epoch=int(watermark["identityEpoch"]),
                trust_revision=int(watermark["trustRevision"]),
                trust_epoch=int(watermark["trustEpoch"]),
                registration_revision=int(watermark["registrationRevision"]),
                revocation_ordinal=int(watermark["revocationOrdinal"]),
                digest=str(watermark["digest"]),
            ),
            trust_domain=str(document["trustDomain"]),
            service_id=str(document["serviceId"]),
            workload_id=str(document["workloadId"]),
            attestation_id=str(document["attestationId"]),
            issued_at=parse_utc_ms(str(document["issuedAt"])),
            valid_until=parse_utc_ms(str(document["validUntil"])),
            max_stale_ms=int(document["maxStaleMs"]),
            capabilities=frozenset(document["capabilities"]),
        )
        if bundle.watermark is None:  # pragma: no cover - defensive
            raise ValueError("snapshot watermark is missing")
        if PortBinding(bundle.trust_domain, bundle.service_id, bundle.workload_id) != self.binding:
            raise ValueError("snapshot bundle binding differs from the configured binding")
        return bundle

    async def load(self, *, deadline: Deadline, cancellation: Cancellation) -> VerifiedMaterialBundle | None:
        cancellation.raise_if_cancelled()
        deadline.ensure_open(0, cancellation)
        return self._read_current()

    async def compare_and_save(
        self,
        expected_watermark: SnapshotWatermark | None,
        bundle: VerifiedMaterialBundle,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> SnapshotWatermark:
        cancellation.raise_if_cancelled()
        if not isinstance(bundle, VerifiedMaterialBundle):
            raise ContractError("invalid_request", "snapshot bundle must be VerifiedMaterialBundle")
        if PortBinding(bundle.trust_domain, bundle.service_id, bundle.workload_id) != self.binding:
            raise ContractError("integrity_error", "snapshot bundle binding differs from the configured binding")
        lock_deadline = time.monotonic() + 2.0
        while True:
            cancellation.raise_if_cancelled()
            try:
                lock_fd = os.open(self._lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                break
            except FileExistsError:
                if time.monotonic() > lock_deadline:
                    raise ContractError("unavailable", "snapshot store lock is busy") from None
                await asyncio.sleep(0.005)
        try:
            current = self._read_current()
            if expected_watermark is None:
                if current is not None:
                    raise ContractError("revision_conflict", "snapshot store already contains a watermark")
            elif current is None or current.watermark != expected_watermark:
                raise ContractError("revision_conflict", "snapshot store watermark changed")
            payload = {
                "snapshotBytes": base64.b64encode(bundle.snapshot_bytes).decode("ascii"),
                "snapshotDigest": bundle.snapshot_digest,
                "watermark": {
                    "policyRevision": str(bundle.watermark.policy_revision),
                    "policyHeadRevision": str(bundle.watermark.policy_head_revision),
                    "identityRevision": str(bundle.watermark.identity_revision),
                    "identityEpoch": str(bundle.watermark.identity_epoch),
                    "trustRevision": str(bundle.watermark.trust_revision),
                    "trustEpoch": str(bundle.watermark.trust_epoch),
                    "registrationRevision": str(bundle.watermark.registration_revision),
                    "revocationOrdinal": str(bundle.watermark.revocation_ordinal),
                    "digest": bundle.watermark.digest,
                },
                "trustDomain": bundle.trust_domain,
                "serviceId": bundle.service_id,
                "workloadId": bundle.workload_id,
                "attestationId": bundle.attestation_id,
                "issuedAt": utc_ms(bundle.issued_at),
                "validUntil": utc_ms(bundle.valid_until),
                "maxStaleMs": bundle.max_stale_ms,
                "capabilities": sorted(bundle.capabilities),
            }
            temporary = self._directory / f".snapshot.{secrets.token_hex(8)}.tmp"
            descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(descriptor, json.dumps(payload).encode("utf-8"))
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(temporary, self._snapshot_path)
            return bundle.watermark
        finally:
            os.close(lock_fd)
            try:
                os.unlink(self._lock_path)
            except OSError:
                pass


class UrllibHttpTransport:
    """Real HTTP transport port for the three Core endpoint purposes (never dialed)."""

    def __init__(self, binding: PortBinding) -> None:
        self.binding = binding
        self.purposes = frozenset(EndpointPurpose)
        self.production_backed = True

    async def send(
        self,
        request: HttpRequest,
        limits: HttpLimits,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> HttpResponse:
        if not isinstance(request, HttpRequest):
            raise ContractError("invalid_request", "request must be HttpRequest")
        if not isinstance(limits, HttpLimits):
            raise ContractError("invalid_request", "limits must be HttpLimits")
        if request.purpose not in self.purposes:
            raise ContractError("invalid_request", "HTTP transport purpose is not allowed")
        cancellation.raise_if_cancelled()
        if len(request.body) > limits.max_request_bytes:
            raise ContractError("limit_exceeded", "request body exceeds configured limit")
        if not request.uri.lower().startswith(("http://", "https://")):
            raise ContractError("invalid_request", "request URI must use http or https")

        def _send() -> HttpResponse:
            started = time.monotonic()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
            req = urllib.request.Request(
                request.uri,
                data=request.body if request.method == "POST" else None,
                headers={name: value for name, value in request.headers},
                method=request.method,
            )
            try:
                with opener.open(req, timeout=limits.total_ms / 1000.0) as response:
                    body = response.read(limits.max_response_bytes + 1)
                    if len(body) > limits.max_response_bytes:  # pragma: no cover - defensive
                        raise ContractError("limit_exceeded", "response body exceeds configured limit")
                    headers = tuple((str(k), str(v)) for k, v in response.headers.items())
                    status = int(getattr(response, "status", 0))
            except urllib.error.HTTPError as error:
                if 300 <= error.code < 400:
                    raise ContractError("forbidden", "HTTP redirects are not followed") from None
                body = error.read(limits.max_response_bytes + 1)
                headers = tuple((str(k), str(v)) for k, v in error.headers.items())
                status = int(error.code)
            except ContractError:
                raise
            except Exception:
                raise ContractError("unavailable", "HTTP transport call failed") from None
            elapsed_ms = max(1, int((time.monotonic() - started) * 1000))
            timings = HttpStageTimings(0, 0, 0, elapsed_ms, elapsed_ms)
            return HttpResponse(status, headers, body, timings)

        try:
            return await asyncio.to_thread(_send)
        except ContractError:
            raise
        except Exception:
            raise ContractError("unavailable", "HTTP transport call failed") from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise ContractError("forbidden", "HTTP redirects are not followed")


class FailClosedBootstrapAuthority:
    """Fail-closed BootstrapAuthority with no success path (T10 D8 boundary)."""

    def __init__(self, binding: PortBinding) -> None:
        self.binding = binding
        self.production_backed = True

    async def bootstrap(self, request: Any, *, deadline: Deadline, cancellation: Cancellation) -> Any:
        cancellation.raise_if_cancelled()
        deadline.ensure_open(0, cancellation)
        raise ContractError("unavailable", "Runtime bootstrap is not configured for this slice")

    async def refresh(self, request: Any, *, deadline: Deadline, cancellation: Cancellation) -> Any:
        cancellation.raise_if_cancelled()
        deadline.ensure_open(0, cancellation)
        raise ContractError("unavailable", "Runtime refresh is not configured for this slice")


class UrllibJwksFetcher:
    """Real loopback HTTP JWKS fetcher with bounded size, timeout and no redirects."""

    async def fetch(
        self,
        jwks_url: str,
        limits: JwksFetchLimits,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> JwksHttpResponse:
        cancellation.raise_if_cancelled()

        def _fetch() -> JwksHttpResponse:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
            request = urllib.request.Request(jwks_url, headers={"Accept": "application/json"}, method="GET")
            try:
                with opener.open(request, timeout=limits.timeout_seconds) as response:
                    if int(getattr(response, "status", 0)) != 200:
                        raise ContractError("unavailable", "JWKS endpoint did not return HTTP 200")
                    content_type = response.headers.get_content_type()
                    body = response.read(limits.max_jwks_bytes + 1)
                    final_url = response.geturl()
            except ContractError:
                raise
            except Exception:
                raise ContractError("unavailable", "JWKS endpoint is unavailable") from None
            return JwksHttpResponse(200, content_type, body, final_url)

        try:
            return await asyncio.to_thread(_fetch)
        except ContractError:
            raise
        except Exception:
            raise ContractError("unavailable", "JWKS endpoint is unavailable") from None


def _connect(db: CoreConfig) -> psycopg.Connection[Any]:
    return psycopg.connect(
        host=db.db_host,
        port=db.db_port,
        dbname=db.db_name,
        user=db.db_user,
        password=db.db_password,
        sslmode=db.db_sslmode,
        connect_timeout=db.connect_timeout_seconds,
        application_name="foundation-t15-integration",
        options=f"-c statement_timeout={db.statement_timeout_ms}",
        autocommit=False,
    )


class PgReplayStore:
    """Real PostgreSQL ``portal_replay_records`` ReplayStore shared with T10."""

    def __init__(self, db_config: CoreConfig, binding: PortBinding, tenant_id: str) -> None:
        self.binding = binding
        self.production_backed = True
        self.persistent_cross_instance = True
        self.atomic = True
        self._db = db_config
        self._tenant_id = tenant_id
        self.recorded: list[dict[str, str]] = []
        self.last_error_code: str | None = None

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
        try:
            validate_replay_arguments(namespace, key, binding_digest, ttl)
            cancellation.raise_if_cancelled()
            ttl_ms = int(ttl.total_seconds() * 1000)
            if ttl_ms <= 0:
                raise ContractError("invalid_request", "replay ttl is too small")
            disposition = await asyncio.to_thread(
                self._consume_sync, namespace, key, binding_digest, ttl_ms
            )
            self.recorded.append(
                {
                    "namespace": namespace,
                    "key": key,
                    "binding_digest": binding_digest,
                    "disposition": disposition.value,
                    "ttl_ms": str(ttl_ms),
                }
            )
            return disposition
        except ContractError as error:
            self.last_error_code = error.error_code
            raise
        except Exception:
            self.last_error_code = "unavailable"
            raise ContractError("unavailable", "replay store is unavailable") from None

    def _consume_sync(
        self, namespace: str, key: str, binding_digest: str, ttl_ms: int
    ) -> ReplayDisposition:
        with _connect(self._db) as connection:
            with connection.transaction():
                connection.execute(
                    "SELECT set_config('foundation.tenant_id', %s, true)", (self._tenant_id,)
                )
                for _ in range(3):
                    inserted = connection.execute(
                        """
                        INSERT INTO foundation_identity.portal_replay_records
                          (tenant_id, namespace, owner_key, binding_digest, retain_until, created_at)
                        VALUES (%s, %s, %s, %s, clock_timestamp() + (%s * interval '1 millisecond'), clock_timestamp())
                        ON CONFLICT (tenant_id, namespace, owner_key) DO NOTHING
                        RETURNING 1
                        """,
                        (self._tenant_id, namespace, key, binding_digest, ttl_ms),
                    ).fetchone()
                    if inserted is not None:
                        return ReplayDisposition.NEW
                    existing = connection.execute(
                        """
                        SELECT binding_digest, retain_until <= clock_timestamp() AS expired
                          FROM foundation_identity.portal_replay_records
                         WHERE tenant_id = %s AND namespace = %s AND owner_key = %s
                         FOR UPDATE
                        """,
                        (self._tenant_id, namespace, key),
                    ).fetchone()
                    if existing is None:
                        continue
                    if existing[1] is not True:
                        return (
                            ReplayDisposition.REPLAY
                            if existing[0] == binding_digest
                            else ReplayDisposition.CONFLICT
                        )
                    replaced = connection.execute(
                        """
                        UPDATE foundation_identity.portal_replay_records
                           SET binding_digest = %s,
                               retain_until = clock_timestamp() + (%s * interval '1 millisecond'),
                               created_at = clock_timestamp()
                         WHERE tenant_id = %s AND namespace = %s AND owner_key = %s
                           AND retain_until <= clock_timestamp()
                         RETURNING 1
                        """,
                        (binding_digest, ttl_ms, self._tenant_id, namespace, key),
                    ).fetchone()
                    if replaced is not None:
                        return ReplayDisposition.NEW
                    return (
                        ReplayDisposition.REPLAY
                        if existing[0] == binding_digest
                        else ReplayDisposition.CONFLICT
                    )
                return ReplayDisposition.CONFLICT


class CoreMappingSource(IdentityMappingSource):
    """Real T07 mapping source backing the Python SDK OIDC verification path."""

    def __init__(
        self,
        *,
        identity_service: IdentityService,
        tenant_id: str,
        issuer: str,
        raw_subject: str,
        subject_digest: str,
        api_audience: str,
    ) -> None:
        self._identity_service = identity_service
        self._tenant_id = tenant_id
        self._issuer = issuer
        self._raw_subject = raw_subject
        self._subject_digest = subject_digest
        self._api_audience = api_audience

    def resolve_mapping(
        self,
        verified_external: Any,
        expectation: Any,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> VerifiedIdentityMapping:
        cancellation.raise_if_cancelled()
        try:
            expected_digest = external_subject_digest(
                {"issuer": self._issuer, "subject": self._raw_subject}
            )
        except ContractError:
            raise IdentityVerificationError("unauthenticated", "subject digest binding failed") from None
        if (
            verified_external.issuer != self._issuer
            or expectation.issuer != self._issuer
            or expectation.tenant_id != self._tenant_id
            or expectation.expected_actor_kind != "END_USER"
            or verified_external.subject_digest != expected_digest
            or expected_digest != self._subject_digest
        ):
            raise IdentityVerificationError("unauthenticated", "verified external identity does not match the bound mapping")
        verified = VerifiedOidcIdentity(
            issuer=self._issuer,
            subject=self._raw_subject,
            client_id=verified_external.client_id,
            audiences=tuple(verified_external.audiences),
            issued_at=verified_external.issued_at,
            not_before=verified_external.not_before,
            expires_at=verified_external.expires_at,
            token_type="Bearer",
        )
        try:
            resolved = self._identity_service.resolve_principal(
                tenant_scope=TrustedTenantScope(tenant_id=self._tenant_id, issuer=self._issuer),
                verified_identity=verified,
                expected_actor_kind="END_USER",
            )
        except IdentityError:
            raise IdentityVerificationError("unauthenticated", "identity mapping was rejected") from None
        return VerifiedIdentityMapping(
            principal=dict(resolved.principal),
            principal_digest=resolved.principal_digest,
            identity_revision=str(resolved.identity_revision),
            identity_epoch=str(resolved.identity_epoch),
            org_units=list(resolved.org_units) if resolved.org_units else None,
        )


def build_sdk_config(
    *,
    service_id: str,
    workload_id: str,
    manifest: Mapping[str, Any],
    manifest_bytes: bytes,
    trust_domain: str,
    pin: BootstrapTrustPin,
    min_trust_revision: int,
    trust_epoch: int,
    clock: AnchoredSystemClock,
    key_provider: ProtectedFileKeyProvider,
    snapshot_store: FileSnapshotStore,
    replay_store: PgReplayStore,
    http_transport: UrllibHttpTransport,
    bootstrap_authority: FailClosedBootstrapAuthority,
) -> SdkConfig:
    return SdkConfig(
        service_id=service_id,
        workload_id=workload_id,
        manifest_bytes=manifest_bytes,
        manifest_source_version=str(manifest["manifest_revision"]),
        core_endpoints=(
            CoreEndpoint(EndpointPurpose.BOOTSTRAP, "https://core.foundation.invalid/bootstrap"),
            CoreEndpoint(EndpointPurpose.ATTESTATION, "https://core.foundation.invalid/attestation"),
            CoreEndpoint(EndpointPurpose.SNAPSHOT, "https://core.foundation.invalid/snapshot"),
        ),
        required_capabilities=frozenset(manifest["required_capabilities"]),
        required_key_purposes=frozenset({KeyPurpose.CONTEXT_ENVELOPE}),
        trust_domain=trust_domain,
        root_pin=pin,
        min_trust_revision=min_trust_revision,
        trust_epoch=trust_epoch,
        clock=clock,
        key_provider=key_provider,
        snapshot_store=snapshot_store,
        replay_store=replay_store,
        http_transport=http_transport,
        bootstrap_authority=bootstrap_authority,
        http_limits=HttpLimits(1000, 2000, 2000, 2000, 5000, 1_048_576, 1_048_576),
        limits=RuntimeLimits(
            bootstrap_timeout_ms=1000,
            refresh_timeout_ms=1000,
            refresh_interval_ms=60_000,
            max_bootstrap_attempts=1,
            retry_backoff_ms=100,
            max_manifest_bytes=1_048_576,
            max_in_flight=1,
            max_waiters=1,
        ),
    )


def verify_python_trust(
    *,
    trust_bundle: Mapping[str, Any],
    pin_mapping: Mapping[str, Any],
    effective_now: datetime,
    expected_issuer: str,
    expected_workload_id: str,
    expected_audience: str,
) -> dict[str, Any]:
    pin = BootstrapTrustPin.from_mapping(pin_mapping)
    material = verify_bootstrap_pin(pin, trust_bundle=trust_bundle, effective_now=effective_now)
    trust_material = TrustBundleMaterial(trust_bundle, effective_now=effective_now)
    trust_material.context_envelope_trust_view(
        expected_issuer=expected_issuer,
        expected_workload_id=expected_workload_id,
        expected_audience=expected_audience,
    )
    return {
        "pin_fields": len(pin_mapping),
        "pin_valid": True,
        "bundle_valid": True,
        "verified_kid": material.verified_kid,
        "root_digest": str(pin_mapping["root_digest"]),
        "bundle_content_digest": str(trust_bundle["content_digest"]),
        "trust_revision": str(trust_bundle["trust_revision"]),
    }


def tenant_query(
    db: CoreConfig,
    tenant_id: str,
    sql: str,
    params: Sequence[Any] = (),
    *,
    read_only: bool = False,
) -> list[dict[str, Any]]:
    with _connect(db) as connection:
        with connection.transaction():
            if read_only:
                connection.execute("SET TRANSACTION READ ONLY")
            connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (tenant_id,))
            cursor = connection.execute(sql, tuple(params))
            if cursor.description is None:
                return []
            columns = [item.name for item in cursor.description]
            return [dict(zip(columns, row, strict=True)) for row in cursor.fetchall()]


def tenant_execute(
    db: CoreConfig,
    tenant_id: str,
    sql: str,
    params: Sequence[Any] = (),
) -> int:
    with _connect(db) as connection:
        with connection.transaction():
            connection.execute("SELECT set_config('foundation.tenant_id', %s, true)", (tenant_id,))
            cursor = connection.execute(sql, tuple(params))
            return cursor.rowcount


def state_core_config(state: Mapping[str, Any]) -> CoreConfig:
    """Build the real ``foundation_core_app`` configuration from fixture state."""

    database = state["database"]
    password_file = Path(str(database["password_file"]))
    return CoreConfig(
        db_host=str(database["host"]),
        db_port=int(database["port"]),
        db_name=str(database["name"]),
        db_user="foundation_core_app",
        db_password=read_secret_file(password_file),
        db_password_file=password_file,
        db_sslmode="disable",
        connect_timeout_seconds=10,
        statement_timeout_ms=60000,
        migrations_dir=Path(str(state["migrations_dir"])),
    )


def read_trust_bundle(state: Mapping[str, Any], core: CoreConfig | None = None) -> dict[str, Any]:
    """Read the published GLOBAL TrustBundle from real PostgreSQL."""

    config = core or state_core_config(state)
    rows = tenant_query(
        config,
        str(state["tenant_id"]),
        """
        SELECT h.trust_revision::text AS trust_revision, b.canonical_bytes
          FROM foundation_trust.trust_heads h
          JOIN foundation_trust.trust_bundles b
            ON b.trust_domain = h.trust_domain AND b.trust_scope = h.trust_scope
           AND b.scope_key = h.scope_key AND b.trust_revision = h.trust_revision
           AND b.content_digest = h.content_digest
         WHERE h.trust_domain = %s AND h.trust_scope = 'GLOBAL' AND h.tenant_id IS NULL
        """,
        (str(state["trust_domain"]),),
    )
    if len(rows) != 1:
        raise RuntimeError("published GLOBAL trust bundle is unavailable")
    raw = rows[0]["canonical_bytes"]
    if isinstance(raw, memoryview):
        raw = raw.tobytes()
    from foundation_contract.jsonio import parse_json

    bundle = parse_json(bytes(raw))
    if not isinstance(bundle, dict):
        raise RuntimeError("published GLOBAL trust bundle is malformed")
    return bundle


def tamper_compact(compact: str) -> str:
    """Flip one signature character without breaking canonical base64url encoding."""

    parts = compact.split(".")
    if len(parts) != 3 or len(parts[2]) < 2:
        raise ValueError("compact JWS is malformed")
    signature = parts[2]
    index = len(signature) // 2
    replacement = "A" if signature[index] != "A" else "B"
    parts[2] = signature[:index] + replacement + signature[index + 1 :]
    return ".".join(parts)


__all__ = [
    "AnchoredSystemClock",
    "CoreMappingSource",
    "FailClosedBootstrapAuthority",
    "FileSnapshotStore",
    "LoadedEd25519Key",
    "PORTAL_WORKLOAD_KEY_REF",
    "PgReplayStore",
    "ProtectedFileKeyProvider",
    "REPO_ROOT",
    "REPLAY_NAMESPACE",
    "UrllibHttpTransport",
    "UrllibJwksFetcher",
    "b64url",
    "build_sdk_config",
    "load_ed25519_private_key_file",
    "parse_utc_ms",
    "public_jwk_of",
    "read_protected_json",
    "read_secret_file",
    "tenant_execute",
    "tenant_query",
    "utc_ms",
    "read_trust_bundle",
    "state_core_config",
    "tamper_compact",
    "verify_python_trust",
    "write_protected",
    "write_public_json",
]
