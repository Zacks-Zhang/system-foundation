"""IdentityVerifier: bounded OIDC JWKS verification, Foundation mapping, and ActorAssertion verification."""

from __future__ import annotations

import copy
import inspect
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Protocol, Sequence
from weakref import WeakKeyDictionary

from ..contract import ContractError, canonicalize, parse_json
from ..identity_context import (
    parse_time,
    principal_context_digest,
    verify_actor_assertion,
)
from ..ports import Cancellation, Clock, Deadline
from ..ports.contracts import _await_port, _ensure_monotonic_progress, _monotonic_sample
from .jwks import JwksFetcher, OidcCredential, OidcJwksClient, OidcTrustConfig
from .trust_material import TrustBundleMaterial

_TENANT_ID = re.compile(r"[a-z][a-z0-9-]{0,55}", re.ASCII)
_REQUEST_ID = re.compile(r"(?:[0-9a-f]{32}|[a-z][a-z0-9_-]{0,127})", re.ASCII)
_REVISION = re.compile(r"0|[1-9][0-9]*", re.ASCII)
_MAX_UINT64 = 18446744073709551615
_ACTOR_KINDS = frozenset({"CALLER_ONLY", "END_USER"})
_OIDC_METHOD = {"END_USER": "OIDC_USER", "CALLER_ONLY": "OAUTH_CLIENT"}
_VERIFICATION_EVIDENCE_FIELDS = frozenset(
    {
        "method",
        "verified_at",
        "issuer",
        "subject_digest",
        "key_thumbprint",
        "source_request_id",
        "evidence_extensions",
        "auth_time",
        "token_id_digest",
    }
)


class IdentityVerificationError(ContractError):
    """Stable identity verification rejection carrying a ContractError.error_code."""


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _wire_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _aware(value: Any, label: str = "effective_now") -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise _invalid(f"{label} must be a timezone-aware datetime")
    return value.astimezone(timezone.utc)


def _check_request_id(value: Any) -> None:
    if not isinstance(value, str) or not _REQUEST_ID.fullmatch(value):
        raise _invalid("source_request_id must be a canonical request_id")


def _check_revision(value: Any, label: str) -> str:
    if (
        not isinstance(value, str)
        or not _REVISION.fullmatch(value)
        or int(value) > _MAX_UINT64
    ):
        raise IdentityVerificationError(
            "integrity_error", f"mapping {label} is not a canonical uint64 string"
        )
    return value


class ActorAssertionCredential:
    """Opaque ActorAssertion wrapper; repr/comparison never echo assertion contents."""

    __slots__ = ("__assertion",)

    def __init__(self, assertion: Mapping[str, Any]) -> None:
        if not isinstance(assertion, Mapping):
            raise _invalid("ActorAssertion credential must be a closed assertion object")
        self.__assertion = copy.deepcopy(dict(assertion))

    def _assertion_value(self) -> dict[str, Any]:
        return copy.deepcopy(self.__assertion)

    def __repr__(self) -> str:
        return "ActorAssertionCredential(<redacted>)"

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(frozen=True)
class VerifiedExternalIdentity:
    """Only the verified facts that flow into the Foundation mapping boundary."""

    issuer: str
    client_id: str
    audiences: tuple[str, ...]
    issued_at: datetime
    not_before: datetime
    expires_at: datetime
    subject_digest: str
    key_thumbprint: str


@dataclass(frozen=True)
class VerifiedIdentityMapping:
    principal: dict[str, Any]
    principal_digest: str
    identity_revision: str
    identity_epoch: str
    org_units: Sequence[Mapping[str, Any]] | None = None


class IdentityMappingSource(Protocol):
    def resolve_mapping(
        self,
        verified_external: VerifiedExternalIdentity,
        expectation: "OidcIdentityExpectation",
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> Any: ...


@dataclass(frozen=True)
class OidcIdentityExpectation:
    issuer: str
    audience: str
    tenant_id: str
    expected_actor_kind: str
    effective_now: datetime
    mapping_source: IdentityMappingSource | None = None
    source_request_id: str | None = None


@dataclass(frozen=True)
class ActorAssertionExpectation:
    expected_issuer: str
    expected_audiences: tuple[str, ...]
    effective_now: datetime
    trust_material: TrustBundleMaterial | None = None
    source_request_id: str | None = None


@dataclass(frozen=True)
class _VerifiedIdentitySnapshot:
    principal_json: bytes
    principal_digest: str
    identity_revision: str
    identity_epoch: str
    actor_kind: str
    method: str
    issuer: str
    external_subject_digest: str
    verified_kid: str
    key_thumbprint: str
    expires_at: datetime
    execution_json: bytes | None
    actor_context_json: bytes | None
    actor_context_digest: str | None
    assertion_reference_json: bytes | None
    assertion_digest: str | None
    execution_context_digest: str | None
    verification_evidence_json: bytes


class VerifiedIdentity:
    """Provenance-sealed identity result produced only by IdentityVerifier.verify."""

    __slots__ = ("__weakref__",)

    def __init__(self, *_args: Any, **_kwargs: Any) -> None:
        raise _invalid("VerifiedIdentity must be created by IdentityVerifier.verify")

    def __repr__(self) -> str:
        snapshot = _verified_identity_snapshot(self)
        return (
            f"VerifiedIdentity(principal_digest={snapshot.principal_digest!r}, "
            f"actor_kind={snapshot.actor_kind!r}, method={snapshot.method!r}, "
            f"verified_kid={snapshot.verified_kid!r})"
        )

    @property
    def principal(self) -> dict[str, Any]:
        return parse_json(_verified_identity_snapshot(self).principal_json)

    @property
    def principal_digest(self) -> str:
        return _verified_identity_snapshot(self).principal_digest

    @property
    def identity_revision(self) -> str:
        return _verified_identity_snapshot(self).identity_revision

    @property
    def identity_epoch(self) -> str:
        return _verified_identity_snapshot(self).identity_epoch

    @property
    def actor_kind(self) -> str:
        return _verified_identity_snapshot(self).actor_kind

    @property
    def method(self) -> str:
        return _verified_identity_snapshot(self).method

    @property
    def issuer(self) -> str:
        return _verified_identity_snapshot(self).issuer

    @property
    def external_subject_digest(self) -> str:
        return _verified_identity_snapshot(self).external_subject_digest

    @property
    def verified_kid(self) -> str:
        return _verified_identity_snapshot(self).verified_kid

    @property
    def key_thumbprint(self) -> str:
        return _verified_identity_snapshot(self).key_thumbprint

    @property
    def expires_at(self) -> datetime:
        return _verified_identity_snapshot(self).expires_at

    @property
    def execution(self) -> dict[str, Any] | None:
        raw = _verified_identity_snapshot(self).execution_json
        return None if raw is None else parse_json(raw)

    @property
    def actor_context(self) -> dict[str, Any] | None:
        raw = _verified_identity_snapshot(self).actor_context_json
        return None if raw is None else parse_json(raw)

    @property
    def actor_context_digest(self) -> str | None:
        return _verified_identity_snapshot(self).actor_context_digest

    @property
    def assertion_reference(self) -> dict[str, Any] | None:
        raw = _verified_identity_snapshot(self).assertion_reference_json
        return None if raw is None else parse_json(raw)

    @property
    def assertion_digest(self) -> str | None:
        return _verified_identity_snapshot(self).assertion_digest

    @property
    def execution_context_digest(self) -> str | None:
        return _verified_identity_snapshot(self).execution_context_digest

    @property
    def verification_evidence(self) -> dict[str, Any]:
        return parse_json(_verified_identity_snapshot(self).verification_evidence_json)


_VERIFIED_IDENTITY_REGISTRY_LOCK = threading.Lock()
_VERIFIED_IDENTITY_REGISTRY: WeakKeyDictionary[
    VerifiedIdentity, _VerifiedIdentitySnapshot
] = WeakKeyDictionary()


def _make_verified_identity(snapshot: _VerifiedIdentitySnapshot) -> VerifiedIdentity:
    verified = object.__new__(VerifiedIdentity)
    with _VERIFIED_IDENTITY_REGISTRY_LOCK:
        _VERIFIED_IDENTITY_REGISTRY[verified] = snapshot
    return verified


def _verified_identity_snapshot(value: Any) -> _VerifiedIdentitySnapshot:
    if type(value) is not VerifiedIdentity:
        raise _invalid("operation accepts only a VerifiedIdentity")
    with _VERIFIED_IDENTITY_REGISTRY_LOCK:
        snapshot = _VERIFIED_IDENTITY_REGISTRY.get(value)
    if type(snapshot) is not _VerifiedIdentitySnapshot:
        raise _invalid("forged VerifiedIdentity has no trusted snapshot")
    return snapshot


def _project_evidence(evidence: Mapping[str, Any]) -> dict[str, Any]:
    projected = {
        key: copy.deepcopy(evidence[key])
        for key in _VERIFICATION_EVIDENCE_FIELDS
        if key in evidence
    }
    if "evidence_extensions" not in projected:
        projected["evidence_extensions"] = {}
    return projected


class IdentityVerifier:
    """Verify external OIDC credentials or ActorAssertions into a sealed VerifiedIdentity."""

    def __init__(
        self,
        *,
        clock: Clock,
        jwks_fetcher: JwksFetcher | None = None,
        oidc_configs: Sequence[OidcTrustConfig] = (),
    ) -> None:
        if (
            clock is None
            or not callable(getattr(clock, "wall_time", None))
            or not callable(getattr(clock, "monotonic", None))
        ):
            raise _invalid("clock must implement wall_time and monotonic", "invalid_configuration")
        if not isinstance(oidc_configs, (list, tuple)):
            raise _invalid("oidc_configs must be a sequence of OidcTrustConfig", "invalid_configuration")
        clients: dict[str, OidcJwksClient] = {}
        for config in oidc_configs:
            if not isinstance(config, OidcTrustConfig):
                raise _invalid("oidc_configs must contain OidcTrustConfig", "invalid_configuration")
            if config.issuer in clients:
                raise _invalid("duplicate OIDC issuer configuration", "invalid_configuration")
            clients[config.issuer] = OidcJwksClient(config, jwks_fetcher, clock=clock)  # type: ignore[arg-type]
        if clients and (
            jwks_fetcher is None or not callable(getattr(jwks_fetcher, "fetch", None))
        ):
            raise _invalid(
                "OIDC configuration requires an injected JwksFetcher", "invalid_configuration"
            )
        if jwks_fetcher is not None and not callable(getattr(jwks_fetcher, "fetch", None)):
            raise _invalid("jwks_fetcher must implement fetch", "invalid_configuration")
        self._clock = clock
        self._jwks_fetcher = jwks_fetcher
        self._clients = clients

    async def verify(
        self,
        credential: Any,
        expectation: Any,
        *,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> VerifiedIdentity:
        if not isinstance(deadline, Deadline):
            raise _invalid("deadline must be a Deadline")
        if not isinstance(cancellation, Cancellation):
            raise _invalid("cancellation must be a Cancellation")
        if isinstance(credential, OidcCredential) and isinstance(expectation, OidcIdentityExpectation):
            return await self._verify_oidc(credential, expectation, deadline, cancellation)
        if isinstance(credential, ActorAssertionCredential) and isinstance(
            expectation, ActorAssertionExpectation
        ):
            return self._verify_actor_assertion(credential, expectation, deadline, cancellation)
        raise _invalid(
            "credential and expectation must be a matching OidcCredential/OidcIdentityExpectation "
            "or ActorAssertionCredential/ActorAssertionExpectation pair"
        )

    async def _verify_oidc(
        self,
        credential: OidcCredential,
        expectation: OidcIdentityExpectation,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> VerifiedIdentity:
        source = expectation.mapping_source
        if source is None or not callable(getattr(source, "resolve_mapping", None)):
            raise _invalid(
                "OidcIdentityExpectation requires an injected IdentityMappingSource",
                "invalid_configuration",
            )
        if not isinstance(expectation.issuer, str) or not expectation.issuer:
            raise _invalid("expectation.issuer must be a non-empty string")
        if not isinstance(expectation.audience, str) or not expectation.audience:
            raise _invalid("expectation.audience must be a non-empty string")
        if not isinstance(expectation.tenant_id, str) or not _TENANT_ID.fullmatch(expectation.tenant_id):
            raise _invalid("expectation.tenant_id must be a canonical tenant id")
        if expectation.expected_actor_kind not in _ACTOR_KINDS:
            raise _invalid("expectation.expected_actor_kind must be CALLER_ONLY or END_USER")
        if expectation.source_request_id is not None:
            _check_request_id(expectation.source_request_id)
        effective_now = _aware(expectation.effective_now)
        client = self._clients.get(expectation.issuer)
        if client is None:
            raise _invalid("OIDC issuer is not configured")
        if expectation.audience not in client.config.allowed_audiences:
            raise _invalid("expected audience is not allowed for the configured issuer")
        parsed = await client.verify_token(
            credential._compact_value(),
            expectation_issuer=expectation.issuer,
            expected_audience=expectation.audience,
            effective_now=effective_now,
            deadline=deadline,
            cancellation=cancellation,
        )
        external = VerifiedExternalIdentity(
            issuer=parsed.issuer,
            client_id=parsed.client_id,
            audiences=parsed.audiences,
            issued_at=parsed.issued_at,
            not_before=parsed.not_before,
            expires_at=parsed.expires_at,
            subject_digest=parsed.subject_digest,
            key_thumbprint=parsed.key_thumbprint,
        )

        async def _invoke() -> Any:
            result = source.resolve_mapping(
                external, expectation, deadline=deadline, cancellation=cancellation
            )
            if inspect.isawaitable(result):
                result = await result
            return result

        mapping, _, _ = await _await_port(
            "IdentityMappingSource",
            _invoke,
            clock=self._clock,
            deadline=deadline,
            cancellation=cancellation,
        )
        if not isinstance(mapping, VerifiedIdentityMapping):
            raise IdentityVerificationError(
                "integrity_error", "IdentityMappingSource returned an invalid mapping object"
            )
        principal = copy.deepcopy(mapping.principal)
        if not isinstance(principal, dict):
            raise IdentityVerificationError(
                "integrity_error", "mapping principal must be a PrincipalContext object"
            )
        try:
            recomputed_digest = principal_context_digest(principal)
        except ContractError:
            raise IdentityVerificationError(
                "integrity_error", "mapping principal is not a valid PrincipalContext"
            ) from None
        if mapping.principal_digest != recomputed_digest:
            raise IdentityVerificationError(
                "integrity_error", "mapping principal_digest does not match the principal"
            )
        if principal["actor_kind"] != expectation.expected_actor_kind:
            raise IdentityVerificationError(
                "integrity_error", "mapping actor_kind differs from the trusted expectation"
            )
        if principal["tenant_id"] != expectation.tenant_id:
            raise IdentityVerificationError(
                "integrity_error", "mapping tenant_id differs from the trusted expectation"
            )
        identity_revision = _check_revision(mapping.identity_revision, "identity_revision")
        identity_epoch = _check_revision(mapping.identity_epoch, "identity_epoch")
        if mapping.org_units is not None:
            if not isinstance(mapping.org_units, (list, tuple)) or any(
                not isinstance(item, Mapping) for item in mapping.org_units
            ):
                raise IdentityVerificationError(
                    "integrity_error", "mapping org_units must be a sequence of objects or null"
                )
        method = _OIDC_METHOD[expectation.expected_actor_kind]
        evidence: dict[str, Any] = {
            "method": method,
            "verified_at": _wire_time(effective_now),
            "issuer": parsed.issuer,
            "subject_digest": parsed.subject_digest,
            "key_thumbprint": parsed.key_thumbprint,
            "evidence_extensions": {},
        }
        if expectation.source_request_id is not None:
            evidence["source_request_id"] = expectation.source_request_id
        snapshot = _VerifiedIdentitySnapshot(
            principal_json=canonicalize(principal),
            principal_digest=recomputed_digest,
            identity_revision=identity_revision,
            identity_epoch=identity_epoch,
            actor_kind=principal["actor_kind"],
            method=method,
            issuer=parsed.issuer,
            external_subject_digest=parsed.subject_digest,
            verified_kid=parsed.verified_kid,
            key_thumbprint=parsed.key_thumbprint,
            expires_at=parsed.expires_at,
            execution_json=None,
            actor_context_json=None,
            actor_context_digest=None,
            assertion_reference_json=None,
            assertion_digest=None,
            execution_context_digest=None,
            verification_evidence_json=canonicalize(_project_evidence(evidence)),
        )
        return _make_verified_identity(snapshot)

    def _verify_actor_assertion(
        self,
        credential: ActorAssertionCredential,
        expectation: ActorAssertionExpectation,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> VerifiedIdentity:
        material = expectation.trust_material
        if not isinstance(material, TrustBundleMaterial):
            raise _invalid(
                "ActorAssertionExpectation requires TrustBundleMaterial", "invalid_configuration"
            )
        if not isinstance(expectation.expected_issuer, str) or not expectation.expected_issuer:
            raise _invalid("expectation.expected_issuer must be a non-empty string")
        if (
            not isinstance(expectation.expected_audiences, (list, tuple))
            or not expectation.expected_audiences
            or any(not isinstance(item, str) or not item for item in expectation.expected_audiences)
        ):
            raise _invalid("expectation.expected_audiences must be a non-empty string array")
        if expectation.source_request_id is not None:
            _check_request_id(expectation.source_request_id)
        effective_now = _aware(expectation.effective_now)
        audiences = tuple(expectation.expected_audiences)
        started = _monotonic_sample(self._clock, "IdentityVerifier")
        deadline.ensure_open(started, cancellation)
        try:
            material.require_issuer_trust(
                expectation.expected_issuer,
                usage="ACTOR_ASSERTION",
                effective_now=effective_now,
                audiences=audiences,
            )
            view = material.actor_assertion_trust_view(
                expected_issuer=expectation.expected_issuer,
                expected_audiences=audiences,
            )
            verification = verify_actor_assertion(
                credential._assertion_value(),
                trust_view=view,
                expected_issuer=expectation.expected_issuer,
                expected_audiences=audiences,
                effective_now=effective_now,
            )
            principal = copy.deepcopy(verification.principal)
            material.require_issuer_trust(
                expectation.expected_issuer,
                usage="ACTOR_ASSERTION",
                effective_now=effective_now,
                audiences=audiences,
                actor_kind=principal["actor_kind"],
            )
        except ContractError:
            finished = _monotonic_sample(self._clock, "IdentityVerifier")
            _ensure_monotonic_progress(started, finished, "IdentityVerifier")
            cancellation.raise_if_cancelled()
            deadline.ensure_open(finished, cancellation)
            raise
        principal_digest = principal_context_digest(principal)
        execution = verification.execution
        evidence = _project_evidence(verification.assertion["verification_evidence"])
        expires_at = verification.assertion["expires_at"]
        evidence_json = canonicalize(evidence)
        snapshot = _VerifiedIdentitySnapshot(
            principal_json=canonicalize(principal),
            principal_digest=principal_digest,
            identity_revision=execution["identity_revision"],
            identity_epoch=execution["identity_epoch"],
            actor_kind=principal["actor_kind"],
            method=evidence["method"],
            issuer=verification.assertion["issuer"],
            external_subject_digest=evidence["subject_digest"],
            verified_kid=verification.verified_kid,
            key_thumbprint=verification.reference["actor_issuer_key_thumbprint"],
            expires_at=parse_time(expires_at),
            execution_json=canonicalize(execution),
            actor_context_json=canonicalize(verification.actor_context),
            actor_context_digest=verification.actor_context_digest,
            assertion_reference_json=canonicalize(verification.reference),
            assertion_digest=verification.assertion_digest,
            execution_context_digest=verification.execution_digest,
            verification_evidence_json=evidence_json,
        )
        finished = _monotonic_sample(self._clock, "IdentityVerifier")
        _ensure_monotonic_progress(started, finished, "IdentityVerifier")
        cancellation.raise_if_cancelled()
        deadline.ensure_open(finished, cancellation)
        return _make_verified_identity(snapshot)


__all__ = [
    "ActorAssertionCredential",
    "ActorAssertionExpectation",
    "IdentityMappingSource",
    "IdentityVerificationError",
    "IdentityVerifier",
    "OidcCredential",
    "OidcIdentityExpectation",
    "OidcTrustConfig",
    "VerifiedExternalIdentity",
    "VerifiedIdentity",
    "VerifiedIdentityMapping",
]
