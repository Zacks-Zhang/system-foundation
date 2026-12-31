"""ContextFactory: create, verify, and mechanically attenuate Context Envelopes."""

from __future__ import annotations

import copy
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Protocol, Sequence

from ..contract import ContractError, _validate_schema, canonicalize, parse_json
from ..context_envelope import (
    TRACEPARENT,
    VerifiedContext,
    _credential_guard,
    attenuate_authorization_scope,
    context_envelope_signing_input,
    raw_envelope_digest,
    request_binding_digest,
    validate_authorization_scope,
    verify_context_envelope,
)
from ..identity_context import (
    execution_context_digest,
    parse_time,
    validate_actor_context,
)
from ..manifest import effective_action_digest
from ..ports import Cancellation, Deadline, KeyMetadata, KeyPurpose
from ..ports.contracts import (
    _await_port,
    _ensure_monotonic_progress,
    _monotonic_sample,
    sign_with_key_provider,
)
from ..trust import public_key_thumbprint
from .config import SdkConfig
from .identity import VerifiedIdentity, _verified_identity_snapshot
from .trust_material import TrustBundleMaterial

_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_REVISION = re.compile(r"0|[1-9][0-9]*", re.ASCII)
_THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
_MAX_UINT64 = 18446744073709551615


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _wire_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _aware(value: Any, label: str = "effective_now") -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise _invalid(f"{label} must be a timezone-aware datetime")
    return value.astimezone(timezone.utc)


def _check_revision(value: Any, label: str) -> None:
    if not isinstance(value, str) or not _REVISION.fullmatch(value) or int(value) > _MAX_UINT64:
        raise _invalid(f"{label} is not a canonical uint64 string")


@dataclass(frozen=True)
class SigningKeyBinding:
    key_ref: str
    kid: str
    issuer: str
    workload_id: str
    thumbprint: str

    def __post_init__(self) -> None:
        if not isinstance(self.key_ref, str) or not self.key_ref or len(self.key_ref) > 512:
            raise _invalid("key_ref must be a non-empty bounded string", "invalid_configuration")
        if not isinstance(self.kid, str) or not _ID.fullmatch(self.kid):
            raise _invalid("kid must be a canonical id", "invalid_configuration")
        if not isinstance(self.issuer, str) or not self.issuer or len(self.issuer) > 2048:
            raise _invalid("issuer must be a non-empty bounded URI", "invalid_configuration")
        if not isinstance(self.workload_id, str) or not _ID.fullmatch(self.workload_id):
            raise _invalid("workload_id must be a canonical id", "invalid_configuration")
        if not isinstance(self.thumbprint, str) or not _THUMBPRINT.fullmatch(self.thumbprint):
            raise _invalid("thumbprint must be a canonical RFC 7638 thumbprint", "invalid_configuration")


class VerifiedContextMaterial:
    """Immutable per-request material supplied by a verified snapshot source."""

    __slots__ = (
        "__trust_bundle_json",
        "__effective_action_json",
        "__resource_descriptor_json",
        "__declared_fields",
        "__policy_revision",
        "__trust_revision",
        "__expected_resource_instance_digest",
    )

    def __init__(
        self,
        *,
        trust_bundle: Mapping[str, Any],
        effective_action: Mapping[str, Any],
        resource_descriptor: Mapping[str, Any],
        declared_fields: Sequence[str],
        policy_revision: str,
        trust_revision: str,
        expected_resource_instance_digest: str | None = None,
    ) -> None:
        if not isinstance(trust_bundle, Mapping):
            raise _invalid("trust_bundle must be an object")
        bundle = parse_json(canonicalize(copy.deepcopy(dict(trust_bundle))))
        if not isinstance(bundle, dict):
            raise _invalid("trust_bundle must be an object")
        if not isinstance(effective_action, Mapping):
            raise _invalid("effective_action must be an object")
        effective = parse_json(canonicalize(copy.deepcopy(dict(effective_action))))
        if not isinstance(effective, dict):
            raise _invalid("effective_action must be an object")
        if effective["action_descriptor_digest"] != effective_action_digest(effective):
            raise _invalid(
                "EffectiveActionDescriptor self digest mismatch", "integrity_error"
            )
        if not isinstance(resource_descriptor, Mapping):
            raise _invalid("resource_descriptor must be an object")
        descriptor = parse_json(canonicalize(copy.deepcopy(dict(resource_descriptor))))
        if not isinstance(descriptor, dict):
            raise _invalid("resource_descriptor must be an object")
        _validate_schema(descriptor, "ResourceDescriptor")
        if isinstance(declared_fields, (str, bytes)) or not isinstance(declared_fields, (list, tuple)):
            raise _invalid("declared_fields must be a sequence of field names")
        fields = tuple(declared_fields)
        if any(not isinstance(item, str) for item in fields):
            raise _invalid("declared_fields must contain only strings")
        _check_revision(policy_revision, "policy_revision")
        _check_revision(trust_revision, "trust_revision")
        if expected_resource_instance_digest is not None and (
            not isinstance(expected_resource_instance_digest, str)
            or not _DIGEST.fullmatch(expected_resource_instance_digest)
        ):
            raise _invalid("expected_resource_instance_digest must be a canonical sha256 digest or null")
        self.__trust_bundle_json = canonicalize(bundle)
        self.__effective_action_json = canonicalize(effective)
        self.__resource_descriptor_json = canonicalize(descriptor)
        self.__declared_fields = fields
        self.__policy_revision = policy_revision
        self.__trust_revision = trust_revision
        self.__expected_resource_instance_digest = expected_resource_instance_digest

    @property
    def trust_bundle(self) -> dict[str, Any]:
        value = parse_json(self.__trust_bundle_json)
        assert isinstance(value, dict)
        return value

    @property
    def effective_action(self) -> dict[str, Any]:
        value = parse_json(self.__effective_action_json)
        assert isinstance(value, dict)
        return value

    @property
    def resource_descriptor(self) -> dict[str, Any]:
        value = parse_json(self.__resource_descriptor_json)
        assert isinstance(value, dict)
        return value

    @property
    def declared_fields(self) -> tuple[str, ...]:
        return self.__declared_fields

    @property
    def policy_revision(self) -> str:
        return self.__policy_revision

    @property
    def trust_revision(self) -> str:
        return self.__trust_revision

    @property
    def expected_resource_instance_digest(self) -> str | None:
        return self.__expected_resource_instance_digest


class VerifiedMaterialSource(Protocol):
    def material(self, *, effective_now: datetime) -> VerifiedContextMaterial: ...


@dataclass(frozen=True)
class ContextVerifyExpectation:
    material: VerifiedContextMaterial
    expected_issuer: str
    expected_workload_id: str
    expected_audience: str
    effective_now: datetime
    parent_context: VerifiedContext | None = None
    enforce_time: bool = True


@dataclass(frozen=True)
class ContextReduction:
    scope: Mapping[str, Any]
    execution: Mapping[str, Any] | None = None


def _resolve_audience(value: Any) -> tuple[str | list[str], str]:
    if isinstance(value, str) and value:
        return value, value
    if (
        isinstance(value, (list, tuple))
        and len(value) == 1
        and isinstance(value[0], str)
        and value[0]
    ):
        return [value[0]], value[0]
    raise _invalid("audience must be one non-empty receiver audience")


def _ttl_seconds(value: Any) -> int:
    if isinstance(value, bool):
        raise _invalid("ttl must be positive whole seconds at most 120")
    if isinstance(value, int):
        seconds = value
    elif isinstance(value, timedelta):
        total = value.total_seconds()
        if total != int(total):
            raise _invalid("ttl must be whole seconds")
        seconds = int(total)
    else:
        raise _invalid("ttl must be positive whole seconds at most 120")
    if not 1 <= seconds <= 120:
        raise _invalid("ttl must be positive and at most 120 seconds")
    return seconds


def _check_child_execution(parent: dict[str, Any], child: dict[str, Any]) -> None:
    if child["identity_epoch"] != parent["identity_epoch"]:
        raise _invalid("ContextEnvelope continuation changes identity_epoch", "forbidden")
    if int(child["identity_revision"]) < int(parent["identity_revision"]):
        raise _invalid("ContextEnvelope continuation regresses identity_revision", "forbidden")
    if child["session"] != parent["session"]:
        raise _invalid("ContextEnvelope continuation changes session", "forbidden")
    if child["assertion_reference"] != parent["assertion_reference"]:
        raise _invalid("ContextEnvelope continuation replaces assertion reference", "forbidden")
    parent_delegation = parent["delegation"]
    child_delegation = child["delegation"]
    if parent_delegation is None and child_delegation is not None:
        raise _invalid("ContextEnvelope continuation adds delegation", "forbidden")
    if parent_delegation is not None:
        if child_delegation is None:
            raise _invalid("ContextEnvelope continuation removes delegation", "forbidden")
        for field in (
            "root_delegation_id",
            "leaf_delegation_id",
            "leaf_grant_digest",
            "chain_digest",
            "chain_refs",
        ):
            if child_delegation[field] != parent_delegation[field]:
                raise _invalid(f"ContextEnvelope continuation changes {field}", "forbidden")
        if child_delegation["remaining_depth"] > parent_delegation["remaining_depth"]:
            raise _invalid("ContextEnvelope continuation increases remaining depth", "forbidden")


class ContextFactory:
    """Workload-local Envelope issue, local verification, and mechanical attenuation."""

    def __init__(
        self,
        *,
        config: SdkConfig,
        signing_key: SigningKeyBinding,
        material_source: VerifiedMaterialSource,
    ) -> None:
        if not isinstance(config, SdkConfig):
            raise _invalid("config must be SdkConfig", "invalid_configuration")
        if not isinstance(signing_key, SigningKeyBinding):
            raise _invalid("signing_key must be SigningKeyBinding", "invalid_configuration")
        if material_source is None or not callable(getattr(material_source, "material", None)):
            raise _invalid("material_source must implement material()", "invalid_configuration")
        if KeyPurpose.CONTEXT_ENVELOPE not in config.required_key_purposes:
            raise _invalid(
                "SdkConfig.required_key_purposes must include CONTEXT_ENVELOPE",
                "invalid_configuration",
            )
        provider_purposes = getattr(config.key_provider, "purposes", frozenset())
        if KeyPurpose.CONTEXT_ENVELOPE not in provider_purposes:
            raise _invalid(
                "key_provider.purposes must include CONTEXT_ENVELOPE", "invalid_configuration"
            )
        if signing_key.workload_id != config.workload_id:
            raise _invalid(
                "signing_key.workload_id must equal SdkConfig.workload_id", "invalid_configuration"
            )
        self._config = config
        self._signing_key = signing_key
        self._material_source = material_source

    def _now(self) -> datetime:
        try:
            now = self._config.clock.wall_time()
        except ContractError:
            raise
        except Exception as error:  # noqa: BLE001 - port failures are mapped fail-closed
            raise _invalid(f"Clock port raised {type(error).__name__}", "unavailable") from None
        if (
            not isinstance(now, datetime)
            or now.tzinfo is None
            or now.utcoffset() is None
        ):
            raise _invalid("Clock.wall_time must return a timezone-aware datetime")
        return now.astimezone(timezone.utc)

    def _material(self, effective_now: datetime) -> VerifiedContextMaterial:
        try:
            material = self._material_source.material(effective_now=effective_now)
        except ContractError:
            raise
        except TimeoutError:
            raise _invalid("VerifiedMaterialSource raised TimeoutError", "timeout") from None
        except Exception as error:  # noqa: BLE001 - port failures are mapped fail-closed
            raise _invalid(
                f"VerifiedMaterialSource raised {type(error).__name__}", "unavailable"
            ) from None
        if not isinstance(material, VerifiedContextMaterial):
            raise _invalid(
                "VerifiedMaterialSource must return VerifiedContextMaterial", "integrity_error"
            )
        return material

    async def _public_metadata(
        self, deadline: Deadline, cancellation: Cancellation
    ) -> KeyMetadata:
        metadata, _, _ = await _await_port(
            "KeyProvider",
            lambda: self._config.key_provider.public_metadata(
                self._signing_key.key_ref,
                deadline=deadline,
                cancellation=cancellation,
            ),
            clock=self._config.clock,
            deadline=deadline,
            cancellation=cancellation,
        )
        if not isinstance(metadata, KeyMetadata):
            raise _invalid("KeyProvider.public_metadata returned an invalid KeyMetadata", "integrity_error")
        if (
            metadata.key_ref != self._signing_key.key_ref
            or metadata.thumbprint != self._signing_key.thumbprint
        ):
            raise _invalid(
                "KeyProvider metadata does not match the signing key binding", "invalid_configuration"
            )
        if KeyPurpose.CONTEXT_ENVELOPE not in metadata.purposes:
            raise _invalid(
                "signing key is not authorized for CONTEXT_ENVELOPE", "invalid_configuration"
            )
        return metadata

    async def _sign(
        self,
        payload: dict[str, Any],
        *,
        audience: str,
        material: VerifiedContextMaterial,
        now: datetime,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> str:
        metadata = await self._public_metadata(deadline, cancellation)
        trust = TrustBundleMaterial(material.trust_bundle, effective_now=now)
        view = trust.context_envelope_trust_view(
            expected_issuer=self._signing_key.issuer,
            expected_workload_id=self._signing_key.workload_id,
            expected_audience=audience,
        )
        public_jwk = view.get_context_envelope_key(
            self._signing_key.kid,
            issuer=self._signing_key.issuer,
            workload_id=self._signing_key.workload_id,
            effective_now=now,
        )
        if public_key_thumbprint(public_jwk) != self._signing_key.thumbprint:
            raise _invalid(
                "TrustBundle signing key thumbprint differs from the signing key binding",
                "invalid_configuration",
            )
        if dict(public_jwk) != dict(metadata.public_jwk):
            raise _invalid(
                "TrustBundle signing key differs from KeyProvider metadata", "invalid_configuration"
            )
        prepared = context_envelope_signing_input(payload, kid=self._signing_key.kid)
        signature = await sign_with_key_provider(
            self._config.key_provider,
            self._signing_key.key_ref,
            prepared.signing_input,
            KeyPurpose.CONTEXT_ENVELOPE,
            clock=self._config.clock,
            deadline=deadline,
            cancellation=cancellation,
        )
        return prepared.finalize(signature.value)

    async def create(
        self,
        identity: Any,
        execution: Any,
        scope: Any,
        binding: Any,
        *,
        audience: Any,
        ttl: Any,
        traceparent: Any,
        not_after: Any = None,
        extensions: Any = None,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> str:
        if not isinstance(deadline, Deadline):
            raise _invalid("deadline must be a Deadline")
        if not isinstance(cancellation, Cancellation):
            raise _invalid("cancellation must be a Cancellation")
        started = _monotonic_sample(self._config.clock, "ContextFactory")
        deadline.ensure_open(started, cancellation)
        identity_snapshot = _verified_identity_snapshot(identity)
        if not isinstance(execution, Mapping):
            raise _invalid("execution must be an ExecutionContext object")
        execution_value = copy.deepcopy(dict(execution))
        principal = parse_json(identity_snapshot.principal_json)
        execution_digest = execution_context_digest(execution_value)
        actor_context_value = {
            "schema": "omni.foundation.actor-context.v1",
            "contract_version": "1.0",
            "principal": principal,
            "execution": execution_value,
            "principal_digest": identity_snapshot.principal_digest,
            "execution_context_digest": execution_digest,
        }
        actor_material = validate_actor_context(actor_context_value)
        identity_reference = (
            None
            if identity_snapshot.assertion_reference_json is None
            else parse_json(identity_snapshot.assertion_reference_json)
        )
        if execution_value["assertion_reference"] != identity_reference:
            raise _invalid(
                "execution.assertion_reference must equal the verified identity reference",
                "integrity_error",
            )
        if execution_value["identity_revision"] != identity_snapshot.identity_revision:
            raise _invalid(
                "execution.identity_revision must equal the verified identity revision",
                "integrity_error",
            )
        if execution_value["identity_epoch"] != identity_snapshot.identity_epoch:
            raise _invalid(
                "execution.identity_epoch must equal the verified identity epoch",
                "integrity_error",
            )
        if principal["actor_kind"] != identity_snapshot.actor_kind:
            raise _invalid("identity actor_kind differs from its principal", "integrity_error")
        if principal["actor_kind"] == "CALLER_ONLY":
            if execution_value["assertion_reference"] is not None:
                raise _invalid(
                    "CALLER_ONLY execution must carry a null assertion reference", "integrity_error"
                )
            if execution_value["session"] is not None or execution_value["delegation"] is not None:
                raise _invalid(
                    "CALLER_ONLY execution cannot carry session or delegation", "integrity_error"
                )
        else:
            if execution_value["assertion_reference"] is None:
                raise _invalid(
                    "END_USER execution requires a non-null assertion reference", "integrity_error"
                )
            if (
                execution_value["session"] is None
                or execution_value["session"]["state"] != "ACTIVE"
            ):
                raise _invalid("END_USER execution requires an ACTIVE session", "forbidden")

        now = self._now()
        material = self._material(now)
        if not isinstance(scope, Mapping):
            raise _invalid("scope must be an AuthorizationScope object")
        scope_material = validate_authorization_scope(
            copy.deepcopy(dict(scope)),
            effective_action=material.effective_action,
            resource_descriptor=material.resource_descriptor,
            declared_fields=material.declared_fields,
            expected_resource_instance_digest=material.expected_resource_instance_digest,
        )
        scope_value = scope_material.value
        if scope_value["parent_scope_digest"] is not None:
            raise _invalid("first-hop AuthorizationScope must have a null parent_scope_digest")
        if not isinstance(binding, Mapping):
            raise _invalid("binding must be a RequestBinding object")
        binding_value = copy.deepcopy(dict(binding))
        request_binding_digest(binding_value)
        if binding_value["operation_digest"] != scope_value["operation_digest"]:
            raise _invalid(
                "RequestBinding operation differs from AuthorizationScope", "context_mismatch"
            )
        audition, target_audience = _resolve_audience(audience)
        ttl_seconds = _ttl_seconds(ttl)
        iat = int(now.timestamp())
        nbf = iat
        exp = iat + ttl_seconds
        exp_dt = datetime.fromtimestamp(exp, timezone.utc)
        if exp_dt > identity_snapshot.expires_at:
            raise _invalid("ContextEnvelope exp exceeds the verified identity expiry", "forbidden")
        scope_deadline = parse_time(scope_value["not_after"])
        not_after_value = scope_value["not_after"] if not_after is None else not_after
        if not isinstance(not_after_value, str):
            raise _invalid("not_after must be a canonical UTC wire time")
        not_after_dt = parse_time(not_after_value)
        if not (scope_deadline <= not_after_dt <= exp_dt) or not_after_dt <= now:
            raise _invalid(
                "ContextEnvelope not_after is outside the active authorization window", "forbidden"
            )
        if not isinstance(traceparent, str) or not TRACEPARENT.fullmatch(traceparent):
            raise _invalid("traceparent is not canonical W3C version 00 without zero IDs")
        if extensions is None:
            extensions_value: dict[str, Any] = {}
        elif isinstance(extensions, Mapping):
            extensions_value = copy.deepcopy(dict(extensions))
        else:
            raise _invalid("extensions must be an object")
        jti = "jti_" + secrets.token_hex(16)
        payload = {
            "schema": "omni.foundation.context-envelope.v1",
            "iss": self._signing_key.issuer,
            "sub": self._signing_key.workload_id,
            "aud": audition,
            "iat": iat,
            "nbf": nbf,
            "exp": exp,
            "not_after": _wire_time(not_after_dt),
            "jti": jti,
            "actor": actor_material.value,
            "assertion_digest": (
                None
                if execution_value["assertion_reference"] is None
                else execution_value["assertion_reference"]["assertion_digest"]
            ),
            "authorization_scope": scope_value,
            "request_binding": binding_value,
            "policy_revision": material.policy_revision,
            "trust_revision": material.trust_revision,
            "identity_revision": execution_value["identity_revision"],
            "fence_epoch": None,
            "hop": 0,
            "parent_envelope_digest": None,
            "traceparent": traceparent,
            "extensions": extensions_value,
        }
        compact = await self._sign(
            payload,
            audience=target_audience,
            material=material,
            now=now,
            deadline=deadline,
            cancellation=cancellation,
        )
        finished = _monotonic_sample(self._config.clock, "ContextFactory")
        _ensure_monotonic_progress(started, finished, "ContextFactory")
        cancellation.raise_if_cancelled()
        deadline.ensure_open(finished, cancellation)
        return compact

    def verify(self, envelope: Any, expectation: Any) -> VerifiedContext:
        if not isinstance(expectation, ContextVerifyExpectation):
            raise _invalid("expectation must be a ContextVerifyExpectation")
        material = expectation.material
        if not isinstance(material, VerifiedContextMaterial):
            raise _invalid(
                "ContextVerifyExpectation requires VerifiedContextMaterial", "invalid_configuration"
            )
        if not isinstance(expectation.expected_issuer, str) or not expectation.expected_issuer:
            raise _invalid("expected_issuer must be a non-empty string")
        if (
            not isinstance(expectation.expected_workload_id, str)
            or not _ID.fullmatch(expectation.expected_workload_id)
        ):
            raise _invalid("expected_workload_id must be a canonical id")
        if not isinstance(expectation.expected_audience, str) or not expectation.expected_audience:
            raise _invalid("expected_audience must be a non-empty string")
        if not isinstance(expectation.enforce_time, bool):
            raise _invalid("enforce_time must be boolean")
        effective_now = _aware(expectation.effective_now)
        parent = expectation.parent_context
        if parent is not None and type(parent) is not VerifiedContext:
            raise _invalid("parent_context must be a VerifiedContext")
        trust = TrustBundleMaterial(material.trust_bundle, effective_now=effective_now)
        view = trust.context_envelope_trust_view(
            expected_issuer=expectation.expected_issuer,
            expected_workload_id=expectation.expected_workload_id,
            expected_audience=expectation.expected_audience,
        )
        verified = verify_context_envelope(
            envelope,
            trust_view=view,
            effective_action=material.effective_action,
            resource_descriptor=material.resource_descriptor,
            declared_fields=material.declared_fields,
            expected_issuer=expectation.expected_issuer,
            expected_workload_id=expectation.expected_workload_id,
            expected_audience=expectation.expected_audience,
            effective_now=effective_now,
            expected_resource_instance_digest=material.expected_resource_instance_digest,
            enforce_time=expectation.enforce_time,
            parent_context=parent,
        )
        actor = verified.actor.value
        principal = actor["principal"]
        execution = actor["execution"]
        payload = verified.payload
        reference = execution["assertion_reference"]
        if principal["actor_kind"] == "CALLER_ONLY":
            if reference is not None or payload["assertion_digest"] is not None:
                raise _invalid(
                    "CALLER_ONLY context must carry a null assertion reference and digest",
                    "integrity_error",
                )
            if execution["session"] is not None or execution["delegation"] is not None:
                raise _invalid(
                    "CALLER_ONLY context cannot carry session or delegation", "integrity_error"
                )
        else:
            if reference is None:
                raise _invalid(
                    "END_USER FS-02 context requires a non-null assertion reference",
                    "integrity_error",
                )
            if execution["session"] is None or execution["session"]["state"] != "ACTIVE":
                raise _invalid("END_USER context requires an ACTIVE session", "forbidden")
        if reference is not None:
            trust.check_assertion_reference(
                reference,
                effective_now=effective_now,
                actor_kind=principal["actor_kind"],
            )
        return verified

    async def attenuate(
        self,
        context: Any,
        reduction: Any,
        binding: Any,
        *,
        audience: Any,
        ttl: Any,
        traceparent: Any,
        not_after: Any = None,
        extensions: Any = None,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> str:
        if not isinstance(deadline, Deadline):
            raise _invalid("deadline must be a Deadline")
        if not isinstance(cancellation, Cancellation):
            raise _invalid("cancellation must be a Cancellation")
        started = _monotonic_sample(self._config.clock, "ContextFactory")
        deadline.ensure_open(started, cancellation)
        if type(context) is not VerifiedContext:
            raise _invalid("operation accepts only a VerifiedContext")
        parent_payload = context.payload
        parent_actor = context.actor.value
        parent_scope = context.scope
        parent_expires_at = context.expires_at
        parent_raw_jws = context.raw_jws
        if not isinstance(parent_payload, dict) or not isinstance(parent_actor, dict):
            raise _invalid("operation accepts only a VerifiedContext")
        parent_execution = parent_actor["execution"]
        parent_principal = parent_actor["principal"]
        parent_scope_value = parent_scope.value
        parent_scope_digest = parent_scope.digest
        parent_not_after = parse_time(parent_payload["not_after"])
        parent_hop = parent_payload["hop"]
        if parent_hop + 1 > 32:
            raise _invalid("ContextEnvelope hop must not exceed 32")
        parent_audiences = (
            {parent_payload["aud"]}
            if isinstance(parent_payload["aud"], str)
            else set(parent_payload["aud"])
        )
        parent_extensions = parent_payload["extensions"]
        now = self._now()
        parent_nbf = datetime.fromtimestamp(parent_payload["nbf"], timezone.utc)
        if now < parent_nbf:
            raise _invalid("parent ContextEnvelope is not yet valid", "unauthenticated")
        if now >= parent_expires_at:
            raise _invalid("parent ContextEnvelope has expired", "unauthenticated")
        if now >= parent_not_after:
            raise _invalid(
                "parent ContextEnvelope authorization deadline has passed", "forbidden"
            )
        if isinstance(reduction, ContextReduction):
            child_scope_raw = reduction.scope
            child_execution_raw = reduction.execution
        elif isinstance(reduction, Mapping):
            if set(reduction) - {"scope", "execution"} or "scope" not in reduction:
                raise _invalid("reduction must contain scope and optional execution only")
            child_scope_raw = reduction["scope"]
            child_execution_raw = reduction.get("execution")
        else:
            raise _invalid("reduction must be a ContextReduction or mapping with scope")
        if not isinstance(child_scope_raw, Mapping):
            raise _invalid("reduction.scope must be an AuthorizationScope object")
        material = self._material(now)
        child_scope_material = attenuate_authorization_scope(
            parent_scope_value,
            copy.deepcopy(dict(child_scope_raw)),
            effective_action=material.effective_action,
            resource_descriptor=material.resource_descriptor,
            declared_fields=material.declared_fields,
            expected_resource_instance_digest=material.expected_resource_instance_digest,
        )
        child_scope_value = child_scope_material.value
        if child_scope_value["parent_scope_digest"] != parent_scope_digest:
            raise _invalid(
                "child parent_scope_digest does not match the complete parent scope",
                "integrity_error",
            )
        if child_execution_raw is None:
            child_execution_value = copy.deepcopy(parent_execution)
        elif isinstance(child_execution_raw, Mapping):
            child_execution_value = copy.deepcopy(dict(child_execution_raw))
        else:
            raise _invalid("reduction.execution must be an ExecutionContext object or null")
        child_execution_digest = execution_context_digest(child_execution_value)
        _check_child_execution(parent_execution, child_execution_value)
        child_actor_context_value = {
            "schema": "omni.foundation.actor-context.v1",
            "contract_version": "1.0",
            "principal": copy.deepcopy(parent_principal),
            "execution": child_execution_value,
            "principal_digest": parent_actor["principal_digest"],
            "execution_context_digest": child_execution_digest,
        }
        child_actor_material = validate_actor_context(child_actor_context_value)
        child_reference = child_execution_value["assertion_reference"]
        if parent_principal["actor_kind"] == "CALLER_ONLY":
            if child_reference is not None:
                raise _invalid(
                    "CALLER_ONLY execution must carry a null assertion reference", "integrity_error"
                )
        else:
            if child_reference is None:
                raise _invalid(
                    "END_USER execution requires a non-null assertion reference", "integrity_error"
                )
            if (
                child_execution_value["session"] is None
                or child_execution_value["session"]["state"] != "ACTIVE"
            ):
                raise _invalid("END_USER execution requires an ACTIVE session", "forbidden")
        if not isinstance(binding, Mapping):
            raise _invalid("binding must be a RequestBinding object")
        binding_value = copy.deepcopy(dict(binding))
        request_binding_digest(binding_value)
        if binding_value["operation_digest"] != child_scope_value["operation_digest"]:
            raise _invalid(
                "RequestBinding operation differs from AuthorizationScope", "context_mismatch"
            )
        audition, target_audience = _resolve_audience(audience)
        child_audiences = (
            {audition} if isinstance(audition, str) else set(audition)
        )
        if not child_audiences.issubset(parent_audiences):
            raise _invalid("ContextEnvelope continuation widens audience", "forbidden")
        ttl_seconds = _ttl_seconds(ttl)
        iat = int(now.timestamp())
        nbf = iat
        exp = iat + ttl_seconds
        exp_dt = datetime.fromtimestamp(exp, timezone.utc)
        if exp_dt > parent_expires_at:
            raise _invalid("ContextEnvelope continuation extends exp", "forbidden")
        scope_deadline = parse_time(child_scope_value["not_after"])
        not_after_value = child_scope_value["not_after"] if not_after is None else not_after
        if not isinstance(not_after_value, str):
            raise _invalid("not_after must be a canonical UTC wire time")
        not_after_dt = parse_time(not_after_value)
        if not (scope_deadline <= not_after_dt <= exp_dt) or not_after_dt <= now:
            raise _invalid(
                "ContextEnvelope not_after is outside the active authorization window", "forbidden"
            )
        if not_after_dt > parent_not_after:
            raise _invalid("ContextEnvelope continuation extends not_after", "forbidden")
        if not isinstance(traceparent, str) or not TRACEPARENT.fullmatch(traceparent):
            raise _invalid("traceparent is not canonical W3C version 00 without zero IDs")
        if extensions is None:
            extensions_value: dict[str, Any] = {}
        elif isinstance(extensions, Mapping):
            extensions_value = copy.deepcopy(dict(extensions))
        else:
            raise _invalid("extensions must be an object")
        _credential_guard(extensions_value, path="extensions", root_name="ContextEnvelope")
        for key, value in extensions_value.items():
            if key not in parent_extensions or canonicalize(value) != canonicalize(parent_extensions[key]):
                raise _invalid(
                    "child extensions may only retain unchanged parent extensions", "forbidden"
                )
        trust = TrustBundleMaterial(material.trust_bundle, effective_now=now)
        if child_reference is not None:
            trust.check_assertion_reference(
                child_reference,
                effective_now=now,
                actor_kind=parent_principal["actor_kind"],
            )
        jti = "jti_" + secrets.token_hex(16)
        while jti == parent_payload["jti"]:
            jti = "jti_" + secrets.token_hex(16)
        payload = {
            "schema": "omni.foundation.context-envelope.v1",
            "iss": self._signing_key.issuer,
            "sub": self._signing_key.workload_id,
            "aud": audition,
            "iat": iat,
            "nbf": nbf,
            "exp": exp,
            "not_after": _wire_time(not_after_dt),
            "jti": jti,
            "actor": child_actor_material.value,
            "assertion_digest": (
                None if child_reference is None else child_reference["assertion_digest"]
            ),
            "authorization_scope": child_scope_value,
            "request_binding": binding_value,
            "policy_revision": material.policy_revision,
            "trust_revision": material.trust_revision,
            "identity_revision": child_execution_value["identity_revision"],
            "fence_epoch": None,
            "hop": parent_hop + 1,
            "parent_envelope_digest": raw_envelope_digest(parent_raw_jws),
            "traceparent": traceparent,
            "extensions": extensions_value,
        }
        compact = await self._sign(
            payload,
            audience=target_audience,
            material=material,
            now=now,
            deadline=deadline,
            cancellation=cancellation,
        )
        view = trust.context_envelope_trust_view(
            expected_issuer=self._signing_key.issuer,
            expected_workload_id=self._signing_key.workload_id,
            expected_audience=target_audience,
        )
        verify_context_envelope(
            compact,
            trust_view=view,
            effective_action=material.effective_action,
            resource_descriptor=material.resource_descriptor,
            declared_fields=material.declared_fields,
            expected_issuer=self._signing_key.issuer,
            expected_workload_id=self._signing_key.workload_id,
            expected_audience=target_audience,
            effective_now=now,
            expected_resource_instance_digest=material.expected_resource_instance_digest,
            parent_context=context,
        )
        finished = _monotonic_sample(self._config.clock, "ContextFactory")
        _ensure_monotonic_progress(started, finished, "ContextFactory")
        cancellation.raise_if_cancelled()
        deadline.ensure_open(finished, cancellation)
        return compact


__all__ = [
    "ContextFactory",
    "ContextReduction",
    "ContextVerifyExpectation",
    "SigningKeyBinding",
    "VerifiedContextMaterial",
    "VerifiedMaterialSource",
]
