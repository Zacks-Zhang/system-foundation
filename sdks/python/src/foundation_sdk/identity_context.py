"""Principal, execution, assertion and delegation semantics for Contract 1.0."""

from __future__ import annotations

import base64
import copy
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Protocol, Sequence

from cryptography.exceptions import InvalidSignature
from jsonschema import Draft202012Validator, FormatChecker

from ._generated._constants import (
    ACTOR_ASSERTION_DIGEST_DOMAIN,
    ACTOR_CONTEXT_DIGEST_DOMAIN,
    DELEGATION_CHAIN_DIGEST_DOMAIN,
    DELEGATION_GRANT_DIGEST_DOMAIN,
    EXECUTION_CONTEXT_DIGEST_DOMAIN,
    EXTERNAL_SUBJECT_DIGEST_DOMAIN,
    FIELD_PROJECTION_DIGEST_DOMAIN,
    PRINCIPAL_CONTEXT_DIGEST_DOMAIN,
    SCHEMA_PATHS,
)
from .contract import ContractError, _validate_schema, canonicalize, parse_json
from .policy import validate_delegation_constraints
from .workload_jws import _decode_base64url, _private_key, _public_key

_UTC_TIME = re.compile(
    r"(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",
    re.ASCII,
)
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+", re.ASCII)
_REQUIRED_HEADER = {"alg", "kid", "typ", "contract_version", "digest_domain"}
_ALLOWED_HEADER = _REQUIRED_HEADER | {"b64", "crit"}
_UNORDERED_FIELDS = {
    "org_unit_ids",
    "audience",
    "allowed_actions",
    "allowed_resource_types",
    "fields",
}
_FORBIDDEN_KEY_PARTS = {
    "access_token",
    "api_key",
    "apikey",
    "authorization",
    "bearer",
    "client_secret",
    "cookie",
    "id_token",
    "jwt",
    "password",
    "private_key",
    "refreshtoken",
    "user_token",
}


class ActorAssertionTrustView(Protocol):
    """Resolve an actual actor assertion key without consulting assertion payload."""

    def get_actor_assertion_key(
        self, kid: str, *, issuer: str, effective_now: datetime
    ) -> Mapping[str, str]: ...


class DelegationProofTrustView(Protocol):
    """Resolve a proof key with its independently registered principal and workload."""

    def get_delegation_proof_key(
        self, kid: str, *, issuer: str, effective_now: datetime
    ) -> tuple[Mapping[str, str], str, str]: ...


@dataclass(frozen=True)
class IdentityMaterial:
    value: dict[str, Any]
    canonical: bytes
    digest: str


@dataclass(frozen=True)
class ActorAssertionVerification:
    assertion: dict[str, Any]
    reference: dict[str, str]
    principal: dict[str, Any]
    execution: dict[str, Any]
    actor_context: dict[str, Any]
    assertion_digest: str
    execution_digest: str
    actor_context_digest: str
    verified_kid: str


@dataclass(frozen=True)
class DelegationChainValidation:
    grants: tuple[dict[str, Any], ...]
    projection: dict[str, Any]
    canonical: bytes
    digest: str


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _schema_value(value: Any, name: str) -> dict[str, Any]:
    parsed = parse_json(value) if isinstance(value, bytes) else copy.deepcopy(value)
    if not isinstance(parsed, dict):
        raise _invalid(f"{name} must be an object")
    _validate_schema(parsed, name)
    return parsed


def _schema_without_fields(name: str, removed: set[str]) -> dict[str, Any]:
    from .contract import _resource

    schema = parse_json(_resource(SCHEMA_PATHS[name]))
    if not isinstance(schema, dict):
        raise _invalid(f"generated schema is invalid: {name}")
    schema["required"] = [field for field in schema.get("required", []) if field not in removed]
    for field in removed:
        schema.get("properties", {}).pop(field, None)
    return schema


def _validate_body(value: Any, name: str, removed: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _invalid(f"{name} body must be an object")
    schema = _schema_without_fields(name, removed)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(value), key=lambda error: list(error.absolute_path))
    if errors:
        path = ".".join(str(part) for part in errors[0].absolute_path) or "<root>"
        raise _invalid(f"{name} body validation failed at {path}")
    return copy.deepcopy(value)


def _normalize(value: Any, *, field: str | None = None, under_extensions: bool = False) -> Any:
    if isinstance(value, dict):
        return {
            key: _normalize(
                child,
                field=key,
                under_extensions=under_extensions or key in {"extensions", "evidence_extensions"},
            )
            for key, child in value.items()
        }
    if isinstance(value, list):
        normalized = [
            _normalize(child, field=field, under_extensions=under_extensions)
            for child in value
        ]
        if not under_extensions and field in _UNORDERED_FIELDS:
            unique = {canonicalize(child): child for child in normalized}
            return [unique[key] for key in sorted(unique)]
        return normalized
    return copy.deepcopy(value)


def _domain_digest(domain: str, value: Any) -> str:
    payload = _normalize(value)
    return "sha256:" + hashlib.sha256(domain.encode("ascii") + b"\x00" + canonicalize(payload)).hexdigest()


def _secret_guard(value: Any, *, path: str = "extensions") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = key.lower().replace("-", "_").replace("/", "_")
            if normalized != "token_id_digest" and any(part in normalized for part in _FORBIDDEN_KEY_PARTS):
                raise _invalid(f"{path} contains a forbidden credential field")
            _secret_guard(child, path=f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _secret_guard(child, path=f"{path}[{index}]")
    elif isinstance(value, str):
        stripped = value.strip()
        lowered = stripped.lower()
        if lowered.startswith((
            "authorization:",
            "cookie:",
            "set-cookie:",
            "x-api-key:",
            "bearer ",
            "basic ",
            "cookie=",
        )):
            raise _invalid(f"{path} contains a raw credential value")
        if stripped.startswith("eyJ") and stripped.count(".") == 2:
            raise _invalid(f"{path} contains a raw JWT")
        if "-----BEGIN " in stripped and "PRIVATE KEY" in stripped:
            raise _invalid(f"{path} contains private key material")


def _guard_identity_extensions(value: dict[str, Any]) -> None:
    if value.get("extensions") is not None:
        _secret_guard(value["extensions"])
    if value.get("evidence_extensions") is not None:
        _secret_guard(value["evidence_extensions"], path="evidence_extensions")


def parse_time(value: str) -> datetime:
    if not isinstance(value, str) or not _UTC_TIME.fullmatch(value):
        raise _invalid("time must be RFC 3339 UTC with exactly three fractional digits")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise _invalid("time is outside the representable UTC calendar") from error


def _check_revision(value: Any) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]*", value, re.ASCII):
        raise _invalid("revision is not a canonical uint64 string")
    if int(value) > 18446744073709551615:
        raise _invalid("revision exceeds uint64")


def _check_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise _invalid(f"{label} is not a canonical SHA-256 digest", "integrity_error")
    return value


def principal_context_digest(value: Any) -> str:
    principal = _schema_value(value, "PrincipalContext")
    _guard_identity_extensions(principal)
    if principal["actor_kind"] == "CALLER_ONLY" and principal["end_user"] is not None:
        raise _invalid("CALLER_ONLY principal cannot carry end_user")
    if principal["actor_kind"] == "END_USER" and principal["end_user"] is None:
        raise _invalid("END_USER principal requires end_user")
    return _domain_digest(PRINCIPAL_CONTEXT_DIGEST_DOMAIN, principal)


def execution_context_digest(value: Any) -> str:
    execution = _schema_value(value, "ExecutionContext")
    _guard_identity_extensions(execution)
    _check_revision(execution["identity_revision"])
    _check_revision(execution["identity_epoch"])
    return _domain_digest(EXECUTION_CONTEXT_DIGEST_DOMAIN, execution)


def external_subject_digest(value: Any) -> str:
    subject = _schema_value(value, "ExternalSubject")
    _secret_guard(subject, path="external_subject")
    return _domain_digest(EXTERNAL_SUBJECT_DIGEST_DOMAIN, subject)


def field_projection_digest(value: Any) -> str:
    projection = _schema_value(value, "FieldProjection")
    return _domain_digest(FIELD_PROJECTION_DIGEST_DOMAIN, projection)


def validate_actor_context(value: Any) -> IdentityMaterial:
    actor = _schema_value(value, "ActorContext")
    principal = actor["principal"]
    execution = actor["execution"]
    principal_digest = principal_context_digest(principal)
    execution_digest = execution_context_digest(execution)
    if actor["principal_digest"] != principal_digest or execution["principal_digest"] != principal_digest:
        raise _invalid("ActorContext principal digest mismatch", "integrity_error")
    if actor["execution_context_digest"] != execution_digest:
        raise _invalid("ActorContext execution digest mismatch", "integrity_error")
    if principal["actor_kind"] == "END_USER" and execution["session"] is None:
        raise _invalid("END_USER execution requires a session")
    if principal["actor_kind"] == "CALLER_ONLY" and (
        execution["session"] is not None or execution["delegation"] is not None
    ):
        raise _invalid("CALLER_ONLY execution cannot carry session or delegation")
    projection = {"principal": principal, "execution": execution}
    return IdentityMaterial(
        value=actor,
        canonical=canonicalize(_normalize(projection)),
        digest=_domain_digest(ACTOR_CONTEXT_DIGEST_DOMAIN, projection),
    )


def _assertion_body(assertion: dict[str, Any]) -> dict[str, Any]:
    body = {key: copy.deepcopy(value) for key, value in assertion.items() if key != "signatures"}
    body = _validate_body(body, "ActorAssertion", {"signatures"})
    actor = body["actor"]
    principal = actor["principal"]
    facts = actor["execution_facts"]
    principal_digest = principal_context_digest(principal)
    if actor["principal_digest"] != principal_digest or facts["principal_digest"] != principal_digest:
        raise _invalid("ActorAssertion principal digest lineage mismatch", "integrity_error")
    if principal["actor_kind"] == "CALLER_ONLY":
        raise _invalid("CALLER_ONLY identity uses a null assertion reference and cannot be introduced by ActorAssertion")
    return body


def actor_assertion_digest(value: Any) -> str:
    assertion = _schema_value(value, "ActorAssertion")
    body = _assertion_body(assertion)
    return _domain_digest(ACTOR_ASSERTION_DIGEST_DOMAIN, body)


def _protected_header(segment: str, expected_domain: str) -> dict[str, Any]:
    header = parse_json(_decode_base64url(segment, "protected header"))
    if not isinstance(header, dict):
        raise _invalid("protected header must be an object")
    if set(header) - _ALLOWED_HEADER or _REQUIRED_HEADER - set(header):
        raise _invalid("protected header is not the closed Ed25519 envelope")
    if header["alg"] != "EdDSA":
        raise _invalid("only EdDSA is allowed")
    if not isinstance(header["kid"], str) or not _ID.fullmatch(header["kid"]):
        raise _invalid("protected kid is invalid")
    if not isinstance(header["typ"], str) or not header["typ"]:
        raise _invalid("protected typ is invalid")
    if header["contract_version"] != "1.0" or header["digest_domain"] != expected_domain:
        raise _invalid("protected contract or digest domain mismatch")
    if "crit" in header or "b64" in header:
        if header.get("crit") != ["b64"] or header.get("b64") is not True:
            raise _invalid("only registered crit=[b64] with b64=true is supported")
    return header


def _segments(value: Any) -> tuple[str, str, str]:
    if not isinstance(value, str) or not value.isascii() or len(value) > 16384:
        raise _invalid("signature must be an ASCII Compact JWS within 16384 bytes")
    parts = value.split(".")
    if len(parts) != 3 or any(not _BASE64URL.fullmatch(part) for part in parts):
        raise _invalid("signature must be a three-segment Compact JWS")
    return parts[0], parts[1], parts[2]


def _verify_signature(protected: str, payload: str, signature: str, public_jwk: Mapping[str, str]) -> bytes:
    signing_input = protected.encode("ascii") + b"." + payload.encode("ascii")
    decoded = _decode_base64url(signature, "signature")
    if len(decoded) != 64:
        raise _invalid("Ed25519 signature must contain 64 bytes")
    try:
        _public_key(public_jwk).verify(decoded, signing_input)
    except InvalidSignature as error:
        raise _invalid("Ed25519 signature mismatch", "integrity_error") from error
    return _decode_base64url(payload, "payload")


def _sign(header: dict[str, str], payload: bytes, private_jwk: Mapping[str, str]) -> str:
    protected = base64.urlsafe_b64encode(canonicalize(header)).rstrip(b"=").decode("ascii")
    encoded_payload = base64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
    signing_input = f"{protected}.{encoded_payload}".encode("ascii")
    signature = base64.urlsafe_b64encode(_private_key(private_jwk).sign(signing_input)).rstrip(b"=").decode("ascii")
    compact = f"{protected}.{encoded_payload}.{signature}"
    _segments(compact)
    return compact


def _thumbprint(public_jwk: Mapping[str, str]) -> str:
    public = _public_key(public_jwk)
    del public
    canonical = canonicalize({"crv": "Ed25519", "kty": "OKP", "x": public_jwk["x"]})
    return base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b"=").decode("ascii")


def sign_actor_assertion(
    body: Any,
    *,
    private_key_jwk: Mapping[str, str],
    kid: str,
    typ: str,
) -> dict[str, Any]:
    if not isinstance(body, dict) or "signatures" in body:
        raise _invalid("ActorAssertion signing input must exclude signatures")
    checked = _validate_body(body, "ActorAssertion", {"signatures"})
    _assertion_body({**checked, "signatures": []})
    if not isinstance(kid, str) or not _ID.fullmatch(kid) or not isinstance(typ, str) or not typ:
        raise _invalid("ActorAssertion kid or typ is invalid")
    header = {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": ACTOR_ASSERTION_DIGEST_DOMAIN,
        "kid": kid,
        "typ": typ,
    }
    return {**checked, "signatures": [_sign(header, canonicalize(_normalize(checked)), private_key_jwk)]}


def verify_actor_assertion(
    value: Any,
    *,
    trust_view: ActorAssertionTrustView,
    expected_issuer: str,
    expected_audiences: Sequence[str],
    effective_now: datetime,
) -> ActorAssertionVerification:
    assertion = _schema_value(value, "ActorAssertion")
    body = _assertion_body(assertion)
    if not isinstance(expected_issuer, str) or not expected_issuer:
        raise _invalid("expected actor issuer is empty")
    if not isinstance(expected_audiences, (list, tuple)) or not expected_audiences or not all(
        isinstance(item, str) and item for item in expected_audiences
    ):
        raise _invalid("expected audiences must be a non-empty string array")
    if assertion["issuer"] != expected_issuer:
        raise _invalid("ActorAssertion issuer mismatch", "integrity_error")
    if not set(expected_audiences).issubset(assertion["audience"]):
        raise _invalid("ActorAssertion audience mismatch", "integrity_error")
    if not isinstance(effective_now, datetime) or effective_now.tzinfo is None:
        raise _invalid("effective_now must be timezone-aware")
    issued_at = parse_time(assertion["issued_at"])
    not_before = parse_time(assertion["not_before"])
    expires_at = parse_time(assertion["expires_at"])
    if issued_at > effective_now + timedelta(seconds=5):
        raise _invalid("ActorAssertion issued_at is too far in the future")
    if not_before > effective_now:
        raise _invalid("ActorAssertion is not yet valid")
    if effective_now >= expires_at or expires_at - issued_at > timedelta(milliseconds=120000):
        raise _invalid("ActorAssertion validity window expired or exceeds 120000ms")
    if len(assertion["signatures"]) != 1:
        raise _invalid("ActorAssertion requires exactly one first-hop signature in this slice")
    protected, payload, signature = _segments(assertion["signatures"][0])
    header = _protected_header(protected, ACTOR_ASSERTION_DIGEST_DOMAIN)
    public_jwk = trust_view.get_actor_assertion_key(
        header["kid"], issuer=expected_issuer, effective_now=effective_now
    )
    verified_payload = _verify_signature(protected, payload, signature, public_jwk)
    canonical_body = canonicalize(_normalize(body))
    if verified_payload != canonical_body:
        raise _invalid("ActorAssertion payload is not the canonical assertion body", "integrity_error")
    assertion_digest = _domain_digest(ACTOR_ASSERTION_DIGEST_DOMAIN, body)
    reference = {
        "actor_issuer": expected_issuer,
        "actor_issuer_key_thumbprint": _thumbprint(public_jwk),
        "assertion_digest": assertion_digest,
    }
    principal = copy.deepcopy(body["actor"]["principal"])
    facts = body["actor"]["execution_facts"]
    execution = {
        "schema": "omni.foundation.execution-context.v1",
        "contract_version": "1.0",
        "principal_digest": facts["principal_digest"],
        "session": copy.deepcopy(facts["session"]),
        "delegation": copy.deepcopy(facts["delegation"]),
        "assertion_reference": reference,
        "identity_revision": facts["identity_revision"],
        "identity_epoch": facts["identity_epoch"],
        "extensions": copy.deepcopy(facts["extensions"]),
    }
    execution = _schema_value(execution, "ExecutionContext")
    principal_digest = principal_context_digest(principal)
    execution_digest = execution_context_digest(execution)
    actor_context = {
        "schema": "omni.foundation.actor-context.v1",
        "contract_version": "1.0",
        "principal": principal,
        "execution": execution,
        "principal_digest": principal_digest,
        "execution_context_digest": execution_digest,
    }
    actor_material = validate_actor_context(actor_context)
    return ActorAssertionVerification(
        assertion=assertion,
        reference=reference,
        principal=principal,
        execution=execution,
        actor_context=actor_context,
        assertion_digest=assertion_digest,
        execution_digest=execution_digest,
        actor_context_digest=actor_material.digest,
        verified_kid=header["kid"],
    )


def delegation_grant_digest(value: Any) -> str:
    grant = _schema_value(value, "DelegationGrant")
    _check_revision(grant["identity_revision"])
    _check_revision(grant["policy_revision"])
    validate_delegation_constraints(
        grant["resource_constraints"], grant["data_scope"], grant["data_scope_digest"]
    )
    if grant["field_projection"] is None:
        if grant["field_projection_digest"] is not None:
            raise _invalid("null field projection requires a null digest", "integrity_error")
    else:
        projection_digest = field_projection_digest(grant["field_projection"])
        if grant["field_projection_digest"] != projection_digest:
            raise _invalid("field_projection_digest does not match its projection", "integrity_error")
    body = {key: copy.deepcopy(item) for key, item in grant.items() if key not in {"grant_digest", "proofs"}}
    digest = _domain_digest(DELEGATION_GRANT_DIGEST_DOMAIN, body)
    if grant["grant_digest"] != digest:
        raise _invalid("DelegationGrant digest mismatch", "integrity_error")
    return digest


def delegation_chain_digest(grant_digests: Sequence[str]) -> str:
    if not isinstance(grant_digests, (list, tuple)) or not 1 <= len(grant_digests) <= 33:
        raise _invalid("DelegationChain must contain 1..33 grant digests")
    for digest in grant_digests:
        _check_digest(digest, "DelegationChain member")
    return _domain_digest(DELEGATION_CHAIN_DIGEST_DOMAIN, list(grant_digests))


def sign_delegation_grant(
    body: Any,
    *,
    private_key_jwk: Mapping[str, str],
    kid: str,
    typ: str,
) -> dict[str, Any]:
    if not isinstance(body, dict) or body.keys() & {"grant_digest", "proofs"}:
        raise _invalid("DelegationGrant signing input must exclude digest and proofs")
    checked = _validate_body(body, "DelegationGrant", {"grant_digest", "proofs"})
    validate_delegation_constraints(
        checked["resource_constraints"], checked["data_scope"], checked["data_scope_digest"]
    )
    if not isinstance(kid, str) or not _ID.fullmatch(kid) or not isinstance(typ, str) or not typ:
        raise _invalid("DelegationGrant kid or typ is invalid")
    header = {
        "alg": "EdDSA",
        "contract_version": "1.0",
        "digest_domain": DELEGATION_GRANT_DIGEST_DOMAIN,
        "kid": kid,
        "typ": typ,
    }
    grant = {
        **checked,
        "grant_digest": _domain_digest(DELEGATION_GRANT_DIGEST_DOMAIN, checked),
        "proofs": [_sign(header, canonicalize(_normalize(checked)), private_key_jwk)],
    }
    delegation_grant_digest(grant)
    return grant


def _verify_grant_proofs(
    grant: dict[str, Any],
    trust_view: DelegationProofTrustView,
    effective_now: datetime,
) -> set[str]:
    expected_payload = canonicalize(
        _normalize({key: value for key, value in grant.items() if key not in {"grant_digest", "proofs"}})
    )
    kids: set[str] = set()
    signer_principals: set[str] = set()
    signer_workloads: set[str] = set()
    for proof in grant["proofs"]:
        protected, payload, signature = _segments(proof)
        header = _protected_header(protected, DELEGATION_GRANT_DIGEST_DOMAIN)
        if header["kid"] in kids:
            raise _invalid("DelegationGrant proof kids must be unique")
        kids.add(header["kid"])
        public_jwk, signer_principal, signer_workload = trust_view.get_delegation_proof_key(
            header["kid"], issuer=grant["issuer"], effective_now=effective_now
        )
        if not isinstance(signer_principal, str) or not _DIGEST.fullmatch(signer_principal):
            raise _invalid("DelegationGrant proof trust returned an invalid signer principal")
        if not isinstance(signer_workload, str) or not _ID.fullmatch(signer_workload):
            raise _invalid("DelegationGrant proof trust returned an invalid signer workload")
        verified = _verify_signature(protected, payload, signature, public_jwk)
        if verified != expected_payload:
            raise _invalid("DelegationGrant proof does not cover its body", "integrity_error")
        signer_principals.add(signer_principal)
        signer_workloads.add(signer_workload)
    if signer_principals != {grant["grantor_principal_digest"]}:
        raise _invalid("DelegationGrant proof signer mismatch", "integrity_error")
    return signer_workloads


def validate_delegation_chain(
    grants: Any,
    *,
    trust_view: DelegationProofTrustView,
    expected_audiences: Sequence[str],
    current_states: Sequence[Mapping[str, Any]],
    principal_bindings: Mapping[str, Mapping[str, Any]],
    effective_now: datetime,
    revoked_delegation_ids: Sequence[str] = (),
) -> DelegationChainValidation:
    if not isinstance(grants, list) or not 1 <= len(grants) <= 33:
        raise _invalid("DelegationChain must contain 1..33 grants")
    if not isinstance(expected_audiences, (list, tuple)) or not expected_audiences:
        raise _invalid("expected audiences are empty")
    if not all(isinstance(item, str) and item for item in expected_audiences):
        raise _invalid("expected audiences must be non-empty strings")
    if not isinstance(effective_now, datetime) or effective_now.tzinfo is None:
        raise _invalid("effective_now must be timezone-aware")
    parsed: list[dict[str, Any]] = []
    digests: list[str] = []
    ids: set[str] = set()
    for index, raw_grant in enumerate(grants):
        grant = _schema_value(raw_grant, "DelegationGrant")
        _check_revision(grant["identity_revision"])
        _check_revision(grant["policy_revision"])
        digest = delegation_grant_digest(grant)
        signer_workloads = _verify_grant_proofs(grant, trust_view, effective_now)
        if grant["delegation_id"] in ids:
            raise _invalid("DelegationChain contains a cycle or duplicate node")
        ids.add(grant["delegation_id"])
        if index == 0 and grant["parent_delegation_id"] is not None:
            raise _invalid("DelegationChain root parent must be null")
        if index > 0 and grant["parent_delegation_id"] != parsed[-1]["delegation_id"]:
            raise _invalid("DelegationChain parent link is broken")
        if index > 0 and signer_workloads != {parsed[-1]["delegate_workload_id"]}:
            raise _invalid(
                "DelegationGrant proof signer workload does not match parent delegate_workload_id",
                "integrity_error",
            )
        if index > 0 and parsed[-1]["delegate_workload_id"] == grant["delegate_workload_id"]:
            raise _invalid("DelegationChain hop must delegate to a different workload")
        root = parsed[0] if parsed else grant
        if grant["tenant_id"] != root["tenant_id"] or grant["caller_id"] != root["caller_id"]:
            raise _invalid("DelegationChain cannot change tenant or caller")
        if not set(expected_audiences).issubset(grant["audience"]):
            raise _invalid("DelegationGrant audience mismatch", "integrity_error")
        not_before = parse_time(grant["not_before"])
        expires_at = parse_time(grant["expires_at"])
        if not_before > effective_now or effective_now >= expires_at:
            raise _invalid("DelegationGrant is outside its validity window")
        if not isinstance(grant["max_remaining_depth"], int) or isinstance(grant["max_remaining_depth"], bool):
            raise _invalid("DelegationGrant depth must be an integer")
        parent_grant = parsed[-1] if index > 0 else None
        validate_delegation_constraints(
            grant["resource_constraints"],
            grant["data_scope"],
            grant["data_scope_digest"],
            parent_resource_constraints=None if parent_grant is None else parent_grant["resource_constraints"],
            parent_data_scope=None if parent_grant is None else parent_grant["data_scope"],
        )
        def principal_binding(principal_digest: str) -> Mapping[str, Any]:
            candidate = principal_bindings.get(principal_digest)
            if not isinstance(candidate, Mapping) or set(candidate) != {
                "actor_kind", "end_user_binding_digest"
            }:
                raise _invalid("every DelegationGrant principal endpoint requires a verified binding")
            if candidate["actor_kind"] not in {"CALLER_ONLY", "END_USER"}:
                raise _invalid("delegation principal binding actor_kind is invalid")
            end_user_digest = candidate["end_user_binding_digest"]
            if candidate["actor_kind"] == "END_USER":
                if not isinstance(end_user_digest, str) or not _DIGEST.fullmatch(end_user_digest):
                    raise _invalid("END_USER binding digest is not canonical SHA-256")
            elif end_user_digest is not None:
                raise _invalid("CALLER_ONLY delegation cannot add an end user")
            return candidate

        grant_binding = principal_binding(grant["grantor_principal_digest"])
        binding = principal_binding(grant["delegate_principal_digest"])
        if (
            grant_binding["actor_kind"] != binding["actor_kind"]
            or grant_binding["end_user_binding_digest"] != binding["end_user_binding_digest"]
        ):
            raise _invalid("DelegationGrant cannot add or replace the end user")
        if index > 0:
            parent = parsed[-1]
            parent_binding = principal_binding(parent["delegate_principal_digest"])
            if binding["actor_kind"] != parent_binding["actor_kind"] or binding.get(
                "end_user_binding_digest"
            ) != parent_binding.get("end_user_binding_digest"):
                raise _invalid("DelegationGrant cannot add or replace an end user")
            if not set(grant["allowed_actions"]).issubset(parent["allowed_actions"]):
                raise _invalid("DelegationGrant cannot expand actions")
            if not set(grant["allowed_resource_types"]).issubset(parent["allowed_resource_types"]):
                raise _invalid("DelegationGrant cannot expand resource types")
            if not set(grant["audience"]).issubset(parent["audience"]):
                raise _invalid("DelegationGrant cannot expand audience")
            if grant["max_remaining_depth"] >= parent["max_remaining_depth"]:
                raise _invalid("DelegationGrant depth must strictly decrease")
            if not_before < parse_time(parent["not_before"]) or grant["expires_at"] > parent["expires_at"]:
                raise _invalid("DelegationGrant cannot extend its parent validity window")
            if grant["grantor_principal_digest"] != parent["delegate_principal_digest"]:
                raise _invalid("DelegationGrant child grantor must be the parent delegate")
            if parent["field_projection"] is not None:
                if grant["field_projection"] is None:
                    raise _invalid("DelegationGrant cannot remove a parent field projection")
                if not set(grant["field_projection"]["fields"]).issubset(
                    parent["field_projection"]["fields"]
                ):
                    raise _invalid("DelegationGrant cannot expand field projection")
        parsed.append(grant)
        digests.append(digest)

    state_ids: dict[str, dict[str, Any]] = {}
    revoked = set(revoked_delegation_ids)
    states = list(current_states)
    if len(states) != len(parsed):
        raise _invalid("current delegation states must cover exactly the root-to-leaf chain")
    for index, state in enumerate(states):
        if not isinstance(state, Mapping) or set(state) != {"delegation_id", "delegation_revision", "state"}:
            raise _invalid("current delegation state must be a closed three-field reference")
        _check_revision(state["delegation_revision"])
        if state["delegation_id"] in state_ids:
            raise _invalid("current delegation states contain duplicates")
        if state["delegation_id"] != parsed[index]["delegation_id"]:
            raise _invalid("current delegation states must be in root-to-leaf order")
        if state["state"] not in {"ACTIVE", "REVOKED", "DISABLED"}:
            raise _invalid("current delegation state is invalid")
        if state["delegation_id"] in revoked or state["state"] != "ACTIVE":
            raise _invalid("DelegationChain contains a revoked or inactive hop", "forbidden")
        state_ids[state["delegation_id"]] = dict(state)
    refs = [state_ids[grant["delegation_id"]] for grant in parsed]
    chain_digest = delegation_chain_digest(digests)
    projection = {
        "root_delegation_id": parsed[0]["delegation_id"],
        "leaf_delegation_id": parsed[-1]["delegation_id"],
        "leaf_grant_digest": digests[-1],
        "remaining_depth": parsed[-1]["max_remaining_depth"],
        "chain_digest": chain_digest,
        "chain_refs": refs,
    }
    return DelegationChainValidation(tuple(parsed), projection, canonicalize(digests), chain_digest)


__all__ = [
    "ActorAssertionTrustView",
    "ActorAssertionVerification",
    "DelegationChainValidation",
    "DelegationProofTrustView",
    "IdentityMaterial",
    "actor_assertion_digest",
    "delegation_chain_digest",
    "delegation_grant_digest",
    "execution_context_digest",
    "external_subject_digest",
    "field_projection_digest",
    "parse_time",
    "principal_context_digest",
    "sign_actor_assertion",
    "sign_delegation_grant",
    "validate_actor_context",
    "validate_delegation_chain",
    "verify_actor_assertion",
]
