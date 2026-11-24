from __future__ import annotations

import base64
import copy
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence

from jsonschema import Draft202012Validator, FormatChecker

from .errors import ContractError
from .jsonio import canonicalize, parse_json
from .policy import validate_delegation_constraints
from .semantics import domain_separated_digest
from .workload_jws import (
    JWS_REGISTRY,
    _decode_base64url,
    _private_jwk,
    _protected_header,
    _public_jwk,
    _segments,
    _verify_one,
)
DEFAULT_CATALOG = Path("contract/generated/catalog.json")
UTC_TIME = re.compile(
    r"(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",
    re.ASCII,
)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
UNORDERED_FIELDS = {"org_unit_ids", "audience", "allowed_actions", "allowed_resource_types", "fields"}
FORBIDDEN_KEY_PARTS = {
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
    """Local actor issuer key lookup. A production TrustBundle is out of scope."""

    def get_actor_assertion_key(
        self, kid: str, *, issuer: str, effective_now: datetime
    ) -> Mapping[str, str]: ...


class DelegationProofTrustView(Protocol):
    """Resolve a proof key with its independently verified principal and workload."""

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


def _catalog(path: Path | None) -> dict[str, Any]:
    value = parse_json((path or DEFAULT_CATALOG).read_bytes())
    if not isinstance(value, dict):
        raise _invalid("catalog must be an object")
    return value


def _schema(name: str, catalog_path: Path | None) -> dict[str, Any]:
    root = (catalog_path or DEFAULT_CATALOG).parent
    for path in sorted((root / "json-schema").glob("*.json")):
        value = parse_json(path.read_bytes())
        if isinstance(value, dict) and value.get("title") == name:
            return value
    raise _invalid(f"generated schema not found: {name}")


def _validate_schema(value: Any, name: str, catalog_path: Path | None) -> dict[str, Any]:
    parsed = parse_json(value) if isinstance(value, bytes) else copy.deepcopy(value)
    if not isinstance(parsed, dict):
        raise _invalid(f"{name} must be an object")
    validator = Draft202012Validator(_schema(name, catalog_path), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(parsed), key=lambda error: list(error.absolute_path))
    if errors:
        path = ".".join(str(part) for part in errors[0].absolute_path) or "<root>"
        raise _invalid(f"{name} validation failed at {path}: {errors[0].message}")
    return parsed


def _schema_without_fields(name: str, removed: set[str], catalog_path: Path | None) -> dict[str, Any]:
    schema = copy.deepcopy(_schema(name, catalog_path))
    required = [field for field in schema.get("required", []) if field not in removed]
    schema["required"] = required
    properties = schema.get("properties", {})
    for field in removed:
        properties.pop(field, None)
    return schema


def parse_time(value: str) -> datetime:
    if not isinstance(value, str) or not UTC_TIME.fullmatch(value):
        raise _invalid("time must be exact UTC RFC 3339 with millisecond precision")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise _invalid("time is outside the representable UTC calendar") from error
    return parsed


def _check_revision(value: Any) -> None:
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]*", value, re.ASCII):
        raise _invalid("revision is not a canonical uint64 string")
    if int(value) > 18446744073709551615:
        raise _invalid("revision exceeds uint64")


def _check_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise _invalid(f"{label} is not a canonical SHA-256 digest", "integrity_error")
    return value


def _extension_secret_guard(value: Any, *, path: str = "extensions") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = key.lower().replace("-", "_").replace("/", "_")
            if normalized != "token_id_digest" and any(part in normalized for part in FORBIDDEN_KEY_PARTS):
                raise _invalid(f"{path} contains a forbidden credential field: {key}")
            _extension_secret_guard(child, path=f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _extension_secret_guard(child, path=f"{path}[{index}]")
    elif isinstance(value, str):
        stripped = value.strip()
        lowered = stripped.lower()
        if lowered.startswith((
            "bearer ",
            "basic ",
            "authorization:",
            "cookie:",
            "cookie=",
            "set-cookie:",
            "x-api-key:",
        )):
            raise _invalid(f"{path} contains a raw credential value")
        if stripped.startswith("eyJ") and stripped.count(".") == 2:
            raise _invalid(f"{path} contains a raw JWT")
        if "-----BEGIN " in stripped and "PRIVATE KEY" in stripped:
            raise _invalid(f"{path} contains a private key")


def _credential_guard(value: dict[str, Any]) -> None:
    for key in ("extensions", "evidence_extensions"):
        if value.get(key) is not None:
            _extension_secret_guard(value[key], path=key)
    actor = value.get("actor")
    if isinstance(actor, dict):
        principal = actor.get("principal")
        if isinstance(principal, dict) and principal.get("extensions") is not None:
            _extension_secret_guard(principal["extensions"], path="actor.principal.extensions")
        facts = actor.get("execution_facts")
        if isinstance(facts, dict) and facts.get("extensions") is not None:
            _extension_secret_guard(facts["extensions"], path="actor.execution_facts.extensions")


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
        if not under_extensions and field in UNORDERED_FIELDS:
            unique = {canonicalize(child): child for child in normalized}
            return [unique[key] for key in sorted(unique)]
        return normalized
    return copy.deepcopy(value)


def _material(value: str, name: str, domain: str, catalog_path: Path | None) -> tuple[dict[str, Any], bytes, str]:
    parsed = _validate_schema(value, name, catalog_path)
    _credential_guard(parsed)
    normalized = _normalize(parsed)
    canonical = canonicalize(normalized)
    return parsed, canonical, domain_separated_digest(domain, normalized)


def principal_context_material(value: Any, *, catalog_path: Path | None = None) -> IdentityMaterial:
    return IdentityMaterial(*_material(value, "PrincipalContext", _catalog(catalog_path)["principal_context_digest_domain"], catalog_path))


def principal_context_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    return principal_context_material(value, catalog_path=catalog_path).digest


def execution_context_material(value: Any, *, catalog_path: Path | None = None) -> IdentityMaterial:
    return IdentityMaterial(*_material(value, "ExecutionContext", _catalog(catalog_path)["execution_context_digest_domain"], catalog_path))


def execution_context_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    return execution_context_material(value, catalog_path=catalog_path).digest


def external_subject_material(value: Any, *, catalog_path: Path | None = None) -> IdentityMaterial:
    parsed = _validate_schema(value, "ExternalSubject", catalog_path)
    _extension_secret_guard(parsed, path="ExternalSubject")
    return IdentityMaterial(*_material(value, "ExternalSubject", _catalog(catalog_path)["external_subject_digest_domain"], catalog_path))


def external_subject_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    return external_subject_material(value, catalog_path=catalog_path).digest


def field_projection_material(value: Any, *, catalog_path: Path | None = None) -> IdentityMaterial:
    return IdentityMaterial(*_material(value, "FieldProjection", _catalog(catalog_path)["field_projection_digest_domain"], catalog_path))


def field_projection_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    return field_projection_material(value, catalog_path=catalog_path).digest


def _validate_principal(value: Any, catalog_path: Path | None) -> dict[str, Any]:
    principal = _validate_schema(value, "PrincipalContext", catalog_path)
    _credential_guard(principal)
    if principal["actor_kind"] == "CALLER_ONLY" and principal["end_user"] is not None:
        raise _invalid("CALLER_ONLY principal cannot carry end_user")
    if principal["actor_kind"] == "END_USER" and principal["end_user"] is None:
        raise _invalid("END_USER principal requires end_user")
    return principal


def _validate_execution(value: Any, catalog_path: Path | None) -> dict[str, Any]:
    execution = _validate_schema(value, "ExecutionContext", catalog_path)
    _credential_guard(execution)
    _check_revision(execution["identity_revision"])
    _check_revision(execution["identity_epoch"])
    return execution


def validate_actor_context(value: Any, *, catalog_path: Path | None = None) -> IdentityMaterial:
    actor = _validate_schema(value, "ActorContext", catalog_path)
    _credential_guard(actor)
    principal = _validate_principal(actor["principal"], catalog_path)
    execution = _validate_execution(actor["execution"], catalog_path)
    principal_digest = _material(principal, "PrincipalContext", _catalog(catalog_path)["principal_context_digest_domain"], catalog_path)[2]
    execution_digest = _material(execution, "ExecutionContext", _catalog(catalog_path)["execution_context_digest_domain"], catalog_path)[2]
    if actor["principal_digest"] != principal_digest or execution["principal_digest"] != principal_digest:
        raise _invalid("ActorContext principal digest does not match the stable principal", "integrity_error")
    if actor["execution_context_digest"] != execution_digest:
        raise _invalid("ActorContext execution digest does not match the complete execution", "integrity_error")
    if principal["actor_kind"] == "END_USER" and execution["session"] is None:
        raise _invalid("END_USER execution requires a session reference")
    if principal["actor_kind"] == "CALLER_ONLY" and (execution["session"] is not None or execution["delegation"] is not None):
        raise _invalid("CALLER_ONLY execution cannot carry session or delegation")
    if principal["actor_kind"] == "CALLER_ONLY" and execution["assertion_reference"] is not None:
        raise _invalid("CALLER_ONLY execution must use a null assertion reference")
    projection = {"principal": principal, "execution": execution}
    domain = _catalog(catalog_path)["actor_context_digest_domain"]
    return IdentityMaterial(actor, canonicalize(_normalize(projection)), domain_separated_digest(domain, _normalize(projection)))


def _assertion_body(assertion: dict[str, Any], catalog_path: Path | None) -> dict[str, Any]:
    body = {key: copy.deepcopy(value) for key, value in assertion.items() if key != "signatures"}
    schema = _schema_without_fields("ActorAssertion", {"signatures"}, catalog_path)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(body), key=lambda error: list(error.absolute_path))
    if errors:
        path = ".".join(str(part) for part in errors[0].absolute_path) or "<root>"
        raise _invalid(f"ActorAssertion body validation failed at {path}: {errors[0].message}")
    _credential_guard(body)
    actor = body["actor"]
    principal = _validate_principal(actor["principal"], catalog_path)
    facts = actor["execution_facts"]
    _validate_schema(facts, "AssertionExecutionFacts", catalog_path)
    principal_digest = _material(principal, "PrincipalContext", _catalog(catalog_path)["principal_context_digest_domain"], catalog_path)[2]
    if actor["principal_digest"] != principal_digest:
        raise _invalid("AssertionActorContext principal_digest does not match principal", "integrity_error")
    if facts["principal_digest"] != principal_digest:
        raise _invalid("AssertionExecutionFacts principal_digest does not match principal", "integrity_error")
    forbidden_fact_fields = {"schema", "contract_version", "principal_digest", "session", "delegation", "identity_revision", "identity_epoch", "extensions"}
    if set(facts) != forbidden_fact_fields:
        raise _invalid("AssertionExecutionFacts must not duplicate assertion reference or execution digest")
    if principal["actor_kind"] == "CALLER_ONLY" and (facts["session"] is not None or facts["delegation"] is not None):
        raise _invalid("CALLER_ONLY assertion facts cannot carry session or delegation")
    if principal["actor_kind"] == "CALLER_ONLY":
        raise _invalid("CALLER_ONLY is not represented by ActorAssertion in this slice")
    return body


def actor_assertion_material(value: Any, *, catalog_path: Path | None = None) -> IdentityMaterial:
    assertion = _validate_schema(value, "ActorAssertion", catalog_path)
    body = _assertion_body(assertion, catalog_path)
    domain = _catalog(catalog_path)["actor_assertion_digest_domain"]
    normalized = _normalize(body)
    return IdentityMaterial(body, canonicalize(normalized), domain_separated_digest(domain, normalized))


def actor_assertion_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    return actor_assertion_material(value, catalog_path=catalog_path).digest


def _thumbprint(public_jwk: Mapping[str, str]) -> str:
    key = _public_jwk(public_jwk)
    canonical = canonicalize({"crv": key["crv"], "kty": key["kty"], "x": key["x"]})
    return base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b"=").decode("ascii")


def _check_reference_material(reference: dict[str, Any]) -> None:
    if not THUMBPRINT.fullmatch(reference["actor_issuer_key_thumbprint"]):
        raise _invalid("actor issuer key thumbprint is not a canonical RFC 7638 SHA-256 thumbprint")
    _check_digest(reference["assertion_digest"], "assertion_digest")


def sign_actor_assertion(
    body: Any,
    *,
    private_key_jwk: Mapping[str, str],
    kid: str,
    typ: str,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    if not isinstance(body, dict) or "signatures" in body:
        raise _invalid("ActorAssertion signing input must be the body without signatures")
    schema = _schema_without_fields("ActorAssertion", {"signatures"}, catalog_path)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    if next(validator.iter_errors(body), None) is not None:
        raise _invalid("ActorAssertion body is not closed")
    _assertion_body({**body, "signatures": []}, catalog_path)
    if not ID.fullmatch(kid) or not isinstance(typ, str) or not typ:
        raise _invalid("ActorAssertion kid or typ is invalid")
    domain = _catalog(catalog_path)["actor_assertion_digest_domain"]
    header = {"alg": "EdDSA", "contract_version": "1.0", "digest_domain": domain, "kid": kid, "typ": typ}
    payload = canonicalize(_normalize(body))
    from joserfc import jws

    try:
        signature = jws.serialize_compact(header, payload, _private_jwk(private_key_jwk), registry=JWS_REGISTRY)
    except (TypeError, ValueError) as error:
        raise _invalid("ActorAssertion Ed25519 signing failed") from error
    return {**copy.deepcopy(body), "signatures": [signature]}


def verify_actor_assertion(
    value: Any,
    *,
    trust_view: ActorAssertionTrustView,
    expected_issuer: str,
    expected_audiences: Sequence[str],
    effective_now: datetime,
    catalog_path: Path | None = None,
) -> ActorAssertionVerification:
    assertion = _validate_schema(value, "ActorAssertion", catalog_path)
    body = _assertion_body(assertion, catalog_path)
    if not isinstance(expected_issuer, str) or not expected_issuer:
        raise _invalid("expected actor issuer is empty")
    if not isinstance(expected_audiences, (list, tuple)) or not expected_audiences or not all(isinstance(item, str) and item for item in expected_audiences):
        raise _invalid("expected audiences must be a non-empty string array")
    if assertion["issuer"] != expected_issuer:
        raise _invalid("ActorAssertion issuer does not match the registered actor issuer", "integrity_error")
    if not set(expected_audiences).issubset(assertion["audience"]):
        raise _invalid("ActorAssertion audience does not match the current receiver", "integrity_error")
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
    signature = assertion["signatures"][0]
    header_segment, payload_segment, signature_segment = _segments(signature)
    domain = _catalog(catalog_path)["actor_assertion_digest_domain"]
    header = _protected_header(header_segment, domain)
    payload = _decode_base64url(payload_segment, "payload")
    decoded_signature = _decode_base64url(signature_segment, "signature")
    if len(decoded_signature) != 64:
        raise _invalid("ActorAssertion Ed25519 signature must contain 64 bytes")
    public_key = trust_view.get_actor_assertion_key(header["kid"], issuer=expected_issuer, effective_now=effective_now)
    verified_payload = _verify_one(
        header_segment, payload_segment, signature_segment, header, payload, decoded_signature, public_key
    )
    canonical_body = canonicalize(_normalize(body))
    if verified_payload != canonical_body:
        raise _invalid("ActorAssertion signature payload is not the exact canonical assertion body", "integrity_error")
    assertion_digest = domain_separated_digest(domain, _normalize(body))
    reference = {
        "actor_issuer": expected_issuer,
        "actor_issuer_key_thumbprint": _thumbprint(public_key),
        "assertion_digest": assertion_digest,
    }
    _check_reference_material(reference)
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
    execution = _validate_execution(execution, catalog_path)
    principal = _validate_principal(body["actor"]["principal"], catalog_path)
    if principal["actor_kind"] == "CALLER_ONLY":
        raise _invalid("CALLER_ONLY is not represented by ActorAssertion in this slice")
    principal_digest = domain_separated_digest(
        _catalog(catalog_path)["principal_context_digest_domain"], _normalize(principal)
    )
    actor_context = {
        "schema": "omni.foundation.actor-context.v1",
        "contract_version": "1.0",
        "principal": principal,
        "execution": execution,
        "principal_digest": principal_digest,
        "execution_context_digest": domain_separated_digest(
            _catalog(catalog_path)["execution_context_digest_domain"], _normalize(execution)
        ),
    }
    actor_material = validate_actor_context(actor_context, catalog_path=catalog_path)
    return ActorAssertionVerification(
        assertion=assertion,
        reference=reference,
        principal=principal,
        execution=execution,
        actor_context=actor_context,
        assertion_digest=assertion_digest,
        execution_digest=actor_context["execution_context_digest"],
        actor_context_digest=actor_material.digest,
        verified_kid=header["kid"],
    )


def delegation_grant_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    grant = _validate_schema(value, "DelegationGrant", catalog_path)
    _check_revision(grant["identity_revision"])
    _check_revision(grant["policy_revision"])
    validate_delegation_constraints(
        grant["resource_constraints"],
        grant["data_scope"],
        grant["data_scope_digest"],
    )
    projection = grant["field_projection"]
    if projection is None:
        if grant["field_projection_digest"] is not None:
            raise _invalid("null field projection requires a null digest", "integrity_error")
    else:
        expected_projection = field_projection_digest(projection, catalog_path=catalog_path)
        if grant["field_projection_digest"] != expected_projection:
            raise _invalid("field_projection_digest does not match the field projection", "integrity_error")
    body = {key: copy.deepcopy(item) for key, item in grant.items() if key not in {"grant_digest", "proofs"}}
    digest = domain_separated_digest(_catalog(catalog_path)["delegation_grant_digest_domain"], _normalize(body))
    if grant["grant_digest"] != digest:
        raise _invalid("DelegationGrant grant_digest does not match its full body", "integrity_error")
    return digest


def delegation_chain_digest(grant_digests: Sequence[str], *, catalog_path: Path | None = None) -> str:
    if not isinstance(grant_digests, (list, tuple)) or not grant_digests or len(grant_digests) > 33:
        raise _invalid("DelegationChain must contain 1..33 grant digests")
    for digest in grant_digests:
        _check_digest(digest, "DelegationChain member")
    return domain_separated_digest(_catalog(catalog_path)["delegation_chain_digest_domain"], list(grant_digests))


def sign_delegation_grant(
    body: Any,
    *,
    private_key_jwk: Mapping[str, str],
    kid: str,
    typ: str,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    if not isinstance(body, dict) or {"grant_digest", "proofs"} & body.keys():
        raise _invalid("DelegationGrant signing input must be the body without digest or proofs")
    schema = _schema_without_fields("DelegationGrant", {"grant_digest", "proofs"}, catalog_path)
    if next(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(body), None) is not None:
        raise _invalid("DelegationGrant body is not closed")
    validate_delegation_constraints(
        body["resource_constraints"], body["data_scope"], body["data_scope_digest"]
    )
    domain = _catalog(catalog_path)["delegation_grant_digest_domain"]
    header = {"alg": "EdDSA", "contract_version": "1.0", "digest_domain": domain, "kid": kid, "typ": typ}
    payload = canonicalize(_normalize(body))
    from joserfc import jws

    try:
        signature = jws.serialize_compact(header, payload, _private_jwk(private_key_jwk), registry=JWS_REGISTRY)
    except (TypeError, ValueError) as error:
        raise _invalid("DelegationGrant Ed25519 signing failed") from error
    grant = {**copy.deepcopy(body), "grant_digest": domain_separated_digest(domain, _normalize(body)), "proofs": [signature]}
    delegation_grant_digest(grant, catalog_path=catalog_path)
    return grant


def _verify_grant_proofs(
    grant: dict[str, Any],
    trust_view: DelegationProofTrustView,
    effective_now: datetime,
    catalog_path: Path | None,
) -> set[str]:
    domain = _catalog(catalog_path)["delegation_grant_digest_domain"]
    expected_payload = canonicalize(
        _normalize({key: value for key, value in grant.items() if key not in {"grant_digest", "proofs"}})
    )
    kids: set[str] = set()
    signer_principals: set[str] = set()
    signer_workloads: set[str] = set()
    for signature in grant["proofs"]:
        header_segment, payload_segment, signature_segment = _segments(signature)
        header = _protected_header(header_segment, domain)
        if header["kid"] in kids:
            raise _invalid("DelegationGrant proof kids must be unique")
        kids.add(header["kid"])
        payload = _decode_base64url(payload_segment, "payload")
        decoded_signature = _decode_base64url(signature_segment, "signature")
        if len(decoded_signature) != 64:
            raise _invalid("DelegationGrant proof signature must contain 64 bytes")
        public_key, signer_principal, signer_workload = trust_view.get_delegation_proof_key(
            header["kid"], issuer=grant["issuer"], effective_now=effective_now
        )
        if not isinstance(signer_principal, str) or not DIGEST.fullmatch(signer_principal):
            raise _invalid("DelegationGrant proof trust returned an invalid signer principal")
        if not isinstance(signer_workload, str) or not ID.fullmatch(signer_workload):
            raise _invalid("DelegationGrant proof trust returned an invalid signer workload")
        verified = _verify_one(header_segment, payload_segment, signature_segment, header, payload, decoded_signature, public_key)
        if verified != expected_payload:
            raise _invalid("DelegationGrant proof does not cover the exact grant body", "integrity_error")
        signer_principals.add(signer_principal)
        signer_workloads.add(signer_workload)
    if signer_principals != {grant["grantor_principal_digest"]}:
        raise _invalid("DelegationGrant proof signer does not match grantor principal", "integrity_error")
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
    catalog_path: Path | None = None,
) -> DelegationChainValidation:
    if not isinstance(grants, list) or not 1 <= len(grants) <= 33:
        raise _invalid("DelegationChain must contain 1..33 grants")
    if not isinstance(expected_audiences, (list, tuple)) or not expected_audiences:
        raise _invalid("expected audiences are empty")
    if not all(isinstance(issuer, str) and issuer for issuer in expected_audiences):
        raise _invalid("expected audiences must be non-empty strings")
    if not isinstance(effective_now, datetime) or effective_now.tzinfo is None:
        raise _invalid("effective_now must be timezone-aware")
    parsed: list[dict[str, Any]] = []
    digests: list[str] = []
    ids: set[str] = set()
    for index, raw_grant in enumerate(grants):
        grant = _validate_schema(raw_grant, "DelegationGrant", catalog_path)
        _check_revision(grant["identity_revision"])
        _check_revision(grant["policy_revision"])
        digest = delegation_grant_digest(grant, catalog_path=catalog_path)
        signer_workloads = _verify_grant_proofs(grant, trust_view, effective_now, catalog_path)
        if grant["delegation_id"] in ids:
            raise _invalid("DelegationChain contains a cycle or duplicate delegation id")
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
        chain_root = parsed[0] if parsed else grant
        if grant["tenant_id"] != chain_root["tenant_id"] or grant["caller_id"] != chain_root["caller_id"]:
            raise _invalid("DelegationChain cannot change tenant or caller")
        if not set(expected_audiences).issubset(grant["audience"]):
            raise _invalid("DelegationGrant audience does not match the current receiver", "integrity_error")
        not_before = parse_time(grant["not_before"])
        expires_at = parse_time(grant["expires_at"])
        if not_before > effective_now or effective_now >= expires_at:
            raise _invalid("DelegationGrant is outside its validity window")
        if not isinstance(grant["max_remaining_depth"], int) or isinstance(grant["max_remaining_depth"], bool):
            raise _invalid("DelegationGrant max_remaining_depth must be an integer")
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
            if not isinstance(candidate, Mapping) or set(candidate) != {"actor_kind", "end_user_binding_digest"}:
                raise _invalid("every DelegationGrant principal endpoint requires a verified binding")
            if candidate["actor_kind"] not in {"CALLER_ONLY", "END_USER"}:
                raise _invalid("delegation principal binding actor_kind is invalid")
            end_user_digest = candidate["end_user_binding_digest"]
            if candidate["actor_kind"] == "END_USER":
                if not isinstance(end_user_digest, str) or not DIGEST.fullmatch(end_user_digest):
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
            parent_binding = principal_bindings.get(parent["delegate_principal_digest"])
            if binding["actor_kind"] != parent_binding["actor_kind"] or binding.get("end_user_binding_digest") != parent_binding.get("end_user_binding_digest"):
                raise _invalid("DelegationGrant cannot add or replace the end user")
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
            child_fields = set(grant["field_projection"]["fields"]) if grant["field_projection"] is not None else set()
            parent_fields = set(parent["field_projection"]["fields"]) if parent["field_projection"] is not None else None
            if parent_fields is not None and grant["field_projection"] is None:
                raise _invalid("DelegationGrant cannot remove a parent field projection")
            if parent_fields is not None and not child_fields.issubset(parent_fields):
                raise _invalid("DelegationGrant cannot expand field projection")
        parsed.append(grant)
        digests.append(digest)

    state_ids: set[str] = set()
    refs: list[dict[str, Any]] = []
    revoked = set(revoked_delegation_ids)
    for state in current_states:
        if not isinstance(state, Mapping) or set(state) != {"delegation_id", "delegation_revision", "state"}:
            raise _invalid("current delegation state must be a closed three-field reference")
        _check_revision(state["delegation_revision"])
        if state["delegation_id"] in state_ids:
            raise _invalid("current delegation states contain duplicates")
        if state["state"] not in {"ACTIVE", "REVOKED", "DISABLED"}:
            raise _invalid("current delegation state is invalid")
        if state["delegation_id"] in revoked or state["state"] != "ACTIVE":
            raise _invalid("DelegationChain contains a revoked or inactive hop", "forbidden")
        state_ids.add(state["delegation_id"])
        refs.append(dict(state))
    if state_ids != {grant["delegation_id"] for grant in parsed}:
        raise _invalid("current delegation states do not cover exactly the chain")
    expected_order = [grant["delegation_id"] for grant in parsed]
    if [ref["delegation_id"] for ref in refs] != expected_order:
        raise _invalid("current delegation states must preserve root-to-leaf order")
    chain_digest = delegation_chain_digest(digests, catalog_path=catalog_path)
    projection = {
        "root_delegation_id": parsed[0]["delegation_id"],
        "leaf_delegation_id": parsed[-1]["delegation_id"],
        "leaf_grant_digest": digests[-1],
        "remaining_depth": parsed[-1]["max_remaining_depth"],
        "chain_digest": chain_digest,
        "chain_refs": refs,
    }
    return DelegationChainValidation(tuple(parsed), projection, canonicalize(digests), chain_digest)
