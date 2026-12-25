"""Executable identity-context example and test-only L0 vector probe."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from foundation_sdk import (
    ContractError,
    actor_assertion_digest,
    canonicalize,
    delegation_grant_digest,
    execution_context_digest,
    external_subject_digest,
    field_projection_digest,
    parse_json,
    parse_time,
    principal_context_digest,
    sign_actor_assertion,
    sign_delegation_grant,
    validate_actor_context,
    validate_delegation_chain,
    verify_actor_assertion,
)
from foundation_sdk._generated import (
    CATALOG_FILE_SHA256,
    CONTRACT_VERSION,
    GENERATION_PROFILE,
    MACHINE_IDENTITY,
)
from foundation_sdk.identity_context import _normalize

_DIGEST_OPERATIONS = {
    "principal_context_digest",
    "execution_context_digest",
    "external_subject_digest",
    "field_projection_digest",
    "actor_assertion_digest",
}
_OPERATIONS = _DIGEST_OPERATIONS | {"actor_context_validate", "actor_assertion_verify", "delegation_validate"}


class _ActorTrust:
    def __init__(self, value: Mapping[str, Any]) -> None:
        if value.get("test_only") is not True:
            raise ContractError("invalid_request", "example trust fixture must be explicitly test_only")
        self.kid = value["kid"]
        self.issuer = value["issuer"]
        self.public_key_jwk = value["public_key_jwk"]

    def get_actor_assertion_key(self, kid: str, *, issuer: str, effective_now: Any) -> Mapping[str, str]:
        if kid != self.kid or issuer != self.issuer:
            raise ContractError("integrity_error", "actor trust fixture mismatch")
        return self.public_key_jwk


class _DelegationTrust:
    def __init__(self, value: Mapping[str, Any]) -> None:
        if value.get("test_only") is not True:
            raise ContractError("invalid_request", "example proof fixture must be explicitly test_only")
        self.keys = value["keys"]

    def get_delegation_proof_key(
        self, kid: str, *, issuer: str, effective_now: Any
    ) -> tuple[Mapping[str, str], str, str]:
        try:
            item = self.keys[kid]
        except KeyError as error:
            raise ContractError("integrity_error", "delegation proof trust fixture mismatch") from error
        if item.get("issuer") != issuer:
            raise ContractError("unauthenticated", "delegation issuer is not registered")
        return (
            item["public_key_jwk"],
            item["signer_principal_digest"],
            item["signer_workload_id"],
        )


def _result(vector: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "vector_id": vector["vector_id"],
        "canonical_hex": None,
        "digest": None,
        "accepted": False,
        "error_code": None,
    }
    if vector["operation"] == "actor_context_validate":
        result.update({"actor_context_digest": None, "execution_digest": None})
    elif vector["operation"] == "actor_assertion_verify":
        result.update({
            "actor_assertion_reference": None,
            "actor_context_digest": None,
            "execution_digest": None,
            "verified_kid": None,
        })
    elif vector["operation"] == "delegation_validate":
        result.update({"chain_digest": None, "chain_refs": None, "remaining_depth": None})
    return result


def run_vector(vector: dict[str, Any]) -> dict[str, Any]:
    """Execute a raw identity vector through this SDK without reading expected."""

    result = _result(vector)
    try:
        operation = vector["operation"]
        inputs = vector["input"]
        if operation not in _OPERATIONS or not isinstance(inputs, dict):
            raise ContractError("invalid_request", "unsupported identity vector operation")
        if operation == "principal_context_digest":
            value = inputs["value"]
            result["canonical_hex"] = canonicalize(_normalize(value)).hex()
            result["digest"] = principal_context_digest(value)
        elif operation == "execution_context_digest":
            value = inputs["value"]
            result["canonical_hex"] = canonicalize(_normalize(value)).hex()
            result["digest"] = execution_context_digest(value)
        elif operation == "external_subject_digest":
            value = inputs["value"]
            result["canonical_hex"] = canonicalize(_normalize(value)).hex()
            result["digest"] = external_subject_digest(value)
        elif operation == "field_projection_digest":
            value = inputs["value"]
            result["canonical_hex"] = canonicalize(_normalize(value)).hex()
            result["digest"] = field_projection_digest(value)
        elif operation == "actor_assertion_digest":
            value = inputs["value"]
            body = {key: child for key, child in value.items() if key != "signatures"}
            result["canonical_hex"] = canonicalize(_normalize(body)).hex()
            result["digest"] = actor_assertion_digest(value)
        elif operation == "actor_context_validate":
            checked = validate_actor_context(inputs["value"])
            result.update(
                canonical_hex=checked.canonical.hex(),
                digest=checked.digest,
                actor_context_digest=checked.digest,
                execution_digest=execution_context_digest(inputs["value"]["execution"]),
            )
        elif operation == "actor_assertion_verify":
            checked = verify_actor_assertion(
                inputs["value"],
                trust_view=_ActorTrust(inputs["test_only_trust"]),
                expected_issuer=inputs["expected_issuer"],
                expected_audiences=inputs["expected_audiences"],
                effective_now=parse_time(inputs["effective_now"]),
            )
            result.update(
                digest=checked.assertion_digest,
                actor_assertion_reference=checked.reference,
                actor_context_digest=checked.actor_context_digest,
                execution_digest=checked.execution_digest,
                verified_kid=checked.verified_kid,
            )
        else:
            checked = validate_delegation_chain(
                inputs["grants"],
                trust_view=_DelegationTrust(inputs["test_only_proof_trust"]),
                expected_audiences=inputs["expected_audiences"],
                current_states=inputs["current_states"],
                principal_bindings=inputs["principal_bindings"],
                effective_now=parse_time(inputs["effective_now"]),
                revoked_delegation_ids=inputs.get("revoked_delegation_ids", ()),
            )
            result.update(
                canonical_hex=checked.canonical.hex(),
                digest=checked.digest,
                chain_digest=checked.digest,
                chain_refs=checked.projection["chain_refs"],
                remaining_depth=checked.projection["remaining_depth"],
            )
        result["accepted"] = True
    except ContractError as error:
        result["error_code"] = error.error_code
    except (KeyError, TypeError, ValueError):
        result["error_code"] = "invalid_request"
    finally:
        if not result["accepted"]:
            for field in (
                "canonical_hex", "digest", "actor_assertion_reference", "actor_context_digest",
                "chain_digest", "chain_refs", "execution_digest", "remaining_depth", "verified_kid",
            ):
                if field in result:
                    result[field] = None
    return result


def _read_vectors(catalog_path: Path, vector_path: Path) -> list[dict[str, Any]]:
    raw_catalog = catalog_path.read_bytes()
    if "sha256:" + hashlib.sha256(raw_catalog).hexdigest() != CATALOG_FILE_SHA256:
        raise ContractError("invalid_request", "catalog file digest differs from generated constants")
    catalog = parse_json(raw_catalog)
    if (
        not isinstance(catalog, dict)
        or catalog.get("machine_identity") != MACHINE_IDENTITY
        or catalog.get("generation_profile") != GENERATION_PROFILE
    ):
        raise ContractError("invalid_request", "catalog identity differs from generated constants")
    raw_vectors = vector_path.read_bytes()
    artifacts = catalog.get("artifacts")
    if not isinstance(artifacts, list):
        raise ContractError("invalid_request", "catalog artifacts must be an array")
    matching = [
        artifact for artifact in artifacts
        if isinstance(artifact, dict)
        and artifact.get("kind") == "vectors"
        and isinstance(artifact.get("path"), str)
        and (catalog_path.parent / artifact["path"]).resolve() == vector_path.resolve()
    ]
    if len(matching) != 1:
        raise ContractError("invalid_request", "identity vectors are not a unique catalog artifact")
    artifact = matching[0]
    if artifact.get("sha256") != "sha256:" + hashlib.sha256(raw_vectors).hexdigest():
        raise ContractError("invalid_request", "identity vector artifact digest mismatch")
    document = parse_json(raw_vectors)
    if (
        not isinstance(document, dict)
        or document.get("machine_identity") != MACHINE_IDENTITY
        or document.get("generation_profile") != GENERATION_PROFILE
        or document.get("contract_version") != CONTRACT_VERSION
        or document.get("vector_version") != catalog.get("vector_version")
        or document.get("source_id") != artifact.get("source_id")
        or not isinstance(document.get("vectors"), list)
    ):
        raise ContractError("invalid_request", "identity vector envelope is invalid")
    return document["vectors"]


def _private_jwk() -> dict[str, str]:
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": base64.urlsafe_b64encode(public).rstrip(b"=").decode("ascii"),
        "d": base64.urlsafe_b64encode(private.private_bytes_raw()).rstrip(b"=").decode("ascii"),
    }


def _example() -> None:
    current_principal = {
        "schema": "omni.foundation.principal-context.v1",
        "contract_version": CONTRACT_VERSION,
        "tenant_id": "tenant-example",
        "caller_id": "caller-example",
        "actor_kind": "END_USER",
        "client": {"client_id": "client-example", "mapping_id": "mapping-example"},
        "end_user": {
            "user_id": "user-example",
            "membership_id": "membership-example",
            "org_unit_ids": ["org-b", "org-a"],
        },
        "extensions": {},
    }
    digest = principal_context_digest(current_principal)
    facts = {
        "schema": "omni.foundation.assertion-execution-facts.v1",
        "contract_version": CONTRACT_VERSION,
        "principal_digest": digest,
        "session": {
            "session_id": "session-example",
            "session_epoch": "1",
            "session_revision": "2",
            "state": "ACTIVE",
        },
        "delegation": None,
        "identity_revision": "7",
        "identity_epoch": "3",
        "extensions": {},
    }
    subject = {"issuer": "https://idp.example.test", "subject": "alice"}
    key = _private_jwk()
    assertion_body = {
        "schema": "omni.foundation.actor-assertion.v1",
        "contract_version": CONTRACT_VERSION,
        "assertion_id": "assertion-example",
        "issuer": "https://actor.example.test",
        "audience": ["https://api.example.test/foundation"],
        "actor": {
            "schema": "omni.foundation.assertion-actor-context.v1",
            "contract_version": CONTRACT_VERSION,
            "principal": current_principal,
            "execution_facts": facts,
            "principal_digest": digest,
        },
        "issued_at": "2026-11-23T10:00:00.000Z",
        "not_before": "2026-11-23T10:00:00.000Z",
        "expires_at": "2026-11-23T10:01:00.000Z",
        "verification_evidence": {
            "method": "OIDC_USER",
            "verified_at": "2026-11-23T10:00:00.000Z",
            "issuer": subject["issuer"],
            "subject_digest": external_subject_digest(subject),
            "key_thumbprint": "A" * 43,
            "source_request_id": "request-example",
            "evidence_extensions": {},
        },
    }
    assertion = sign_actor_assertion(
        assertion_body, private_key_jwk=key, kid="actor-example", typ="omni-actor-assertion+jws"
    )
    public = {field: key[field] for field in ("kty", "crv", "x")}
    verified = verify_actor_assertion(
        assertion,
        trust_view=_ActorTrust({
            "test_only": True,
            "kid": "actor-example",
            "issuer": "https://actor.example.test",
            "public_key_jwk": public,
        }),
        expected_issuer="https://actor.example.test",
        expected_audiences=["https://api.example.test/foundation"],
        effective_now=parse_time("2026-11-23T10:00:30.000Z"),
    )

    grant_key = _private_jwk()
    grant_public = {field: grant_key[field] for field in ("kty", "crv", "x")}
    end_user_binding = "sha256:" + "4" * 64
    delegate_digest = "sha256:" + "2" * 64
    grant = sign_delegation_grant(
        {
            "schema": "omni.foundation.delegation-grant.v1",
            "contract_version": CONTRACT_VERSION,
            "tenant_id": "tenant-example",
            "caller_id": "caller-example",
            "delegation_id": "delegation-example",
            "parent_delegation_id": None,
            "issuer": "https://actor.example.test",
            "grantor_principal_digest": digest,
            "delegate_workload_id": "wl-worker",
            "delegate_principal_digest": delegate_digest,
            "audience": ["https://api.example.test/foundation"],
            "allowed_actions": ["urn:omni:action:example.docs:read"],
            "allowed_resource_types": ["urn:omni:resource:example.docs:document"],
            "resource_constraints": None,
            "data_scope": None,
            "data_scope_digest": None,
            "field_projection": {"fields": []},
            "field_projection_digest": field_projection_digest({"fields": []}),
            "not_before": "2026-11-23T10:00:00.000Z",
            "expires_at": "2026-11-23T10:05:00.000Z",
            "max_remaining_depth": 2,
            "identity_revision": "7",
            "policy_revision": "8",
        },
        private_key_jwk=grant_key,
        kid="grant-example",
        typ="omni-delegation-grant+jws",
    )
    delegation = validate_delegation_chain(
        [grant],
        trust_view=_DelegationTrust({
            "test_only": True,
            "keys": {
                "grant-example": {
                    "issuer": "https://actor.example.test",
                    "public_key_jwk": grant_public,
                    "signer_principal_digest": digest,
                    "signer_workload_id": "wl-root-authority",
                }
            },
        }),
        expected_audiences=["https://api.example.test/foundation"],
        current_states=[{
            "delegation_id": "delegation-example",
            "delegation_revision": "1",
            "state": "ACTIVE",
        }],
        principal_bindings={
            digest: {"actor_kind": "END_USER", "end_user_binding_digest": end_user_binding},
            delegate_digest: {"actor_kind": "END_USER", "end_user_binding_digest": end_user_binding},
        },
        effective_now=parse_time("2026-11-23T10:00:30.000Z"),
    )
    print(json.dumps({
        "contract_version": CONTRACT_VERSION,
        "principal_digest": digest,
        "assertion_digest": verified.assertion_digest,
        "execution_digest": verified.execution_digest,
        "actor_context_digest": verified.actor_context_digest,
        "actor_assertion_reference": verified.reference,
        "delegation": {
            "grant_digest": delegation_grant_digest(grant),
            "chain_digest": delegation.digest,
            "remaining_depth": delegation.projection["remaining_depth"],
            "field_projection": grant["field_projection"],
        },
        "UNCOVERED": [
            "真实 IdP、生产 TrustBundle 与当前撤销存储",
            "Envelope、Policy/DataScope、Fence、HTTP 与完整 L2/L3",
            "真实 Foundation/Core 与生产准入",
        ],
    }, ensure_ascii=False, indent=2))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--vector", type=Path)
    args = parser.parse_args(argv)
    if args.catalog is None and args.vector is None:
        _example()
        return 0
    if args.catalog is None or args.vector is None:
        parser.error("--catalog and --vector must be supplied together")
    try:
        results = [run_vector(vector) for vector in _read_vectors(args.catalog, args.vector)]
    except (OSError, ContractError) as error:
        error_code = error.error_code if isinstance(error, ContractError) else "invalid_request"
        sys.stderr.buffer.write(canonicalize({"accepted": False, "error_code": error_code}) + b"\n")
        return 2
    sys.stdout.buffer.write(canonicalize(results) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
