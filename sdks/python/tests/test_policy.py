from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from foundation_sdk import (
    ContractError,
    DATA_SCOPE_DIGEST_DOMAIN,
    attenuate_data_scope,
    canonicalize,
    delegation_grant_digest,
    manifest_digest,
    policy_expr_digest,
    resolve_data_scope,
    run_policy_operation,
    sign_delegation_grant,
    validate_manifest,
)


POLICY_OPERATIONS = {
    "authorization_data_scope_validate",
    "data_scope_compile",
    "data_scope_digest",
    "delegation_constraints_validate",
    "hook_expression_validate",
    "policy_bundle_compile",
    "policy_bundle_validate",
    "policy_composition_digest",
    "policy_decision",
    "policy_expr_validate",
    "policy_head_validate",
    "policy_rbac_compile",
    "policy_rbac_inputs_digest",
    "policy_scope_validate",
    "policy_source_digest",
}


def _policy_vectors(repository_root: Path) -> list[dict]:
    document = json.loads(
        (repository_root / "contract/generated/vectors/policy.json").read_text(encoding="utf-8")
    )
    assert document["source_id"] == "vectors.policy.v1"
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


def test_policy_vectors_execute_through_the_public_dispatcher(repository_root: Path) -> None:
    vectors = _policy_vectors(repository_root)
    assert len(vectors) == 54
    assert sum(vector["expected"]["accepted"] for vector in vectors) == 21
    assert {vector["operation"] for vector in vectors} == POLICY_OPERATIONS
    assert len({vector["vector_id"] for vector in vectors}) == 54

    for vector in vectors:
        result = run_policy_operation(vector["operation"], vector["input"]["value"])
        assert set(result) == {"canonical_hex", "digest", "accepted", "error_code"}, vector["vector_id"]
        for field, expected in vector["expected"].items():
            assert result.get(field) == expected, (vector["vector_id"], field)
        if not result["accepted"]:
            assert result["canonical_hex"] is None, vector["vector_id"]
            assert result["digest"] is None, vector["vector_id"]


def test_hook_expression_preserves_legacy_true_and_accepts_full_ast() -> None:
    legacy = run_policy_operation("hook_expression_validate", {"operator": "TRUE"})
    assert legacy["accepted"] is True
    assert bytes.fromhex(legacy["canonical_hex"]) == b'{"operator":"TRUE"}'

    full = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "acme"},
        ],
    }
    result = run_policy_operation("hook_expression_validate", full)
    assert result["accepted"] is True
    assert policy_expr_digest(full).startswith("sha256:")

    rejected = run_policy_operation("hook_expression_validate", {"operator": "EQ"})
    assert rejected == {
        "canonical_hex": None,
        "digest": None,
        "accepted": False,
        "error_code": "invalid_request",
    }


def test_manifest_accepts_legacy_true_and_full_hook_expression(vectors: dict[str, dict]) -> None:
    base = copy.deepcopy(vectors["manifest.accept.base"]["input"]["value"])
    action = base["actions"][0]["action"]
    hook = {
        "hook_id": "policy-hook",
        "point": "PRE_DECISION",
        "actions": [action],
        "approval_template_id": None,
        "approval_template_revision": None,
        "expression": {
            "op": "EQ",
            "args": [
                {"kind": "ATTR", "source": "TENANT", "name": "tenant_id"},
                {"kind": "LITERAL", "type": "STRING", "value": "acme"},
            ],
        },
        "output_schema": {"fields": []},
    }
    full = copy.deepcopy(base)
    full["hooks"] = [hook]
    full["manifest_digest"] = manifest_digest(full)
    assert validate_manifest(full).digest == full["manifest_digest"]

    legacy = copy.deepcopy(base)
    legacy_hook = copy.deepcopy(hook)
    legacy_hook["expression"] = {"operator": "TRUE"}
    legacy["hooks"] = [legacy_hook]
    legacy["manifest_digest"] = manifest_digest(legacy)
    assert validate_manifest(legacy).digest == legacy["manifest_digest"]

    invalid = copy.deepcopy(full)
    invalid["hooks"][0]["expression"] = {"operator": "EQ"}
    invalid["manifest_digest"] = manifest_digest(invalid)
    try:
        validate_manifest(invalid)
    except ContractError as error:
        assert error.error_code == "invalid_request"
    else:  # pragma: no cover - the invalid operator must not be accepted
        raise AssertionError("non-TRUE legacy Hook operator was accepted")


def test_delegation_grant_digest_accepts_non_null_policy_constraints(
    repository_root: Path,
) -> None:
    identity = json.loads(
        (repository_root / "contract/generated/vectors/identity-context.json").read_text(encoding="utf-8")
    )
    policy = _policy_vectors(repository_root)
    grant = copy.deepcopy(
        next(
            vector for vector in identity["vectors"]
            if vector["vector_id"] == "identity.delegation.accept.two-hop"
        )["input"]["grants"][0]
    )
    constraints = next(
        vector for vector in policy if vector["vector_id"] == "policy.delegation.accept.constraints"
    )["input"]["value"]
    grant["resource_constraints"] = copy.deepcopy(constraints["resource_constraints"])
    grant["data_scope"] = copy.deepcopy(constraints["data_scope"])
    grant["data_scope_digest"] = grant["data_scope"]["scope_digest"]
    body = {key: value for key, value in grant.items() if key not in {"grant_digest", "proofs"}}
    signed = sign_delegation_grant(
        body,
        private_key_jwk=_private_jwk(),
        kid="policy-delegation-test",
        typ="omni-foundation-delegation-grant+jws",
    )
    assert delegation_grant_digest(signed) == signed["grant_digest"]


def test_data_scope_pairing_is_rejected_by_the_dedicated_operation(repository_root: Path) -> None:
    vectors = {vector["vector_id"]: vector for vector in _policy_vectors(repository_root)}
    accepted = run_policy_operation(
        "delegation_constraints_validate",
        vectors["policy.delegation.accept.constraints"]["input"]["value"],
    )
    assert accepted["accepted"] is True
    rejected = run_policy_operation(
        "delegation_constraints_validate",
        vectors["policy.delegation.reject-null-pair"]["input"]["value"],
    )
    assert rejected["accepted"] is False
    assert rejected["error_code"] == "invalid_request"


def test_data_scope_attenuation_requires_direct_and_parent_member(repository_root: Path) -> None:
    vectors = {vector["vector_id"]: vector for vector in _policy_vectors(repository_root)}
    parent = copy.deepcopy(vectors["policy.ds.accept.digest"]["input"]["value"])
    extra = {
        "op": "EQ",
        "args": [
            {"kind": "ATTR", "source": "RESOURCE_ATTRIBUTE", "name": "owner_id"},
            {"kind": "LITERAL", "type": "STRING", "value": "u1"},
        ],
    }
    child = copy.deepcopy(parent)
    child["expression"] = {
        "op": "AND",
        "args": sorted([copy.deepcopy(parent["expression"]), extra], key=canonicalize),
    }
    body = {key: value for key, value in child.items() if key != "scope_digest"}
    child["scope_digest"] = "sha256:" + hashlib.sha256(
        DATA_SCOPE_DIGEST_DOMAIN.encode("ascii") + b"\x00" + canonicalize(body)
    ).hexdigest()
    narrowed = attenuate_data_scope(
        parent, child, resource_attribute_types={"owner_id": "STRING"}
    )
    assert narrowed == child

    widened = copy.deepcopy(child)
    widened["expression"]["op"] = "OR"
    body = {key: value for key, value in widened.items() if key != "scope_digest"}
    widened["scope_digest"] = "sha256:" + hashlib.sha256(
        DATA_SCOPE_DIGEST_DOMAIN.encode("ascii") + b"\x00" + canonicalize(body)
    ).hexdigest()
    try:
        attenuate_data_scope(parent, widened, resource_attribute_types={"owner_id": "STRING"})
    except ContractError as error:
        assert error.error_code == "forbidden"
    else:  # pragma: no cover - OR cannot wrap a parent DataScope
        raise AssertionError("OR-wrapped parent DataScope was accepted")


def test_data_scope_resolver_compiles_before_any_operation(repository_root: Path) -> None:
    values = next(
        vector for vector in _policy_vectors(repository_root)
        if vector["vector_id"] == "policy.ds.compile.accept"
    )["input"]["value"]
    calls: list[tuple[str, str]] = []

    def executor(plan: dict, operation: str) -> dict:
        calls.append((plan["scope_digest"], operation))
        return {"operation": operation, "accepted": True}

    result = resolve_data_scope(**values, executor=executor)
    assert [operation for _, operation in calls] == ["count", "get", "list"]
    assert set(result["results"]) == {"count", "get", "list"}
    assert len({digest for digest, _ in calls}) == 1

    calls.clear()
    broken = copy.deepcopy(values)
    broken["field_mapping"]["digest"] = "sha256:" + "0" * 64
    try:
        resolve_data_scope(**broken, executor=executor)
    except ContractError as error:
        assert error.error_code == "integrity_error"
    else:  # pragma: no cover - mapping mismatch must fail closed
        raise AssertionError("DataScope mapping mismatch was accepted")
    assert calls == []


def test_sdk_policy_implementation_does_not_import_the_contract_package() -> None:
    source = (Path(__file__).parents[1] / "src/foundation_sdk/policy.py").read_text(encoding="utf-8")
    assert "foundation_contract" not in source
    result = run_policy_operation("not_a_policy_operation", {})
    assert result["accepted"] is False
    assert result["error_code"] == "invalid_request"
