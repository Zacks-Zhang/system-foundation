from __future__ import annotations

import argparse
import base64
import hashlib
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from ._generated import (
    CATALOG_FILE_SHA256,
    GENERATION_PROFILE,
    MACHINE_IDENTITY,
    WORKLOAD_DIGEST_DOMAIN,
)
from ._generated._constants import DESCRIPTOR_PREIMAGE_FIELDS
from .contract import (
    ContractError,
    canonicalize,
    canonicalize_json,
    check_compatibility,
    descriptor_digest,
    map_error,
    parse_json,
    validate_descriptor,
)
from .workload_jws import (
    sign_workload_registration_descriptor,
    verify_workload_registration_descriptor,
)

_TEST_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", re.ASCII)
_TEST_TRUST_PROFILE = "fc01b-independent-test-only-trust-view-v1"
_TEST_KEY_FIELDS = {
    "test_only",
    "kid",
    "root_id",
    "issuer",
    "usages",
    "public_key_jwk",
    "not_before",
    "valid_until",
    "state",
    "key_revision",
}


def parse_test_time(value: Any) -> datetime:
    if not isinstance(value, str) or not _TEST_TIME.fullmatch(value):
        raise ContractError("invalid_request", "test-only time must use YYYY-MM-DDTHH:mm:ss.sssZ")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise ContractError("invalid_request", "invalid test-only time") from error


class TestOnlyTrustView:
    """SigningKey-shaped local fixture; never a production TrustBundle."""

    __test__ = False

    def __init__(self, value: Any) -> None:
        if not isinstance(value, dict) or set(value) != {"test_only", "profile", "warning", "keys"}:
            raise ContractError("invalid_request", "test-only trust view has forbidden or missing members")
        if value["test_only"] is not True or value["profile"] != _TEST_TRUST_PROFILE:
            raise ContractError("invalid_request", "test-only trust profile marker is required")
        if not isinstance(value["warning"], str) or "not a production TrustBundle" not in value["warning"]:
            raise ContractError("invalid_request", "test-only trust warning is required")
        if not isinstance(value["keys"], list) or not value["keys"]:
            raise ContractError("invalid_request", "test-only trust keys must be non-empty")
        self._keys: dict[str, dict[str, Any]] = {}
        for entry in value["keys"]:
            if not isinstance(entry, dict) or set(entry) != _TEST_KEY_FIELDS or entry["test_only"] is not True:
                raise ContractError("invalid_request", "test-only SigningKey fixture is not closed")
            kid = entry["kid"]
            if not isinstance(kid, str) or kid in self._keys:
                raise ContractError("invalid_request", "test-only SigningKey kid is invalid or duplicated")
            if not isinstance(entry["usages"], list) or not all(isinstance(item, str) for item in entry["usages"]):
                raise ContractError("invalid_request", "test-only SigningKey usages must be strings")
            self._keys[kid] = entry

    def get_workload_registration_key(
        self,
        kid: str,
        *,
        issuer: str,
        effective_now: datetime,
    ) -> dict[str, str]:
        entry = self._keys.get(kid)
        if entry is None:
            raise ContractError("unauthenticated", "unknown local test-only kid")
        not_before = parse_test_time(entry["not_before"])
        valid_until = parse_test_time(entry["valid_until"])
        if (
            entry["issuer"] != issuer
            or "CONTENT" not in entry["usages"]
            or "ATTESTATION" in entry["usages"]
            or "FENCE_ATTESTATION" in entry["usages"]
            or entry["state"] != "ACTIVE"
            or not not_before <= effective_now < valid_until
        ):
            raise ContractError("unauthenticated", "test-only SigningKey is not eligible for Descriptor content verification")
        return entry["public_key_jwk"]


def _value(vector: dict[str, Any]) -> Any:
    if "value" in vector["input"]:
        return vector["input"]["value"]
    return base64.b64decode(vector["input"]["raw_base64"], validate=True)


def _result(vector_id: str) -> dict[str, Any]:
    return {
        "vector_id": vector_id,
        "canonical_hex": None,
        "digest": None,
        "accepted": False,
        "error_code": None,
    }


def run_vector(vector: dict[str, Any]) -> dict[str, Any]:
    """Execute one raw vector without using its expected object as an oracle."""

    result = _result(vector["vector_id"])
    try:
        operation = vector["operation"]
        if operation == "jcs":
            raw = canonicalize(_value(vector)) if "value" in vector["input"] else canonicalize_json(_value(vector))
            result["canonical_hex"] = raw.hex()
        elif operation == "descriptor":
            validated = validate_descriptor(_value(vector), full=vector["form"] == "full")
            preimage = {field: validated[field] for field in DESCRIPTOR_PREIMAGE_FIELDS}
            result["canonical_hex"] = canonicalize(preimage).hex()
            result["digest"] = descriptor_digest(preimage)
        elif operation == "digest":
            result["canonical_hex"] = canonicalize(_value(vector)).hex()
            result["digest"] = descriptor_digest(_value(vector), domain=vector.get("domain"))
        elif operation == "digest_without_separator":
            canonical = canonicalize(_value(vector))
            result["canonical_hex"] = canonical.hex()
            wrong = "sha256:" + hashlib.sha256(WORKLOAD_DIGEST_DOMAIN.encode("ascii") + canonical).hexdigest()
            if wrong == descriptor_digest(_value(vector)):
                raise ContractError("integrity_error", "domain separator test did not distinguish digests")
            result["digest"] = wrong
            result["error_code"] = "integrity_error"
            return result
        elif operation == "compatibility":
            compatibility = check_compatibility(**vector["input"])
            result["accepted"] = compatibility.accepted
            result["error_code"] = compatibility.error_code
            result["reason"] = compatibility.reason
            return result
        elif operation == "problem":
            inputs = vector["input"]
            result["problem"] = map_error(
                inputs["cause"],
                request_id=inputs["request_id"],
                instance=inputs["instance"],
                object_level=inputs["object_level"],
                idempotent=inputs["idempotent"],
            )
        elif operation == "workload_jws_sign":
            result.update({"jws": None, "verified_kids": None})
            inputs = vector["input"]
            descriptor = sign_workload_registration_descriptor(
                inputs["value"],
                private_key_jwk=inputs["test_only_private_jwk"],
                kid=inputs["kid"],
                typ=inputs["typ"],
            )
            preimage = {field: descriptor[field] for field in DESCRIPTOR_PREIMAGE_FIELDS}
            result["canonical_hex"] = canonicalize(preimage).hex()
            result["digest"] = descriptor["descriptor_digest"]
            result["jws"] = descriptor["signatures"]
        elif operation == "workload_jws_verify":
            result.update({"jws": None, "verified_kids": None})
            inputs = vector["input"]
            verified = verify_workload_registration_descriptor(
                inputs["value"],
                trust_view=TestOnlyTrustView(inputs["test_only_trust"]),
                issuer=inputs["issuer"],
                effective_now=parse_test_time(inputs["effective_now"]),
            )
            result["canonical_hex"] = verified.payload.hex()
            result["digest"] = verified.descriptor_digest
            result["jws"] = verified.descriptor["signatures"]
            result["verified_kids"] = list(verified.verified_kids)
        else:
            raise ContractError("invalid_request", f"unsupported vector operation: {operation}")
        result["accepted"] = True
    except ContractError as error:
        result["error_code"] = error.error_code
    finally:
        if not result["accepted"]:
            result["canonical_hex"] = None
            result["digest"] = None
            if vector["operation"].startswith("workload_jws_"):
                result["jws"] = None
                result["verified_kids"] = None
    return result


def _read_vector_file(path: Path) -> list[dict[str, Any]]:
    document = parse_json(path.read_bytes())
    if (
        not isinstance(document, dict)
        or document.get("machine_identity") != MACHINE_IDENTITY
        or document.get("generation_profile") != GENERATION_PROFILE
    ):
        raise ContractError("invalid_request", "vector catalog binding mismatch")
    vectors = document.get("vectors")
    if not isinstance(vectors, list) or not all(isinstance(item, dict) for item in vectors):
        raise ContractError("invalid_request", "vector file must contain object vectors")
    if any(item.get("operation", "").startswith("workload_jws_") for item in vectors):
        if document.get("test_only") is not True or document.get("production_trust_bundle") != "UNCOVERED":
            raise ContractError("invalid_request", "JWS vectors require explicit test-only isolation markers")
    return vectors


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m foundation_sdk.conformance_probe")
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--vector", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        raw_catalog = args.catalog.read_bytes()
        if "sha256:" + hashlib.sha256(raw_catalog).hexdigest() != CATALOG_FILE_SHA256:
            raise ContractError("invalid_request", "catalog file digest differs from generated types")
        catalog = parse_json(raw_catalog)
        if (
            not isinstance(catalog, dict)
            or catalog.get("machine_identity") != MACHINE_IDENTITY
            or catalog.get("generation_profile") != GENERATION_PROFILE
        ):
            raise ContractError("invalid_request", "catalog identity differs from generated types")
        results = [run_vector(vector) for vector in _read_vector_file(args.vector)]
    except (OSError, ContractError) as error:
        error_code = error.error_code if isinstance(error, ContractError) else "invalid_request"
        sys.stderr.buffer.write(canonicalize({"accepted": False, "error_code": error_code}) + b"\n")
        return 2
    sys.stdout.buffer.write(canonicalize(results) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
