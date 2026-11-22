from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from foundation_contract.errors import ContractError

PROFILE = "fc01b-independent-test-only-trust-view-v1"
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", re.ASCII)
KEY_FIELDS = {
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
    if not isinstance(value, str) or not TIME.fullmatch(value):
        raise ContractError("invalid_request", "test-only time must use YYYY-MM-DDTHH:mm:ss.sssZ")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise ContractError("invalid_request", "invalid test-only time") from error
    return parsed


class TestOnlyTrustView:
    """SigningKey-shaped local fixture; never a production TrustBundle."""

    __test__ = False

    def __init__(self, value: Any) -> None:
        if not isinstance(value, dict) or set(value) != {"test_only", "profile", "warning", "keys"}:
            raise ContractError("invalid_request", "test-only trust view has forbidden or missing members")
        if value["test_only"] is not True or value["profile"] != PROFILE:
            raise ContractError("invalid_request", "test-only trust profile marker is required")
        if not isinstance(value["warning"], str) or "not a production TrustBundle" not in value["warning"]:
            raise ContractError("invalid_request", "test-only trust warning is required")
        if not isinstance(value["keys"], list) or not value["keys"]:
            raise ContractError("invalid_request", "test-only trust keys must be non-empty")
        self._keys: dict[str, dict[str, Any]] = {}
        for entry in value["keys"]:
            if not isinstance(entry, dict) or set(entry) != KEY_FIELDS or entry["test_only"] is not True:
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
