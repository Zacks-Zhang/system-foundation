"""Read-only trust views over an already validated TrustBundle.

Every construction and every view call re-runs the frozen
``validate_trust_bundle`` schema/digest/signature/root/window checks. No
network, cache write, or TrustBundle publication happens here.
"""

from __future__ import annotations

import copy
import re
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from ..contract import ContractError, _validate_schema, canonicalize, parse_json
from ..snapshot import parse_snapshot_time, validate_trust_bundle
from ..trust import public_key_thumbprint

_ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
_ACTOR_KEY_STATES = frozenset({"ACTIVE", "RETIRING"})


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _aware(value: Any, label: str = "effective_now") -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise _invalid(f"{label} must be a timezone-aware datetime")
    return value.astimezone(timezone.utc)


def _index_unique(items: Sequence[Mapping[str, Any]], key: str, label: str) -> dict[str, Mapping[str, Any]]:
    indexed: dict[str, Mapping[str, Any]] = {}
    for item in items:
        name = item[key]
        if name in indexed:
            raise _invalid(f"duplicate {label} {name}", "integrity_error")
        indexed[name] = item
    return indexed


class TrustBundleMaterial:
    """Validated, immutable TrustBundle snapshot plus fail-closed trust views."""

    __slots__ = ("__bundle_json",)

    def __init__(self, trust_bundle: Mapping[str, Any], *, effective_now: datetime) -> None:
        if not isinstance(trust_bundle, Mapping):
            raise _invalid("trust_bundle must be a mapping")
        raw = canonicalize(copy.deepcopy(dict(trust_bundle)))
        bundle = parse_json(raw)
        if not isinstance(bundle, dict):
            raise _invalid("trust_bundle must be an object")
        validate_trust_bundle(bundle, effective_now=_aware(effective_now))
        self.__bundle_json = canonicalize(bundle)

    @property
    def trust_bundle(self) -> dict[str, Any]:
        value = parse_json(self.__bundle_json)
        assert isinstance(value, dict)
        return value

    def _validated(self, effective_now: datetime) -> tuple[dict[str, Any], datetime]:
        now = _aware(effective_now)
        bundle = parse_json(self.__bundle_json)
        assert isinstance(bundle, dict)
        validate_trust_bundle(bundle, effective_now=now)
        return bundle, now

    @staticmethod
    def _require_issuer_trust(
        bundle: dict[str, Any],
        now: datetime,
        issuer: Any,
        *,
        usage: str,
        audiences: Sequence[str] = (),
        actor_kind: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(issuer, str) or not issuer:
            raise _invalid("issuer must be a non-empty string")
        trusts = [item for item in bundle["issuer_trusts"] if item["issuer"] == issuer]
        if len(trusts) != 1:
            raise _invalid("issuer trust is not registered in the TrustBundle", "unauthenticated")
        trust = trusts[0]
        if trust["state"] != "ACTIVE":
            raise _invalid("issuer trust is not ACTIVE", "unauthenticated")
        if usage not in trust["allowed_usages"]:
            raise _invalid("issuer trust does not allow this usage", "unauthenticated")
        start = parse_snapshot_time(trust["not_before"], "issuer trust not_before")
        end = parse_snapshot_time(trust["valid_until"], "issuer trust valid_until")
        if not start <= now < end:
            raise _invalid("issuer trust is outside its validity window", "unauthenticated")
        if audiences:
            expected = tuple(audiences)
            if any(not isinstance(item, str) or not item for item in expected):
                raise _invalid("expected audiences must be non-empty strings")
            if not set(expected).issubset(trust["audiences"]):
                raise _invalid("issuer trust does not allow the expected audience", "unauthenticated")
        if actor_kind is not None:
            if not isinstance(actor_kind, str) or actor_kind not in trust["allowed_actor_kinds"]:
                raise _invalid("issuer trust does not allow this actor kind", "unauthenticated")
        return copy.deepcopy(trust)

    @staticmethod
    def _resolve_key(
        bundle: dict[str, Any],
        kid: Any,
        *,
        issuer: Any,
        usage: str,
        now: datetime,
    ) -> dict[str, Any]:
        if not isinstance(kid, str) or not kid:
            raise _invalid("kid must be a non-empty string", "unauthenticated")
        keys = [item for item in bundle["keys"] if item["kid"] == kid]
        if len(keys) != 1:
            raise _invalid("kid does not resolve to exactly one TrustBundle key", "unauthenticated")
        key = keys[0]
        if key["issuer"] != issuer:
            raise _invalid("TrustBundle key belongs to a different issuer", "unauthenticated")
        if usage not in key["usages"]:
            raise _invalid("TrustBundle key is not authorized for this usage", "unauthenticated")
        if key["state"] not in _ACTOR_KEY_STATES:
            raise _invalid("TrustBundle key is revoked or inactive", "unauthenticated")
        roots = [item for item in bundle["roots"] if item["root_id"] == key["root_id"]]
        if len(roots) != 1:
            raise _invalid("TrustBundle key references a missing root", "unauthenticated")
        root = roots[0]
        if root["state"] != "ACTIVE":
            raise _invalid("TrustBundle root is not ACTIVE", "unauthenticated")
        if usage not in root["usages"]:
            raise _invalid("TrustBundle root is not authorized for this usage", "unauthenticated")
        start = parse_snapshot_time(key["not_before"], "key not_before")
        end = parse_snapshot_time(key["valid_until"], "key valid_until")
        if not start <= now < end:
            raise _invalid("TrustBundle key is outside its validity window", "unauthenticated")
        root_start = parse_snapshot_time(root["not_before"], "root not_before")
        root_end = parse_snapshot_time(root["valid_until"], "root valid_until")
        if not root_start <= now < root_end:
            raise _invalid("TrustBundle root is outside its validity window", "unauthenticated")
        return key

    def require_issuer_trust(
        self,
        issuer: str,
        *,
        usage: str,
        effective_now: datetime,
        audiences: Sequence[str] = (),
        actor_kind: str | None = None,
    ) -> dict[str, Any]:
        """Check IssuerTrust usage, state, window, audiences, and actor kind."""

        bundle, now = self._validated(effective_now)
        return self._require_issuer_trust(
            bundle, now, issuer, usage=usage, audiences=audiences, actor_kind=actor_kind
        )

    def get_actor_assertion_key(
        self, kid: str, *, issuer: str, effective_now: datetime
    ) -> dict[str, str]:
        """Resolve one ACTOR key from the validated TrustBundle."""

        bundle, now = self._validated(effective_now)
        self._require_issuer_trust(bundle, now, issuer, usage="ACTOR_ASSERTION")
        key = self._resolve_key(bundle, kid, issuer=issuer, usage="ACTOR", now=now)
        return dict(key["public_key_jwk"])

    def get_context_envelope_key(
        self, kid: str, *, issuer: str, workload_id: str, effective_now: datetime
    ) -> dict[str, str]:
        """Resolve one WORKLOAD key from the validated TrustBundle."""

        bundle, now = self._validated(effective_now)
        if not isinstance(workload_id, str) or not _ID.fullmatch(workload_id):
            raise _invalid("workload_id must be a canonical id")
        self._require_issuer_trust(bundle, now, issuer, usage="WORKLOAD_ENVELOPE")
        key = self._resolve_key(bundle, kid, issuer=issuer, usage="WORKLOAD", now=now)
        return dict(key["public_key_jwk"])

    def actor_assertion_trust_view(
        self,
        *,
        expected_issuer: str,
        expected_audiences: Sequence[str],
    ) -> "ActorAssertionMaterialView":
        if not isinstance(expected_issuer, str) or not expected_issuer:
            raise _invalid("expected_issuer must be a non-empty string")
        if (
            not isinstance(expected_audiences, (list, tuple))
            or not expected_audiences
            or any(not isinstance(item, str) or not item for item in expected_audiences)
        ):
            raise _invalid("expected_audiences must be a non-empty string array")
        return ActorAssertionMaterialView(
            self, expected_issuer=expected_issuer, expected_audiences=tuple(expected_audiences)
        )

    def context_envelope_trust_view(
        self,
        *,
        expected_issuer: str,
        expected_workload_id: str,
        expected_audience: str,
    ) -> "ContextEnvelopeMaterialView":
        if not isinstance(expected_issuer, str) or not expected_issuer:
            raise _invalid("expected_issuer must be a non-empty string")
        if not isinstance(expected_workload_id, str) or not _ID.fullmatch(expected_workload_id):
            raise _invalid("expected_workload_id must be a canonical id")
        if not isinstance(expected_audience, str) or not expected_audience:
            raise _invalid("expected_audience must be a non-empty string")
        return ContextEnvelopeMaterialView(
            self,
            expected_issuer=expected_issuer,
            expected_workload_id=expected_workload_id,
            expected_audience=expected_audience,
        )

    def check_assertion_reference(
        self,
        reference: Any,
        *,
        effective_now: datetime,
        actor_kind: str | None = None,
    ) -> dict[str, Any]:
        """Recheck an ActorAssertionReference against the current TrustBundle."""

        if not isinstance(reference, Mapping):
            raise _invalid("assertion_reference must be an object")
        parsed = copy.deepcopy(dict(reference))
        _validate_schema(parsed, "ActorAssertionReference")
        bundle, now = self._validated(effective_now)
        issuer = parsed["actor_issuer"]
        self._require_issuer_trust(
            bundle, now, issuer, usage="ACTOR_ASSERTION", actor_kind=actor_kind
        )
        thumbprint = parsed["actor_issuer_key_thumbprint"]
        for key in bundle["keys"]:
            if (
                key["issuer"] != issuer
                or "ACTOR" not in key["usages"]
                or key["state"] not in _ACTOR_KEY_STATES
            ):
                continue
            roots = [item for item in bundle["roots"] if item["root_id"] == key["root_id"]]
            if len(roots) != 1 or roots[0]["state"] != "ACTIVE" or "ACTOR" not in roots[0]["usages"]:
                continue
            key_start = parse_snapshot_time(key["not_before"], "key not_before")
            key_end = parse_snapshot_time(key["valid_until"], "key valid_until")
            root_start = parse_snapshot_time(roots[0]["not_before"], "root not_before")
            root_end = parse_snapshot_time(roots[0]["valid_until"], "root valid_until")
            if not (key_start <= now < key_end and root_start <= now < root_end):
                continue
            if public_key_thumbprint(key["public_key_jwk"]) == thumbprint:
                return parsed
        raise _invalid(
            "assertion reference does not resolve to an authorized TrustBundle key",
            "unauthenticated",
        )


class ActorAssertionMaterialView:
    """Bound S03 ActorAssertionTrustView that also enforces issuer/audience trust."""

    __slots__ = ("_material", "_issuer", "_audiences")

    def __init__(
        self,
        material: TrustBundleMaterial,
        *,
        expected_issuer: str,
        expected_audiences: tuple[str, ...],
    ) -> None:
        self._material = material
        self._issuer = expected_issuer
        self._audiences = expected_audiences

    def get_actor_assertion_key(
        self, kid: str, *, issuer: str, effective_now: datetime
    ) -> dict[str, str]:
        if issuer != self._issuer:
            raise _invalid("ActorAssertion issuer differs from the expected issuer", "unauthenticated")
        bundle, now = self._material._validated(effective_now)
        TrustBundleMaterial._require_issuer_trust(
            bundle,
            now,
            issuer,
            usage="ACTOR_ASSERTION",
            audiences=self._audiences,
        )
        key = TrustBundleMaterial._resolve_key(bundle, kid, issuer=issuer, usage="ACTOR", now=now)
        return dict(key["public_key_jwk"])


class ContextEnvelopeMaterialView:
    """Bound S04 ContextEnvelopeTrustView enforcing issuer, workload and audience trust."""

    __slots__ = ("_material", "_issuer", "_workload_id", "_audience")

    def __init__(
        self,
        material: TrustBundleMaterial,
        *,
        expected_issuer: str,
        expected_workload_id: str,
        expected_audience: str,
    ) -> None:
        self._material = material
        self._issuer = expected_issuer
        self._workload_id = expected_workload_id
        self._audience = expected_audience

    def get_context_envelope_key(
        self,
        kid: str,
        *,
        issuer: str,
        workload_id: str,
        effective_now: datetime,
    ) -> dict[str, str]:
        if issuer != self._issuer:
            raise _invalid("ContextEnvelope issuer differs from the expected issuer", "unauthenticated")
        if workload_id != self._workload_id:
            raise _invalid("ContextEnvelope workload differs from the expected workload", "unauthenticated")
        bundle, now = self._material._validated(effective_now)
        TrustBundleMaterial._require_issuer_trust(
            bundle,
            now,
            issuer,
            usage="WORKLOAD_ENVELOPE",
            audiences=(self._audience,),
        )
        key = TrustBundleMaterial._resolve_key(bundle, kid, issuer=issuer, usage="WORKLOAD", now=now)
        return dict(key["public_key_jwk"])


__all__ = ["TrustBundleMaterial"]
