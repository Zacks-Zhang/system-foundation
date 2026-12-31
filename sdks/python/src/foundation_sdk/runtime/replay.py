"""FS-02 asynchronous persistent ReplayGuard over an injected ReplayStore port."""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from ..contract import ContractError, canonicalize
from ..context_envelope import VerifiedContext, request_binding_digest
from ..identity_context import parse_time
from ..ports import Cancellation, Clock, Deadline, PortBinding, ReplayStore
from ..ports.contracts import (
    _ensure_monotonic_progress,
    _monotonic_sample,
    consume_replay_once,
)

_REPLAY_NAMESPACE = "context_envelope_jti"
_REPLAY_OWNER_DOMAIN = "omni.foundation.replay-owner.v1"


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _wire_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _aware(value: Any, label: str = "effective_now") -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise _invalid(f"{label} must be a timezone-aware datetime")
    return value.astimezone(timezone.utc)


def _replay_owner_key(iss: str, aud: str, jti: str) -> str:
    """Stable internal store key shared by every SDK language (not a Wire digest)."""

    digest = hashlib.sha256(
        _REPLAY_OWNER_DOMAIN.encode("ascii") + b"\x00" + canonicalize([iss, aud, jti])
    ).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"{_REPLAY_OWNER_DOMAIN}:{encoded}"


@dataclass(frozen=True)
class ReplayReceipt:
    iss: str
    aud: str
    jti: str
    request_binding_digest: str
    first_consumed_at: str
    expires_at: str
    retain_until: str

    def as_dict(self) -> dict[str, str]:
        return {
            "iss": self.iss,
            "aud": self.aud,
            "jti": self.jti,
            "request_binding_digest": self.request_binding_digest,
            "first_consumed_at": self.first_consumed_at,
            "expires_at": self.expires_at,
            "retain_until": self.retain_until,
        }


class ReplayGuard:
    """Consume ``(iss, aud, jti)`` exactly once on a persistent cross-instance store."""

    def __init__(self, store: ReplayStore, *, binding: PortBinding, clock: Clock) -> None:
        if store is None or not callable(getattr(store, "consume", None)):
            raise _invalid("store must implement ReplayStore.consume")
        if not isinstance(binding, PortBinding):
            raise _invalid("binding must be a PortBinding")
        if (
            clock is None
            or not callable(getattr(clock, "wall_time", None))
            or not callable(getattr(clock, "monotonic", None))
        ):
            raise _invalid("clock must implement wall_time and monotonic")
        if getattr(store, "binding", None) != binding:
            raise _invalid("ReplayStore binding differs from the configured binding")
        self._store = store
        self._binding = binding
        self._clock = clock

    async def consume(
        self,
        context: Any,
        binding: Any,
        *,
        effective_now: datetime,
        deadline: Deadline,
        cancellation: Cancellation,
    ) -> ReplayReceipt | None:
        if not isinstance(deadline, Deadline):
            raise _invalid("deadline must be a Deadline")
        if not isinstance(cancellation, Cancellation):
            raise _invalid("cancellation must be a Cancellation")
        now = _aware(effective_now)
        if type(context) is not VerifiedContext:
            raise _invalid("operation accepts only a VerifiedContext")
        payload = context.payload
        if not isinstance(payload, dict):
            raise _invalid("operation accepts only a VerifiedContext")
        scope = context.scope.value
        effective = context.effective_action
        actor = context.actor.value
        audience = context.audience
        expires_at = context.expires_at
        binding_digest = context.request_binding_digest
        principal = actor["principal"]
        execution = actor["execution"]
        if not isinstance(binding, Mapping):
            raise _invalid("binding must be a RequestBinding object")
        supplied_digest = request_binding_digest(dict(binding))
        if supplied_digest != binding_digest:
            raise _invalid(
                "RequestBinding does not match the verified context binding", "context_mismatch"
            )
        not_after = parse_time(payload["not_after"])
        not_before = datetime.fromtimestamp(payload["nbf"], timezone.utc)
        started = _monotonic_sample(self._clock, "ReplayGuard")
        deadline.ensure_open(started, cancellation)
        if now < not_before:
            raise _invalid("ContextEnvelope is outside its validity window", "unauthenticated")
        if now >= expires_at:
            raise _invalid("ContextEnvelope has expired", "unauthenticated")
        if now >= not_after:
            raise _invalid("ContextEnvelope authorization deadline has passed", "forbidden")
        public_without_security_facts = (
            scope["effective_freshness_class"] == "PUBLIC_NONSECURITY"
            and effective["effective_category"] == "PUBLIC_NONSECURITY"
            and scope["action"] == effective["action"]
            and scope["resource"]["resource_type"] == effective["resource_type"]
            and principal["actor_kind"] == "CALLER_ONLY"
            and execution["session"] is None
            and execution["delegation"] is None
            and execution["assertion_reference"] is None
        )
        if public_without_security_facts:
            finished = _monotonic_sample(self._clock, "ReplayGuard")
            _ensure_monotonic_progress(started, finished, "ReplayGuard")
            cancellation.raise_if_cancelled()
            deadline.ensure_open(finished, cancellation)
            return None
        iss = payload["iss"]
        jti = payload["jti"]
        owner_key = _replay_owner_key(iss, audience, jti)
        ttl = (expires_at - now) + timedelta(seconds=120)
        await consume_replay_once(
            self._store,
            expected_binding=self._binding,
            namespace=_REPLAY_NAMESPACE,
            key=owner_key,
            binding_digest=binding_digest,
            ttl=ttl,
            clock=self._clock,
            deadline=deadline,
            cancellation=cancellation,
        )
        finished = _monotonic_sample(self._clock, "ReplayGuard")
        _ensure_monotonic_progress(started, finished, "ReplayGuard")
        cancellation.raise_if_cancelled()
        deadline.ensure_open(finished, cancellation)
        return ReplayReceipt(
            iss=iss,
            aud=audience,
            jti=jti,
            request_binding_digest=binding_digest,
            first_consumed_at=_wire_time(now),
            expires_at=_wire_time(expires_at),
            retain_until=_wire_time(expires_at + timedelta(seconds=120)),
        )


__all__ = ["ReplayGuard", "ReplayReceipt"]
