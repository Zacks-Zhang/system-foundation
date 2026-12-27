"""Immutable health views and the serialized six-state runtime machine."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from foundation_sdk.contract import ContractError


class RuntimeState(str, Enum):
    EMPTY = "EMPTY"
    BOOTSTRAPPING = "BOOTSTRAPPING"
    READY = "READY"
    DEGRADED = "DEGRADED"
    STALE = "STALE"
    BLOCKED = "BLOCKED"


@dataclass(frozen=True, slots=True)
class CapabilitySet:
    values: frozenset[str]

    def __post_init__(self) -> None:
        if not isinstance(self.values, frozenset) or any(not isinstance(item, str) for item in self.values):
            raise ContractError("invalid_request", "capability values must be a frozenset of strings")

    def __contains__(self, item: str) -> bool:
        return item in self.values

    @classmethod
    def empty(cls) -> "CapabilitySet":
        return cls(frozenset())


@dataclass(frozen=True, slots=True)
class HealthSnapshot:
    state: RuntimeState
    readiness: bool
    liveness: bool
    generation: int
    reason_code: str
    reason_message: str
    capabilities: CapabilitySet

    def __post_init__(self) -> None:
        if not isinstance(self.state, RuntimeState):
            raise ContractError("invalid_request", "health state must be RuntimeState")
        if not isinstance(self.readiness, bool) or not isinstance(self.liveness, bool):
            raise ContractError("invalid_request", "readiness and liveness must be booleans")
        if self.readiness != (self.state is RuntimeState.READY):
            raise ContractError("invalid_request", "readiness must be true only in READY")
        if isinstance(self.generation, bool) or not isinstance(self.generation, int) or self.generation < 0:
            raise ContractError("invalid_request", "generation must be a non-negative integer")
        if not isinstance(self.reason_code, str) or not self.reason_code:
            raise ContractError("invalid_request", "reason_code must be non-empty")
        if not isinstance(self.reason_message, str):
            raise ContractError("invalid_request", "reason_message must be a string")
        if not isinstance(self.capabilities, CapabilitySet):
            raise ContractError("invalid_request", "capabilities must be CapabilitySet")


_ALLOWED_TRANSITIONS: dict[RuntimeState, frozenset[RuntimeState]] = {
    RuntimeState.EMPTY: frozenset({RuntimeState.BOOTSTRAPPING, RuntimeState.EMPTY}),
    RuntimeState.BOOTSTRAPPING: frozenset(
        {RuntimeState.READY, RuntimeState.STALE, RuntimeState.BLOCKED, RuntimeState.EMPTY}
    ),
    RuntimeState.READY: frozenset(
        {RuntimeState.DEGRADED, RuntimeState.STALE, RuntimeState.BLOCKED, RuntimeState.EMPTY}
    ),
    RuntimeState.DEGRADED: frozenset(
        {RuntimeState.READY, RuntimeState.STALE, RuntimeState.BLOCKED, RuntimeState.EMPTY}
    ),
    RuntimeState.STALE: frozenset({RuntimeState.BOOTSTRAPPING, RuntimeState.BLOCKED, RuntimeState.EMPTY}),
    RuntimeState.BLOCKED: frozenset({RuntimeState.BOOTSTRAPPING, RuntimeState.EMPTY}),
}


def require_transition(source: RuntimeState, target: RuntimeState) -> None:
    if not isinstance(source, RuntimeState) or not isinstance(target, RuntimeState):
        raise ContractError("invalid_request", "state transition endpoints must be RuntimeState")
    if target not in _ALLOWED_TRANSITIONS[source]:
        raise ContractError(
            "invalid_transition", f"runtime transition {source.value} -> {target.value} is not allowed"
        )


__all__ = [
    "CapabilitySet",
    "HealthSnapshot",
    "RuntimeState",
    "require_transition",
]
