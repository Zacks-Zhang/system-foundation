from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from foundation_core.identity.models import CommandContext, MutationResult
from foundation_core.identity_saga.models import LeaseHandle, SagaError, SagaStage, SagaState
from foundation_core.identity_saga.repository import SagaRepository


@dataclass(frozen=True)
class GuardedSagaTransition:
    expected_revision: int
    state: SagaState
    stage: SagaStage
    last_error_code: str | None = None
    attempts: int = 0


class SagaCommitGuard:
    """Validate the saga lease before identity writes and commit saga state in the same transaction."""

    def __init__(
        self,
        repository: SagaRepository,
        handle: LeaseHandle,
        transition: GuardedSagaTransition,
    ) -> None:
        self._repository = repository
        self._handle = handle
        self._transition = transition

    def before(self, connection: Any, context: CommandContext) -> None:
        if context.tenant_id != self._handle.tenant_id:
            raise SagaError("integrity_error", "identity command tenant differs from the saga lease")
        self._repository.lock_and_verify_lease(connection, self._handle)

    def after(self, connection: Any, context: CommandContext, result: MutationResult) -> None:
        if context.tenant_id != self._handle.tenant_id:
            raise SagaError("integrity_error", "identity command tenant differs from the saga lease")
        self._repository.apply_guard_transition(
            connection,
            self._handle,
            expected_revision=self._transition.expected_revision,
            new_state=self._transition.state,
            new_stage=self._transition.stage,
            mapping_revision=result.revision,
            last_error_code=self._transition.last_error_code,
            attempts=self._transition.attempts,
        )
