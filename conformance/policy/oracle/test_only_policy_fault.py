from __future__ import annotations

from types import ModuleType
from typing import Any


def _raise_runtime_fault(fault: Any) -> None:
    raise RuntimeError(fault)


def execute_policy_operation_with_runtime_fault(
    policy_module: ModuleType,
    raw_bytes: bytes,
    fault: Any,
) -> dict[str, Any]:
    """Dispatch one Policy request with an explicit, per-call test fault.

    This module is test-only and is outside both Python product package roots.
    It retains no global state: every call builds a local dispatcher carrying
    only the supplied fault callback.
    """

    if not fault:
        return policy_module.execute_policy_operation(raw_bytes)
    dispatcher = policy_module.create_policy_operation_dispatcher(
        before_execution=lambda: _raise_runtime_fault(fault),
        after_authorization=lambda: fault,
    )
    return dispatcher(raw_bytes)
