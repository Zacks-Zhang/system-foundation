from __future__ import annotations

from foundation_contract.errors import ContractError


POLICY_ERROR_CODES = frozenset(
    {
        "invalid_request",
        "integrity_error",
        "revision_conflict",
        "snapshot_stale",
        "forbidden",
        "unauthenticated",
        "configuration_error",
        "database_error",
    }
)


class PolicyError(RuntimeError):
    """Safe internal classification; messages never carry key or secret material."""

    def __init__(self, code: str, message: str) -> None:
        if code not in POLICY_ERROR_CODES:
            raise ValueError("unsupported Foundation policy error classification")
        super().__init__(message)
        self.code = code

    @property
    def error_code(self) -> str:
        return self.code


_CONTRACT_ERROR_CODES = {
    "invalid_request": "invalid_request",
    "integrity_error": "integrity_error",
    "revision_conflict": "revision_conflict",
    "snapshot_stale": "snapshot_stale",
    "forbidden": "forbidden",
    "unauthenticated": "unauthenticated",
}


def mapped_contract_error(error: ContractError, operation: str) -> PolicyError:
    code = _CONTRACT_ERROR_CODES.get(error.error_code, "integrity_error")
    return PolicyError(
        code,
        f"{operation} rejected by the frozen Foundation contract ({error.error_code})",
    )
