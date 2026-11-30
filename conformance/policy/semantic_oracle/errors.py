from __future__ import annotations


class OracleError(Exception):
    """An expected semantic rejection."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class FixtureError(Exception):
    """A fixture or its independent anchor is malformed."""
