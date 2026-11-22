"""Development-only schema generator; never shipped with foundation-sdk."""

from .generator import GenerationError, generate

__all__ = ["GenerationError", "generate"]
