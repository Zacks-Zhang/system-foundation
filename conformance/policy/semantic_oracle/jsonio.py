from __future__ import annotations

import json
import math
from typing import Any


JSON_SAFE_INTEGER_MAX = 9_007_199_254_740_991
MAX_INTEGER_TOKEN_CHARS = 17
MAX_FLOAT_TOKEN_CHARS = 128


class StrictJsonError(ValueError):
    """Raised when raw JSON is malformed or contains duplicate object members."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise StrictJsonError(f"duplicate JSON object member: {key}")
        result[key] = value
    return result


def _parse_int(token: str) -> int:
    if len(token) > MAX_INTEGER_TOKEN_CHARS:
        raise StrictJsonError("JSON integer token is too long")
    value = int(token)
    if not -JSON_SAFE_INTEGER_MAX <= value <= JSON_SAFE_INTEGER_MAX:
        raise StrictJsonError("JSON integer is outside the safe range")
    return value


def _parse_float(token: str) -> float:
    if len(token) > MAX_FLOAT_TOKEN_CHARS:
        raise StrictJsonError("JSON number token is too long")
    try:
        value = float(token)
    except (ValueError, OverflowError) as error:
        raise StrictJsonError("JSON number token cannot be represented") from error
    if not math.isfinite(value):
        raise StrictJsonError("JSON number must be finite")
    if value == 0.0:
        significand = token.lower().split("e", 1)[0]
        if any(character in "123456789" for character in significand):
            raise StrictJsonError("JSON number underflows")
    return value


def _reject_constant(token: str) -> None:
    raise StrictJsonError(f"non-standard JSON constant: {token}")


def strict_json_loads(value: str | bytes | bytearray) -> Any:
    try:
        return json.loads(
            value,
            object_pairs_hook=_unique_object,
            parse_int=_parse_int,
            parse_float=_parse_float,
            parse_constant=_reject_constant,
        )
    except StrictJsonError:
        raise
    except json.JSONDecodeError as error:
        raise StrictJsonError(f"invalid JSON: {error.msg}") from error
    except UnicodeDecodeError as error:
        raise StrictJsonError("invalid UTF-8 JSON") from error
    except RecursionError as error:
        raise StrictJsonError("JSON nesting exceeds the parser budget") from error
    except (ValueError, OverflowError) as error:
        raise StrictJsonError("JSON number token is outside the decoder boundary") from error
