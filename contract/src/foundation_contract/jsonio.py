from __future__ import annotations

import json
import math
import re
from typing import Any

import rfc8785

from .errors import ContractError

MAX_SAFE_INTEGER = (1 << 53) - 1
NUMBER_TOKEN = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


def _invalid(message: str) -> ContractError:
    return ContractError("invalid_request", message)


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _invalid(f"duplicate object key: {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise _invalid(f"non-finite JSON number: {value}")


def _parse_integer(value: str) -> int:
    parsed = int(value)
    if abs(parsed) > MAX_SAFE_INTEGER:
        raise _invalid("JSON integer exceeds the RFC 8785 safe integer range")
    return parsed


def _string_end(text: str, start: int) -> int | None:
    index = start + 1
    escaped = False
    while index < len(text):
        character = text[index]
        if escaped:
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == '"':
            return index + 1
        elif ord(character) < 0x20:
            return None
        index += 1
    return None


def contains_unsafe_number(raw: bytes) -> bool:
    """Detect a JSON number whose parsed IEEE-754 value leaves the safe range.

    The decision uses the parsed double, not an integer predicate: a token such
    as 9007199254740991.5 rounds to 9007199254740992 and is rejected, while
    9007199254740991.4 rounds back to the safe bound and is accepted. Non-finite
    results such as 1e400 are rejected as well.
    """

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    index = 0
    while index < len(text):
        if text[index] == '"':
            end = _string_end(text, index)
            if end is None:
                return False
            index = end
            continue
        match = NUMBER_TOKEN.match(text, index)
        if match is None:
            index += 1
            continue
        try:
            value = float(match.group(0))
        except ValueError:
            index = match.end()
            continue
        if not math.isfinite(value) or abs(value) > MAX_SAFE_INTEGER:
            return True
        index = match.end()
    return False


def _check_scalars(value: Any) -> None:
    if isinstance(value, str):
        if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
            raise _invalid("lone UTF-16 surrogate is not a Unicode scalar sequence")
        return
    if isinstance(value, float) and not math.isfinite(value):
        raise _invalid("non-finite numbers cannot be canonicalized")
    if isinstance(value, list):
        for item in value:
            _check_scalars(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_scalars(key)
            _check_scalars(item)


def parse_json(raw: bytes) -> Any:
    """Parse UTF-8 JSON while duplicate information still exists."""

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise _invalid("JSON input is not valid UTF-8") from error
    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_int=_parse_integer,
            parse_constant=_reject_constant,
        )
    except ContractError:
        raise
    except (json.JSONDecodeError, UnicodeError) as error:
        raise _invalid("malformed JSON input") from error
    _check_scalars(value)
    return value


def canonicalize(value: Any) -> bytes:
    """Serialize with the locked RFC 8785 implementation, never json.dumps."""

    _check_scalars(value)
    try:
        return rfc8785.dumps(value)
    except ContractError:
        raise
    except (TypeError, ValueError, OverflowError, UnicodeError) as error:
        raise _invalid("value cannot be serialized with RFC 8785") from error


def canonicalize_json(raw: bytes) -> bytes:
    return canonicalize(parse_json(raw))
