from __future__ import annotations

import json
from typing import Any


class StrictJsonError(ValueError):
    """Raised when raw JSON is malformed or contains duplicate object members."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise StrictJsonError(f"duplicate JSON object member: {key}")
        result[key] = value
    return result


def strict_json_loads(value: str | bytes | bytearray) -> Any:
    try:
        return json.loads(value, object_pairs_hook=_unique_object)
    except StrictJsonError:
        raise
    except json.JSONDecodeError as error:
        raise StrictJsonError(f"invalid JSON: {error.msg}") from error
    except UnicodeDecodeError as error:
        raise StrictJsonError("invalid UTF-8 JSON") from error
