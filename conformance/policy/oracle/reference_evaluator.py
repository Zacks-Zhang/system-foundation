from __future__ import annotations

import json
import math
from typing import Any

MAX_SAFE_INTEGER = (1 << 53) - 1


class EvaluationError(ValueError):
    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code


def _invalid(message: str) -> EvaluationError:
    return EvaluationError("invalid_request", message)


def _object_without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _invalid(f"duplicate object key: {key}")
        result[key] = value
    return result


def _integer_token(value: str) -> int:
    parsed = int(value)
    if abs(parsed) > MAX_SAFE_INTEGER:
        raise _invalid("integer exceeds the RFC 8785 safe range")
    return parsed


def _reject_constant(value: str) -> None:
    raise _invalid(f"non-finite JSON number: {value}")


def _check_unicode(value: str) -> None:
    if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
        raise _invalid("lone UTF-16 surrogate is not a Unicode scalar sequence")


def _check_value(value: Any) -> int:
    nodes = 1
    if isinstance(value, str):
        _check_unicode(value)
    elif isinstance(value, float) and not math.isfinite(value):
        raise _invalid("non-finite number")
    elif isinstance(value, list):
        nodes += sum(_check_value(item) for item in value)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_unicode(key)
            nodes += _check_value(item)
    elif value is not None and not isinstance(value, (bool, int, float)):
        raise _invalid("value is outside the JSON data model")
    return nodes


def parse_raw_json(raw_bytes: bytes) -> tuple[Any, int]:
    if not isinstance(raw_bytes, bytes):
        raise TypeError("policy oracle accepts raw UTF-8 bytes only")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise _invalid("raw input is not valid UTF-8") from error
    try:
        value = json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_int=_integer_token,
            parse_constant=_reject_constant,
        )
    except EvaluationError:
        raise
    except (json.JSONDecodeError, UnicodeError, ValueError) as error:
        raise _invalid("malformed JSON input") from error
    return value, _check_value(value)


def evaluate_raw_json(raw_bytes: bytes) -> dict[str, Any]:
    try:
        _, nodes = parse_raw_json(raw_bytes)
    except EvaluationError as error:
        return {"accepted": False, "error_code": error.error_code, "json_nodes": None}
    return {"accepted": True, "error_code": None, "json_nodes": nodes}


def evaluate_budget(
    measurement: dict[str, int], profile: dict[str, Any]
) -> dict[str, Any]:
    limits = profile["limits"]
    if set(measurement) != set(limits):
        raise _invalid("budget measurement dimensions differ from the registry profile")
    exceeded = [
        dimension
        for dimension in sorted(limits)
        if measurement[dimension] > limits[dimension]
    ]
    return {
        "accepted": not exceeded,
        "error_code": None if not exceeded else profile["exceed_error"],
        "exceeded": exceeded,
    }


def evaluate_priority(
    predicate_ids: list[str], registry: dict[str, Any]
) -> dict[str, Any]:
    predicates = {
        item["predicate_id"]: item for item in registry["policy_error_precedence"]
    }
    unknown = set(predicate_ids) - set(predicates)
    if unknown:
        raise _invalid(f"unknown policy predicates: {sorted(unknown)}")
    first = min(predicate_ids, key=lambda value: predicates[value]["rank"])
    item = predicates[first]
    accepted = item["outcome_kind"] == "accepted_decision"
    return {
        "accepted": accepted,
        "error_code": None if accepted else item["error_code"],
        "predicate_id": first,
    }
