from __future__ import annotations

import json
import re

import pytest
from jsonschema import Draft202012Validator, ValidationError

from foundation_contract.generator import MAX_REVISION, decimal_lexical_pattern

from conftest import GENERATED


def _revision_schemas(value):
    if isinstance(value, dict):
        if "x-revision-max" in value:
            yield value
        for item in value.values():
            yield from _revision_schemas(item)
    elif isinstance(value, list):
        for item in value:
            yield from _revision_schemas(item)


def test_all_generated_revision_schemas_enforce_uint64_themselves() -> None:
    schemas = []
    for path in (GENERATED / "json-schema").glob("*.json"):
        schemas.extend(_revision_schemas(json.loads(path.read_bytes())))
    assert len(schemas) >= 5
    legacy = []
    for name in (
        "registration-facts.json",
        "workload-registration-descriptor-preimage.json",
        "workload-registration-descriptor.json",
        "problem.json",
    ):
        legacy.extend(_revision_schemas(json.loads((GENERATED / "json-schema" / name).read_bytes())))
    assert len(legacy) == 5
    registration_facts = json.loads((GENERATED / "json-schema/registration-facts.json").read_bytes())
    assert len(list(_revision_schemas(registration_facts))) == 2
    accepted = [
        "0",
        "1",
        "9999999999999999999",
        "10000000000000000000",
        "18446744073709551614",
        MAX_REVISION,
    ]
    rejected = [
        "18446744073709551616",
        "20000000000000000000",
        "100000000000000000000",
        "01",
        "-1",
        "+1",
        "",
        "1\n",
        "1\r",
        "1\r\n",
    ]
    for schema in schemas:
        assert schema["pattern"] == decimal_lexical_pattern()
        validator = Draft202012Validator(schema)
        for value in accepted:
            validator.validate(value)
        for value in rejected:
            with pytest.raises(ValidationError):
                validator.validate(value)


def test_every_generated_pattern_has_cross_engine_newline_guard() -> None:
    def patterns(value):
        if isinstance(value, dict):
            if "pattern" in value:
                yield value["pattern"]
            for item in value.values():
                yield from patterns(item)
        elif isinstance(value, list):
            for item in value:
                yield from patterns(item)

    for path in (GENERATED / "json-schema").glob("*.json"):
        for pattern in patterns(json.loads(path.read_bytes())):
            assert pattern.startswith(r"^(?!.*[\r\n])")


def test_revision_regex_prefix_boundaries_against_integer_oracle() -> None:
    pattern = re.compile(decimal_lexical_pattern())
    maximum = int(MAX_REVISION)
    width = len(MAX_REVISION)
    candidates = {0, 1, maximum - 1, maximum, maximum + 1, 10**19, 10**20}
    for prefix_length in range(1, width + 1):
        prefix = int(MAX_REVISION[:prefix_length])
        remaining = width - prefix_length
        for adjacent_prefix in (prefix - 1, prefix, prefix + 1):
            for suffix in ("0" * remaining, "9" * remaining):
                text = str(adjacent_prefix) + suffix
                if len(text) == width and not text.startswith("0"):
                    candidates.add(int(text))
    for value in candidates:
        text = str(value)
        assert bool(pattern.fullmatch(text)) == (0 <= value <= maximum), text
