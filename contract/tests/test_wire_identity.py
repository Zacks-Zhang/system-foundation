from __future__ import annotations

import json
from pathlib import Path

import pytest

import foundation_contract.generator as generator_module
from foundation_contract.errors import ContractError
from foundation_contract.generator import (
    GENERATION_PROFILE_DIGEST,
    GENERATION_PROFILE_VERSION,
    generate,
    load_generation_profile,
    validate_catalog,
)
from foundation_contract.wire_identity import parse_wire, parse_wire_text


REPO_ROOT = Path(__file__).resolve().parents[2]
SOURCE = REPO_ROOT / "docs/design/foundation/wire-contract.md"
CATALOG = REPO_ROOT / "contract/generated/catalog.json"
PROVENANCE = REPO_ROOT / "contract/provenance/wire-source.json"

MACHINE_IDENTITY = {
    "algorithm": "omni.foundation.catalog-machine-identity.v1",
    "digest": "sha256:a36bd137eac6e9ec0f1c249a6e38bc86030c9099acacd730666c8dfd34fbc9e3",
}
PROSE_PROJECTION = {
    "algorithm": "omni.foundation.wire-prose-projection.v1",
    "digest": "sha256:3eea55052805b54fa7722459c148d8ccbb3f22db9e8cddbe6c9b559f6967f8cb",
}
RAW_FILE_SHA256 = "b9434e7f40aefd3a1f54275c7a76d837af4cb774379249afd7e4664ec7bb56f5"
PROVENANCE_DIGEST = "sha256:5ed8a8dc978f854b6baf140489a3404eee9a9231311d5eab3a60721a1cdbeb47"


def _find_block(lines: list[str], source_id: str) -> tuple[int, int]:
    index = 0
    while index < len(lines):
        if lines[index] != "```foundation-contract":
            index += 1
            continue
        end = index + 1
        while lines[end] != "```":
            end += 1
        block = json.loads("\n".join(lines[index + 1 : end]))
        if block.get("source_id") == source_id:
            return index, end
        index = end + 1
    raise AssertionError(source_id)


def _rewrite_block(text: str, source_id: str, mutator, *, indent: int = 2) -> str:
    lines = text.splitlines()
    start, end = _find_block(lines, source_id)
    block = json.loads("\n".join(lines[start + 1 : end]))
    mutated = mutator(block)
    if mutated is not None:
        block = mutated
    replacement = json.dumps(block, ensure_ascii=False, indent=indent).splitlines()
    return "\n".join(lines[: start + 1] + replacement + lines[end:]) + "\n"


def _remove_block(text: str, source_id: str) -> str:
    lines = text.splitlines()
    start, end = _find_block(lines, source_id)
    return "\n".join(lines[:start] + lines[end + 1 :]) + "\n"


def test_fixed_wire_identity_kat_and_provenance_core() -> None:
    identity = parse_wire(SOURCE.read_bytes())
    assert len(identity.blocks) == 125
    assert identity.machine_identity == MACHINE_IDENTITY
    assert identity.prose_projection == PROSE_PROJECTION
    assert identity.file_sha256 == RAW_FILE_SHA256
    assert identity.provenance_digest == PROVENANCE_DIGEST
    assert identity.provenance["summary"] == {
        "line_count": 81114,
        "machine_block_count": 125,
        "prose_projection_bytes": 285461,
    }
    assert GENERATION_PROFILE_VERSION == "1.0.0"
    assert GENERATION_PROFILE_DIGEST == "sha256:eae6266e15837ab6234aaa6108087a73657cd670247e2174907f9f6ea98ae45d"


def test_format_only_changes_raw_hash_and_provenance_only(tmp_path: Path) -> None:
    original = parse_wire(SOURCE.read_bytes())

    def reformat(block: dict) -> dict:
        return {key: block[key] for key in reversed(list(block))}

    changed_text = _rewrite_block(
        SOURCE.read_text(encoding="utf-8"), "catalog.s04.v1", reformat, indent=4
    )
    changed = parse_wire_text(changed_text)
    assert changed.machine_identity == original.machine_identity
    assert changed.prose_projection == original.prose_projection
    assert changed.blocks == tuple(
        type(block)(
            source_id=block.source_id,
            kind=block.kind,
            contract_version=block.contract_version,
            payload=block.payload,
            block=block.block,
            start_line=block.start_line,
            end_line=block.end_line,
            block_digest=block.block_digest,
        )
        for block in original.blocks
    )
    assert changed.file_sha256 != original.file_sha256
    assert changed.provenance_digest != original.provenance_digest

    source = tmp_path / "wire-contract.md"
    source.write_text(SOURCE.read_text(encoding="utf-8"), encoding="utf-8")
    baseline = tmp_path / "baseline"
    baseline_provenance = tmp_path / "baseline.json"
    generate(source, baseline, baseline_provenance)
    source.write_text(changed_text, encoding="utf-8")
    with pytest.raises(ContractError, match="^provenance drift:"):
        generate(source, baseline, baseline_provenance, check=True)


def test_prose_only_preserves_machine_identity_and_changes_provenance() -> None:
    original = parse_wire(SOURCE.read_bytes())
    changed = parse_wire_text(SOURCE.read_text(encoding="utf-8") + "\nPure prose clarification.\n")
    assert changed.machine_identity == original.machine_identity
    assert changed.prose_projection != original.prose_projection
    assert changed.provenance_digest != original.provenance_digest
    assert [block.block_digest for block in changed.blocks] == [block.block_digest for block in original.blocks]


def test_machine_fact_change_changes_identity_and_rebuilds_semantics(tmp_path: Path) -> None:
    original = parse_wire(SOURCE.read_bytes())

    def mutate(block: dict) -> dict:
        block["payload"]["uncovered"].append("machine-fact mutation coverage")
        return block

    changed_text = _rewrite_block(SOURCE.read_text(encoding="utf-8"), "catalog.s04.v1", mutate)
    changed = parse_wire_text(changed_text)
    assert changed.machine_identity != original.machine_identity
    assert changed.prose_projection == original.prose_projection
    assert changed.provenance_digest != original.provenance_digest

    source = tmp_path / "wire-contract.md"
    source.write_bytes(SOURCE.read_bytes())
    output = tmp_path / "generated"
    provenance = tmp_path / "wire-source.json"
    generate(source, output, provenance)
    before = json.loads((output / "catalog.json").read_bytes())
    source.write_text(changed_text, encoding="utf-8")
    with pytest.raises(ContractError, match="semantic artifact drift"):
        generate(source, output, provenance, check=True)
    generate(source, output, provenance)
    after = json.loads((output / "catalog.json").read_bytes())
    assert before["machine_identity"] != after["machine_identity"]
    assert before["artifacts"] != after["artifacts"]


def test_crlf_is_equivalent_for_machine_and_prose_identity() -> None:
    original = parse_wire(SOURCE.read_bytes())
    changed = parse_wire(SOURCE.read_bytes().replace(b"\n", b"\r\n"))
    assert changed.machine_identity == original.machine_identity
    assert changed.prose_projection == original.prose_projection
    assert changed.file_sha256 != original.file_sha256
    assert changed.provenance_digest != original.provenance_digest


@pytest.mark.parametrize(
    ("source_id", "mutator"),
    [
        ("schema.action-descriptor.v1", lambda block: block.update(kind="unknown") or block),
        ("catalog.s04.v1", lambda block: block.update(contract_version="1.1") or block),
        (
            "catalog.s04.v1",
            lambda block: block["payload"].update(vector_version="0.10.0") or block,
        ),
        (
            "catalog.s04.v1",
            lambda block: block["payload"].update(reader_minor=9_007_199_254_740_992) or block,
        ),
        (
            "schema.action-descriptor.v1",
            lambda block: block["payload"].update(artifact="json-schema/problem.json") or block,
        ),
    ],
)
def test_machine_inventory_and_version_conflicts_fail_closed(source_id: str, mutator) -> None:
    changed = _rewrite_block(SOURCE.read_text(encoding="utf-8"), source_id, mutator)
    with pytest.raises(ContractError):
        parse_wire_text(changed)


def test_missing_required_schema_and_vector_fail_closed() -> None:
    with pytest.raises(ContractError, match="schema collection is incomplete"):
        parse_wire_text(_remove_block(SOURCE.read_text(encoding="utf-8"), "schema.problem.v1"))
    with pytest.raises(ContractError, match="vector collection is incomplete"):
        parse_wire_text(_remove_block(SOURCE.read_text(encoding="utf-8"), "vectors.jcs.v1"))


def test_duplicate_source_path_vector_and_registry_fail_closed() -> None:
    source = SOURCE.read_text(encoding="utf-8")
    duplicate_source = source.replace('"source_id": "schema.action-descriptor.v1"', '"source_id": "catalog.s04.v1"', 1)
    with pytest.raises(ContractError, match="duplicate source_id"):
        parse_wire_text(duplicate_source)

    def duplicate_vector(block: dict) -> dict:
        vectors = block["payload"]["vectors"]
        vectors[1]["vector_id"] = vectors[0]["vector_id"]
        return block

    with pytest.raises(ContractError, match="duplicate vector ID"):
        parse_wire_text(_rewrite_block(source, "vectors.jcs.v1", duplicate_vector))

    catalog_block = json.loads("\n".join(source.splitlines()[_find_block(source.splitlines(), "catalog.s04.v1")[0] + 1 : _find_block(source.splitlines(), "catalog.s04.v1")[1]]))
    with pytest.raises(ContractError, match="exactly one catalog"):
        parse_wire_text(
            _rewrite_block(
                source,
                "schema.action-descriptor.v1",
                lambda block: {**catalog_block, "source_id": "catalog.extra.v1"},
            )
        )


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda text: text.replace("```foundation-contract\n", "``` foundation-contract\n", 1), "ambiguous machine fence"),
        (
            lambda text: text.replace(
                '```foundation-contract\n{\n',
                '```foundation-contract\n```foundation-contract\n{\n',
                1,
            ),
            "nested or ambiguous fence",
        ),
        (
            lambda text: text.replace('  "source_id": "catalog.s04.v1",', '  "source_id": "catalog.s04.v1",\n  "source_id": "duplicate",', 1),
            "duplicate object key",
        ),
    ],
)
def test_fence_json_duplicate_and_unclosed_fail_closed(mutate, message: str) -> None:
    with pytest.raises(ContractError, match=message):
        parse_wire_text(mutate(SOURCE.read_text(encoding="utf-8")))


def test_unclosed_machine_fence_fails_closed() -> None:
    lines = SOURCE.read_text(encoding="utf-8").splitlines()
    start, end = _find_block(lines, "vectors.http-events.v1")
    lines.pop(end)
    with pytest.raises(ContractError, match="unclosed"):
        parse_wire_text("\n".join(lines) + "\n")


def test_utf8_bom_nul_and_illegal_unicode_fail_closed() -> None:
    raw = SOURCE.read_bytes()
    for value in (b"\xef\xbb\xbf" + raw, raw.replace(b"\n", b"\x00\n", 1), b"\xff" + raw[1:]):
        with pytest.raises(ContractError):
            parse_wire(value)

    def lone_surrogate(block: dict) -> dict:
        block["payload"]["uncovered"][0] = "\ud800"
        return block

    changed = _rewrite_block(SOURCE.read_text(encoding="utf-8"), "catalog.s04.v1", lone_surrogate)
    with pytest.raises(ContractError, match="illegal Unicode scalar"):
        parse_wire_text(changed)


def test_generation_profile_missing_unknown_and_tampered_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(ContractError, match="missing or unreadable"):
        load_generation_profile(tmp_path / "missing.json")
    profile = json.loads((REPO_ROOT / "contract/src/foundation_contract/generation-profile.json").read_text())
    unknown = tmp_path / "unknown.json"
    profile["profile_version"] = "9.9.9"
    unknown.write_text(json.dumps(profile))
    with pytest.raises(ContractError, match="unknown generation profile version"):
        load_generation_profile(unknown)
    profile["profile_version"] = "1.0.0"
    profile["abi"]["catalog_version"] = "9.9.9"
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(profile))
    with pytest.raises(ContractError, match="generation profile digest mismatch"):
        load_generation_profile(tampered)


def test_generate_and_validate_fail_when_generation_profile_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(generator_module, "GENERATION_PROFILE_PATH", tmp_path / "missing.json")
    with pytest.raises(ContractError, match="missing or unreadable"):
        generator_module.generate(SOURCE, tmp_path / "generated", tmp_path / "prov.json", check=True)
    with pytest.raises(ContractError, match="missing or unreadable"):
        generator_module.validate_catalog(CATALOG, SOURCE, PROVENANCE)


def test_validator_rejects_legacy_fields_missing_and_tampered_sidecar(tmp_path: Path) -> None:
    validate_catalog(CATALOG, SOURCE, PROVENANCE)

    catalog = json.loads(CATALOG.read_text())
    for field, value in (
        ("catalog_digest", "sha256:" + "0" * 64),
        ("source", {"path": catalog["source"]["path"], "sha256": RAW_FILE_SHA256}),
    ):
        changed = tmp_path / f"catalog-{field}.json"
        changed.write_text(json.dumps({**catalog, field: value}))
        with pytest.raises(ContractError, match="forbidden legacy|source.sha256"):
            validate_catalog(changed, SOURCE, PROVENANCE)

    missing = tmp_path / "missing-provenance.json"
    with pytest.raises(ContractError, match="missing or unreadable"):
        validate_catalog(CATALOG, SOURCE, missing)

    tampered = tmp_path / "tampered-provenance.json"
    sidecar = json.loads(PROVENANCE.read_text())
    sidecar["blocks"][0]["block_digest"] = "sha256:" + "0" * 64
    tampered.write_text(json.dumps(sidecar))
    with pytest.raises(ContractError, match="provenance|differs"):
        validate_catalog(CATALOG, SOURCE, tampered)

    unknown = tmp_path / "unknown-profile.json"
    changed_profile = {**catalog, "generation_profile": {**catalog["generation_profile"], "profile_version": "9.9.9"}}
    unknown.write_text(json.dumps(changed_profile))
    with pytest.raises(ContractError, match="generation_profile"):
        validate_catalog(unknown, SOURCE, PROVENANCE)
