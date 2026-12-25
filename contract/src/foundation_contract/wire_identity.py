from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from .errors import ContractError
from .jsonio import canonicalize, contains_unsafe_number, parse_json


MACHINE_MANIFEST_SCHEMA = "omni.foundation.machine-manifest.v1"
MACHINE_IDENTITY_ALGORITHM = "omni.foundation.catalog-machine-identity.v1"
BLOCK_DIGEST_DOMAIN = "omni.foundation.machine-block.v1"
PROSE_PROJECTION_ALGORITHM = "omni.foundation.wire-prose-projection.v1"
PROVENANCE_SCHEMA = "omni.foundation.wire-source-provenance.v1"
PROVENANCE_DIGEST_DOMAIN = "omni.foundation.wire-provenance.v1"
CONTRACT_VERSION = "1.0"
BEGIN_MARKER = "<!-- BEGIN GENERATED: foundation-contract -->"
END_MARKER = "<!-- END GENERATED: foundation-contract -->"
MACHINE_OPENER = "```foundation-contract"
MACHINE_CLOSER = "```"

MAX_SOURCE_BYTES = 32 * 1024 * 1024
MAX_BLOCK_BYTES = 4 * 1024 * 1024
MAX_MACHINE_BLOCKS = 256
MAX_SOURCE_ID_BYTES = 256

KNOWN_KINDS = frozenset(
    {
        "catalog",
        "json-schema",
        "vectors",
        "inventory-vectors",
        "problem-mapping",
        "policy-operation-registry",
    }
)
REQUIRED_SCHEMA_SOURCE_IDS = frozenset(
    {
        "schema.problem.v1",
        "schema.manifest.v1",
        "schema.workload-registration-descriptor.v1",
        "schema.workload-registration-descriptor-preimage.v1",
        "schema.policy-operation-request.v1",
        "schema.policy-operation-result.v1",
        "schema.policy-bundle-validation-context.v1",
        "schema.policy-provenance-proof.v1",
    }
)
REQUIRED_VECTOR_SOURCE_IDS = frozenset(
    {
        "vectors.manifest.v1",
        "vectors.policy.v1",
        "vectors.snapshot.v1",
        "vectors.http-events.v1",
        "vectors.context-envelope.v1",
        "vectors.registration-facts.v1",
        "vectors.problem.v1",
        "vectors.jcs.v1",
        "vectors.compatibility.v1",
        "vectors.identity-context.v1",
        "vectors.fence-approval.v1",
        "vectors.workload-registration.v1",
        "vectors.workload-registration-jws.v1",
    }
)

_FENCE = re.compile(r"^( {0,3})(`{3,}|~{3,})(.*)$", re.ASCII)
_SEMVER = re.compile(r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$", re.ASCII)


def _invalid(message: str) -> ContractError:
    return ContractError("invalid_request", message)


def _digest(domain: str, value: Any) -> str:
    raw = domain.encode("ascii") + b"\x00" + canonicalize(value)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class MachineBlock:
    source_id: str
    kind: str
    contract_version: str
    payload: dict[str, Any]
    block: dict[str, Any]
    start_line: int
    end_line: int
    block_digest: str


@dataclass(frozen=True)
class WireIdentity:
    source_path: str
    file_sha256: str
    machine_identity: dict[str, str]
    prose_projection: dict[str, str]
    provenance_digest: str
    provenance: dict[str, Any]
    blocks: tuple[MachineBlock, ...]
    normalized_source: str


@dataclass(frozen=True)
class _Span:
    start: int
    end: int
    source_id: str


def _decode_source(raw: bytes) -> tuple[str, list[str], bool]:
    if len(raw) > MAX_SOURCE_BYTES:
        raise _invalid("Wire source exceeds the byte limit")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise _invalid("UTF-8 BOM is forbidden in Wire")
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise _invalid("Wire is not strict UTF-8") from error
    if "\x00" in decoded:
        raise _invalid("NUL is forbidden in Wire")
    if any(0xD800 <= ord(character) <= 0xDFFF for character in decoded):
        raise _invalid("lone UTF-16 surrogate is forbidden in Wire")
    without_crlf = decoded.replace("\r\n", "")
    if "\r" in without_crlf:
        raise _invalid("isolated CR is forbidden in Wire")
    normalized = decoded.replace("\r\n", "\n")
    ends_with_newline = normalized.endswith("\n")
    body = normalized[:-1] if ends_with_newline else normalized
    lines = body.split("\n")
    return normalized, lines, ends_with_newline


def _fence(line: str) -> tuple[str, int, str, int] | None:
    match = _FENCE.fullmatch(line)
    if match is None:
        return None
    indent, marker, suffix = match.groups()
    return marker[0], len(marker), suffix, len(indent)


def _machine_like(line: str) -> bool:
    parsed = _fence(line)
    if parsed is None:
        return False
    _, _, suffix, _ = parsed
    folded = suffix.strip().lower().replace("_", "-")
    return "foundation-contract" in folded or "foundation-contract" in line.strip().lower()


def _parse_block(raw: bytes, start_line: int, end_line: int) -> MachineBlock:
    if len(raw) > MAX_BLOCK_BYTES:
        raise _invalid(f"machine block exceeds the byte limit at line {start_line}")
    if contains_unsafe_number(raw):
        raise _invalid(f"machine block contains an unsafe JSON number at line {start_line}")
    block = parse_json(raw)
    if not isinstance(block, dict):
        raise _invalid(f"machine block at line {start_line} is not an object")
    if set(block) != {"source_id", "contract_version", "kind", "payload"}:
        raise _invalid(f"machine block at line {start_line} has an invalid top-level key set")
    source_id = block["source_id"]
    kind = block["kind"]
    contract_version = block["contract_version"]
    payload = block["payload"]
    if not isinstance(source_id, str) or not source_id:
        raise _invalid(f"invalid source_id at line {start_line}")
    if len(source_id.encode("utf-8")) > MAX_SOURCE_ID_BYTES:
        raise _invalid(f"source_id exceeds the UTF-8 byte limit at line {start_line}")
    if kind not in KNOWN_KINDS:
        raise _invalid(f"unknown machine block kind at line {start_line}: {kind!r}")
    if contract_version != CONTRACT_VERSION:
        raise _invalid(f"unsupported contract_version at {source_id}: {contract_version!r}")
    if not isinstance(payload, dict):
        raise _invalid(f"payload is not an object: {source_id}")
    return MachineBlock(
        source_id=source_id,
        kind=kind,
        contract_version=contract_version,
        payload=payload,
        block=block,
        start_line=start_line,
        end_line=end_line,
        block_digest=_digest(BLOCK_DIGEST_DOMAIN, block),
    )


def _canonical_source_path(value: Any) -> str:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise _invalid("catalog source_path must be a canonical relative POSIX path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or value != path.as_posix():
        raise _invalid("catalog source_path must be a canonical relative POSIX path")
    return value


def _validate_artifact_path(value: Any, source_id: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise _invalid(f"invalid artifact path in {source_id}")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or value != path.as_posix():
        raise _invalid(f"non-canonical artifact path in {source_id}")
    return value


def _validate_inventory(blocks: list[MachineBlock]) -> None:
    if len(blocks) > MAX_MACHINE_BLOCKS:
        raise _invalid("Wire contains too many machine blocks")
    seen_source_ids: set[str] = set()
    seen_artifact_paths: set[str] = {"openapi/foundation.json"}
    seen_vector_ids: set[str] = set()
    catalogs: list[MachineBlock] = []
    registries: list[MachineBlock] = []
    schema_ids: set[str] = set()
    vector_ids: set[str] = set()
    for block in blocks:
        if block.source_id in seen_source_ids:
            raise _invalid(f"duplicate source_id: {block.source_id}")
        seen_source_ids.add(block.source_id)
        payload = block.payload
        if block.kind == "catalog":
            catalogs.append(block)
            source_path = _canonical_source_path(payload.get("source_path"))
            versions = tuple(payload.get(field) for field in ("catalog_version", "schema_version", "vector_version"))
            if not all(isinstance(value, str) and _SEMVER.fullmatch(value) for value in versions):
                raise _invalid("catalog versions must be SemVer strings")
            if len(set(versions)) != 1:
                raise _invalid(f"catalog/schema/vector version conflict: {versions!r}")
            reader_minor = payload.get("reader_minor")
            if isinstance(reader_minor, bool) or not isinstance(reader_minor, int) or reader_minor < 0:
                raise _invalid("catalog reader_minor must be a non-negative integer")
            if not source_path:
                raise _invalid("catalog source_path is required")
        elif block.kind == "policy-operation-registry":
            registries.append(block)
        elif block.kind == "json-schema":
            schema_ids.add(block.source_id)
            artifact = _validate_artifact_path(payload.get("artifact"), block.source_id)
            if artifact in seen_artifact_paths:
                raise _invalid(f"duplicate artifact path: {artifact}")
            seen_artifact_paths.add(artifact)
            if not isinstance(payload.get("name"), str) or not isinstance(payload.get("schema"), dict):
                raise _invalid(f"invalid JSON Schema payload: {block.source_id}")
        elif block.kind in {"vectors", "inventory-vectors"}:
            vector_ids.add(block.source_id)
            artifact = _validate_artifact_path(payload.get("artifact"), block.source_id)
            if artifact in seen_artifact_paths:
                raise _invalid(f"duplicate artifact path: {artifact}")
            seen_artifact_paths.add(artifact)
            vectors = payload.get("vectors")
            if not isinstance(vectors, list):
                raise _invalid(f"vector payload must contain a vectors array: {block.source_id}")
            for vector in vectors:
                if not isinstance(vector, dict):
                    raise _invalid(f"vector entry must be an object: {block.source_id}")
                vector_id = vector.get("vector_id")
                if not isinstance(vector_id, str) or not vector_id:
                    raise _invalid(f"vector entry lacks vector_id: {block.source_id}")
                if vector_id in seen_vector_ids:
                    raise _invalid(f"duplicate vector ID: {vector_id}")
                seen_vector_ids.add(vector_id)
        elif block.kind == "problem-mapping":
            errors = payload.get("errors")
            if not isinstance(errors, list) or not errors:
                raise _invalid("Problem mapping block must contain a non-empty errors array")
    if len(catalogs) != 1:
        raise _invalid(f"exactly one catalog machine block is required, got {len(catalogs)}")
    if len(registries) != 1:
        raise _invalid(f"exactly one policy-operation-registry machine block is required, got {len(registries)}")
    missing_schemas = sorted(REQUIRED_SCHEMA_SOURCE_IDS - schema_ids)
    if missing_schemas:
        raise _invalid(f"the machine schema collection is incomplete: {missing_schemas}")
    missing_vectors = sorted(REQUIRED_VECTOR_SOURCE_IDS - vector_ids)
    if missing_vectors:
        raise _invalid(f"the machine vector collection is incomplete: {missing_vectors}")
    if len(blocks) < len(REQUIRED_SCHEMA_SOURCE_IDS) + len(REQUIRED_VECTOR_SOURCE_IDS) + 4:
        raise _invalid("the Wire machine inventory is incomplete")


def _marker_positions(lines: list[str]) -> tuple[int, int]:
    begins = [index for index, line in enumerate(lines) if line == BEGIN_MARKER]
    ends = [index for index, line in enumerate(lines) if line == END_MARKER]
    if len(begins) != 1 or len(ends) != 1:
        raise _invalid("exactly one generated-fragment marker pair is required")
    if begins[0] >= ends[0]:
        raise _invalid("generated-fragment marker pair is reversed")
    return begins[0], ends[0]


def parse_wire(raw: bytes, *, expected_source_path: str | None = None) -> WireIdentity:
    normalized, lines, ends_with_newline = _decode_source(raw)
    blocks: list[MachineBlock] = []
    machine_spans: list[_Span] = []
    other_fence_ranges: list[tuple[int, int]] = []
    state = "outside"
    other_marker = ""
    other_count = 0
    other_start = -1
    machine_start = -1
    machine_payload_lines: list[str] = []
    for index, line in enumerate(lines):
        if state == "outside":
            if line == MACHINE_OPENER:
                if len(blocks) >= MAX_MACHINE_BLOCKS:
                    raise _invalid("Wire contains too many machine blocks")
                state = "machine"
                machine_start = index
                machine_payload_lines = []
                continue
            parsed = _fence(line)
            if parsed is not None:
                if _machine_like(line):
                    raise _invalid(f"ambiguous machine fence at line {index + 1}")
                other_marker, other_count, _, _ = parsed
                other_start = index
                state = "other"
            continue
        if state == "machine":
            if line == MACHINE_CLOSER:
                raw_block = "\n".join(machine_payload_lines).encode("utf-8")
                block = _parse_block(raw_block, machine_start + 1, index + 1)
                blocks.append(block)
                machine_spans.append(_Span(machine_start, index, block.source_id))
                state = "outside"
                machine_start = -1
                machine_payload_lines = []
                continue
            if _fence(line) is not None:
                raise _invalid(f"nested or ambiguous fence inside machine block at line {index + 1}")
            machine_payload_lines.append(line)
            continue
        # Inside an ordinary Markdown fence, a machine fence is forbidden.
        if _machine_like(line):
            raise _invalid(f"machine fence appears inside another fenced block at line {index + 1}")
        parsed = _fence(line)
        if parsed is not None:
            marker, count, suffix, _ = parsed
            if marker == other_marker and count >= other_count and not suffix.strip():
                other_fence_ranges.append((other_start, index))
                state = "outside"
                other_start = -1
    if state == "machine":
        raise _invalid(f"unclosed foundation-contract fence at line {machine_start + 1}")
    if state == "other":
        raise _invalid(f"unclosed ordinary fenced block at line {other_start + 1}")

    _validate_inventory(blocks)
    begin, end = _marker_positions(lines)
    for other_start, other_end in other_fence_ranges:
        if other_start <= begin <= other_end or other_start <= end <= other_end:
            raise _invalid("generated-fragment marker appears inside another fenced block")
    for span in machine_spans:
        if span.start <= begin <= span.end or span.start <= end <= span.end:
            raise _invalid("generated-fragment marker overlaps a machine block")
        if begin <= span.start <= end or begin <= span.end <= end:
            raise _invalid("machine block overlaps the generated fragment")

    catalog = next(block for block in blocks if block.kind == "catalog")
    source_path = _canonical_source_path(catalog.payload.get("source_path"))
    if expected_source_path is not None and source_path != expected_source_path:
        raise _invalid("catalog source_path differs from expected source path")

    sorted_blocks = sorted(blocks, key=lambda block: block.source_id.encode("utf-8"))
    manifest = {
        "manifest_schema": MACHINE_MANIFEST_SCHEMA,
        "blocks": [block.block for block in sorted_blocks],
    }
    machine_identity = {
        "algorithm": MACHINE_IDENTITY_ALGORITHM,
        "digest": _digest(MACHINE_IDENTITY_ALGORITHM, manifest),
    }

    edits: list[tuple[int, int, str]] = [
        (span.start, span.end, f'<foundation-contract source_id="{span.source_id}"/>')
        for span in machine_spans
    ]
    edits.append((begin, end, '<generated-fragment source_id="foundation-contract"/>'))
    edits.sort(key=lambda item: item[0])
    projected_lines: list[str] = []
    cursor = 0
    for start, stop, replacement in edits:
        if start < cursor:
            raise _invalid("machine blocks overlap in Wire")
        projected_lines.extend(lines[cursor:start])
        projected_lines.append(replacement)
        cursor = stop + 1
    projected_lines.extend(lines[cursor:])
    prose_text = "\n".join(projected_lines) + ("\n" if ends_with_newline else "")
    prose_digest = _digest(PROSE_PROJECTION_ALGORITHM, prose_text)
    prose_projection = {
        "algorithm": PROSE_PROJECTION_ALGORITHM,
        "digest": prose_digest,
    }

    inventory = [
        {
            "source_id": block.source_id,
            "kind": block.kind,
            "contract_version": block.contract_version,
            "start_line": block.start_line,
            "end_line": block.end_line,
            "block_digest": block.block_digest,
        }
        for block in sorted_blocks
    ]
    provenance_body = {
        "schema": PROVENANCE_SCHEMA,
        "machine_identity": machine_identity,
        "source": {
            "path": source_path,
            "file_sha256": hashlib.sha256(raw).hexdigest(),
        },
        "prose_projection": prose_projection,
        "blocks": inventory,
    }
    provenance_digest = _digest(PROVENANCE_DIGEST_DOMAIN, provenance_body)
    provenance = {
        **provenance_body,
        "provenance_digest": provenance_digest,
        "summary": {
            "line_count": len(lines),
            "machine_block_count": len(blocks),
            "prose_projection_bytes": len(prose_text.encode("utf-8")),
        },
    }
    return WireIdentity(
        source_path=source_path,
        file_sha256=provenance_body["source"]["file_sha256"],
        machine_identity=machine_identity,
        prose_projection=prose_projection,
        provenance_digest=provenance_digest,
        provenance=provenance,
        blocks=tuple(blocks),
        normalized_source=normalized,
    )


def parse_wire_text(source: str, *, expected_source_path: str | None = None) -> WireIdentity:
    try:
        raw = source.encode("utf-8")
    except UnicodeEncodeError as error:
        raise _invalid("Wire contains an illegal Unicode scalar") from error
    return parse_wire(raw, expected_source_path=expected_source_path)


def validate_provenance_document(document: Any, identity: WireIdentity) -> None:
    if not isinstance(document, dict):
        raise _invalid("provenance sidecar must be an object")
    required = {
        "schema",
        "machine_identity",
        "source",
        "prose_projection",
        "blocks",
        "provenance_digest",
        "summary",
    }
    if set(document) != required:
        raise _invalid("provenance sidecar has missing or unknown fields")
    body = {key: document[key] for key in required - {"provenance_digest", "summary"}}
    actual = _digest(PROVENANCE_DIGEST_DOMAIN, body)
    if document["provenance_digest"] != actual:
        raise _invalid("provenance_digest does not match the sidecar body")
    if canonicalize(document) != canonicalize(identity.provenance):
        raise _invalid("provenance sidecar differs from the recomputed Wire provenance")
