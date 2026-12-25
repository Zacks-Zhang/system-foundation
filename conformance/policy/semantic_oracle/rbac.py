from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

from .canonical import canonical_bytes, domain_digest
from .errors import OracleError
from .jsonio import StrictJsonError, strict_json_loads
from .reference import (
    FeatureCatalog,
    _object,
    _revision,
    _time,
    derive_policy_expr_feature_trace,
    load_feature_catalog,
    validate_data_scope,
    validate_policy_expr,
    validate_policy_scope,
)

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[2]
ARRAY_ORDER_MANIFEST_PATH = HERE / "array-order.json"
ARRAY_ORDER_SCHEMA_PATH = HERE / "array-order.schema.json"
ARRAY_ORDER_PROVENANCE_PATH = HERE / "array-order-provenance.json"
ARRAY_ORDER_PROVENANCE_SCHEMA = "omni.foundation.test-only.rbac-array-order-provenance.v1"
ARRAY_ORDER_PROVENANCE_DOMAIN = "omni.foundation.rbac-array-order-provenance.v1"
MACHINE_IDENTITY_ALGORITHM = "omni.foundation.catalog-machine-identity.v1"

POLICY_FRAGMENT_DOMAIN = "omni.foundation.policy-fragment.v1"
POLICY_SOURCE_DOMAIN = "omni.foundation.policy-source.v1"
POLICY_BUNDLE_DOMAIN = "omni.foundation.policy-bundle.v1"
POLICY_COMPOSITION_DOMAIN = "omni.foundation.policy-composition.v1"
MANIFEST_SET_DOMAIN = "omni.foundation.manifest-set.v1"
EFFECTIVE_ACTION_DESCRIPTOR_DOMAIN = "omni.foundation.effective-action-descriptor.v1"
RBAC_INPUT_DOMAIN = "omni.foundation.rbac-input.v1"
RBAC_RULE_ID_DOMAIN = "omni.foundation.rbac-rule-id.v1"
RBAC_STRUCTURE_DEPTH_BUDGET = 24
RBAC_STRUCTURE_CONTAINER_BUDGET = 16384
RBAC_MAX_ROLE_PERMISSIONS = 1024
RBAC_MAX_RULES = 4096
RBAC_STATES = frozenset({"ACTIVE", "DISABLED", "REVOKED"})
RBAC_PRINCIPAL_KINDS = frozenset(
    {"PRINCIPAL_DIGEST", "USER_ID", "MEMBERSHIP_ID", "ORG_UNIT_ID"}
)
RULE_ORIGINS = frozenset({"DIRECT", "ROLE_BINDING"})
RULE_EFFECTS = frozenset({"ALLOW", "DENY", "APPROVAL_REQUIRED"})
ACTION_CATEGORIES = (
    "PUBLIC_NONSECURITY",
    "LOCAL_READ",
    "LOCAL_WRITE",
    "FRESH_SENSITIVE",
    "CRITICAL_APPROVAL",
)
ACTION_CATEGORY_RANK = {
    category: rank for rank, category in enumerate(ACTION_CATEGORIES)
}
MAX_DURATION_MS = 300_000
ACTION_URN = re.compile(
    r"urn:omni:action:(?:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*|"
    r"tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*):"
    r"[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*",
    re.ASCII,
)
RESOURCE_TYPE = re.compile(
    r"urn:omni:resource:(?:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*|"
    r"tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*):"
    r"[a-z][a-z0-9-]{0,62}(?:/[a-z][a-z0-9-]{0,62}){0,7}",
    re.ASCII,
)
FIELD_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}", re.ASCII)
FEATURE_NAME = re.compile(r"[a-z][a-z0-9._-]{0,127}", re.ASCII)
ID = re.compile(r"[a-z][a-z0-9_-]{0,127}", re.ASCII)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
CAPABILITY_URN = re.compile(
    r"urn:omni:capability:(?:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*|"
    r"tenant-[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*):"
    r"[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})*",
    re.ASCII,
)
JWS = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", re.ASCII)

_ACTION_SORT_KEYS = {
    "PRESERVE_ORDER": None,
    "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES": None,
    "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY": None,
    "REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES": "RFC8785_UTF8_BYTES",
    "SORT_AND_DEDUPE": "RFC8785_UTF8_BYTES",
    "SORT_AND_REJECT_DUPLICATE_VALUES": "RFC8785_UTF8_BYTES",
    "SORT_AND_REJECT_DUPLICATE_IDENTITY": "RFC8785_UTF8_BYTES",
    "SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE": "SCOPE_PRECEDENCE",
}
_VALUE_UNIQUE_ACTIONS = {
    "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES",
    "REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES",
    "SORT_AND_REJECT_DUPLICATE_VALUES",
}
_IDENTITY_UNIQUE_ACTIONS = {
    "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY",
    "SORT_AND_REJECT_DUPLICATE_IDENTITY",
}


@dataclass(frozen=True)
class ArrayObservation:
    semantic_owner: str
    json_path: str
    parent: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ArrayOrderContract:
    arrays: tuple[Mapping[str, Any], ...]
    arrays_by_id: Mapping[str, Mapping[str, Any]]
    digest_projections: tuple[Mapping[str, Any], ...]

    def select(self, observation: ArrayObservation) -> Mapping[str, Any]:
        candidates = [
            rule
            for rule in self.arrays
            if rule["semantic_owner"] == observation.semantic_owner
            and rule["json_path"] == observation.json_path
            and _selector_matches(rule["selector"], observation.parent)
        ]
        if len(candidates) != 1:
            code = "unknown_array_path" if not candidates else "ambiguous_array_path"
            raise _fail(
                f"{code}: {observation.semantic_owner}: {observation.json_path}"
            )
        return candidates[0]

    def by_id(self, path_id: str) -> Mapping[str, Any]:
        if not isinstance(path_id, str) or path_id not in self.arrays_by_id:
            raise _fail(f"unknown_array_path: {path_id}")
        return self.arrays_by_id[path_id]


@dataclass(frozen=True)
class RbacCompilation:
    projection: dict[str, Any]
    fragment: dict[str, Any]
    fragment_digest: str
    rbac_input_digest: str
    normalized_input: dict[str, Any]


def _fail(message: str, code: str = "invalid_request") -> OracleError:
    return OracleError(code, message)


def _contract_fail(message: str) -> OracleError:
    return _fail(message, "integrity_error")


def _closed_object(
    value: Any,
    required: set[str],
    label: str,
    *,
    optional: set[str] | None = None,
) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise _fail(f"{label} must be an object")
    allowed = required | (optional or set())
    unknown = set(value) - allowed
    if unknown:
        raise _fail(f"{label} contains unknown fields {sorted(unknown)}")
    missing = required - set(value)
    if missing:
        raise _fail(f"{label} is missing {sorted(missing)}")
    return value


def _require_list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise _fail(f"{label} must be an array")
    return value


def _selector_matches(selector: Mapping[str, Any], parent: Mapping[str, Any]) -> bool:
    kind = selector.get("kind")
    if kind == "NONE":
        return True
    if kind in {"PROPERTY_IN", "PARENT_PROPERTY_IN"}:
        property_name = selector.get("property")
        if not isinstance(property_name, str):
            raise _contract_fail("array-order selector has no property")
        return parent.get(property_name) in selector.get("values", [])
    raise _contract_fail(f"unknown array-order selector: {kind}")


def _validate_contract_integrity(manifest: Mapping[str, Any]) -> None:
    try:
        rules = manifest["arrays"]
        projections = manifest["digest_projections"]
        path_ids = [rule["path_id"] for rule in rules]
        path_id_set = set(path_ids)
        if len(path_ids) != len(path_id_set):
            raise _contract_fail(
                "array-order manifest contains duplicate path_id values"
            )
        json_paths = [rule["json_path"] for rule in rules]
        if len(json_paths) != len(set(json_paths)):
            raise _contract_fail(
                "array-order manifest contains duplicate json_path values"
            )

        coverage = manifest["coverage"]
        ordered = sum(rule["classification"] == "ORDERED_PRESERVE" for rule in rules)
        unordered = sum(rule["classification"] == "UNORDERED_SORT" for rule in rules)
        if ordered + unordered != len(rules):
            raise _contract_fail(
                "array-order manifest contains an unknown classification"
            )
        if coverage != {
            "total": len(rules),
            "ordered": ordered,
            "unordered": unordered,
            "inventory_sha256": coverage["inventory_sha256"],
            "digest_projections": len(projections),
        }:
            raise _contract_fail(
                "array-order coverage counters do not match the inventory"
            )

        for rule in rules:
            action = rule["canonical_action"]
            if action not in _ACTION_SORT_KEYS:
                raise _contract_fail(f"unknown canonical action: {action}")
            if rule["sort_key"] != _ACTION_SORT_KEYS[action]:
                raise _contract_fail(
                    f"unknown action/sort pair: {action}/{rule['sort_key']}"
                )
            constraints = rule["constraints"]
            unique_by = constraints["unique_by"]
            if action in _VALUE_UNIQUE_ACTIONS and (
                not constraints["unique"] or unique_by is not None
            ):
                raise _contract_fail(
                    f"{rule['path_id']}: values-only uniqueness requires unique_by=null"
                )
            if action in _IDENTITY_UNIQUE_ACTIONS and (
                not constraints["unique"]
                or not isinstance(unique_by, str)
                or not unique_by
            ):
                raise _contract_fail(
                    f"{rule['path_id']}: identity uniqueness requires unique_by"
                )

        domains_by_path: dict[str, list[str]] = {path_id: [] for path_id in path_ids}
        projection_ids: set[str] = set()
        projection_domains: set[str] = set()
        for projection in projections:
            projection_id = projection["projection_id"]
            domain = projection["domain"]
            if projection_id in projection_ids or domain in projection_domains:
                raise _contract_fail("array-order manifest repeats a digest projection")
            projection_ids.add(projection_id)
            projection_domains.add(domain)
            included = projection["included_path_ids"]
            derived = projection["derived_path_ids"]
            if len(included) != len(set(included)) or len(derived) != len(set(derived)):
                raise _contract_fail(
                    f"{projection_id}: repeat within digest projection"
                )
            if set(included) & set(derived):
                raise _contract_fail(f"{projection_id}: overlapping digest members")
            unknown = (set(included) | set(derived)) - path_id_set
            if unknown:
                raise _contract_fail(
                    f"{projection_id}: missing projection path(s): {sorted(unknown)}"
                )
            for path_id in included + derived:
                domains_by_path[path_id].append(domain)
        for rule in rules:
            if list(rule["digest_domains"]) != domains_by_path[rule["path_id"]]:
                raise _contract_fail(
                    f"{rule['path_id']}: digest domain closure mismatch"
                )

        inventory = hashlib.sha256(
            canonical_bytes(
                {
                    "arrays": rules,
                    "digest_projections": projections,
                    "coverage_boundary": sorted(
                        manifest["coverage_boundary"]
                    ),
                }
            )
        ).hexdigest()
        if inventory != coverage["inventory_sha256"]:
            raise _contract_fail("array-order inventory digest differs")
        machine_identity = manifest["machine_identity"]
        if (
            not isinstance(machine_identity, dict)
            or set(machine_identity) != {"algorithm", "digest"}
            or machine_identity.get("algorithm") != MACHINE_IDENTITY_ALGORITHM
            or not isinstance(machine_identity.get("digest"), str)
            or DIGEST.fullmatch(machine_identity["digest"]) is None
        ):
            raise _contract_fail("array-order machine identity is invalid")
    except OracleError:
        raise
    except (KeyError, TypeError, ValueError, OSError) as error:
        raise _contract_fail(
            "array-order contract is structurally incomplete"
        ) from error


def _source_line_text(lines: str, wire_lines: Sequence[str]) -> str:
    try:
        start_text, separator, end_text = lines.partition("-")
        start = int(start_text)
        end = int(end_text) if separator else start
    except ValueError as error:
        raise _contract_fail(f"invalid source line range: {lines}") from error
    if start < 1 or end < start or end > len(wire_lines):
        raise _contract_fail(f"source line range is outside Wire: {lines}")
    return "\n".join(wire_lines[start - 1 : end])


def _minimal_source_range(lines: str, quote: str, wire_lines: Sequence[str]) -> str:
    start_text, separator, end_text = lines.partition("-")
    start = int(start_text)
    end = int(end_text) if separator else start
    candidates = [
        (candidate_end - candidate_start, candidate_start, candidate_end)
        for candidate_start in range(start, end + 1)
        for candidate_end in range(candidate_start, end + 1)
        if quote in "\n".join(wire_lines[candidate_start - 1 : candidate_end])
    ]
    if not candidates:
        raise _contract_fail("array-order provenance quote does not occur in its line range")
    _, minimal_start, minimal_end = min(candidates)
    return str(minimal_start) if minimal_start == minimal_end else f"{minimal_start}-{minimal_end}"


def _validate_provenance(manifest: Mapping[str, Any], provenance: Any) -> None:
    if not isinstance(provenance, dict):
        raise _contract_fail("array-order provenance must be an object")
    required = {
        "schema",
        "contract_version",
        "machine_identity",
        "source",
        "coverage_boundary",
        "inventory_sha256",
        "anchors",
        "provenance_digest",
    }
    if set(provenance) != required:
        raise _contract_fail("array-order provenance has missing or unknown fields")
    if provenance["schema"] != ARRAY_ORDER_PROVENANCE_SCHEMA:
        raise _contract_fail("array-order provenance schema is unknown")
    if provenance["contract_version"] != manifest["contract_version"]:
        raise _contract_fail("array-order provenance contract version differs")
    if provenance["machine_identity"] != manifest["machine_identity"]:
        raise _contract_fail("array-order provenance machine identity differs")
    if provenance["coverage_boundary"] != manifest["coverage_boundary"]:
        raise _contract_fail("array-order provenance coverage boundary differs")
    if provenance["inventory_sha256"] != manifest["coverage"]["inventory_sha256"]:
        raise _contract_fail("array-order provenance inventory digest differs")
    source = provenance["source"]
    if not isinstance(source, dict) or set(source) != {"document", "file_sha256", "baseline_commit"}:
        raise _contract_fail("array-order provenance source is invalid")
    document = source["document"]
    if not isinstance(document, str) or not document:
        raise _contract_fail("array-order provenance source document is missing")
    source_path = (REPOSITORY / document).resolve()
    if not source_path.is_relative_to(REPOSITORY.resolve()) or not source_path.is_file():
        raise _contract_fail("array-order provenance source is outside the repository")
    source_bytes = source_path.read_bytes()
    if source["file_sha256"] != hashlib.sha256(source_bytes).hexdigest():
        raise _contract_fail("array-order provenance source file hash differs from Wire")
    if not isinstance(source["baseline_commit"], str) or re.fullmatch(r"[0-9a-f]{40}", source["baseline_commit"]) is None:
        raise _contract_fail("array-order provenance baseline commit is invalid")
    wire_lines = source_bytes.decode("utf-8").splitlines()
    anchors = provenance["anchors"]
    if not isinstance(anchors, list) or not anchors:
        raise _contract_fail("array-order provenance anchors are missing")
    path_ids = [rule["path_id"] for rule in manifest["arrays"]]
    if len(anchors) != len(path_ids) or [item.get("path_id") for item in anchors if isinstance(item, dict)] != path_ids:
        raise _contract_fail("array-order provenance anchor set differs from manifest arrays")
    for anchor in anchors:
        if not isinstance(anchor, dict) or set(anchor) != {"path_id", "source_refs"}:
            raise _contract_fail("array-order provenance anchor shape is invalid")
        source_refs = anchor["source_refs"]
        if not isinstance(source_refs, list) or not source_refs:
            raise _contract_fail(f"{anchor['path_id']}: provenance source_refs are missing")
        for source_ref in source_refs:
            if not isinstance(source_ref, dict) or set(source_ref) != {"file", "lines", "quote", "quote_sha256"}:
                raise _contract_fail(f"{anchor['path_id']}: provenance source_ref is invalid")
            if source_ref["file"] != document:
                raise _contract_fail(f"{anchor['path_id']}: provenance source file differs")
            lines = source_ref["lines"]
            quote = source_ref["quote"]
            if not isinstance(lines, str) or not isinstance(quote, str) or not quote.strip():
                raise _contract_fail(f"{anchor['path_id']}: provenance quote is missing")
            if quote not in _source_line_text(lines, wire_lines):
                raise _contract_fail(f"{anchor['path_id']}: provenance quote differs from Wire")
            if lines != _minimal_source_range(lines, quote, wire_lines):
                raise _contract_fail(f"{anchor['path_id']}: provenance line range is not minimal")
            if source_ref["quote_sha256"] != hashlib.sha256(quote.encode("utf-8")).hexdigest():
                raise _contract_fail(f"{anchor['path_id']}: provenance quote hash differs")
    body = {key: value for key, value in provenance.items() if key != "provenance_digest"}
    if provenance["provenance_digest"] != domain_digest(ARRAY_ORDER_PROVENANCE_DOMAIN, body):
        raise _contract_fail("array-order provenance digest differs")


def load_array_order_contract(
    manifest_path: Path | None = None,
    schema_path: Path | None = None,
    provenance_path: Path | None = None,
) -> ArrayOrderContract:
    manifest_file = (manifest_path or ARRAY_ORDER_MANIFEST_PATH).resolve()
    schema_file = (schema_path or ARRAY_ORDER_SCHEMA_PATH).resolve()
    provenance_file = (provenance_path or ARRAY_ORDER_PROVENANCE_PATH).resolve()
    try:
        manifest = strict_json_loads(manifest_file.read_bytes())
        schema = strict_json_loads(schema_file.read_bytes())
        provenance = strict_json_loads(provenance_file.read_bytes())
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema).validate(manifest)
    except (OSError, StrictJsonError, SchemaError, ValidationError) as error:
        raise _contract_fail("array-order manifest/schema validation failed") from error
    if not isinstance(manifest, dict):
        raise _contract_fail("array-order manifest must be an object")
    _validate_contract_integrity(manifest)
    _validate_provenance(manifest, provenance)
    arrays = tuple(manifest["arrays"])
    projections = tuple(manifest["digest_projections"])
    return ArrayOrderContract(
        arrays=arrays,
        arrays_by_id={rule["path_id"]: rule for rule in arrays},
        digest_projections=projections,
    )


def _value_at(value: Any, dotted_path: str) -> Any:
    current = value
    for part in dotted_path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            raise _fail(f"invalid array item for identity key: {dotted_path}")
        current = current[part]
    return current


def _reject_duplicates(values: list[Any], unique_by: str | None) -> None:
    if unique_by is not None:
        keys = [
            canonical_bytes([_value_at(value, part) for part in unique_by.split(",")])
            for value in values
        ]
    else:
        keys = [canonical_bytes(value) for value in values]
    if len(keys) != len(set(keys)):
        raise _fail(f"duplicate_array_value: {unique_by or 'complete element'}")


def _check_length(rule: Mapping[str, Any], values: list[Any]) -> list[Any]:
    constraints = rule["constraints"]
    if len(values) < constraints["min_items"]:
        raise _fail(f"array_below_minimum: {rule['path_id']}")
    maximum = constraints["max_items"]
    if maximum is not None and len(values) > maximum:
        raise _fail(f"array_above_maximum: {rule['path_id']}")
    return values


def _check_ordered_guard(rule: Mapping[str, Any], values: list[Any]) -> None:
    guard = rule["guard"]
    if guard == "SCOPE_PRECEDENCE":
        precedence = {"GLOBAL": 0, "TENANT": 1, "CALLER": 2}
        ranks: list[int] = []
        for value in values:
            scope_type = _value_at(value, "scope.scope_type")
            if scope_type not in precedence:
                raise _fail(f"{rule['path_id']} contains an unknown scope type")
            ranks.append(precedence[scope_type])
        if ranks != sorted(ranks):
            raise _fail(f"{rule['path_id']} must use GLOBAL -> TENANT -> CALLER order")


def _normalize_selected_array(
    rule: Mapping[str, Any],
    values: Any,
) -> list[Any]:
    if not isinstance(values, list):
        raise _fail(f"{rule['path_id']} must be an array")
    action = rule["canonical_action"]
    constraints = rule["constraints"]
    normalized = list(values)
    if rule["classification"] == "ORDERED_PRESERVE":
        if action in {
            "PRESERVE_ORDER_REJECT_DUPLICATE_VALUES",
            "PRESERVE_ORDER_REJECT_DUPLICATE_IDENTITY",
        }:
            _reject_duplicates(normalized, constraints["unique_by"])
        _check_ordered_guard(rule, normalized)
        return _check_length(rule, normalized)

    if action == "REQUIRE_CANONICAL_ORDER_REJECT_DUPLICATE_VALUES":
        # The publisher must already have canonicalized this array. Verify the declared
        # bytes and return them as-is; sorting or deduplicating here would accept input
        # that the Contract implementations reject.
        keys = [canonical_bytes(value) for value in normalized]
        if keys != sorted(keys):
            raise _fail(f"array_not_canonically_sorted: {rule['path_id']}")
        if len(keys) != len(set(keys)):
            raise _fail("duplicate_array_value: complete element")
        return _check_length(rule, normalized)

    if rule["sort_key"] == "RFC8785_UTF8_BYTES":
        normalized.sort(key=canonical_bytes)
    elif rule["sort_key"] == "SCOPE_PRECEDENCE":
        precedence = {"GLOBAL": 0, "TENANT": 1, "CALLER": 2}
        try:
            normalized.sort(
                key=lambda item: (
                    precedence[_value_at(item, "scope.scope_type")],
                    canonical_bytes(item),
                )
            )
        except KeyError as error:
            raise _fail("array item has an unknown scope type") from error
    else:
        raise _fail(f"unknown sort_key: {rule['sort_key']}")

    if action == "SORT_AND_DEDUPE":
        deduplicated: list[Any] = []
        previous: bytes | None = None
        for value in normalized:
            key = canonical_bytes(value)
            if key != previous:
                deduplicated.append(value)
            previous = key
        normalized = deduplicated
        if constraints["unique_by"] is not None:
            _reject_duplicates(normalized, constraints["unique_by"])
    elif action in {
        "SORT_AND_REJECT_DUPLICATE_VALUES",
        "SORT_AND_REJECT_DUPLICATE_IDENTITY",
        "SORT_BY_SCOPE_PRECEDENCE_REJECT_DUPLICATE_SCOPE",
    }:
        unique_by = (
            "scope.scope_key"
            if action.endswith("DUPLICATE_SCOPE")
            else constraints["unique_by"]
        )
        _reject_duplicates(normalized, unique_by)
    else:
        raise _fail(f"unknown canonical action: {action}")
    return _check_length(rule, normalized)


def normalize_array(
    contract: ArrayOrderContract,
    observation: ArrayObservation,
    values: Any,
) -> list[Any]:
    return _normalize_selected_array(contract.select(observation), values)


def normalize_array_path(
    contract: ArrayOrderContract,
    path_id: str,
    values: Any,
    *,
    parent: Mapping[str, Any] | None = None,
) -> list[Any]:
    rule = contract.by_id(path_id)
    if not _selector_matches(rule["selector"], parent or {}):
        raise _fail(f"array selector mismatch: {path_id}")
    return _normalize_selected_array(rule, values)


def _preflight_structure(value: Any) -> None:
    if not isinstance(value, (dict, list)):
        return
    stack: list[tuple[Any, int]] = [(value, 0)]
    seen: set[int] = set()
    containers = 0
    while stack:
        node, depth = stack.pop()
        if depth > RBAC_STRUCTURE_DEPTH_BUDGET:
            raise _fail("RBAC input exceeds the raw container depth budget")
        if not isinstance(node, (dict, list)):
            continue
        identity = id(node)
        if identity in seen:
            raise _fail("RBAC input contains a repeated or cyclic container")
        seen.add(identity)
        containers += 1
        if containers > RBAC_STRUCTURE_CONTAINER_BUDGET:
            raise _fail("RBAC input exceeds the raw container node budget")
        children = node.items() if isinstance(node, dict) else enumerate(node)
        for _, child in children:
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1))


def _id(value: Any, label: str) -> str:
    if not isinstance(value, str) or ID.fullmatch(value) is None:
        raise _fail(f"{label} is invalid")
    return value


def _state(value: Any, label: str) -> str:
    if not isinstance(value, str) or value not in RBAC_STATES:
        raise _fail(f"{label} is not a supported RBAC state")
    return value


def _optional_id(value: Any, label: str) -> str | None:
    return None if value is None else _id(value, label)


def _optional_revision(value: Any, label: str) -> str | None:
    return None if value is None else _revision(value)


def _digest(value: Any, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 71
        or DIGEST.fullmatch(value) is None
    ):
        raise _fail(f"{label} is invalid")
    return value


def _duration_ms(value: Any, label: str) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 0 <= value <= MAX_DURATION_MS
    ):
        raise _fail(f"{label} must be an integer from 0 through {MAX_DURATION_MS}")
    return value


def _normalize_feature_values(
    contract: ArrayOrderContract,
    path_id: str,
    value: Any,
    catalog: FeatureCatalog,
    label: str,
) -> list[str]:
    values = normalize_array_path(contract, path_id, value)
    for feature in values:
        if (
            not isinstance(feature, str)
            or FEATURE_NAME.fullmatch(feature) is None
            or feature not in catalog.supported_features
        ):
            raise _fail(f"{label} contains an invalid or unavailable feature")
    return values


def _nullable_time(value: Any, label: str) -> datetime | None:
    return None if value is None else _time(value, label)


def _validate_interval(
    not_before: Any,
    expires_at: Any,
    label: str,
) -> tuple[str | None, str | None]:
    start = _nullable_time(not_before, f"{label}.not_before")
    end = _nullable_time(expires_at, f"{label}.expires_at")
    if start is not None and end is not None and start >= end:
        raise _fail(f"{label} validity interval is empty")
    return not_before, expires_at


def _effective(
    evaluated_at: datetime,
    not_before: str | None,
    expires_at: str | None,
) -> bool:
    start = _nullable_time(not_before, "not_before")
    end = _nullable_time(expires_at, "expires_at")
    return (start is None or start <= evaluated_at) and (
        end is None or evaluated_at < end
    )


def _ordered_strings(
    contract: ArrayOrderContract,
    path_id: str,
    value: Any,
    pattern: re.Pattern[str],
    label: str,
) -> list[str]:
    values = normalize_array_path(contract, path_id, value)
    for item in values:
        if (
            not isinstance(item, str)
            or len(item.encode("utf-8")) > 512
            or pattern.fullmatch(item) is None
        ):
            raise _fail(f"{label} contains an invalid value")
    return values


def _expression_rule(
    contract: ArrayOrderContract,
    suffix: str,
    parent: Mapping[str, Any],
) -> Mapping[str, Any]:
    candidates = [
        rule
        for rule in contract.arrays
        if rule["semantic_owner"] == "PolicyExpr"
        and rule["json_path"].endswith(suffix)
        and _selector_matches(rule["selector"], parent)
    ]
    if len(candidates) != 1:
        raise _fail("unknown PolicyExpr array path/action selector")
    return candidates[0]


def _normalize_policy_expr(
    value: Any,
    contract: ArrayOrderContract,
) -> dict[str, Any]:
    expression = _object(value, {"op", "args"}, "PolicyExpr expression")
    raw_args = expression["args"]
    if not isinstance(raw_args, list):
        raise _fail("PolicyExpr args must be an array")
    operands: list[Any] = []
    for operand in raw_args:
        if isinstance(operand, dict) and set(operand) == {"op", "args"}:
            operands.append(_normalize_policy_expr(operand, contract))
            continue
        if (
            isinstance(operand, dict)
            and operand.get("kind") == "LITERAL"
            and operand.get("type") == "STRING_SET"
        ):
            literal = deepcopy(operand)
            rule = _expression_rule(contract, ".value", literal)
            literal["value"] = _normalize_selected_array(rule, literal.get("value"))
            operands.append(literal)
            continue
        operands.append(deepcopy(operand))
    rule = _expression_rule(contract, ".args", expression)
    return {
        "op": expression["op"],
        "args": _normalize_selected_array(rule, operands),
    }


def _normalize_conditions(
    value: Any,
    contract: ArrayOrderContract,
    *,
    allow_unbound_resource_attributes: bool = False,
) -> dict[str, Any] | None:
    if value is None:
        return None
    return validate_policy_expr(
        _normalize_policy_expr(value, contract),
        allow_unbound_resource_attributes=allow_unbound_resource_attributes,
    )


def _normalize_projection(
    value: Any,
    contract: ArrayOrderContract,
    *,
    path_id: str = "role_permission.field_projection.fields",
) -> dict[str, Any] | None:
    if value is None:
        return None
    projection = _object(value, {"fields"}, "field_projection")
    fields = normalize_array_path(
        contract,
        path_id,
        projection["fields"],
    )
    if any(
        not isinstance(item, str) or FIELD_NAME.fullmatch(item) is None
        for item in fields
    ):
        raise _fail("field_projection.fields contains an invalid field")
    return {"fields": fields}


def _normalize_data_scope(
    value: Any,
    contract: ArrayOrderContract,
    feature_catalog: FeatureCatalog,
    *,
    allow_unbound_resource_attributes: bool = False,
) -> dict[str, Any] | None:
    if value is None:
        return None
    scope = deepcopy(
        _object(
            value,
            {
                "scope_id",
                "resource_type",
                "expression",
                "required_features",
                "attribute_schema_digest",
                "policy_revision",
                "scope_digest",
            },
            "DataScope",
        )
    )
    scope["expression"] = _normalize_policy_expr(scope["expression"], contract)
    scope["required_features"] = normalize_array_path(
        contract,
        "data_scope.required_features",
        scope["required_features"],
    )
    return validate_data_scope(
        scope,
        feature_catalog=feature_catalog,
        allow_unbound_resource_attributes=allow_unbound_resource_attributes,
    )


def _normalize_permission(
    value: Any,
    *,
    contract: ArrayOrderContract,
    feature_catalog: FeatureCatalog,
) -> dict[str, Any]:
    permission = _object(
        value,
        {
            "permission_id",
            "actions",
            "resource_types",
            "conditions",
            "data_scope",
            "field_projection",
        },
        "RolePermission",
    )
    conditions = _normalize_conditions(permission["conditions"], contract)
    data_scope = _normalize_data_scope(
        permission["data_scope"], contract, feature_catalog
    )
    return {
        "permission_id": _id(permission["permission_id"], "permission_id"),
        "actions": _ordered_strings(
            contract,
            "role_permission.actions",
            permission["actions"],
            ACTION_URN,
            "actions",
        ),
        "resource_types": _ordered_strings(
            contract,
            "role_permission.resource_types",
            permission["resource_types"],
            RESOURCE_TYPE,
            "resource_types",
        ),
        "conditions": conditions,
        "data_scope": data_scope,
        "field_projection": _normalize_projection(
            permission["field_projection"], contract
        ),
    }


def _normalize_role(
    value: Any,
    *,
    contract: ArrayOrderContract,
    scope: dict[str, Any],
    feature_catalog: FeatureCatalog,
) -> dict[str, Any]:
    role = _object(
        value,
        {
            "role_id",
            "role_revision",
            "scope",
            "state",
            "permissions",
            "not_before",
            "expires_at",
        },
        "RoleDefinition",
    )
    role_scope = validate_policy_scope(role["scope"])
    if role_scope != scope:
        raise _fail("RoleDefinition scope differs from the compilation scope")
    raw_permissions = normalize_array_path(
        contract, "role_definition.permissions", role["permissions"]
    )
    permissions = [
        _normalize_permission(item, contract=contract, feature_catalog=feature_catalog)
        for item in raw_permissions
    ]
    permissions = normalize_array_path(
        contract, "role_definition.permissions", permissions
    )
    not_before, expires_at = _validate_interval(
        role["not_before"], role["expires_at"], "RoleDefinition"
    )
    return {
        "role_id": _id(role["role_id"], "role_id"),
        "role_revision": _revision(role["role_revision"]),
        "scope": role_scope,
        "state": _state(role["state"], "RoleDefinition.state"),
        "permissions": permissions,
        "not_before": not_before,
        "expires_at": expires_at,
    }


def _normalize_selector(value: Any) -> dict[str, str]:
    selector = _object(value, {"kind", "value"}, "principal_selector")
    kind = selector["kind"]
    principal = selector["value"]
    if not isinstance(kind, str) or kind not in RBAC_PRINCIPAL_KINDS:
        raise _fail("principal_selector.kind is not supported")
    if (
        not isinstance(principal, str)
        or not principal
        or len(principal.encode("utf-8")) > 2048
    ):
        raise _fail("principal_selector.value must be a bounded non-empty string")
    return {"kind": kind, "value": principal}


def _normalize_binding(
    value: Any,
    *,
    scope: dict[str, Any],
) -> dict[str, Any]:
    binding = _object(
        value,
        {
            "role_binding_id",
            "role_binding_revision",
            "role_id",
            "role_definition_revision",
            "scope",
            "state",
            "principal_selector",
            "not_before",
            "expires_at",
        },
        "RoleBinding",
    )
    binding_scope = validate_policy_scope(binding["scope"])
    if binding_scope != scope:
        raise _fail("RoleBinding scope differs from the compilation scope")
    not_before, expires_at = _validate_interval(
        binding["not_before"], binding["expires_at"], "RoleBinding"
    )
    return {
        "role_binding_id": _id(binding["role_binding_id"], "role_binding_id"),
        "role_binding_revision": _revision(binding["role_binding_revision"]),
        "role_id": _id(binding["role_id"], "role_id"),
        "role_definition_revision": _revision(binding["role_definition_revision"]),
        "scope": binding_scope,
        "state": _state(binding["state"], "RoleBinding.state"),
        "principal_selector": _normalize_selector(binding["principal_selector"]),
        "not_before": not_before,
        "expires_at": expires_at,
    }


def _rule_id(
    scope_key: str,
    binding: Mapping[str, Any],
    role: Mapping[str, Any],
    permission: Mapping[str, Any],
) -> str:
    preimage = {
        "scope_key": scope_key,
        "role_binding_id": binding["role_binding_id"],
        "role_binding_revision": binding["role_binding_revision"],
        "role_id": role["role_id"],
        "role_definition_revision": role["role_revision"],
        "permission_id": permission["permission_id"],
    }
    digest = hashlib.sha256(
        RBAC_RULE_ID_DOMAIN.encode("ascii") + b"\x00" + canonical_bytes(preimage)
    ).hexdigest()
    return "rb-" + digest


def _rule_required_features(
    rule: Mapping[str, Any],
    feature_catalog: FeatureCatalog,
) -> set[str]:
    features: set[str] = set()
    if rule["rule_origin"] == "ROLE_BINDING":
        features.add("policy-rbac-v1")
        if rule["conditions"] is not None or rule["data_scope"] is not None:
            features.add("policy-ast-v1")
    if rule["conditions"] is not None:
        features.update(
            derive_policy_expr_feature_trace(
                rule["conditions"], feature_catalog
            ).required
        )
    if rule["data_scope"] is not None:
        features.update(rule["data_scope"]["required_features"])
    if rule["effect"] == "APPROVAL_REQUIRED":
        features.add("approval-grant-v1")
    return features


def _normalize_policy_rule(
    value: Any,
    contract: ArrayOrderContract,
    feature_catalog: FeatureCatalog,
    *,
    allow_unbound_resource_attributes: bool = False,
) -> dict[str, Any]:
    _preflight_structure(value)
    rule = _closed_object(
        value,
        {
            "rule_id",
            "rule_revision",
            "rule_origin",
            "effect",
            "principal_selector",
            "actions",
            "resource_types",
            "conditions",
            "data_scope",
            "field_projection",
            "approval_template_id",
            "approval_template_revision",
            "source_role_binding_id",
            "source_role_binding_revision",
            "source_role_definition_revision",
            "source_permission_id",
            "source_scope",
            "source_revision",
            "source_digest",
            "not_before",
            "expires_at",
            "required_features",
        },
        "PolicyRule",
        optional={"module_ids"},
    )
    rule_origin = rule["rule_origin"]
    if not isinstance(rule_origin, str) or rule_origin not in RULE_ORIGINS:
        raise _fail("PolicyRule.rule_origin is invalid")
    effect = rule["effect"]
    if not isinstance(effect, str) or effect not in RULE_EFFECTS:
        raise _fail("PolicyRule.effect is invalid")
    if rule_origin == "ROLE_BINDING" and effect != "ALLOW":
        raise _fail("ROLE_BINDING PolicyRule effect must be ALLOW")

    selector_value = rule["principal_selector"]
    principal_selector = (
        None if selector_value is None else _normalize_selector(selector_value)
    )
    if rule_origin == "ROLE_BINDING" and principal_selector is None:
        raise _fail("ROLE_BINDING PolicyRule requires principal_selector")
    module_ids = normalize_array_path(
        contract,
        "policy_rule.module_ids",
        rule.get("module_ids", []),
    )
    for module_id in module_ids:
        _id(module_id, "PolicyRule.module_ids item")

    actions = _ordered_strings(
        contract,
        "policy_rule.actions",
        rule["actions"],
        ACTION_URN,
        "PolicyRule.actions",
    )
    resource_types = _ordered_strings(
        contract,
        "policy_rule.resource_types",
        rule["resource_types"],
        RESOURCE_TYPE,
        "PolicyRule.resource_types",
    )
    conditions = _normalize_conditions(
        rule["conditions"],
        contract,
        allow_unbound_resource_attributes=allow_unbound_resource_attributes,
    )
    data_scope = _normalize_data_scope(
        rule["data_scope"],
        contract,
        feature_catalog,
        allow_unbound_resource_attributes=allow_unbound_resource_attributes,
    )
    field_projection = _normalize_projection(
        rule["field_projection"],
        contract,
        path_id="policy_rule.field_projection.fields",
    )
    required_features = _normalize_feature_values(
        contract,
        "policy_rule.required_features",
        rule["required_features"],
        feature_catalog,
        "PolicyRule.required_features",
    )
    expected_features = _rule_required_features(
        {
            "rule_origin": rule_origin,
            "effect": effect,
            "conditions": conditions,
            "data_scope": data_scope,
        },
        feature_catalog,
    )
    if set(required_features) != expected_features:
        raise _fail("PolicyRule.required_features differ from its conditions/DataScope")

    approval_template_id = _optional_id(
        rule["approval_template_id"], "PolicyRule.approval_template_id"
    )
    approval_template_revision = _optional_revision(
        rule["approval_template_revision"], "PolicyRule.approval_template_revision"
    )
    if effect == "APPROVAL_REQUIRED":
        if approval_template_id is None or approval_template_revision is None:
            raise _fail("APPROVAL_REQUIRED PolicyRule requires an approval template")
    elif approval_template_id is not None or approval_template_revision is not None:
        raise _fail("non-approval PolicyRule must not carry an approval template")

    source_role_binding_id = _optional_id(
        rule["source_role_binding_id"], "PolicyRule.source_role_binding_id"
    )
    source_role_binding_revision = _optional_revision(
        rule["source_role_binding_revision"],
        "PolicyRule.source_role_binding_revision",
    )
    source_role_definition_revision = _optional_revision(
        rule["source_role_definition_revision"],
        "PolicyRule.source_role_definition_revision",
    )
    source_permission_id = _optional_id(
        rule["source_permission_id"], "PolicyRule.source_permission_id"
    )
    source_fields = (
        source_role_binding_id,
        source_role_binding_revision,
        source_role_definition_revision,
        source_permission_id,
    )
    if rule_origin == "ROLE_BINDING" and any(item is None for item in source_fields):
        raise _fail("ROLE_BINDING PolicyRule requires complete source references")
    if rule_origin == "DIRECT" and any(item is not None for item in source_fields):
        raise _fail("DIRECT PolicyRule must not carry role source references")
    rule_revision = _revision(rule["rule_revision"])
    source_revision = _revision(rule["source_revision"])
    if rule_origin == "ROLE_BINDING" and (
        source_role_binding_revision != rule_revision
        or source_revision != rule_revision
    ):
        raise _fail("ROLE_BINDING PolicyRule revisions are inconsistent")
    if rule_origin == "DIRECT" and source_revision != rule_revision:
        raise _fail("DIRECT PolicyRule source_revision must equal rule_revision")

    not_before, expires_at = _validate_interval(
        rule["not_before"], rule["expires_at"], "PolicyRule"
    )
    normalized = {
        "rule_id": _id(rule["rule_id"], "PolicyRule.rule_id"),
        "rule_revision": rule_revision,
        "rule_origin": rule_origin,
        "effect": effect,
        "principal_selector": principal_selector,
        "actions": actions,
        "resource_types": resource_types,
        "module_ids": module_ids,
        "conditions": conditions,
        "data_scope": data_scope,
        "field_projection": field_projection,
        "approval_template_id": approval_template_id,
        "approval_template_revision": approval_template_revision,
        "source_role_binding_id": source_role_binding_id,
        "source_role_binding_revision": source_role_binding_revision,
        "source_role_definition_revision": source_role_definition_revision,
        "source_permission_id": source_permission_id,
        "source_scope": validate_policy_scope(rule["source_scope"]),
        "source_revision": source_revision,
        "source_digest": _digest(rule["source_digest"], "PolicyRule.source_digest"),
        "not_before": not_before,
        "expires_at": expires_at,
        "required_features": required_features,
    }
    return normalized


def _rule(
    scope: dict[str, Any],
    role: Mapping[str, Any],
    binding: Mapping[str, Any],
    permission: Mapping[str, Any],
    feature_catalog: FeatureCatalog,
    contract: ArrayOrderContract,
) -> dict[str, Any]:
    source = {
        "scope": scope,
        "role_definition": role,
        "role_binding": binding,
        "permission": permission,
    }
    rule = {
        "rule_id": _rule_id(scope["scope_key"], binding, role, permission),
        "rule_revision": binding["role_binding_revision"],
        "rule_origin": "ROLE_BINDING",
        "effect": "ALLOW",
        "principal_selector": binding["principal_selector"],
        "actions": permission["actions"],
        "resource_types": permission["resource_types"],
        "conditions": permission["conditions"],
        "data_scope": permission["data_scope"],
        "field_projection": permission["field_projection"],
        "approval_template_id": None,
        "approval_template_revision": None,
        "source_role_binding_id": binding["role_binding_id"],
        "source_role_binding_revision": binding["role_binding_revision"],
        "source_role_definition_revision": role["role_revision"],
        "source_permission_id": permission["permission_id"],
        "source_scope": scope,
        "source_revision": binding["role_binding_revision"],
        "source_digest": domain_digest(POLICY_SOURCE_DOMAIN, source),
        "not_before": None,
        "expires_at": None,
        "module_ids": [],
        "required_features": [],
    }
    rule["required_features"] = sorted(
        _rule_required_features(rule, feature_catalog), key=canonical_bytes
    )
    return _normalize_policy_rule(rule, contract, feature_catalog)


def _category(value: Any, label: str) -> str:
    if not isinstance(value, str) or value not in ACTION_CATEGORY_RANK:
        raise _fail(f"{label} is invalid")
    return value


def _normalize_urn(
    contract: ArrayOrderContract,
    path_id: str,
    value: Any,
    pattern: re.Pattern[str],
    label: str,
) -> str:
    return _ordered_strings(contract, path_id, [value], pattern, label)[0]


def normalize_effective_action_descriptor(
    value: Any,
    contract: ArrayOrderContract,
) -> dict[str, Any]:
    _preflight_structure(value)
    descriptor = _closed_object(
        value,
        {
            "schema",
            "contract_version",
            "action",
            "resource_type",
            "declared_category",
            "effective_category",
            "effective_max_stale_ms",
            "approval_template_id",
            "approval_template_revision",
            "oa_capability",
            "approval_request_action",
            "approval_request_field_projection",
            "action_descriptor_digest",
            "manifest_digest",
            "effective_revision",
        },
        "EffectiveActionDescriptor",
    )
    if descriptor["schema"] != "omni.foundation.effective-action-descriptor.v1":
        raise _fail("EffectiveActionDescriptor.schema is invalid")
    if descriptor["contract_version"] != "1.0":
        raise _fail("EffectiveActionDescriptor.contract_version is invalid")
    action = _normalize_urn(
        contract,
        "policy_rule.actions",
        descriptor["action"],
        ACTION_URN,
        "EffectiveActionDescriptor.action",
    )
    resource_type = _normalize_urn(
        contract,
        "policy_rule.resource_types",
        descriptor["resource_type"],
        RESOURCE_TYPE,
        "EffectiveActionDescriptor.resource_type",
    )
    declared_category = _category(
        descriptor["declared_category"], "EffectiveActionDescriptor.declared_category"
    )
    effective_category = _category(
        descriptor["effective_category"], "EffectiveActionDescriptor.effective_category"
    )
    if (
        ACTION_CATEGORY_RANK[effective_category]
        < ACTION_CATEGORY_RANK[declared_category]
    ):
        raise _fail("EffectiveActionDescriptor downgrades the declared category")
    effective_max_stale_ms = _duration_ms(
        descriptor["effective_max_stale_ms"],
        "EffectiveActionDescriptor.effective_max_stale_ms",
    )
    if effective_category in {"FRESH_SENSITIVE", "CRITICAL_APPROVAL"} and (
        effective_max_stale_ms != 0
    ):
        raise _fail("fresh EffectiveActionDescriptor must have zero stale budget")

    approval_template_id = _optional_id(
        descriptor["approval_template_id"],
        "EffectiveActionDescriptor.approval_template_id",
    )
    approval_template_revision = _optional_revision(
        descriptor["approval_template_revision"],
        "EffectiveActionDescriptor.approval_template_revision",
    )
    oa_capability = descriptor["oa_capability"]
    if oa_capability is not None and (
        not isinstance(oa_capability, str)
        or len(oa_capability.encode("utf-8")) > 512
        or CAPABILITY_URN.fullmatch(oa_capability) is None
    ):
        raise _fail("EffectiveActionDescriptor.oa_capability is invalid")
    approval_request_action = descriptor["approval_request_action"]
    if approval_request_action is not None:
        approval_request_action = _normalize_urn(
            contract,
            "policy_rule.actions",
            approval_request_action,
            ACTION_URN,
            "EffectiveActionDescriptor.approval_request_action",
        )
    approval_projection = _normalize_projection(
        descriptor["approval_request_field_projection"],
        contract,
        path_id="effective_action.approval_request_field_projection.fields",
    )
    approval_values = (
        approval_template_id,
        approval_template_revision,
        oa_capability,
        approval_request_action,
        approval_projection,
    )
    if effective_category == "CRITICAL_APPROVAL":
        if any(item is None for item in approval_values):
            raise _fail("CRITICAL_APPROVAL descriptor is missing approval fields")
        if oa_capability != "urn:omni:capability:foundation:approval.grant":
            raise _fail("CRITICAL_APPROVAL descriptor has the wrong capability")
        if approval_request_action == action:
            raise _fail("approval_request_action must differ from the target action")
    elif any(item is not None for item in approval_values):
        raise _fail("non-critical descriptor must not carry approval fields")

    normalized = {
        "schema": descriptor["schema"],
        "contract_version": descriptor["contract_version"],
        "action": action,
        "resource_type": resource_type,
        "declared_category": declared_category,
        "effective_category": effective_category,
        "effective_max_stale_ms": effective_max_stale_ms,
        "approval_template_id": approval_template_id,
        "approval_template_revision": approval_template_revision,
        "oa_capability": oa_capability,
        "approval_request_action": approval_request_action,
        "approval_request_field_projection": approval_projection,
        "manifest_digest": _digest(
            descriptor["manifest_digest"],
            "EffectiveActionDescriptor.manifest_digest",
        ),
        "effective_revision": _revision(descriptor["effective_revision"]),
    }
    supplied_digest = _digest(
        descriptor["action_descriptor_digest"],
        "EffectiveActionDescriptor.action_descriptor_digest",
    )
    expected_digest = domain_digest(EFFECTIVE_ACTION_DESCRIPTOR_DOMAIN, normalized)
    if supplied_digest != expected_digest:
        raise _fail(
            "EffectiveActionDescriptor action_descriptor_digest mismatch",
            "integrity_error",
        )
    normalized["action_descriptor_digest"] = supplied_digest
    return normalized


def _normalize_policy_dependency(value: Any) -> dict[str, Any]:
    _preflight_structure(value)
    dependency = _closed_object(
        value,
        {"scope", "revision", "digest", "rbac_input_digest"},
        "PolicyDependency",
    )
    return {
        "scope": validate_policy_scope(dependency["scope"]),
        "revision": _revision(dependency["revision"]),
        "digest": _digest(dependency["digest"], "PolicyDependency.digest"),
        "rbac_input_digest": _digest(
            dependency["rbac_input_digest"],
            "PolicyDependency.rbac_input_digest",
        ),
    }


def normalize_policy_fragment(
    value: Any,
    contract: ArrayOrderContract,
    *,
    feature_catalog: FeatureCatalog | None = None,
) -> dict[str, Any]:
    _preflight_structure(value)
    fragment = _closed_object(
        value,
        {"scope", "policy_revision", "rules", "effective_actions"},
        "PolicyFragment",
    )
    catalog = feature_catalog or load_feature_catalog()
    scope = validate_policy_scope(fragment["scope"])
    policy_revision = _revision(fragment["policy_revision"])
    raw_rules = _require_list(fragment["rules"], "PolicyFragment.rules")
    raw_effective_actions = _require_list(
        fragment["effective_actions"], "PolicyFragment.effective_actions"
    )
    rules = [
        _normalize_policy_rule(
            rule,
            contract,
            catalog,
            allow_unbound_resource_attributes=True,
        )
        for rule in raw_rules
    ]
    for rule in rules:
        if rule["source_scope"] != scope:
            raise _fail("PolicyFragment rule source_scope differs from fragment scope")
    rules = normalize_array_path(contract, "policy_fragment.rules", rules)
    effective_actions = [
        normalize_effective_action_descriptor(descriptor, contract)
        for descriptor in raw_effective_actions
    ]
    effective_actions = normalize_array_path(
        contract,
        "policy_fragment.effective_actions",
        effective_actions,
    )
    return {
        "scope": scope,
        "policy_revision": policy_revision,
        "rules": rules,
        "effective_actions": effective_actions,
    }


def _dependency_allowed(
    dependency_scope: Mapping[str, Any],
    target: Mapping[str, Any],
) -> bool:
    dependency_type = dependency_scope["scope_type"]
    target_type = target["scope_type"]
    if dependency_type == "GLOBAL":
        return True
    if target_type == "GLOBAL" or dependency_scope["tenant_id"] != target["tenant_id"]:
        return False
    if dependency_type == "TENANT":
        return True
    return (
        target_type == "CALLER" and dependency_scope["caller_id"] == target["caller_id"]
    )


def _ensure_rule_within_bundle_window(
    rule: Mapping[str, Any],
    bundle_not_before: datetime,
    bundle_valid_until: datetime,
) -> None:
    rule_not_before = _nullable_time(rule["not_before"], "PolicyRule.not_before")
    rule_expires_at = _nullable_time(rule["expires_at"], "PolicyRule.expires_at")
    if rule_not_before is not None and not (
        bundle_not_before <= rule_not_before < bundle_valid_until
    ):
        raise _fail("PolicyRule starts outside the PolicyBundle window")
    if rule_expires_at is not None and not (
        bundle_not_before < rule_expires_at <= bundle_valid_until
    ):
        raise _fail("PolicyRule expires outside the PolicyBundle window")


def _recompute_manifest_set_digest(
    rules: list[dict[str, Any]],
    descriptors: list[dict[str, Any]],
) -> str:
    descriptor_by_action = {item["action"]: item for item in descriptors}
    for rule in rules:
        for action in rule["actions"]:
            descriptor = descriptor_by_action.get(action)
            if descriptor is None:
                raise _fail(f"PolicyBundle rule action has no descriptor: {action}")
            if descriptor["resource_type"] not in rule["resource_types"]:
                raise _fail(
                    f"PolicyBundle descriptor resource_type differs from rule: {action}"
                )
    unique_items: dict[tuple[str, str], dict[str, Any]] = {}
    for action, descriptor in descriptor_by_action.items():
        item = {"manifest_digest": descriptor["manifest_digest"], "action": action}
        unique_items[(descriptor["manifest_digest"], action)] = item
    items = [unique_items[key] for key in sorted(unique_items)]
    return domain_digest(MANIFEST_SET_DOMAIN, items)


def _validate_approval_graph(
    rules: list[dict[str, Any]],
    descriptors: list[dict[str, Any]],
) -> None:
    rules_by_action: dict[str, list[dict[str, Any]]] = {}
    for rule in rules:
        for action in rule["actions"]:
            rules_by_action.setdefault(action, []).append(rule)
    descriptor_by_action = {item["action"]: item for item in descriptors}

    for action, action_rules in rules_by_action.items():
        approval_rules = [
            rule for rule in action_rules if rule["effect"] == "APPROVAL_REQUIRED"
        ]
        if not approval_rules:
            continue
        descriptor = descriptor_by_action.get(action)
        if descriptor is None:
            raise _fail(f"APPROVAL_REQUIRED rule action has no descriptor: {action}")
        if descriptor["effective_category"] != "CRITICAL_APPROVAL":
            raise _fail(
                f"APPROVAL_REQUIRED rule requires critical descriptor: {action}"
            )
        templates = {
            (
                rule["approval_template_id"],
                rule["approval_template_revision"],
            )
            for rule in approval_rules
        }
        if len(templates) != 1:
            raise _fail(f"APPROVAL_REQUIRED rules use conflicting templates: {action}")
        template = next(iter(templates))
        if (
            descriptor["approval_template_id"],
            descriptor["approval_template_revision"],
        ) != template:
            raise _fail(f"critical descriptor template differs from rule: {action}")

    for descriptor in descriptors:
        if descriptor["effective_category"] != "CRITICAL_APPROVAL":
            continue
        request_action = descriptor["approval_request_action"]
        request_descriptor = descriptor_by_action.get(request_action)
        if request_descriptor is None:
            raise _fail(f"approval request action has no descriptor: {request_action}")
        if request_descriptor["effective_category"] != "FRESH_SENSITIVE":
            raise _fail(f"approval request descriptor is not fresh: {request_action}")
        if request_descriptor["resource_type"] != descriptor["resource_type"]:
            raise _fail(f"approval request resource type differs: {request_action}")
        target_rule_identities = {
            (rule["source_scope"]["scope_key"], rule["rule_id"])
            for rule in rules_by_action.get(descriptor["action"], [])
        }
        independent_rules = [
            rule
            for rule in rules_by_action.get(request_action, [])
            if (rule["source_scope"]["scope_key"], rule["rule_id"])
            not in target_rule_identities
            and rule["effect"] == "ALLOW"
        ]
        if not independent_rules:
            raise _fail(
                f"approval request action has no independent ALLOW rule: {request_action}"
            )


def normalize_policy_bundle(
    value: Any,
    contract: ArrayOrderContract,
    *,
    feature_catalog: FeatureCatalog | None = None,
) -> dict[str, Any]:
    _preflight_structure(value)
    bundle = _closed_object(
        value,
        {
            "schema",
            "contract_version",
            "bundle_id",
            "scope",
            "policy_revision",
            "created_at",
            "not_before",
            "valid_until",
            "max_stale_ms",
            "default_effect",
            "rbac_compiler_owner",
            "rbac_compiler_version",
            "rbac_compiler_revision",
            "rbac_input_digest",
            "policy_dependencies",
            "composition_digest",
            "rules",
            "effective_actions",
            "required_features",
            "manifest_set_digest",
            "content_digest",
            "content_signatures",
        },
        "PolicyBundle",
    )
    catalog = feature_catalog or load_feature_catalog()
    if bundle["schema"] != "omni.foundation.policy-bundle.v1":
        raise _fail("PolicyBundle.schema is invalid")
    if bundle["contract_version"] != "1.0":
        raise _fail("PolicyBundle.contract_version is invalid")
    if bundle["default_effect"] != "DENY":
        raise _fail("PolicyBundle.default_effect must be DENY")
    if bundle["rbac_compiler_version"] != "rbac-to-policy.v1":
        raise _fail("PolicyBundle.rbac_compiler_version is invalid")
    scope = validate_policy_scope(bundle["scope"])
    created_at = _time(bundle["created_at"], "PolicyBundle.created_at")
    not_before = _time(bundle["not_before"], "PolicyBundle.not_before")
    valid_until = _time(bundle["valid_until"], "PolicyBundle.valid_until")
    if created_at > not_before or not_before >= valid_until:
        raise _fail("PolicyBundle time window is invalid")

    raw_dependencies = _require_list(
        bundle["policy_dependencies"], "PolicyBundle.policy_dependencies"
    )
    raw_rules = _require_list(bundle["rules"], "PolicyBundle.rules")
    raw_effective_actions = _require_list(
        bundle["effective_actions"], "PolicyBundle.effective_actions"
    )
    raw_required_features = _require_list(
        bundle["required_features"], "PolicyBundle.required_features"
    )
    raw_content_signatures = _require_list(
        bundle["content_signatures"], "PolicyBundle.content_signatures"
    )
    dependencies = [_normalize_policy_dependency(item) for item in raw_dependencies]
    dependencies = normalize_array_path(
        contract, "policy_bundle.policy_dependencies", dependencies
    )
    dependency_scopes = {
        item["scope"]["scope_key"]: item["scope"] for item in dependencies
    }
    if any(not _dependency_allowed(item["scope"], scope) for item in dependencies):
        raise _fail("PolicyBundle contains a cross-scope dependency")

    rules = [
        _normalize_policy_rule(
            rule,
            contract,
            catalog,
            allow_unbound_resource_attributes=True,
        )
        for rule in raw_rules
    ]
    for rule in rules:
        if rule["source_scope"]["scope_key"] not in dependency_scopes:
            raise _fail("PolicyBundle rule source_scope is not a declared dependency")
        _ensure_rule_within_bundle_window(rule, not_before, valid_until)
    rules = normalize_array_path(contract, "policy_bundle.rules", rules)
    effective_actions = [
        normalize_effective_action_descriptor(descriptor, contract)
        for descriptor in raw_effective_actions
    ]
    effective_actions = normalize_array_path(
        contract,
        "policy_bundle.effective_actions",
        effective_actions,
    )
    _validate_approval_graph(rules, effective_actions)
    expected_manifest_set_digest = _recompute_manifest_set_digest(
        rules, effective_actions
    )
    supplied_manifest_set_digest = _digest(
        bundle["manifest_set_digest"], "PolicyBundle.manifest_set_digest"
    )
    if supplied_manifest_set_digest != expected_manifest_set_digest:
        raise _fail("PolicyBundle.manifest_set_digest mismatch", "integrity_error")
    required_features = _normalize_feature_values(
        contract,
        "policy_bundle.required_features",
        raw_required_features,
        catalog,
        "PolicyBundle.required_features",
    )
    rule_features = {feature for rule in rules for feature in rule["required_features"]}
    if set(required_features) != rule_features:
        raise _fail("PolicyBundle.required_features differ from its rules")
    content_signatures = normalize_array_path(
        contract,
        "policy_bundle.content_signatures",
        raw_content_signatures,
    )
    for signature in content_signatures:
        if (
            not isinstance(signature, str)
            or len(signature) > 16_384
            or JWS.fullmatch(signature) is None
        ):
            raise _fail("PolicyBundle.content_signatures contains an invalid JWS")

    compiler_owner = _id(
        bundle["rbac_compiler_owner"], "PolicyBundle.rbac_compiler_owner"
    )
    compiler_revision = _revision(bundle["rbac_compiler_revision"])
    composition_digest = _digest(
        bundle["composition_digest"], "PolicyBundle.composition_digest"
    )
    content_digest = _digest(bundle["content_digest"], "PolicyBundle.content_digest")
    normalized = {
        "schema": bundle["schema"],
        "contract_version": bundle["contract_version"],
        "bundle_id": _id(bundle["bundle_id"], "PolicyBundle.bundle_id"),
        "scope": scope,
        "policy_revision": _revision(bundle["policy_revision"]),
        "created_at": bundle["created_at"],
        "not_before": bundle["not_before"],
        "valid_until": bundle["valid_until"],
        "max_stale_ms": _duration_ms(
            bundle["max_stale_ms"], "PolicyBundle.max_stale_ms"
        ),
        "default_effect": bundle["default_effect"],
        "rbac_compiler_owner": compiler_owner,
        "rbac_compiler_version": bundle["rbac_compiler_version"],
        "rbac_compiler_revision": compiler_revision,
        "rbac_input_digest": _digest(
            bundle["rbac_input_digest"], "PolicyBundle.rbac_input_digest"
        ),
        "policy_dependencies": dependencies,
        "composition_digest": composition_digest,
        "rules": rules,
        "effective_actions": effective_actions,
        "required_features": required_features,
        "manifest_set_digest": supplied_manifest_set_digest,
        "content_digest": content_digest,
        "content_signatures": content_signatures,
    }
    composition_body = {
        "scope": scope,
        "rbac_compiler_owner": compiler_owner,
        "rbac_compiler_revision": compiler_revision,
        "rbac_compiler_version": bundle["rbac_compiler_version"],
        "policy_dependencies": dependencies,
    }
    if domain_digest(POLICY_COMPOSITION_DOMAIN, composition_body) != composition_digest:
        raise _fail("PolicyBundle.composition_digest mismatch", "integrity_error")
    content_body = {
        key: item
        for key, item in normalized.items()
        if key not in {"content_digest", "content_signatures"}
    }
    if domain_digest(POLICY_BUNDLE_DOMAIN, content_body) != content_digest:
        raise _fail("PolicyBundle.content_digest mismatch", "integrity_error")
    return normalized


def _validate_role_binding_relationships(
    roles: list[dict[str, Any]],
    bindings: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    role_index = {item["role_id"]: item for item in roles}
    for binding in bindings:
        role = role_index.get(binding["role_id"])
        if role is None:
            raise _fail("RoleBinding references a missing RoleDefinition")
        if (
            role["scope"] != binding["scope"]
            or role["role_revision"] != binding["role_definition_revision"]
        ):
            raise _fail("RoleBinding has a RoleDefinition relationship mismatch")
        role_start = _nullable_time(role["not_before"], "RoleDefinition.not_before")
        role_end = _nullable_time(role["expires_at"], "RoleDefinition.expires_at")
        binding_start = _nullable_time(binding["not_before"], "RoleBinding.not_before")
        binding_end = _nullable_time(binding["expires_at"], "RoleBinding.expires_at")
        if role_start is not None and (
            binding_start is None or binding_start < role_start
        ):
            raise _fail("RoleBinding starts before its RoleDefinition")
        if role_end is not None and (binding_end is None or binding_end > role_end):
            raise _fail("RoleBinding ends after its RoleDefinition")
    return role_index


def normalize_policy_rbac_input(
    value: Any,
    contract: ArrayOrderContract,
    *,
    feature_catalog: FeatureCatalog | None = None,
) -> dict[str, Any]:
    _preflight_structure(value)
    rbac_input = _closed_object(
        value,
        {"scope", "role_definitions", "role_bindings"},
        "PolicyRbacInput",
    )
    catalog = feature_catalog or load_feature_catalog()
    scope = validate_policy_scope(rbac_input["scope"])
    raw_roles = _require_list(
        rbac_input["role_definitions"], "PolicyRbacInput.role_definitions"
    )
    raw_bindings = _require_list(
        rbac_input["role_bindings"], "PolicyRbacInput.role_bindings"
    )
    roles = [
        _normalize_role(
            item,
            contract=contract,
            scope=scope,
            feature_catalog=catalog,
        )
        for item in raw_roles
    ]
    roles = normalize_array_path(
        contract,
        "policy_rbac_input.role_definitions",
        roles,
    )
    bindings = [_normalize_binding(item, scope=scope) for item in raw_bindings]
    bindings = normalize_array_path(
        contract,
        "policy_rbac_input.role_bindings",
        bindings,
    )
    _validate_role_binding_relationships(roles, bindings)
    return {
        "scope": scope,
        "role_definitions": roles,
        "role_bindings": bindings,
    }


def normalize_policy_rbac_inputs(
    value: Any,
    contract: ArrayOrderContract,
    *,
    feature_catalog: FeatureCatalog | None = None,
) -> list[dict[str, Any]]:
    _preflight_structure(value)
    if not isinstance(value, list):
        raise _fail("PolicyRbacInputs must be an array")
    catalog = feature_catalog or load_feature_catalog()
    normalized = [
        normalize_policy_rbac_input(item, contract, feature_catalog=catalog)
        for item in value
    ]
    return normalize_array_path(contract, "policy_rbac_inputs.entries", normalized)


def compile_rbac(
    payload: Any,
    *,
    feature_catalog: FeatureCatalog | None = None,
    contract: ArrayOrderContract | None = None,
) -> RbacCompilation:
    _preflight_structure(payload)
    root = _object(
        payload,
        {
            "scope",
            "policy_revision",
            "evaluated_at",
            "role_definitions",
            "role_bindings",
        },
        "rbac_compile input",
    )
    array_contract = contract or load_array_order_contract()
    catalog = feature_catalog or load_feature_catalog()
    scope = validate_policy_scope(root["scope"])
    policy_revision = _revision(root["policy_revision"])
    evaluated_at = _time(root["evaluated_at"], "evaluated_at")

    raw_roles = normalize_array_path(
        array_contract,
        "rbac_compile.role_definitions",
        root["role_definitions"],
    )
    raw_bindings = normalize_array_path(
        array_contract,
        "rbac_compile.role_bindings",
        root["role_bindings"],
    )
    roles = [
        _normalize_role(
            item,
            contract=array_contract,
            scope=scope,
            feature_catalog=catalog,
        )
        for item in raw_roles
    ]
    bindings = [_normalize_binding(item, scope=scope) for item in raw_bindings]
    roles = normalize_array_path(array_contract, "rbac_compile.role_definitions", roles)
    bindings = normalize_array_path(
        array_contract, "rbac_compile.role_bindings", bindings
    )
    role_index = _validate_role_binding_relationships(roles, bindings)

    rules: list[dict[str, Any]] = []
    for binding in bindings:
        role = role_index[binding["role_id"]]
        if binding["state"] != "ACTIVE" or not _effective(
            evaluated_at, binding["not_before"], binding["expires_at"]
        ):
            continue
        if role["state"] != "ACTIVE" or not _effective(
            evaluated_at, role["not_before"], role["expires_at"]
        ):
            continue
        for permission in role["permissions"]:
            rules.append(
                _rule(
                    scope,
                    role,
                    binding,
                    permission,
                    catalog,
                    array_contract,
                )
            )

    if len(rules) > RBAC_MAX_RULES:
        raise _fail(f"RBAC compilation exceeds the {RBAC_MAX_RULES}-rule budget")
    rules = normalize_array_path(array_contract, "policy_fragment.rules", rules)
    fragment = {
        "scope": scope,
        "policy_revision": policy_revision,
        "rules": rules,
        "effective_actions": [],
    }
    fragment_digest = domain_digest(POLICY_FRAGMENT_DOMAIN, fragment)
    normalized_input = {
        "scope": scope,
        "role_definitions": roles,
        "role_bindings": bindings,
    }
    rbac_input_digest = domain_digest(RBAC_INPUT_DOMAIN, [normalized_input])
    return RbacCompilation(
        projection={
            "fragment": fragment,
            "rbac_input_digest": rbac_input_digest,
        },
        fragment=fragment,
        fragment_digest=fragment_digest,
        rbac_input_digest=rbac_input_digest,
        normalized_input=normalized_input,
    )
