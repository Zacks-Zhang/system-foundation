from __future__ import annotations

import hashlib
import json
import keyword
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class GenerationError(ValueError):
    pass


_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*", re.ASCII)
PYTHON_GENERATOR_VERSION = "0.6.0"
EXPECTED_GENERATION_PROFILE = {
    "profile_schema": "omni.foundation.generation-profile.v1",
    "profile_version": "1.0.0",
    "digest": "sha256:eae6266e15837ab6234aaa6108087a73657cd670247e2174907f9f6ea98ae45d",
}
_ANNOTATION_KEYS = {
    "$comment",
    "$defs",
    "$id",
    "$schema",
    "default",
    "deprecated",
    "description",
    "examples",
    "path",
    "readOnly",
    "title",
    "writeOnly",
    "x-generation-profile",
    "x-machine-identity",
    "x-contract-version",
    "x-source-id",
}
_UNSUPPORTED_SHAPE_KEYS = {
    "$dynamicRef",
    "$recursiveRef",
    "contains",
    "contentSchema",
    "dependentSchemas",
    "not",
    "patternProperties",
    "prefixItems",
    "unevaluatedItems",
    "unevaluatedProperties",
}


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _load(raw: bytes, path: Path) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise GenerationError(f"invalid JSON: {path}") from error


def _reject_retired_schema_annotations(value: Any, location: str) -> None:
    if isinstance(value, list):
        for index, item in enumerate(value):
            _reject_retired_schema_annotations(item, f"{location}[{index}]")
        return
    if not isinstance(value, dict):
        return
    for key, child in value.items():
        child_location = f"{location}.{key}"
        if key == "x-catalog-digest":
            raise GenerationError(f"schema contains the retired x-catalog-digest field at {child_location}")
        _reject_retired_schema_annotations(child, child_location)


def _json(raw: Any) -> bytes:
    return (json.dumps(raw, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _pascal(value: str) -> str:
    parts = [part for part in re.split(r"[^A-Za-z0-9]+", value) if part]
    if not parts:
        raise GenerationError(f"schema name has no identifier characters: {value!r}")
    name = "".join(part[:1].upper() + part[1:] for part in parts)
    if name[0].isdigit() or keyword.iskeyword(name):
        raise GenerationError(f"schema name cannot become a Python type name: {value!r}")
    return name


def _nested_name(parent: str, field: str) -> str:
    return parent + _pascal(field)


def _literal(value: Any) -> str:
    if isinstance(value, str):
        return _string(value)
    if value is None or isinstance(value, (bool, int)):
        return repr(value)
    if isinstance(value, float) and math.isfinite(value):
        return repr(value)
    raise GenerationError("schema Literal values must be finite JSON scalars")


def _union(types: list[str]) -> str:
    unique = list(dict.fromkeys(types))
    if not unique:
        raise GenerationError("schema union must not be empty")
    return " | ".join(unique)


def _pointer_part(value: str) -> str:
    return value.replace("~", "~0").replace("/", "~1")


def _resolve_pointer(root: dict[str, Any], reference: str) -> tuple[Any, str]:
    if reference == "#":
        return root, "#"
    if not reference.startswith("#/"):
        raise GenerationError(f"only local JSON Pointer references are supported: {reference}")
    current: Any = root
    for encoded in reference[2:].split("/"):
        part = encoded.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or part not in current:
            raise GenerationError(f"unresolved schema reference: {reference}")
        current = current[part]
    return current, reference


@dataclass
class _Compiler:
    root: dict[str, Any]
    root_name: str
    classes: dict[str, tuple[dict[str, Any], dict[str, str]]] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)
    names: dict[str, str] = field(default_factory=dict)

    def claim(self, name: str, pointer: str) -> str:
        if not _IDENTIFIER.fullmatch(name) or keyword.iskeyword(name):
            raise GenerationError(f"generated name is not a Python identifier: {name!r}")
        previous = self.names.get(name)
        if previous is not None and previous != pointer:
            raise GenerationError(f"duplicate generated Python type name {name!r}: {previous} and {pointer}")
        self.names[name] = pointer
        return name

    def reference_name(self, pointer: str) -> str:
        existing = self.names.get("@ref:" + pointer)
        if existing is not None:
            return existing
        tail = pointer.rsplit("/", 1)[-1].replace("~1", "/").replace("~0", "~")
        name = self.root_name if pointer == "#" else _nested_name(self.root_name, tail)
        self.names["@ref:" + pointer] = name
        return name

    def type_of(self, schema: dict[str, Any], name: str, pointer: str) -> str:
        if not isinstance(schema, dict) or not schema:
            raise GenerationError("schema positions must be non-empty objects")
        unsupported = _UNSUPPORTED_SHAPE_KEYS & schema.keys()
        if unsupported:
            raise GenerationError(f"unsupported schema construction at {pointer}: {sorted(unsupported)}")

        if "$ref" in schema:
            reference = schema["$ref"]
            if not isinstance(reference, str):
                raise GenerationError(f"$ref must be a string at {pointer}")
            unexpected = schema.keys() - {"$ref"} - _ANNOTATION_KEYS
            if unexpected:
                raise GenerationError(f"$ref siblings change the type at {pointer}: {sorted(unexpected)}")
            target, target_pointer = _resolve_pointer(self.root, reference)
            if not isinstance(target, dict):
                raise GenerationError(f"$ref target is not a schema at {pointer}")
            allocated = self.reference_name(target_pointer)
            if target.get("type") == "object" and target.get("additionalProperties") is False:
                return self.object_type(target, allocated, target_pointer)
            if target_pointer in self.aliases or allocated in self.aliases:
                return allocated
            if any(key in target for key in ("anyOf", "oneOf")):
                if allocated in self.aliases:
                    raise GenerationError(f"recursive union alias is unsupported at {target_pointer}")
                self.aliases[allocated] = ""
                expression = self.type_of(target, allocated, target_pointer)
                self.aliases[allocated] = expression
                return allocated
            return self.type_of(target, allocated, target_pointer)

        if "const" in schema:
            return f"Literal[{_literal(schema['const'])}]"
        if "enum" in schema:
            values = schema["enum"]
            if not isinstance(values, list) or not values:
                raise GenerationError(f"enum must be a non-empty array at {pointer}")
            return "Literal[" + ", ".join(_literal(item) for item in values) + "]"

        for keyword in ("anyOf", "oneOf"):
            if keyword in schema:
                branches = schema[keyword]
                if not isinstance(branches, list) or not branches:
                    raise GenerationError(f"{keyword} must be a non-empty array at {pointer}")
                return _union([
                    self.type_of(
                        branch,
                        f"{name}Variant{index}",
                        f"{pointer}/{keyword}/{index}",
                    )
                    for index, branch in enumerate(branches)
                ])

        if "allOf" in schema:
            schema = self._merge_all_of(schema, pointer)

        kind = schema.get("type")
        if isinstance(kind, list):
            if not kind or not all(isinstance(item, str) for item in kind):
                raise GenerationError(f"type array must contain strings at {pointer}")
            return _union([
                self.type_of({**schema, "type": item}, name, pointer)
                for item in kind
            ])
        if kind == "array":
            items = schema.get("items")
            if not isinstance(items, dict):
                raise GenerationError(f"array items schema is required at {pointer}")
            return f"list[{self.type_of(items, name + 'Item', pointer + '/items')}]"
        if kind == "object":
            properties = schema.get("properties", {})
            additional = schema.get("additionalProperties")
            if not isinstance(properties, dict):
                raise GenerationError(f"object properties must be a schema map at {pointer}")
            if properties:
                if additional is not False:
                    raise GenerationError(f"object with fixed fields must set additionalProperties:false at {pointer}")
                return self.object_type(schema, name, pointer)
            if isinstance(additional, dict) and schema.get("x-bounded-map") is True:
                value_name = name + "Value"
                return f"dict[str, {self.type_of(additional, value_name, pointer + '/additionalProperties')}]"
            if additional is False:
                return self.object_type(schema, name, pointer)
            raise GenerationError(f"object schema is unrestricted or not a declared bounded map at {pointer}")
        if kind == "string":
            return "str"
        if kind == "integer":
            return "int"
        if kind == "number":
            return "float"
        if kind == "boolean":
            return "bool"
        if kind == "null":
            return "None"
        raise GenerationError(f"unsupported schema type at {pointer}: {kind!r}")

    def object_type(self, schema: dict[str, Any], name: str, pointer: str) -> str:
        self.claim(name, pointer)
        if name in self.classes:
            return name
        properties = schema.get("properties", {})
        if not isinstance(properties, dict):
            raise GenerationError(f"object properties must be a map at {pointer}")
        fields: dict[str, str] = {}
        for field_name in sorted(properties):
            if not _IDENTIFIER.fullmatch(field_name) or keyword.iskeyword(field_name):
                raise GenerationError(f"property is not a Python identifier at {pointer}: {field_name!r}")
            fields[field_name] = self.type_of(
                properties[field_name],
                _nested_name(name, field_name),
                f"{pointer}/properties/{_pointer_part(field_name)}",
            )
        self.classes[name] = (schema, fields)
        return name

    def _merge_all_of(self, schema: dict[str, Any], pointer: str) -> dict[str, Any]:
        result = {key: value for key, value in schema.items() if key != "allOf"}
        branches = schema["allOf"]
        if not isinstance(branches, list) or not branches:
            raise GenerationError(f"allOf must be a non-empty array at {pointer}")
        merged_properties = dict(result.get("properties", {}))
        required = list(result.get("required", []))
        for index, branch in enumerate(branches):
            if not isinstance(branch, dict):
                raise GenerationError(f"allOf branch is not a schema at {pointer}/{index}")
            if "$ref" in branch:
                target, _ = _resolve_pointer(self.root, branch["$ref"])
                if not isinstance(target, dict):
                    raise GenerationError(f"allOf reference is not a schema at {pointer}/{index}")
                branch = target
            structural = set(branch) & {"properties", "required", "type", "additionalProperties"}
            if not structural:
                continue
            if branch.get("type", "object") != "object" or branch.get("additionalProperties", False) is not False:
                raise GenerationError(f"allOf shape must be a closed object at {pointer}/{index}")
            for field_name, field_schema in branch.get("properties", {}).items():
                previous = merged_properties.get(field_name)
                if previous is not None and previous != field_schema:
                    raise GenerationError(f"allOf defines incompatible property {field_name!r} at {pointer}")
                merged_properties[field_name] = field_schema
            required.extend(branch.get("required", []))
        result["type"] = "object"
        result["additionalProperties"] = False
        result["properties"] = merged_properties
        result["required"] = list(dict.fromkeys(required))
        return result


def _types(schemas: list[dict[str, Any]], catalog: dict[str, Any]) -> bytes:
    lines = [
        "# @generated by foundation-sdk-generate; do not edit.",
        f"# machine identity: {catalog['machine_identity']['digest']}",
        f"# generation profile: {catalog['generation_profile']['digest']}",
        "from __future__ import annotations",
        "",
        "from typing import Literal, NotRequired, Required, TypedDict",
        "",
        "",
    ]
    classes: dict[str, tuple[dict[str, Any], dict[str, str]]] = {}
    aliases: dict[str, str] = {}
    for schema in sorted(schemas, key=lambda item: item["title"]):
        name = schema["title"]
        if not _IDENTIFIER.fullmatch(name) or keyword.iskeyword(name):
            raise GenerationError(f"schema title is not a Python type name: {name!r}")
        compiler = _Compiler(schema, name)
        expression = compiler.type_of(schema, name, "#")
        for class_name, value in compiler.classes.items():
            if class_name in classes:
                previous_schema, previous_fields = classes[class_name]
                if (
                    class_name == name
                    and set(previous_schema.get("required", [])) == set(value[0].get("required", []))
                    and set(previous_schema.get("properties", {})) == set(value[0].get("properties", {}))
                ):
                    continue
                raise GenerationError(f"duplicate generated Python type name: {class_name}")
            classes[class_name] = value
        for alias_name, alias in compiler.aliases.items():
            if alias_name != name and (alias_name in aliases or alias_name in classes):
                raise GenerationError(f"duplicate generated Python alias: {alias_name}")
            aliases[alias_name] = alias
        if expression != name:
            aliases[name] = expression

    for name in sorted(classes):
        schema, fields = classes[name]
        required = set(schema.get("required", []))
        lines.append(f"class {name}(TypedDict):")
        properties = schema.get("properties", {})
        if not properties:
            lines.append("    pass")
        for field_name in sorted(properties):
            wrapper = "Required" if field_name in required else "NotRequired"
            lines.append(f"    {field_name}: {wrapper}[{fields[field_name]}]")
        lines.extend(["", ""])
    alias_names = set(aliases)
    rendered_aliases: set[str] = set()
    ordered_aliases: list[str] = []
    remaining = sorted(alias_names)
    while remaining:
        ready = [
            name for name in remaining
            if (set(_IDENTIFIER.findall(aliases[name])) & alias_names) - {name} <= rendered_aliases
        ]
        if not ready:
            raise GenerationError(f"generated aliases contain an unresolved dependency cycle: {remaining}")
        name = ready[0]
        ordered_aliases.append(name)
        rendered_aliases.add(name)
        remaining.remove(name)
    for name in ordered_aliases:
        expression = aliases[name]
        if not expression:
            raise GenerationError(f"incomplete generated alias: {name}")
        lines.extend([f"{name} = {expression}", ""])
    return "\n".join(lines).rstrip().encode("utf-8") + b"\n"


_DOMAIN_FIELDS = {
    "actor_assertion_digest_domain": "ACTOR_ASSERTION_DIGEST_DOMAIN",
    "actor_context_digest_domain": "ACTOR_CONTEXT_DIGEST_DOMAIN",
    "approval_operation_digest_domain": "APPROVAL_OPERATION_DIGEST_DOMAIN",
    "approval_request_operation_digest_domain": "APPROVAL_REQUEST_OPERATION_DIGEST_DOMAIN",
    "approval_request_payload_digest_domain": "APPROVAL_REQUEST_PAYLOAD_DIGEST_DOMAIN",
    "async_context_record_digest_domain": "ASYNC_CONTEXT_RECORD_DIGEST_DOMAIN",
    "authorization_scope_digest_domain": "AUTHORIZATION_SCOPE_DIGEST_DOMAIN",
    "context_envelope_digest_domain": "CONTEXT_ENVELOPE_DIGEST_DOMAIN",
    "delegation_chain_digest_domain": "DELEGATION_CHAIN_DIGEST_DOMAIN",
    "delegation_grant_digest_domain": "DELEGATION_GRANT_DIGEST_DOMAIN",
    "effective_action_digest_domain": "EFFECTIVE_ACTION_DIGEST_DOMAIN",
    "event_schema_digest_domain": "EVENT_SCHEMA_DIGEST_DOMAIN",
    "execution_context_digest_domain": "EXECUTION_CONTEXT_DIGEST_DOMAIN",
    "external_subject_digest_domain": "EXTERNAL_SUBJECT_DIGEST_DOMAIN",
    "field_projection_digest_domain": "FIELD_PROJECTION_DIGEST_DOMAIN",
    "http_body_digest_domain": "HTTP_BODY_DIGEST_DOMAIN",
    "manifest_digest_domain": "MANIFEST_DIGEST_DOMAIN",
    "manifest_set_digest_domain": "MANIFEST_SET_DIGEST_DOMAIN",
    "principal_context_digest_domain": "PRINCIPAL_CONTEXT_DIGEST_DOMAIN",
    "registration_facts_digest_domain": "REGISTRATION_FACTS_DIGEST_DOMAIN",
    "request_binding_digest_domain": "REQUEST_BINDING_DIGEST_DOMAIN",
    "resource_facts_digest_domain": "RESOURCE_FACTS_DIGEST_DOMAIN",
    "semantic_headers_digest_domain": "SEMANTIC_HEADERS_DIGEST_DOMAIN",
    "workload_digest_domain": "WORKLOAD_DIGEST_DOMAIN",
}


def _constants(
    catalog: dict[str, Any], schemas: list[dict[str, Any]], schema_digests: dict[str, str]
) -> bytes:
    preimage = next(item for item in schemas if item["title"] == "WorkloadRegistrationDescriptorPreimage")
    paths = {item["title"]: f"schemas/{item['path']}" for item in schemas}
    domains = {key: catalog[key] for key in sorted(_DOMAIN_FIELDS)}
    lines = [
        "# @generated by foundation-sdk-generate; do not edit.",
        f"MACHINE_IDENTITY = {catalog['machine_identity']!r}",
        f"GENERATION_PROFILE = {catalog['generation_profile']!r}",
        f"MACHINE_IDENTITY_DIGEST = {_string(catalog['machine_identity']['digest'])}",
        f"GENERATION_PROFILE_DIGEST = {_string(catalog['generation_profile']['digest'])}",
        f"PYTHON_GENERATOR_VERSION = {_string(PYTHON_GENERATOR_VERSION)}",
        f"CATALOG_FILE_SHA256 = {_string(_digest(catalog['raw']))}",
        f"CONTRACT_VERSION = {_string(catalog['contract_version'])}",
        f"READER_MINOR = {catalog['reader_minor']!r}",
        f"FEATURES = {tuple(catalog['features'])!r}",
        f"POLICY_OPERATIONS = {tuple(item['operation'] for item in catalog['policy_operation_inventory'])!r}",
        f"POLICY_OPERATION_STAGE_ALLOWLIST = {tuple(catalog['policy_operation_stage_allowlist'])!r}",
        f"REMOVED_POLICY_OPERATIONS = {tuple(item['operation'] for item in catalog['policy_operation_registry']['removed_operations'])!r}",
        f"POLICY_OPERATION_INVENTORY = {tuple((item['operation'], item['implemented_in_stage'], item['proof_kind']) for item in catalog['policy_operation_inventory'])!r}",
        f"DIGEST_DOMAINS = {domains!r}",
        *(f"{constant} = {_string(catalog[key])}" for key, constant in sorted(_DOMAIN_FIELDS.items(), key=lambda item: item[1])),
        f"DESCRIPTOR_PREIMAGE_FIELDS = {tuple(preimage['required'])!r}",
        f"SCHEMA_PATHS = {paths!r}",
        f"SCHEMA_DIGESTS = {schema_digests!r}",
        "",
    ]
    return "\n".join(lines).encode("utf-8")


def _init(schemas: list[dict[str, Any]]) -> bytes:
    names = sorted(item["title"] for item in schemas)
    constants = sorted([
        *_DOMAIN_FIELDS.values(),
        "CATALOG_FILE_SHA256",
        "CONTRACT_VERSION",
        "GENERATION_PROFILE",
        "GENERATION_PROFILE_DIGEST",
        "MACHINE_IDENTITY",
        "MACHINE_IDENTITY_DIGEST",
        "POLICY_OPERATIONS",
        "POLICY_OPERATION_INVENTORY",
        "POLICY_OPERATION_STAGE_ALLOWLIST",
        "REMOVED_POLICY_OPERATIONS",
        "PYTHON_GENERATOR_VERSION",
    ])
    lines = [
        "# @generated by foundation-sdk-generate; do not edit.",
        "from ._constants import (",
        *(f"    {name}," for name in constants),
        ")",
        f"from .types import {', '.join(names)}",
        "",
        f"__all__ = {sorted([*names, *constants])!r}",
        "",
    ]
    return "\n".join(lines).encode("utf-8")


def _sources(catalog_path: Path) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, bytes]]:
    raw_catalog = catalog_path.read_bytes()
    catalog = _load(raw_catalog, catalog_path)
    _reject_retired_schema_annotations(catalog, str(catalog_path))
    if not isinstance(catalog, dict) or not isinstance(catalog.get("artifacts"), list):
        raise GenerationError("catalog must be an object with artifacts")
    if "catalog_digest" in catalog:
        raise GenerationError("catalog contains the retired catalog_digest field")
    if isinstance(catalog.get("source"), dict) and "sha256" in catalog["source"]:
        raise GenerationError("catalog contains the retired source.sha256 field")
    machine_identity = catalog.get("machine_identity")
    if (
        not isinstance(machine_identity, dict)
        or set(machine_identity) != {"algorithm", "digest"}
        or machine_identity.get("algorithm") != "omni.foundation.catalog-machine-identity.v1"
        or not isinstance(machine_identity.get("digest"), str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", machine_identity["digest"], re.ASCII)
    ):
        raise GenerationError("catalog requires a valid structured machine_identity")
    generation_profile = catalog.get("generation_profile")
    if generation_profile != EXPECTED_GENERATION_PROFILE:
        raise GenerationError("catalog generation_profile is unknown or does not match the locked profile")
    catalog["raw"] = raw_catalog
    root = catalog_path.parent
    schemas: list[dict[str, Any]] = []
    resources: dict[str, bytes] = {"catalog.json": raw_catalog}
    titles: set[str] = set()
    basenames: set[str] = set()
    for artifact in catalog["artifacts"]:
        if artifact.get("kind") != "json-schema":
            continue
        relative = artifact["path"]
        path = root / relative
        raw = path.read_bytes()
        if _digest(raw) != artifact.get("sha256"):
            raise GenerationError(f"schema digest mismatch: {relative}")
        schema = _load(raw, path)
        _reject_retired_schema_annotations(schema, relative)
        if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            raise GenerationError(f"unsupported schema dialect: {relative}")
        if schema.get("x-machine-identity") != machine_identity:
            raise GenerationError(f"schema machine identity binding mismatch: {relative}")
        if schema.get("x-generation-profile") != generation_profile:
            raise GenerationError(f"schema generation profile binding mismatch: {relative}")
        title = schema.get("title")
        basename = Path(relative).name
        if not isinstance(title, str) or title in titles:
            raise GenerationError(f"missing or duplicate schema title: {relative}")
        if basename in basenames:
            raise GenerationError(f"duplicate schema basename: {basename}")
        titles.add(title)
        basenames.add(basename)
        schema["path"] = basename
        schemas.append(schema)
        resources[f"schemas/{basename}"] = raw
    required = {
        "Problem",
        "RegistrationFacts",
        "WorkloadRegistrationDescriptor",
        "WorkloadRegistrationDescriptorPreimage",
        "PolicyOperationRequest",
        "PolicyOperationResult",
        "PolicyBundleValidationContext",
        "PolicyProvenanceProof",
    }
    if not required.issubset(titles):
        raise GenerationError(f"catalog is missing historical schemas: {sorted(required - titles)}")
    return catalog, schemas, resources


def generate(catalog_path: Path, output: Path, *, check: bool = False) -> None:
    catalog_path = catalog_path.resolve()
    output = output.resolve()
    try:
        catalog, schemas, expected = _sources(catalog_path)
    except (OSError, KeyError, TypeError) as error:
        raise GenerationError(str(error)) from error
    schema_digests = {
        item["path"]: _digest(expected[f"schemas/{item['path']}"]) for item in schemas
    }
    manifest = {
        "machine_identity": catalog["machine_identity"],
        "generation_profile": catalog["generation_profile"],
        "catalog_file_sha256": _digest(catalog["raw"]),
        "contract_version": catalog["contract_version"],
        "generator_version": PYTHON_GENERATOR_VERSION,
        "policy_operations": [
            {
                "operation": item["operation"],
                "implemented_in_stage": item["implemented_in_stage"],
                "proof_kind": item["proof_kind"],
                "request_schema": item["request_schema"],
                "result_schema": item["result_schema"],
            }
            for item in catalog["policy_operation_inventory"]
        ],
        "policy_operation_stage_allowlist": catalog["policy_operation_stage_allowlist"],
        "removed_policy_operations": catalog["policy_operation_registry"]["removed_operations"],
        "schemas": {
            item["path"]: {
                "sha256": schema_digests[item["path"]],
                "source_id": item["x-source-id"],
                "title": item["title"],
            }
            for item in sorted(schemas, key=lambda value: value["path"])
        },
    }
    expected.update({
        "__init__.py": _init(schemas),
        "_constants.py": _constants(catalog, schemas, schema_digests),
        "manifest.json": _json(manifest),
        "types.py": _types(schemas, catalog),
    })
    if check:
        actual = {
            str(path.relative_to(output))
            for path in output.rglob("*")
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
        } if output.exists() else set()
        missing = sorted(set(expected) - actual)
        extra = sorted(actual - set(expected))
        drifted = sorted(
            name for name in set(expected) & actual
            if (output / name).read_bytes() != expected[name]
        )
        if missing or extra or drifted:
            raise GenerationError(f"generated drift: missing={missing}, extra={extra}, changed={drifted}")
        return
    for name, raw in expected.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
