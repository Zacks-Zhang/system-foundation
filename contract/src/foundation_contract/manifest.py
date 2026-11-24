from __future__ import annotations

import base64
import copy
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Sequence
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator, FormatChecker

from .errors import ContractError
from .jsonio import canonicalize, parse_json
from .policy import validate_hook_expression
from .semantics import domain_separated_digest

DEFAULT_CATALOG = Path("contract/generated/catalog.json")
CATEGORY_RANK = {
    "PUBLIC_NONSECURITY": 0,
    "LOCAL_READ": 1,
    "LOCAL_WRITE": 2,
    "FRESH_SENSITIVE": 3,
    "CRITICAL_APPROVAL": 4,
}
URN_KINDS = {"resource", "action", "capability", "meter"}
SHA256_DIGEST = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
REVISION = re.compile(r"0|[1-9][0-9]*", re.ASCII)
TENANT_ID = re.compile(r"[a-z][a-z0-9-]{0,55}", re.ASCII)
SEGMENT = re.compile(r"[a-z][a-z0-9-]{0,62}", re.ASCII)
MODULE_NAMESPACE = re.compile(r"[a-z][a-z0-9-]{0,62}(\.[a-z][a-z0-9-]{0,62})+", re.ASCII)
UTC_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z",
    re.ASCII,
)
EMBEDDED_DATA_SCOPE_FEATURE = "resource-instance-digest-v1"
UNORDERED_ARRAY_FIELDS = {
    "actions",
    "apis",
    "artifact_signatures",
    "attributes",
    "connect_src",
    "data_scope_features",
    "default_audiences",
    "dimensions",
    "environment_bindings",
    "events",
    "enum",
    "fields",
    "hooks",
    "img_src",
    "issuer_allowlist",
    "key_thumbprints",
    "microfrontends",
    "operations",
    "required_actions",
    "required_capabilities",
    "required_features",
    "required",
    "resources",
    "sdk_requirements",
    "script_src",
    "style_src",
    "usage_meters",
}


def _invalid(message: str, code: str = "invalid_request") -> ContractError:
    return ContractError(code, message)


def _catalog(path: Path | None) -> dict[str, Any]:
    value = parse_json((path or DEFAULT_CATALOG).read_bytes())
    if not isinstance(value, dict):
        raise _invalid("catalog must be an object")
    return value


def _schema(name: str, catalog_path: Path | None) -> dict[str, Any]:
    root = (catalog_path or DEFAULT_CATALOG).parent
    for path in sorted((root / "json-schema").glob("*.json")):
        value = parse_json(path.read_bytes())
        if isinstance(value, dict) and value.get("title") == name:
            return value
    raise _invalid(f"generated schema not found: {name}")


def _schema_value(value: Any, name: str, catalog_path: Path | None) -> dict[str, Any]:
    parsed = parse_json(value) if isinstance(value, bytes) else copy.deepcopy(value)
    if not isinstance(parsed, dict):
        raise _invalid(f"{name} must be an object")
    validator = Draft202012Validator(_schema(name, catalog_path), format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(parsed), key=lambda error: list(error.absolute_path))
    if errors:
        path = ".".join(str(part) for part in errors[0].absolute_path) or "<root>"
        raise _invalid(f"{name} validation failed at {path}: {errors[0].message}")
    return parsed


def _check_revision(value: str) -> None:
    if not isinstance(value, str) or not REVISION.fullmatch(value) or int(value) > 18446744073709551615:
        raise _invalid("revision is outside the canonical uint64 string grammar")


def _check_digest(value: str) -> None:
    if not isinstance(value, str) or not SHA256_DIGEST.fullmatch(value):
        raise _invalid("digest is not canonical sha256:<64 lowercase hex>")


def _check_compact_jws(value: str, *, expected_digest_domain: str | None = None) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", value, re.ASCII):
        raise _invalid("signature is not a three-segment compact JWS")
    decoded_segments: list[bytes] = []
    for segment in value.split("."):
        if not segment or len(segment) % 4 == 1:
            raise _invalid("signature contains an impossible base64url length")
        try:
            decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        except (ValueError, UnicodeError) as error:
            raise _invalid("signature contains invalid base64url") from error
        if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != segment:
            raise _invalid("signature base64url is not canonical")
        decoded_segments.append(decoded)
    try:
        header = parse_json(decoded_segments[0])
    except ContractError as error:
        raise _invalid("signature protected header is not canonical UTF-8 JSON") from error
    if not isinstance(header, dict):
        raise _invalid("signature protected header must be an object")
    for field in ("alg", "kid", "typ", "contract_version", "digest_domain"):
        if not isinstance(header.get(field), str) or not header[field]:
            raise _invalid(f"signature protected header requires string {field}")
    if header["alg"] != "EdDSA":
        raise _invalid("signature protected header alg must be EdDSA")
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,127}", header["kid"], re.ASCII):
        raise _invalid("signature kid is not a canonical id")
    if header["contract_version"] != "1.0":
        raise _invalid("signature protected header contract_version must be 1.0")
    if not re.fullmatch(r"[a-z][a-z0-9.-]*", header["digest_domain"], re.ASCII):
        raise _invalid("signature digest_domain is not a canonical ASCII domain")
    if not re.fullmatch(r"[A-Za-z0-9+._-]+", header["typ"], re.ASCII):
        raise _invalid("signature typ is not a canonical ASCII media type")
    if expected_digest_domain is not None and header["digest_domain"] != expected_digest_domain:
        raise _invalid("signature digest_domain does not match its object")
    if {"jku", "x5u", "jwk"} & header.keys():
        raise _invalid("signature protected header contains a prohibited extension")
    if "crit" in header:
        if header["crit"] != ["b64"] or header.get("b64") is not True:
            raise _invalid("signature crit must be exactly ['b64'] and bind b64=true")
    elif "b64" in header:
        raise _invalid("signature b64 must be absent unless registered by crit=['b64']")
    return header["kid"]


def _signature_kids(values: Sequence[str], *, expected_digest_domain: str | None = None) -> set[str]:
    kids = {_check_compact_jws(value, expected_digest_domain=expected_digest_domain) for value in values}
    if len(kids) != len(values):
        raise _invalid("signature set contains duplicate kid values")
    return kids


def _normalize(value: Any, *, field: str | None = None, under_extensions: bool = False) -> Any:
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            result[key] = _normalize(
                item,
                field=key,
                under_extensions=under_extensions or field == "extensions",
            )
        return result
    if isinstance(value, list):
        normalized = [
            _normalize(item, field=field, under_extensions=under_extensions)
            for item in value
        ]
        if under_extensions or field not in UNORDERED_ARRAY_FIELDS:
            return normalized
        unique = {canonicalize(item): item for item in normalized}
        return [unique[key] for key in sorted(unique)]
    return copy.deepcopy(value)


def _manifest_digest_domain(catalog_path: Path | None) -> str:
    return _catalog(catalog_path)["manifest_digest_domain"]


def manifest_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    parsed = parse_json(value) if isinstance(value, bytes) else copy.deepcopy(value)
    if not isinstance(parsed, dict):
        raise _invalid("Manifest must be an object")
    body = {key: item for key, item in parsed.items() if key not in {"manifest_digest", "signatures"}}
    return domain_separated_digest(_manifest_digest_domain(catalog_path), _normalize(body))


def _validate_uri(value: str, *, origin_only: bool = False, https_only: bool = False) -> None:
    if not isinstance(value, str) or not value.isascii() or any(char in value for char in "\r\n"):
        raise _invalid("URI must be non-empty ASCII without line breaks")
    parsed = urlsplit(value)
    if not parsed.scheme or (https_only and parsed.scheme != "https") or not parsed.netloc:
        raise _invalid("URI must use the required absolute scheme and host")
    if "*" in parsed.netloc or parsed.hostname is None:
        raise _invalid("URI host must be an exact name without a wildcard")
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise _invalid("URI must not contain userinfo, query or fragment")
    if origin_only and parsed.path not in {"", "/"}:
        raise _invalid("endpoint allowlist entries must be exact origins")


def _split_namespace_and_name(value: str, kind: str) -> tuple[str, str]:
    prefix = f"urn:omni:{kind}:"
    if not isinstance(kind, str) or kind not in URN_KINDS or not isinstance(value, str):
        raise _invalid("URN kind is not supported", "invalid_urn")
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as error:
        raise _invalid("URN must be strict lowercase ASCII", "invalid_urn") from error
    if not value.startswith(prefix) or len(raw) > 512 or any(0x41 <= byte <= 0x5A for byte in raw):
        raise _invalid("URN prefix, length or lowercase grammar is invalid", "invalid_urn")
    rest = value[len(prefix) :]
    if rest.startswith("tenant-"):
        pieces = rest.split(":", 2)
        if len(pieces) != 3:
            raise _invalid("tenant URN must contain tenant id, namespace and name", "invalid_urn")
        tenant, first, name = pieces
        if (
            not re.fullmatch(r"tenant-[a-z][a-z0-9-]{0,55}", tenant, re.ASCII)
            or tenant.removeprefix("tenant-").startswith("xn--")
            or not all(SEGMENT.fullmatch(part) for part in first.split("."))
        ):
            raise _invalid("tenant namespace grammar is invalid", "invalid_urn")
        namespace = f"{tenant}:{first}"
    else:
        pieces = rest.split(":", 1)
        if len(pieces) != 2:
            raise _invalid("URN must contain a namespace and name", "invalid_urn")
        namespace, name = pieces
        if not all(SEGMENT.fullmatch(part) for part in namespace.split(".")):
            raise _invalid("URN namespace grammar is invalid", "invalid_urn")
    if kind == "resource":
        names = name.split("/")
        if not 1 <= len(names) <= 8:
            raise _invalid("resource-name must contain 1..8 segments", "invalid_urn")
        if not all(SEGMENT.fullmatch(part) for part in names):
            raise _invalid("resource-name grammar is invalid", "invalid_urn")
    elif not all(SEGMENT.fullmatch(part) for part in name.split(".")):
        raise _invalid(f"{kind}-name grammar is invalid", "invalid_urn")
    if any(part.startswith("xn--") for part in [*namespace.split("."), *name.replace("/", ".").split(".")]):
        raise _invalid("punycode labels are not canonical Foundation URN segments", "invalid_urn")
    if any(not part or len(part.encode("ascii")) > 63 for part in re.split(r"[.:/]", value[len("urn:omni:") :])):
        raise _invalid("URN contains an empty or overlong segment", "invalid_urn")
    return namespace, name


def validate_urn(kind: str, value: str) -> str:
    """Validate exact bytes; return the canonical value, which equals the input."""

    _split_namespace_and_name(value, kind)
    return value


def validate_event_type(module_namespace: str, event_type: str) -> str:
    """Validate event type segments and their strict module_namespace prefix."""

    if not isinstance(module_namespace, str) or not MODULE_NAMESPACE.fullmatch(module_namespace):
        raise _invalid("module_namespace must be canonical lowercase reverse DNS")
    if not isinstance(event_type, str):
        raise _invalid("event_type must be a string")
    event_segments = event_type.split(".")
    namespace_segments = module_namespace.split(".")
    if (
        not all(SEGMENT.fullmatch(segment) for segment in event_segments)
        or len(event_segments) <= len(namespace_segments)
        or event_segments[: len(namespace_segments)] != namespace_segments
    ):
        raise _invalid("event_type must be a strict segment suffix of module_namespace")
    return event_type


def _validate_namespace(namespace: Any) -> None:
    if not isinstance(namespace, str) or not namespace or not namespace.isascii():
        raise _invalid("namespace must be non-empty ASCII")
    tenant = re.fullmatch(r"tenant-([a-z][a-z0-9-]{0,55}):(.+)", namespace, re.ASCII)
    if tenant:
        tenant_prefix = f"tenant-{tenant.group(1)}"
        if tenant.group(1).startswith("xn--"):
            raise _invalid("punycode tenant ids are not canonical Foundation namespace segments")
        tail = tenant.group(2)
    else:
        tenant_prefix = None
        tail = namespace
    parts = tail.split(".")
    if (
        not tail
        or (tenant_prefix is not None and not SEGMENT.fullmatch(tenant_prefix))
        or not all(SEGMENT.fullmatch(part) for part in parts)
        or any(part.startswith("xn--") for part in parts)
    ):
        raise _invalid("namespace grammar is invalid")


def _namespace_contains(owner: str, candidate: str) -> bool:
    return candidate == owner or candidate.startswith(owner + ".")


def _parse_time(value: str) -> datetime:
    if not isinstance(value, str) or not UTC_TIME.fullmatch(value):
        raise _invalid("time must be RFC 3339 UTC with a literal Z")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except (TypeError, ValueError) as error:
        raise _invalid("time must be RFC 3339 UTC with a literal Z") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise _invalid("time must include a valid UTC offset")
    return parsed


@dataclass(frozen=True)
class NamespaceOwnershipValidation:
    value: dict[str, Any]
    namespace: str


def validate_namespace_ownership(
    ownership: Any,
    *,
    kind: str,
    value: str,
    effective_now: str,
    catalog_path: Path | None = None,
) -> NamespaceOwnershipValidation:
    parsed = _schema_value(ownership, "NamespaceOwnership", catalog_path)
    _validate_namespace(parsed["namespace"])
    _check_revision(parsed["delegation_revision"])
    now = _parse_time(effective_now)
    valid_until = _parse_time(parsed["valid_until"])
    if kind == "namespace":
        _validate_namespace(value)
        candidate_namespace = value
    elif kind in URN_KINDS:
        candidate_namespace, _ = _split_namespace_and_name(value, kind)
    else:
        raise _invalid("namespace ownership candidate kind is not supported")
    if not _namespace_contains(parsed["namespace"], candidate_namespace):
        raise _invalid("candidate namespace is outside ownership", "forbidden")
    if parsed["scope"] == "GLOBAL":
        if "tenant_id" in parsed or candidate_namespace.startswith("tenant-"):
            raise _invalid("GLOBAL ownership cannot cover a tenant namespace", "forbidden")
    else:
        tenant_id = parsed.get("tenant_id")
        if not isinstance(tenant_id, str) or not TENANT_ID.fullmatch(tenant_id):
            raise _invalid("TENANT ownership requires a canonical tenant_id", "forbidden")
        if not candidate_namespace.startswith(f"tenant-{tenant_id}:"):
            raise _invalid("candidate namespace crosses tenant scope", "forbidden")
    prefix = parsed["namespace"]
    for allowed in parsed["allowed_prefixes"]:
        _validate_namespace(allowed)
        if not _namespace_contains(prefix, allowed):
            raise _invalid("allowed_prefix exceeds delegated ownership", "forbidden")
    if parsed["allowed_prefixes"] and not any(
        _namespace_contains(allowed, candidate_namespace) for allowed in parsed["allowed_prefixes"]
    ):
        raise _invalid("candidate namespace is outside every delegated prefix", "forbidden")
    if now >= valid_until:
        raise _invalid("namespace ownership has expired", "forbidden")
    return NamespaceOwnershipValidation(parsed, candidate_namespace)


def _validate_action_descriptor(action: dict[str, Any]) -> None:
    category = action["declared_category"]
    stale = action["max_stale_ms"]
    limits = {"LOCAL_READ": 300000, "LOCAL_WRITE": 60000, "FRESH_SENSITIVE": 0, "CRITICAL_APPROVAL": 0, "PUBLIC_NONSECURITY": 0}
    if stale > limits[category]:
        raise _invalid(f"{category} max_stale_ms exceeds its hard bound")
    if category in {"PUBLIC_NONSECURITY", "LOCAL_READ"} and action["side_effect"]:
        raise _invalid(f"{category} cannot declare a side effect")
    if category == "LOCAL_WRITE" and not action["side_effect"]:
        raise _invalid("LOCAL_WRITE must declare side_effect=true")
    if category in {"LOCAL_WRITE", "FRESH_SENSITIVE", "CRITICAL_APPROVAL"} and action["side_effect"] and not action["idempotency_required"]:
        raise _invalid(f"{category} side-effecting actions require idempotency_required=true")
    if category == "CRITICAL_APPROVAL":
        if action["approval_template_id"] is None or action["approval_template_revision"] is None:
            raise _invalid("CRITICAL_APPROVAL requires an approval template and revision")
    elif action["approval_template_id"] is not None or action["approval_template_revision"] is not None:
        raise _invalid("non-critical declared actions cannot bind an approval template")
    namespace, action_name = _split_namespace_and_name(action["action"], "action")
    if namespace == "foundation":
        if action_name in {"create", "update"}:
            if CATEGORY_RANK[category] < CATEGORY_RANK["LOCAL_WRITE"] or not action["side_effect"] or not action["idempotency_required"]:
                raise _invalid(f"foundation:{action_name} must be LOCAL_WRITE or higher, side-effectful and idempotent")
        elif action_name == "delete" and CATEGORY_RANK[category] < CATEGORY_RANK["LOCAL_WRITE"]:
            raise _invalid("foundation:delete must be at least LOCAL_WRITE")
        elif action_name == "manage" and CATEGORY_RANK[category] < CATEGORY_RANK["FRESH_SENSITIVE"]:
            raise _invalid("foundation:manage must be at least FRESH_SENSITIVE")
        elif action_name == "execute" and category == "PUBLIC_NONSECURITY":
            raise _invalid("foundation:execute cannot be PUBLIC_NONSECURITY")
    _split_namespace_and_name(action["resource_type"], "resource")
    _check_digest(action["request_schema"])


def _validate_api_descriptor(api: dict[str, Any], actions: set[str]) -> None:
    _validate_uri(api["base_uri"])
    operations = api["operations"]
    if not operations:
        raise _invalid("API must contain at least one operation")
    operation_ids: set[str] = set()
    for operation in operations:
        operation_id = operation["operation_id"]
        if operation_id in operation_ids:
            raise _invalid("API operation_id values must be unique")
        operation_ids.add(operation_id)
        if operation["action"] not in actions:
            raise _invalid("API operation references an unknown action")
        protocol_fields = {
            "HTTP": {"method", "path"},
            "MCP": {"mcp_method"},
            "WEBSOCKET": {"ws_message_type"},
        }
        selected = protocol_fields[api["protocol"]]
        present = set(operation) - {"operation_id", "action"}
        if present != selected:
            raise _invalid("API operation contains a field from the wrong protocol or omits a required field")
        if api["protocol"] == "HTTP":
            path = operation["path"]
            if not path.startswith("/"):
                raise _invalid("HTTP path must start with /")
            segments = path.split("/")[1:]
            parameters = []
            for segment in segments:
                if "{" in segment or "}" in segment:
                    match = re.fullmatch(r"\{([a-z][a-z0-9_]{0,63})\}", segment)
                    if match is None:
                        raise _invalid("HTTP path parameters must occupy a complete canonical segment")
                    parameters.append(match.group(1))
            if len(parameters) > 8:
                raise _invalid("HTTP path parameters must be complete lowercase segments and at most 8")
            if re.search(r"[?#\\]|//|\.\.", path):
                raise _invalid("HTTP path contains a prohibited form")
        elif api["protocol"] == "MCP":
            if len(operation["mcp_method"].encode("ascii")) > 128 or not re.fullmatch(r"[a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*)*", operation["mcp_method"]):
                raise _invalid("MCP method is not canonical lowercase dotted ASCII")


def _validate_csp(csp: dict[str, Any]) -> None:
    forbidden = {"*", "'unsafe-inline'", "'unsafe-eval'", "unsafe-inline", "unsafe-eval"}
    for key in ("script_src", "style_src", "connect_src", "img_src"):
        values = csp[key]
        if len(values) != len(set(values)):
            raise _invalid("CSP source arrays must be unique")
        for source in values:
            if source in forbidden:
                raise _invalid("unsafe CSP source is forbidden")
            if key in {"script_src", "style_src"} and re.fullmatch(r"'nonce-[A-Za-z0-9+/=_-]+'", source):
                continue
            if key == "img_src" and re.fullmatch(r"data:image/(?:png|gif|jpeg|webp);base64", source):
                continue
            _validate_uri(source, origin_only=True, https_only=True)


def _walk_event_schema(value: Any) -> None:
    forbidden_keywords = {"$ref", "$dynamicRef", "$recursiveRef", "script", "javascript", "eval", "function", "remote"}
    if not isinstance(value, dict):
        raise _invalid("event schema property values must be Schema node objects")
    if forbidden_keywords & value.keys():
        raise _invalid("event data schema contains a remote or executable keyword")
    schema_type = value.get("type")
    if schema_type not in {"string", "number", "integer", "boolean", "null", "array", "object"}:
        raise _invalid("event schema nodes require a supported type")
    if schema_type == "object":
        if value.get("additionalProperties") is not False:
            raise _invalid("event schema object nodes must set additionalProperties=false")
        properties = value.get("properties")
        if not isinstance(properties, dict) or not properties:
            raise _invalid("event schema object nodes require a non-empty properties object")
        required = value.get("required", [])
        if not set(required).issubset(properties.keys()):
            raise _invalid("event schema required fields must exist in properties")
        for property_schema in properties.values():
            _walk_event_schema(property_schema)
    elif schema_type == "array":
        if not isinstance(value.get("items"), dict):
            raise _invalid("event schema array nodes require an object items schema")
        _walk_event_schema(value["items"])
    for key in ("fn", "transform", "customEvaluator"):
        if key in value:
            raise _invalid("event data schema contains a custom evaluator")


def _validate_manifest_semantics(
    manifest: dict[str, Any],
    *,
    registered_extension_namespaces: Iterable[str],
    namespace_ownerships: Sequence[Any],
    effective_now: str | None,
    catalog_path: Path | None,
) -> None:
    if not isinstance(manifest["module_namespace"], str) or not MODULE_NAMESPACE.fullmatch(manifest["module_namespace"]):
        raise _invalid("module_namespace must be canonical lowercase reverse DNS")
    _validate_uri(manifest["workload"]["issuer"])
    for audience in manifest["workload"]["default_audiences"]:
        _validate_uri(audience)
    resources = manifest["resources"]
    resource_types: set[str] = set()
    resource_attribute_types: dict[str, str] = {}
    for resource in resources:
        resource_type = resource["resource_type"]
        _split_namespace_and_name(resource_type, "resource")
        if resource_type in resource_types:
            raise _invalid("resource_type values must be unique")
        resource_types.add(resource_type)
        names = [attribute["name"] for attribute in resource["attributes"]]
        if len(names) != len(set(names)):
            raise _invalid("resource attribute names must be unique within a resource type")
        for attribute in resource["attributes"]:
            previous_type = resource_attribute_types.get(attribute["name"])
            if previous_type is not None and previous_type != attribute["type"]:
                raise _invalid("one Manifest attribute name has conflicting declared types")
            resource_attribute_types[attribute["name"]] = attribute["type"]
        if len(resource["data_scope_features"]) != len(set(resource["data_scope_features"])):
            raise _invalid("resource data_scope_features must be unique")
        allowed_features = {EMBEDDED_DATA_SCOPE_FEATURE, *names}
        unknown_features = set(resource["data_scope_features"]) - allowed_features
        if unknown_features:
            raise _invalid(f"resource data_scope_features contains unknown names: {sorted(unknown_features)}")

    actions = manifest["actions"]
    action_urns: set[str] = set()
    for action in actions:
        _validate_action_descriptor(action)
        if action["action"] in action_urns:
            raise _invalid("action URNs must be unique")
        action_urns.add(action["action"])
        if action["resource_type"] not in resource_types:
            raise _invalid("action resource_type must be declared in this Manifest")

    for capability in manifest["required_capabilities"]:
        _split_namespace_and_name(capability, "capability")
    for meter in manifest["usage_meters"]:
        _split_namespace_and_name(meter["meter"], "meter")

    api_ids: set[str] = set()
    for api in manifest["apis"]:
        if api["api_id"] in api_ids:
            raise _invalid("api_id values must be unique")
        api_ids.add(api["api_id"])
        _validate_api_descriptor(api, action_urns)

    sdk_languages: set[str] = set()
    for requirement in manifest["sdk_requirements"]:
        if requirement["language"] in sdk_languages:
            raise _invalid("at most one SDK requirement is allowed per language")
        sdk_languages.add(requirement["language"])
        expected_package = {
            "PYTHON": "foundation-sdk",
            "TYPESCRIPT": "@foundation/sdk-core",
        }[requirement["language"]]
        if requirement["package_name"] != expected_package:
            raise _invalid("SDK requirement must name the official package for its language")

    hook_ids: set[str] = set()
    approval_hook_bindings: dict[str, set[tuple[str, str]]] = {}
    for hook in manifest["hooks"]:
        if hook["hook_id"] in hook_ids:
            raise _invalid("hook_id values must be unique")
        hook_ids.add(hook["hook_id"])
        validate_hook_expression(
            hook["expression"], resource_attribute_types=resource_attribute_types
        )
        for action in hook["actions"]:
            if action not in action_urns:
                raise _invalid("Hook references an unknown action")
        if hook["point"] == "REQUIRE_APPROVAL":
            if hook["approval_template_id"] is None or hook["approval_template_revision"] is None:
                raise _invalid("REQUIRE_APPROVAL hook requires a template and revision")
            binding = (hook["approval_template_id"], hook["approval_template_revision"])
            for action in hook["actions"]:
                approval_hook_bindings.setdefault(action, set()).add(binding)
        elif hook["approval_template_id"] is not None or hook["approval_template_revision"] is not None:
            raise _invalid("non-approval Hook cannot bind an approval template")
    if any(len(bindings) > 1 for bindings in approval_hook_bindings.values()):
        raise _invalid("one action cannot bind multiple different REQUIRE_APPROVAL templates")

    requires_oa = any(action["declared_category"] == "CRITICAL_APPROVAL" for action in actions) or any(
        hook["point"] == "REQUIRE_APPROVAL" for hook in manifest["hooks"]
    )
    if requires_oa and (
        "approval-grant-v1" not in manifest["required_features"]
        or "urn:omni:capability:foundation:approval.grant" not in manifest["required_capabilities"]
    ):
        raise _invalid("approval actions or hooks require approval-grant-v1 and the OA capability")

    view_ids: set[str] = set()
    for view in manifest["microfrontends"]:
        if view["view_id"] in view_ids:
            raise _invalid("view_id values must be unique")
        view_ids.add(view["view_id"])
        _validate_uri(view["entry_uri"], https_only=True)
        _check_digest(view["artifact_digest"])
        _signature_kids(view["artifact_signatures"])
        for action in view["required_actions"]:
            if action not in action_urns:
                raise _invalid("Microfrontend references an unknown action")
        _validate_csp(view["csp"])

    event_types: set[str] = set()
    for event in manifest["events"]:
        validate_event_type(manifest["module_namespace"], event["event_type"])
        if event["event_type"] in event_types:
            raise _invalid("event_type values must be unique")
        event_types.add(event["event_type"])
        _walk_event_schema(event["data_schema"]["schema"])
        expected = event_schema_digest(event["data_schema"]["schema"], catalog_path=catalog_path)
        if event["data_schema"]["schema_digest"] != expected:
            raise ContractError("integrity_error", "EventSchema schema_digest mismatch")

    meter_ids: set[str] = set()
    for meter in manifest["usage_meters"]:
        if meter["meter"] in meter_ids:
            raise _invalid("usage meter values must be unique")
        meter_ids.add(meter["meter"])
        if len(meter["dimensions"]) != len(set(meter["dimensions"])):
            raise _invalid("usage meter dimensions must be unique")
        for dimension in meter["dimensions"]:
            if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", dimension, re.ASCII):
                raise _invalid("usage dimension is not a canonical low-cardinality name")

    for binding in manifest.get("environment_bindings", []):
        for issuer in binding["issuer_allowlist"]:
            _validate_uri(issuer)
        for endpoint in binding["endpoint_allowlist"]:
            _validate_uri(endpoint, origin_only=True, https_only=True)
        if binding.get("expected_config_digest") is not None:
            _check_digest(binding["expected_config_digest"])

    if isinstance(registered_extension_namespaces, (str, bytes)):
        raise _invalid("registered extension namespaces must be a collection")
    allowed_namespaces = set(registered_extension_namespaces)
    if not all(isinstance(namespace, str) for namespace in allowed_namespaces):
        raise _invalid("registered extension namespaces must be strings")
    for namespace in allowed_namespaces:
        _validate_namespace(namespace)
    for namespace, extension in manifest["extensions"].items():
        _validate_namespace(namespace)
        if namespace not in allowed_namespaces:
            raise _invalid("unknown or unregistered extension namespace")
        if len(canonicalize(extension)) > 16384:
            raise _invalid("extension value exceeds 16384 canonical bytes")

    if namespace_ownerships:
        if effective_now is None:
            raise _invalid("effective_now is required when namespace ownership is checked")
        for kind, values in (
            ("namespace", {manifest["module_namespace"]}),
            ("resource", resource_types),
            ("action", action_urns),
            ("meter", meter_ids),
        ):
            for candidate in values:
                last_error: ContractError | None = None
                for ownership in namespace_ownerships:
                    try:
                        parsed_ownership = validate_namespace_ownership(
                            ownership,
                            kind=kind,
                            value=candidate,
                            effective_now=effective_now,
                            catalog_path=catalog_path,
                        )
                    except ContractError as error:
                        if error.error_code == "invalid_request":
                            raise
                        last_error = error
                    else:
                        if parsed_ownership.value["owner_publisher_id"] == manifest["publisher_id"]:
                            break
                        last_error = _invalid("namespace owner does not match the Manifest publisher", "forbidden")
                else:
                    raise _invalid("Manifest URN is not covered by namespace ownership", "forbidden") from last_error


@dataclass(frozen=True)
class ManifestValidation:
    value: dict[str, Any]
    canonical: bytes
    digest: str


def validate_manifest(
    value: Any,
    *,
    registered_extension_namespaces: Iterable[str] = (),
    namespace_ownerships: Sequence[Any] = (),
    effective_now: str | None = None,
    catalog_path: Path | None = None,
) -> ManifestValidation:
    parsed = _schema_value(value, "Manifest", catalog_path)
    catalog = _catalog(catalog_path)
    if parsed["min_reader_minor"] > catalog["reader_minor"]:
        raise _invalid("Manifest min_reader_minor exceeds this catalog reader_minor")
    unknown_features = set(parsed["required_features"]) - set(catalog["features"])
    if unknown_features:
        raise _invalid(f"Manifest requires unknown features: {sorted(unknown_features)}")
    _check_revision(parsed["manifest_revision"])
    _parse_time(parsed["created_at"])
    _signature_kids(parsed["signatures"], expected_digest_domain=catalog["manifest_digest_domain"])
    _validate_manifest_semantics(
        parsed,
        registered_extension_namespaces=registered_extension_namespaces,
        namespace_ownerships=namespace_ownerships,
        effective_now=effective_now,
        catalog_path=catalog_path,
    )
    body = {key: item for key, item in parsed.items() if key not in {"manifest_digest", "signatures"}}
    canonical = canonicalize(_normalize(body))
    digest = domain_separated_digest(_manifest_digest_domain(catalog_path), _normalize(body))
    if parsed["manifest_digest"] != digest:
        raise ContractError("integrity_error", "Manifest manifest_digest does not match its normalized body")
    return ManifestValidation(parsed, canonical, digest)


@dataclass(frozen=True)
class ManifestSubmission:
    status: str
    validation: ManifestValidation


def check_manifest_submission(
    candidate: Any,
    existing: Sequence[Any],
    *,
    catalog_path: Path | None = None,
) -> ManifestSubmission:
    validation = validate_manifest(candidate, catalog_path=catalog_path)
    key = (
        validation.value["publisher_id"],
        validation.value["module_id"],
        validation.value["manifest_revision"],
    )
    validated_existing = [validate_manifest(item, catalog_path=catalog_path) for item in existing]
    same_revision = [
        current
        for current in validated_existing
        if (
            current.value["publisher_id"],
            current.value["module_id"],
            current.value["manifest_revision"],
        )
        == key
    ]
    if any(current.digest != validation.digest for current in same_revision):
        raise ContractError("revision_conflict", "same Manifest revision has a different digest")
    module_revisions = [
        int(current.value["manifest_revision"])
        for current in validated_existing
        if current.value["publisher_id"] == key[0] and current.value["module_id"] == key[1]
    ]
    if module_revisions and int(validation.value["manifest_revision"]) < max(module_revisions):
        raise ContractError("revision_conflict", "Manifest revision is lower than the module's existing maximum")
    if same_revision:
        return ManifestSubmission("IDEMPOTENT", validation)
    return ManifestSubmission("ACCEPTED", validation)


@dataclass(frozen=True)
class ManifestSetValidation:
    value: dict[str, Any]
    entries: tuple[dict[str, Any], ...]
    canonical: bytes
    digest: str


def _normalized_manifest_set_entries(entries: Iterable[dict[str, Any]]) -> tuple[dict[str, Any], ...]:
    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    unique: dict[bytes, dict[str, Any]] = {}
    for entry in entries:
        _check_revision(entry["manifest_revision"])
        _check_digest(entry["manifest_digest"])
        _split_namespace_and_name(entry["action"], "action")
        key = (entry["publisher_id"], entry["module_id"], entry["manifest_revision"])
        previous = by_key.get(key)
        if previous is not None and previous["manifest_digest"] != entry["manifest_digest"]:
            raise ContractError("revision_conflict", "ManifestSet contains one revision with different digests")
        by_key[key] = entry
        unique.setdefault(canonicalize(entry), entry)
    fields = ("publisher_id", "module_id", "manifest_revision", "manifest_digest", "action")
    return tuple(
        sorted(
            unique.values(),
            key=lambda entry: tuple(entry[field].encode("utf-8") for field in fields),
        )
    )


def validate_manifest_set(value: Any, *, catalog_path: Path | None = None) -> ManifestSetValidation:
    parsed = _schema_value(value, "ManifestSet", catalog_path)
    entries = _normalized_manifest_set_entries(parsed["entries"])
    canonical = canonicalize(entries)
    digest = domain_separated_digest(_catalog(catalog_path)["manifest_set_digest_domain"], entries)
    return ManifestSetValidation(parsed, entries, canonical, digest)


def required_effective_category(action: dict[str, Any], *, policy_approval_required: bool = False, hook_approval_required: bool = False) -> str:
    if not isinstance(policy_approval_required, bool) or not isinstance(hook_approval_required, bool):
        raise _invalid("approval promotion flags must be booleans")
    declared = action["declared_category"]
    return "CRITICAL_APPROVAL" if policy_approval_required or hook_approval_required else declared


def _effective_digest(value: dict[str, Any], *, catalog_path: Path | None) -> tuple[bytes, str]:
    body = {key: item for key, item in value.items() if key != "action_descriptor_digest"}
    normalized = _normalize(body)
    canonical = canonicalize(normalized)
    domain = _catalog(catalog_path)["effective_action_digest_domain"]
    return canonical, domain_separated_digest(domain, normalized)


def effective_action_digest(value: Any, *, catalog_path: Path | None = None) -> str:
    """Compute the domain-separated digest over the descriptor minus its own digest."""

    parsed = _schema_value(value, "EffectiveActionDescriptor", catalog_path)
    return _effective_digest(parsed, catalog_path=catalog_path)[1]


@dataclass(frozen=True)
class EffectiveActionValidation:
    value: dict[str, Any]
    canonical: bytes
    digest: str


def validate_effective_action(
    value: Any,
    *,
    manifest: Any,
    policy_approval_required: bool = False,
    hook_approval_required: bool = False,
    approval_request_effective: Any | None = None,
    registered_extension_namespaces: Iterable[str] = (),
    namespace_ownerships: Sequence[Any] = (),
    effective_now: str | None = None,
    catalog_path: Path | None = None,
) -> EffectiveActionValidation:
    if not isinstance(policy_approval_required, bool) or not isinstance(hook_approval_required, bool):
        raise _invalid("approval promotion flags must be booleans")
    parsed = _schema_value(value, "EffectiveActionDescriptor", catalog_path)
    manifest_validation = validate_manifest(
        manifest,
        registered_extension_namespaces=registered_extension_namespaces,
        namespace_ownerships=namespace_ownerships,
        effective_now=effective_now,
        catalog_path=catalog_path,
    )
    declared_actions = {item["action"]: item for item in manifest_validation.value["actions"]}
    action = parsed["action"]
    if action not in declared_actions:
        raise _invalid("EffectiveActionDescriptor references an action absent from Manifest")
    declared = declared_actions[action]
    if parsed["resource_type"] != declared["resource_type"]:
        raise _invalid("EffectiveActionDescriptor resource_type differs from declared action")
    if parsed["declared_category"] != declared["declared_category"]:
        raise _invalid("declared_category must equal the Manifest ActionDescriptor")
    _check_revision(parsed["effective_revision"])
    canonical, digest = _effective_digest(parsed, catalog_path=catalog_path)
    if parsed["action_descriptor_digest"] != digest:
        raise ContractError("integrity_error", "action_descriptor_digest is not the complete EffectiveActionDescriptor digest")
    if parsed["manifest_digest"] != manifest_validation.digest:
        raise ContractError("integrity_error", "EffectiveActionDescriptor manifest_digest mismatch")
    if CATEGORY_RANK[parsed["effective_category"]] < CATEGORY_RANK[parsed["declared_category"]]:
        raise _invalid("effective_category cannot lower declared risk")
    approval_hooks = [
        hook
        for hook in manifest_validation.value["hooks"]
        if hook["point"] == "REQUIRE_APPROVAL" and action in hook["actions"]
    ]
    manifest_hook_required = bool(approval_hooks)
    forced = policy_approval_required or hook_approval_required or manifest_hook_required
    if forced and parsed["effective_category"] != "CRITICAL_APPROVAL":
        raise _invalid("policy or Hook approval requirement must promote to CRITICAL_APPROVAL")
    if parsed["effective_category"] != parsed["declared_category"] and parsed["effective_category"] != "CRITICAL_APPROVAL":
        raise _invalid("non-CRITICAL category changes are not derivable in Contract 1.0")
    stale_limits = {"LOCAL_READ": 300000, "LOCAL_WRITE": 60000, "FRESH_SENSITIVE": 0, "CRITICAL_APPROVAL": 0, "PUBLIC_NONSECURITY": 0}
    if parsed["effective_max_stale_ms"] > stale_limits[parsed["effective_category"]]:
        raise _invalid("effective_max_stale_ms exceeds the effective category bound")
    if parsed["effective_max_stale_ms"] > declared["max_stale_ms"]:
        raise _invalid("effective_max_stale_ms cannot widen the declared action")
    if declared["side_effect"] and parsed["effective_category"] in {"LOCAL_WRITE", "FRESH_SENSITIVE", "CRITICAL_APPROVAL"} and not declared["idempotency_required"]:
        raise _invalid("side-effecting effective action must retain idempotency_required")

    approval_fields = (
        "approval_template_id",
        "approval_template_revision",
        "oa_capability",
        "approval_request_action",
        "approval_request_field_projection",
    )
    if parsed["effective_category"] == "CRITICAL_APPROVAL":
        if any(parsed[field] is None for field in approval_fields):
            raise _invalid("CRITICAL_APPROVAL requires template, revision, OA capability, request action and field projection")
        binding_differs = (
            parsed["approval_template_id"] != declared["approval_template_id"]
            or parsed["approval_template_revision"] != declared["approval_template_revision"]
        )
        if binding_differs:
            if declared["declared_category"] == "CRITICAL_APPROVAL" or not forced:
                raise _invalid("CRITICAL_APPROVAL must bind the declared template and revision")
        if parsed["oa_capability"] != "urn:omni:capability:foundation:approval.grant":
            raise _invalid("CRITICAL_APPROVAL requires the Foundation OA capability")
        if "approval-grant-v1" not in manifest_validation.value["required_features"] or parsed["oa_capability"] not in manifest_validation.value["required_capabilities"]:
            raise _invalid("Manifest must require approval-grant-v1 and the OA capability")
        if parsed["approval_request_action"] == action or parsed["approval_request_action"] not in declared_actions:
            raise _invalid("CRITICAL_APPROVAL requires an independent approval-request action")
        if declared_actions[parsed["approval_request_action"]]["resource_type"] != parsed["resource_type"]:
            raise _invalid("approval request action must target the same resource type")
        hook_bindings = {
            (hook["approval_template_id"], hook["approval_template_revision"])
            for hook in approval_hooks
        }
        if len(hook_bindings) > 1:
            raise _invalid("approval hooks bind multiple templates for one action")
        if hook_bindings and hook_bindings.pop() != (
            parsed["approval_template_id"],
            parsed["approval_template_revision"],
        ):
            raise _invalid("effective approval template differs from the triggering Hook")
        fields = parsed["approval_request_field_projection"]["fields"]
        if len(fields) != len(set(fields)):
            raise _invalid("approval request field projection must be unique")
        if approval_request_effective is None:
            raise _invalid("CRITICAL_APPROVAL validation requires the request action's effective descriptor")
        request_validation = validate_effective_action(
            approval_request_effective,
            manifest=manifest_validation.value,
            registered_extension_namespaces=registered_extension_namespaces,
            namespace_ownerships=namespace_ownerships,
            effective_now=effective_now,
            catalog_path=catalog_path,
        )
        if request_validation.value["action"] != parsed["approval_request_action"]:
            raise _invalid("approval_request_effective names a different action")
        if request_validation.value["effective_category"] != "FRESH_SENSITIVE":
            raise _invalid("approval request action must be effective FRESH_SENSITIVE")
    elif any(parsed[field] is not None for field in approval_fields):
        raise _invalid("non-CRITICAL effective action must not carry approval bindings")
    return EffectiveActionValidation(parsed, canonical, digest)


def event_schema_digest(schema: Any, *, catalog_path: Path | None = None) -> str:
    parsed = _schema_value(schema, "EventSchema", catalog_path)
    _walk_event_schema(parsed)
    return domain_separated_digest(
        _catalog(catalog_path)["event_schema_digest_domain"],
        _normalize(parsed),
    )


def validate_field_projection(target_fields: Sequence[str] | None, requested_fields: Sequence[str]) -> tuple[str, ...]:
    """Treat null as unrestricted and an empty target list as deny-all fields."""

    if (target_fields is not None and not isinstance(target_fields, (list, tuple))) or not isinstance(requested_fields, (list, tuple)):
        raise _invalid("field projections must be null or string arrays")
    all_projections = ((target_fields,) if target_fields is not None else ()) + (requested_fields,)
    for fields in all_projections:
        if not all(isinstance(item, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", item, re.ASCII) for item in fields):
            raise _invalid("field projections must contain canonical field names")
        if len(fields) != len(set(fields)):
            raise _invalid("field projections must be unique")
    requested = set(requested_fields)
    if target_fields is not None and not requested.issubset(target_fields):
        raise _invalid("approval request fields exceed the target field projection", "forbidden")
    return tuple(sorted(requested))


@dataclass(frozen=True)
class ApprovalRequestDerivation:
    operation: dict[str, str]
    operation_canonical: bytes
    operation_digest: str
    payload_canonical: bytes
    payload_digest: str
    field_projection: tuple[str, ...]


def derive_approval_request(
    *,
    target_scope_digest: str,
    approval_request_action: str,
    approval_operation: Any,
    target_field_projection: Sequence[str] | None,
    approval_request_field_projection: Sequence[str],
    catalog_path: Path | None = None,
) -> ApprovalRequestDerivation:
    _check_digest(target_scope_digest)
    _split_namespace_and_name(approval_request_action, "action")
    if not isinstance(approval_operation, dict) or not approval_operation:
        raise _invalid("ApprovalOperation must be a non-empty object")
    projection = validate_field_projection(target_field_projection, approval_request_field_projection)
    operation_body = {
        "target_scope_digest": target_scope_digest,
        "approval_request_action": approval_request_action,
        "approval_operation_digest": domain_separated_digest(
            _catalog(catalog_path)["approval_operation_digest_domain"],
            approval_operation,
        ),
    }
    operation_canonical = canonicalize(operation_body)
    operation_digest = domain_separated_digest(
        _catalog(catalog_path)["approval_request_operation_digest_domain"], operation_body
    )
    payload_canonical = canonicalize(approval_operation)
    payload_digest = domain_separated_digest(
        _catalog(catalog_path)["approval_request_payload_digest_domain"], approval_operation
    )
    return ApprovalRequestDerivation(
        operation_body,
        operation_canonical,
        operation_digest,
        payload_canonical,
        payload_digest,
        projection,
    )
