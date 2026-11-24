import { Ajv2020 } from "ajv/dist/2020.js";
import type { ValidateFunction } from "ajv";
import addFormatsModule from "ajv-formats";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

import {
  generatedCatalog,
  schemasByTitle,
} from "./_generated/index.js";
import type {
  ActionDescriptor,
  EffectiveActionDescriptor,
  EventSchema,
  Manifest,
  ManifestSet,
  NamespaceOwnership,
  SchemaTitle,
} from "./_generated/index.js";
import { ContractError, invalidRequest } from "./errors.js";
import { canonicalize, canonicalHex } from "./json.js";
import { validateHookExpression } from "./policy.js";
import { parseJson } from "./raw.js";
import { validateCompactShape } from "./semantics.js";

const SHA256_DIGEST = /^sha256:[0-9a-f]{64}$/;
const REVISION = /^(?:0|[1-9][0-9]*)$/;
const TENANT_ID = /^[a-z][a-z0-9-]{0,55}$/;
const SEGMENT = /^[a-z][a-z0-9-]{0,62}$/;
const MODULE_NAMESPACE = /^[a-z][a-z0-9-]{0,62}(?:\.[a-z][a-z0-9-]{0,62})+$/;
const UTC_TIME = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})\.([0-9]{3})Z$/;
const UPPERCASE_ASCII = /[A-Z]/;
const MAX_REVISION = 18446744073709551615n;
const EMBEDDED_DATA_SCOPE_FEATURE = "resource-instance-digest-v1";
const URN_KINDS = new Set(["resource", "action", "capability", "meter"] as const);

const CATEGORY_RANK = Object.freeze({
  PUBLIC_NONSECURITY: 0,
  LOCAL_READ: 1,
  LOCAL_WRITE: 2,
  FRESH_SENSITIVE: 3,
  CRITICAL_APPROVAL: 4,
} as const);

const UNORDERED_ARRAY_FIELDS = new Set([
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
]);

export type UrnKind = "resource" | "action" | "capability" | "meter";
export type OwnershipKind = UrnKind | "namespace";
export type NamespaceScope = "GLOBAL" | "TENANT";
export type ActionCategory = keyof typeof CATEGORY_RANK;
export type ManifestSubmissionStatus = "ACCEPTED" | "IDEMPOTENT";

export interface ParsedUrn {
  readonly kind: UrnKind;
  readonly value: string;
  readonly namespace: string;
  readonly name: string;
  readonly scope: NamespaceScope;
  readonly tenantId: string | null;
}

export interface ParsedNamespace {
  readonly value: string;
  readonly scope: NamespaceScope;
  readonly tenantId: string | null;
  readonly segments: readonly string[];
}

export interface ManifestValidationOptions {
  readonly registeredExtensionNamespaces?: Iterable<string>;
  readonly namespaceOwnerships?: readonly unknown[];
  readonly effectiveNow?: string | null | undefined;
}

export interface ManifestValidation {
  readonly value: Manifest;
  readonly canonical: Uint8Array;
  readonly digest: string;
}

export interface ManifestSubmission {
  readonly status: ManifestSubmissionStatus;
  readonly validation: ManifestValidation;
}

export interface ManifestSetValidation {
  readonly value: ManifestSet;
  readonly entries: readonly Record<string, unknown>[];
  readonly canonical: Uint8Array;
  readonly digest: string;
}

export interface EffectiveActionValidationOptions extends ManifestValidationOptions {
  readonly manifest: unknown;
  readonly policyApprovalRequired?: boolean | undefined;
  readonly hookApprovalRequired?: boolean | undefined;
  readonly approvalRequestEffective?: unknown;
}

export interface EffectiveActionValidation {
  readonly value: EffectiveActionDescriptor;
  readonly canonical: Uint8Array;
  readonly digest: string;
}

export interface NamespaceOwnershipValidation {
  readonly value: NamespaceOwnership;
  readonly namespace: string;
}

export interface ApprovalRequestDerivationInput {
  readonly targetScopeDigest: string;
  readonly approvalRequestAction: string;
  readonly approvalOperation: unknown;
  readonly targetFieldProjection: readonly string[] | null;
  readonly approvalRequestFieldProjection: readonly string[];
}

export interface ApprovalRequestDerivation {
  readonly operation: Readonly<{
    target_scope_digest: string;
    approval_request_action: string;
    approval_operation_digest: string;
  }>;
  readonly operationCanonical: Uint8Array;
  readonly operationDigest: string;
  readonly payloadCanonical: Uint8Array;
  readonly payloadDigest: string;
  readonly fieldProjection: readonly string[];
}

const ajv = new Ajv2020({
  allErrors: true,
  ownProperties: true,
  strict: true,
  strictRequired: false,
  validateFormats: true,
});
const addFormats = addFormatsModule.default;
addFormats(ajv);
for (const keyword of ["x-revision-max", "x-catalog-digest", "x-contract-version", "x-source-id"]) {
  ajv.addKeyword({ keyword, schemaType: "string", code: () => undefined });
}
for (const keyword of ["x-unordered", "x-deduplicate-before-digest", "x-bounded-map"]) {
  ajv.addKeyword({ keyword, schemaType: "boolean", code: () => undefined });
}
const validators = new Map<SchemaTitle, ValidateFunction>();

function schemaValidator(title: SchemaTitle): ValidateFunction {
  let validator = validators.get(title);
  if (validator === undefined) {
    validator = ajv.compile(schemasByTitle[title]);
    validators.set(title, validator);
  }
  return validator;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function clone<T>(value: T): T {
  return structuredClone(value);
}

function parseInput(value: unknown): unknown {
  return value instanceof Uint8Array ? parseJson(value) : clone(value);
}

function schemaError(title: SchemaTitle, validator: ValidateFunction): ContractError {
  const first = validator.errors?.[0];
  const location = first?.instancePath || "<root>";
  return invalidRequest(`${title} validation failed at ${location}: ${first?.message ?? "invalid value"}`);
}

function validateSchema<T>(value: unknown, title: SchemaTitle): T {
  const parsed = parseInput(value);
  if (!isRecord(parsed)) throw invalidRequest(`${title} must be an object`);
  const validator = schemaValidator(title);
  if (!validator(parsed)) throw schemaError(title, validator);
  return parsed as T;
}

function contractInvalid(message: string, code: "invalid_request" | "invalid_urn" | "forbidden" = "invalid_request"): ContractError {
  return new ContractError(code, message);
}

function assertRevision(value: unknown): asserts value is string {
  if (typeof value !== "string" || !REVISION.test(value) || BigInt(value) > MAX_REVISION) {
    throw invalidRequest("revision is outside the canonical uint64 string grammar");
  }
}

function assertDigest(value: unknown): asserts value is string {
  if (typeof value !== "string" || !SHA256_DIGEST.test(value)) {
    throw invalidRequest("digest is not canonical sha256:<64 lowercase hex>");
  }
}

function checkCompactJws(value: string, expectedDigestDomain?: string): string {
  validateCompactShape(value);
  const [headerSegment] = value.split(".");
  if (headerSegment === undefined) throw invalidRequest("signature protected header is missing");
  let header: unknown;
  try {
    header = parseJson(Buffer.from(headerSegment, "base64url"));
  } catch (error) {
    throw invalidRequest(`signature protected header is not canonical UTF-8 JSON: ${String(error)}`);
  }
  if (!isRecord(header)) throw invalidRequest("signature protected header must be an object");
  for (const field of ["alg", "kid", "typ", "contract_version", "digest_domain"]) {
    if (typeof header[field] !== "string" || header[field].length === 0) {
      throw invalidRequest(`signature protected header requires string ${field}`);
    }
  }
  if (header.alg !== "EdDSA") throw invalidRequest("signature protected header alg must be EdDSA");
  if (!/^[a-z][a-z0-9_-]{0,127}$/.test(header.kid as string)) {
    throw invalidRequest("signature kid is not a canonical id");
  }
  if (header.contract_version !== "1.0") {
    throw invalidRequest("signature protected header contract_version must be 1.0");
  }
  if (!/^[a-z][a-z0-9.-]*$/.test(header.digest_domain as string)) {
    throw invalidRequest("signature digest_domain is not a canonical ASCII domain");
  }
  if (!/^[A-Za-z0-9+._-]+$/.test(header.typ as string)) {
    throw invalidRequest("signature typ is not a canonical ASCII media type");
  }
  if (expectedDigestDomain !== undefined && header.digest_domain !== expectedDigestDomain) {
    throw invalidRequest("signature digest_domain does not match its object");
  }
  if (["jku", "x5u", "jwk"].some((key) => Object.hasOwn(header, key))) {
    throw invalidRequest("signature protected header contains a prohibited extension");
  }
  if (Object.hasOwn(header, "crit")) {
    if (
      !Array.isArray(header.crit)
      || header.crit.length !== 1
      || header.crit[0] !== "b64"
      || header.b64 !== true
    ) {
      throw invalidRequest("signature crit must be exactly ['b64'] and bind b64=true");
    }
  } else if (Object.hasOwn(header, "b64")) {
    throw invalidRequest("signature b64 must be absent unless registered by crit=['b64']");
  }
  return header.kid as string;
}

function signatureKids(values: readonly string[], expectedDigestDomain?: string): Set<string> {
  const kids = new Set(values.map((value) => checkCompactJws(value, expectedDigestDomain)));
  if (kids.size !== values.length) throw invalidRequest("signature set contains duplicate kid values");
  return kids;
}

function domainSeparatedDigest(domain: string, value: unknown): string {
  const canonical = canonicalize(value);
  const domainBytes = utf8ToBytes(domain);
  const input = new Uint8Array(domainBytes.length + 1 + canonical.length);
  input.set(domainBytes);
  input[domainBytes.length] = 0;
  input.set(canonical, domainBytes.length + 1);
  return `sha256:${bytesToHex(sha256(input))}`;
}

function normalize(value: unknown, field?: string, underExtensions = false): unknown {
  if (Array.isArray(value)) {
    const normalized = value.map((item) => normalize(item, field, underExtensions));
    if (underExtensions || field === undefined || !UNORDERED_ARRAY_FIELDS.has(field)) return normalized;
    const unique = new Map<string, unknown>();
    for (const item of normalized) unique.set(canonicalHex(item), item);
    return [...unique.keys()].sort().map((key) => unique.get(key));
  }
  if (isRecord(value)) {
    const result: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) {
      result[key] = normalize(item, key, underExtensions || field === "extensions");
    }
    return result;
  }
  return value;
}

function manifestBody(manifest: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(manifest).filter(([key]) => key !== "manifest_digest" && key !== "signatures"),
  );
}

function artifactsDomain(key: "manifest_digest_domain" | "manifest_set_digest_domain" | "effective_action_digest_domain" | "approval_operation_digest_domain" | "approval_request_operation_digest_domain" | "approval_request_payload_digest_domain" | "event_schema_digest_domain"): string {
  return generatedCatalog[key];
}

export function manifestDigest(value: unknown): string {
  const parsed = parseInput(value);
  if (!isRecord(parsed)) throw invalidRequest("Manifest must be an object");
  return domainSeparatedDigest(artifactsDomain("manifest_digest_domain"), normalize(manifestBody(parsed)));
}

function isAscii(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    if (value.charCodeAt(index) > 0x7f) return false;
  }
  return true;
}

function validateUri(value: unknown, originOnly = false, httpsOnly = false): asserts value is string {
  if (typeof value !== "string" || value.length === 0 || !isAscii(value) || /[\r\n]/.test(value)) {
    throw invalidRequest("URI must be non-empty ASCII without line breaks");
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw invalidRequest("URI must be an absolute URI");
  }
  if (!parsed.protocol || (httpsOnly && parsed.protocol !== "https:") || parsed.hostname.length === 0) {
    throw invalidRequest("URI must use the required absolute scheme and host");
  }
  if (parsed.hostname.includes("*") || parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw invalidRequest("URI must not contain wildcard host, userinfo, query or fragment");
  }
  if (originOnly && parsed.pathname !== "" && parsed.pathname !== "/") {
    throw invalidRequest("endpoint allowlist entries must be exact origins");
  }
}

function parseNamespace(value: unknown): ParsedNamespace {
  if (typeof value !== "string" || value.length === 0 || !isAscii(value)) {
    throw invalidRequest("namespace must be non-empty ASCII");
  }
  const tenantMatch = /^(tenant-[a-z][a-z0-9-]{0,55}):(.+)$/.exec(value);
  if (tenantMatch !== null) {
    const tenantToken = tenantMatch[1]!;
    const tenantId = tenantToken.slice("tenant-".length);
    const tail = tenantMatch[2]!;
    const segments = tail.split(".");
    if (
      tenantId.startsWith("xn--")
      || !SEGMENT.test(tenantToken)
      || !segments.every((segment) => SEGMENT.test(segment) && !segment.startsWith("xn--"))
    ) {
      throw invalidRequest("tenant namespace grammar is invalid");
    }
    return { value, scope: "TENANT", tenantId, segments };
  }
  const segments = value.split(".");
  if (!segments.every((segment) => SEGMENT.test(segment) && !segment.startsWith("xn--"))) {
    throw invalidRequest("namespace grammar is invalid");
  }
  return { value, scope: "GLOBAL", tenantId: null, segments };
}

function splitUrn(kindValue: unknown, value: unknown): ParsedUrn {
  if (typeof kindValue !== "string" || !URN_KINDS.has(kindValue as UrnKind) || typeof value !== "string") {
    throw contractInvalid("URN kind is not supported", "invalid_urn");
  }
  const kind = kindValue as UrnKind;
  if (!isAscii(value) || value.length > 512 || UPPERCASE_ASCII.test(value)) {
    throw contractInvalid("URN prefix, length or lowercase grammar is invalid", "invalid_urn");
  }
  const prefix = `urn:omni:${kind}:`;
  if (!value.startsWith(prefix)) throw contractInvalid("URN kind prefix is invalid", "invalid_urn");
  const rest = value.slice(prefix.length);
  let namespace: string;
  let name: string;
  let scope: NamespaceScope;
  let tenantId: string | null;
  if (rest.startsWith("tenant-")) {
    const pieces = rest.split(":", 3);
    if (pieces.length !== 3) throw contractInvalid("tenant URN must contain tenant id, namespace and name", "invalid_urn");
    const tenantToken = pieces[0]!;
    const namespaceTail = pieces[1]!;
    const nameValue = pieces[2]!;
    const id = tenantToken.slice("tenant-".length);
    if (
      !/^tenant-[a-z][a-z0-9-]{0,55}$/.test(tenantToken)
      || id.startsWith("xn--")
      || namespaceTail.length === 0
      || !namespaceTail.split(".").every((segment) => SEGMENT.test(segment) && !segment.startsWith("xn--"))
    ) {
      throw contractInvalid("tenant namespace grammar is invalid", "invalid_urn");
    }
    namespace = `${tenantToken}:${namespaceTail}`;
    name = nameValue;
    scope = "TENANT";
    tenantId = id;
  } else {
    const separator = rest.indexOf(":");
    if (separator < 0) throw contractInvalid("URN must contain a namespace and name", "invalid_urn");
    namespace = rest.slice(0, separator);
    name = rest.slice(separator + 1);
    if (!namespace.split(".").every((segment) => SEGMENT.test(segment))) {
      throw contractInvalid("URN namespace grammar is invalid", "invalid_urn");
    }
    scope = "GLOBAL";
    tenantId = null;
  }
  if (kind === "resource") {
    const names = name.split("/");
    if (names.length < 1 || names.length > 8 || !names.every((part) => SEGMENT.test(part))) {
      throw contractInvalid("resource-name grammar is invalid", "invalid_urn");
    }
  } else if (!name.split(".").every((part) => SEGMENT.test(part))) {
    throw contractInvalid(`${kind}-name grammar is invalid`, "invalid_urn");
  }
  if (
    namespace.split(/[.:]/).some((part) => part.startsWith("xn--"))
    || name.split(/[/.]/).some((part) => part.startsWith("xn--"))
  ) {
    throw contractInvalid("punycode labels are not canonical Foundation URN segments", "invalid_urn");
  }
  return { kind, value, namespace, name, scope, tenantId };
}

export function validateUrn(kind: UrnKind, value: unknown): string {
  splitUrn(kind, value);
  return value as string;
}

export function validateEventType(moduleNamespace: unknown, eventType: unknown): string {
  if (typeof moduleNamespace !== "string" || !MODULE_NAMESPACE.test(moduleNamespace)) {
    throw invalidRequest("module_namespace must be canonical lowercase reverse DNS");
  }
  if (typeof eventType !== "string") throw invalidRequest("event_type must be a string");
  const eventSegments = eventType.split(".");
  const namespaceSegments = moduleNamespace.split(".");
  if (
    !eventSegments.every((segment) => SEGMENT.test(segment))
    || eventSegments.length <= namespaceSegments.length
    || eventSegments.slice(0, namespaceSegments.length).some(
      (segment, index) => segment !== namespaceSegments[index],
    )
  ) {
    throw invalidRequest("event_type must be a strict segment suffix of module_namespace");
  }
  return eventType;
}

export function parseUrn(value: unknown, expectedKind?: UrnKind): ParsedUrn {
  if (typeof value !== "string") throw contractInvalid("URN must be a string", "invalid_urn");
  const match = /^urn:omni:(resource|action|capability|meter):/.exec(value);
  if (match === null) throw contractInvalid("URN kind prefix is invalid", "invalid_urn");
  const actualKind = match[1] as UrnKind;
  if (expectedKind !== undefined && actualKind !== expectedKind) {
    throw contractInvalid("URN kind differs from the expected kind", "invalid_urn");
  }
  return splitUrn(actualKind, value);
}

function namespaceContains(owner: string, candidate: string): boolean {
  return candidate === owner || candidate.startsWith(`${owner}.`);
}

interface ParsedUtcTime {
  readonly epochSecond: number;
  readonly fraction: string;
}

function parseTime(value: unknown): ParsedUtcTime {
  if (typeof value !== "string") throw invalidRequest("time must be RFC 3339 UTC with a literal Z");
  const match = UTC_TIME.exec(value);
  if (match === null) throw invalidRequest("time must be RFC 3339 UTC with a literal Z");
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const maximumDay = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  if (
    maximumDay === undefined
    || year < 1
    || month < 1
    || month > 12
    || day < 1
    || day > maximumDay
    || hour > 23
    || minute > 59
    || second > 59
  ) {
    throw invalidRequest("time must be a valid RFC 3339 UTC value with a literal Z");
  }
  const parsed = new Date(0);
  parsed.setUTCFullYear(year, month - 1, day);
  parsed.setUTCHours(hour, minute, second, 0);
  return { epochSecond: Math.floor(parsed.getTime() / 1000), fraction: match[7] ?? "" };
}

function compareTime(left: ParsedUtcTime, right: ParsedUtcTime): number {
  if (left.epochSecond !== right.epochSecond) return left.epochSecond < right.epochSecond ? -1 : 1;
  const width = Math.max(left.fraction.length, right.fraction.length);
  const leftFraction = left.fraction.padEnd(width, "0");
  const rightFraction = right.fraction.padEnd(width, "0");
  return leftFraction < rightFraction ? -1 : leftFraction > rightFraction ? 1 : 0;
}

export function validateNamespaceOwnership(
  ownership: unknown,
  options: { readonly kind: OwnershipKind; readonly value: string; readonly effectiveNow: string },
): NamespaceOwnershipValidation {
  const parsed = validateSchema<NamespaceOwnership>(ownership, "NamespaceOwnership");
  parseNamespace(parsed.namespace);
  assertRevision(parsed.delegation_revision);
  const now = parseTime(options.effectiveNow);
  const validUntil = parseTime(parsed.valid_until);
  let candidateNamespace: string;
  if (options.kind === "namespace") {
    candidateNamespace = parseNamespace(options.value).value;
  } else {
    if (!URN_KINDS.has(options.kind)) {
      throw invalidRequest("namespace ownership candidate kind is not supported");
    }
    candidateNamespace = splitUrn(options.kind, options.value).namespace;
  }
  if (!namespaceContains(parsed.namespace, candidateNamespace)) {
    throw contractInvalid("candidate namespace is outside ownership", "forbidden");
  }
  if (parsed.scope === "GLOBAL") {
    if (Object.hasOwn(parsed, "tenant_id") || candidateNamespace.startsWith("tenant-")) {
      throw contractInvalid("GLOBAL ownership cannot cover a tenant namespace", "forbidden");
    }
  } else {
    if (typeof parsed.tenant_id !== "string" || !TENANT_ID.test(parsed.tenant_id)) {
      throw contractInvalid("TENANT ownership requires a canonical tenant_id", "forbidden");
    }
    if (!candidateNamespace.startsWith(`tenant-${parsed.tenant_id}:`)) {
      throw contractInvalid("candidate namespace crosses tenant scope", "forbidden");
    }
  }
  for (const allowed of parsed.allowed_prefixes) {
    parseNamespace(allowed);
    if (!namespaceContains(parsed.namespace, allowed)) {
      throw contractInvalid("allowed_prefix exceeds delegated ownership", "forbidden");
    }
  }
  if (
    parsed.allowed_prefixes.length > 0
    && !parsed.allowed_prefixes.some((allowed) => namespaceContains(allowed, candidateNamespace))
  ) {
    throw contractInvalid("candidate namespace is outside every delegated prefix", "forbidden");
  }
  if (compareTime(now, validUntil) >= 0) {
    throw contractInvalid("namespace ownership has expired", "forbidden");
  }
  return { value: parsed, namespace: candidateNamespace };
}

function validateActionDescriptor(action: ActionDescriptor): void {
  const limits: Readonly<Record<ActionCategory, number>> = {
    PUBLIC_NONSECURITY: 0,
    LOCAL_READ: 300000,
    LOCAL_WRITE: 60000,
    FRESH_SENSITIVE: 0,
    CRITICAL_APPROVAL: 0,
  };
  if (action.max_stale_ms > limits[action.declared_category]) {
    throw invalidRequest(`${action.declared_category} max_stale_ms exceeds its hard bound`);
  }
  if (
    (action.declared_category === "PUBLIC_NONSECURITY" || action.declared_category === "LOCAL_READ")
    && action.side_effect
  ) {
    throw invalidRequest(`${action.declared_category} cannot declare a side effect`);
  }
  if (action.declared_category === "LOCAL_WRITE" && !action.side_effect) {
    throw invalidRequest("LOCAL_WRITE must declare side_effect=true");
  }
  if (
    (action.declared_category === "LOCAL_WRITE"
      || action.declared_category === "FRESH_SENSITIVE"
      || action.declared_category === "CRITICAL_APPROVAL")
    && action.side_effect
    && !action.idempotency_required
  ) {
    throw invalidRequest(`${action.declared_category} side-effecting actions require idempotency_required=true`);
  }
  if (action.declared_category === "CRITICAL_APPROVAL") {
    if (action.approval_template_id === null || action.approval_template_revision === null) {
      throw invalidRequest("CRITICAL_APPROVAL requires an approval template and revision");
    }
  } else if (action.approval_template_id !== null || action.approval_template_revision !== null) {
    throw invalidRequest("non-critical declared actions cannot bind an approval template");
  }
  const actionUrn = splitUrn("action", action.action);
  if (actionUrn.namespace === "foundation") {
    const actionName = actionUrn.name;
    if (actionName === "create" || actionName === "update") {
      if (
        CATEGORY_RANK[action.declared_category] < CATEGORY_RANK.LOCAL_WRITE
        || !action.side_effect
        || !action.idempotency_required
      ) {
        throw invalidRequest(`foundation:${actionName} must be LOCAL_WRITE or higher, side-effectful and idempotent`);
      }
    } else if (actionName === "delete" && CATEGORY_RANK[action.declared_category] < CATEGORY_RANK.LOCAL_WRITE) {
      throw invalidRequest("foundation:delete must be at least LOCAL_WRITE");
    } else if (actionName === "manage" && CATEGORY_RANK[action.declared_category] < CATEGORY_RANK.FRESH_SENSITIVE) {
      throw invalidRequest("foundation:manage must be at least FRESH_SENSITIVE");
    } else if (actionName === "execute" && action.declared_category === "PUBLIC_NONSECURITY") {
      throw invalidRequest("foundation:execute cannot be PUBLIC_NONSECURITY");
    }
  }
  splitUrn("resource", action.resource_type);
  assertDigest(action.request_schema);
}

function validateApiDescriptor(api: Manifest["apis"][number], actions: ReadonlySet<string>): void {
  validateUri(api.base_uri);
  if (api.operations.length === 0) throw invalidRequest("API must contain at least one operation");
  const operationIds = new Set<string>();
  for (const operation of api.operations) {
    if (operationIds.has(operation.operation_id)) throw invalidRequest("API operation_id values must be unique");
    operationIds.add(operation.operation_id);
    if (!actions.has(operation.action)) throw invalidRequest("API operation references an unknown action");
    const actual = Object.keys(operation).filter((key) => key !== "operation_id" && key !== "action").sort();
    const expected = {
      HTTP: ["method", "path"],
      MCP: ["mcp_method"],
      WEBSOCKET: ["ws_message_type"],
    }[api.protocol];
    if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
      throw invalidRequest("API operation contains a field from the wrong protocol or omits a required field");
    }
    if (api.protocol === "HTTP") {
      const path = operation.path;
      if (typeof path !== "string" || !path.startsWith("/")) throw invalidRequest("HTTP path must start with /");
      const parameters = [];
      for (const segment of path.split("/").slice(1)) {
        if (segment.includes("{") || segment.includes("}")) {
          const match = /^\{([a-z][a-z0-9_]{0,63})\}$/.exec(segment);
          if (match === null) throw invalidRequest("HTTP path parameters must occupy a complete canonical segment");
          parameters.push(match[1]);
        }
      }
      if (parameters.length > 8 || /[?#\\]|\/\/|\.\./.test(path)) {
        throw invalidRequest("HTTP path contains a prohibited form");
      }
    } else if (api.protocol === "MCP") {
      const method = operation.mcp_method;
      if (
        typeof method !== "string"
        || utf8ToBytes(method).length > 128
        || !/^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*)*$/.test(method)
      ) {
        throw invalidRequest("MCP method is not canonical lowercase dotted ASCII");
      }
    }
  }
}

function validateCsp(csp: Manifest["microfrontends"][number]["csp"]): void {
  const forbidden = new Set(["*", "'unsafe-inline'", "'unsafe-eval'", "unsafe-inline", "unsafe-eval"]);
  for (const key of ["script_src", "style_src", "connect_src", "img_src"] as const) {
    const values = csp[key];
    if (new Set(values).size !== values.length) throw invalidRequest("CSP source arrays must be unique");
    for (const source of values) {
      if (forbidden.has(source)) throw invalidRequest("unsafe CSP source is forbidden");
      if ((key === "script_src" || key === "style_src") && /^'nonce-[A-Za-z0-9+/=_-]+'$/.test(source)) continue;
      if (key === "img_src" && /^data:image\/(?:png|gif|jpeg|webp);base64$/.test(source)) continue;
      validateUri(source, true, true);
    }
  }
}

function walkEventSchema(value: unknown, ancestors = new Set<object>()): void {
  if (!isRecord(value)) throw invalidRequest("event schema property values must be Schema node objects");
  if (ancestors.has(value)) throw invalidRequest("event data schema must not be cyclic");
  const forbiddenKeywords = new Set(["$ref", "$dynamicRef", "$recursiveRef", "script", "javascript", "eval", "function", "remote"]);
  if (Object.keys(value).some((key) => forbiddenKeywords.has(key))) {
    throw invalidRequest("event data schema contains a remote or executable keyword");
  }
  if (Object.keys(value).some((key) => ["fn", "transform", "customEvaluator"].includes(key))) {
    throw invalidRequest("event data schema contains a custom evaluator");
  }
  const schemaType = value.type;
  if (!["string", "number", "integer", "boolean", "null", "array", "object"].includes(schemaType as string)) {
    throw invalidRequest("event schema nodes require a supported type");
  }
  ancestors.add(value);
  try {
    if (schemaType === "object") {
      if (value.additionalProperties !== false) {
        throw invalidRequest("event schema object nodes must set additionalProperties=false");
      }
      const properties = value.properties;
      if (!isRecord(properties) || Object.keys(properties).length === 0) {
        throw invalidRequest("event schema object nodes require a non-empty properties object");
      }
      const required = value.required ?? [];
      if (!Array.isArray(required) || !required.every((field) => typeof field === "string")) {
        throw invalidRequest("event schema object nodes require a string required array");
      }
      if (required.some((field) => !Object.hasOwn(properties, field))) {
        throw invalidRequest("event schema required fields must exist in properties");
      }
      for (const propertySchema of Object.values(properties)) walkEventSchema(propertySchema, ancestors);
    } else if (schemaType === "array") {
      if (!isRecord(value.items)) {
        throw invalidRequest("event schema array nodes require an object items schema");
      }
      walkEventSchema(value.items, ancestors);
    }
  } finally {
    ancestors.delete(value);
  }
}

function validateManifestSemantics(
  manifest: Manifest,
  options: ManifestValidationOptions,
): void {
  if (!MODULE_NAMESPACE.test(manifest.module_namespace)) {
    throw invalidRequest("module_namespace must be canonical lowercase reverse DNS");
  }
  validateUri(manifest.workload.issuer);
  for (const audience of manifest.workload.default_audiences) validateUri(audience);
  const keyThumbprints = manifest.workload.key_thumbprints ?? [];
  if (new Set(keyThumbprints).size !== keyThumbprints.length) {
    throw invalidRequest("workload key_thumbprints must be unique");
  }

  const resourceTypes = new Set<string>();
  const resourceAttributeTypes: Record<string, "STRING" | "NUMBER" | "BOOLEAN" | "TIME" | "STRING_SET"> = {};
  for (const resource of manifest.resources) {
    splitUrn("resource", resource.resource_type);
    if (resourceTypes.has(resource.resource_type)) throw invalidRequest("resource_type values must be unique");
    resourceTypes.add(resource.resource_type);
    const names = resource.attributes.map((attribute) => attribute.name);
    if (new Set(names).size !== names.length) throw invalidRequest("resource attribute names must be unique within a resource type");
    for (const attribute of resource.attributes) {
      const previous = resourceAttributeTypes[attribute.name];
      if (previous !== undefined && previous !== attribute.type) {
        throw invalidRequest("one Manifest attribute name has conflicting declared types");
      }
      resourceAttributeTypes[attribute.name] = attribute.type;
    }
    if (new Set(resource.data_scope_features).size !== resource.data_scope_features.length) {
      throw invalidRequest("resource data_scope_features must be unique");
    }
    const allowedFeatures = new Set([EMBEDDED_DATA_SCOPE_FEATURE, ...names]);
    const unknownFeatures = resource.data_scope_features.filter((feature) => !allowedFeatures.has(feature));
    if (unknownFeatures.length > 0) {
      throw invalidRequest(`resource data_scope_features contains unknown names: ${unknownFeatures.join(", ")}`);
    }
  }

  const actionUrns = new Set<string>();
  for (const action of manifest.actions) {
    validateActionDescriptor(action);
    if (actionUrns.has(action.action)) throw invalidRequest("action URNs must be unique");
    actionUrns.add(action.action);
    if (!resourceTypes.has(action.resource_type)) {
      throw invalidRequest("action resource_type must be declared in this Manifest");
    }
  }
  for (const capability of manifest.required_capabilities) splitUrn("capability", capability);
  for (const meter of manifest.usage_meters) splitUrn("meter", meter.meter);

  const apiIds = new Set<string>();
  for (const api of manifest.apis) {
    if (apiIds.has(api.api_id)) throw invalidRequest("api_id values must be unique");
    apiIds.add(api.api_id);
    validateApiDescriptor(api, actionUrns);
  }

  const languages = new Set<string>();
  for (const requirement of manifest.sdk_requirements) {
    if (languages.has(requirement.language)) throw invalidRequest("at most one SDK requirement is allowed per language");
    languages.add(requirement.language);
    const expectedPackage = requirement.language === "PYTHON" ? "foundation-sdk" : "@foundation/sdk-core";
    if (requirement.package_name !== expectedPackage) {
      throw invalidRequest("SDK requirement must name the official package for its language");
    }
  }

  const hookIds = new Set<string>();
  const approvalHookBindings = new Map<string, Set<string>>();
  for (const hook of manifest.hooks) {
    if (hookIds.has(hook.hook_id)) throw invalidRequest("hook_id values must be unique");
    hookIds.add(hook.hook_id);
    validateHookExpression(hook.expression, resourceAttributeTypes);
    for (const action of hook.actions) {
      if (!actionUrns.has(action)) throw invalidRequest("Hook references an unknown action");
    }
    if (hook.point === "REQUIRE_APPROVAL") {
      if (hook.approval_template_id === null || hook.approval_template_revision === null) {
        throw invalidRequest("REQUIRE_APPROVAL hook requires a template and revision");
      }
      const binding = `${hook.approval_template_id}\u0000${hook.approval_template_revision}`;
      for (const action of hook.actions) {
        const bindings = approvalHookBindings.get(action) ?? new Set<string>();
        bindings.add(binding);
        approvalHookBindings.set(action, bindings);
      }
    } else if (hook.approval_template_id !== null || hook.approval_template_revision !== null) {
      throw invalidRequest("non-approval Hook cannot bind an approval template");
    }
  }
  if ([...approvalHookBindings.values()].some((bindings) => bindings.size > 1)) {
    throw invalidRequest("one action cannot bind multiple different REQUIRE_APPROVAL templates");
  }
  const requiresOa = manifest.actions.some(
    (action) => action.declared_category === "CRITICAL_APPROVAL",
  ) || manifest.hooks.some((hook) => hook.point === "REQUIRE_APPROVAL");
  if (
    requiresOa
    && (
      !manifest.required_features.includes("approval-grant-v1")
      || !manifest.required_capabilities.includes("urn:omni:capability:foundation:approval.grant")
    )
  ) {
    throw invalidRequest("approval actions or hooks require approval-grant-v1 and the OA capability");
  }

  const viewIds = new Set<string>();
  for (const view of manifest.microfrontends) {
    if (viewIds.has(view.view_id)) throw invalidRequest("view_id values must be unique");
    viewIds.add(view.view_id);
    validateUri(view.entry_uri, false, true);
    assertDigest(view.artifact_digest);
    signatureKids(view.artifact_signatures);
    for (const action of view.required_actions) {
      if (!actionUrns.has(action)) throw invalidRequest("Microfrontend references an unknown action");
    }
    validateCsp(view.csp);
  }

  const eventTypes = new Set<string>();
  for (const event of manifest.events) {
    validateEventType(manifest.module_namespace, event.event_type);
    if (eventTypes.has(event.event_type)) throw invalidRequest("event_type values must be unique");
    eventTypes.add(event.event_type);
    walkEventSchema(event.data_schema.schema);
    if (event.data_schema.schema_digest !== eventSchemaDigest(event.data_schema.schema)) {
      throw new ContractError("integrity_error", "EventSchema schema_digest mismatch");
    }
  }

  const meterIds = new Set<string>();
  for (const meter of manifest.usage_meters) {
    if (meterIds.has(meter.meter)) throw invalidRequest("usage meter values must be unique");
    meterIds.add(meter.meter);
    if (new Set(meter.dimensions).size !== meter.dimensions.length) {
      throw invalidRequest("usage meter dimensions must be unique");
    }
    for (const dimension of meter.dimensions) {
      if (!/^[a-z][a-z0-9_]{0,63}$/.test(dimension)) {
        throw invalidRequest("usage dimension is not a canonical low-cardinality name");
      }
    }
  }

  for (const binding of manifest.environment_bindings ?? []) {
    for (const issuer of binding.issuer_allowlist) validateUri(issuer);
    for (const endpoint of binding.endpoint_allowlist) validateUri(endpoint, true, true);
    if (binding.expected_config_digest !== undefined && binding.expected_config_digest !== null) {
      assertDigest(binding.expected_config_digest);
    }
  }

  const registered = options.registeredExtensionNamespaces ?? [];
  if (typeof registered === "string" || registered instanceof Uint8Array) {
    throw invalidRequest("registered extension namespaces must be a collection");
  }
  const registeredNamespaces = new Set(registered);
  for (const namespace of registeredNamespaces) parseNamespace(namespace);
  for (const [namespace, extension] of Object.entries(manifest.extensions)) {
    parseNamespace(namespace);
    if (!registeredNamespaces.has(namespace)) throw invalidRequest("unknown or unregistered extension namespace");
    if (canonicalize(extension).length > 16384) throw invalidRequest("extension value exceeds 16384 canonical bytes");
  }

  const ownerships = options.namespaceOwnerships ?? [];
  if (ownerships.length > 0) {
    if (options.effectiveNow === undefined || options.effectiveNow === null) {
      throw invalidRequest("effective_now is required when namespace ownership is checked");
    }
    for (const [kind, values] of [
      ["namespace", new Set([manifest.module_namespace])],
      ["resource", resourceTypes],
      ["action", actionUrns],
      ["meter", meterIds],
    ] as const) {
      for (const candidate of values) {
        let matched = false;
        for (const ownership of ownerships) {
          try {
            const parsedOwnership = validateNamespaceOwnership(ownership, {
              kind,
              value: candidate,
              effectiveNow: options.effectiveNow,
            });
            if (parsedOwnership.value.owner_publisher_id === manifest.publisher_id) {
              matched = true;
              break;
            }
          } catch (error) {
            if (!(error instanceof ContractError)) throw error;
            if (error.error_code === "invalid_request") throw error;
          }
        }
        if (!matched) throw contractInvalid("Manifest URN is not covered by namespace ownership", "forbidden");
      }
    }
  }
}

export function validateManifest(value: unknown, options: ManifestValidationOptions = {}): ManifestValidation {
  const parsed = validateSchema<Manifest>(value, "Manifest");
  if (parsed.min_reader_minor > generatedCatalog.reader_minor) {
    throw invalidRequest("Manifest min_reader_minor exceeds this catalog reader_minor");
  }
  const catalogFeatures = new Set<string>(generatedCatalog.features);
  const unknownFeatures = parsed.required_features.filter((feature) => !catalogFeatures.has(feature));
  if (unknownFeatures.length > 0) {
    throw invalidRequest(`Manifest requires unknown features: ${unknownFeatures.sort().join(", ")}`);
  }
  assertRevision(parsed.manifest_revision);
  parseTime(parsed.created_at);
  signatureKids(parsed.signatures, artifactsDomain("manifest_digest_domain"));
  validateManifestSemantics(parsed, options);
  const body = normalize(manifestBody(parsed as unknown as Record<string, unknown>));
  const canonical = canonicalize(body);
  const digest = domainSeparatedDigest(artifactsDomain("manifest_digest_domain"), body);
  if (parsed.manifest_digest !== digest) {
    throw new ContractError("integrity_error", "Manifest manifest_digest does not match its normalized body");
  }
  return { value: parsed, canonical, digest };
}

export function checkManifestSubmission(candidate: unknown, existing: readonly unknown[]): ManifestSubmission {
  const validation = validateManifest(candidate);
  const validatedExisting = existing.map((item) => validateManifest(item));
  const sameRevision = validatedExisting.filter(
    (current) => (
      current.value.publisher_id === validation.value.publisher_id
      && current.value.module_id === validation.value.module_id
      && current.value.manifest_revision === validation.value.manifest_revision
    ),
  );
  if (sameRevision.some((current) => current.digest !== validation.digest)) {
    throw new ContractError("revision_conflict", "same Manifest revision has a different digest");
  }
  const moduleRevisions = validatedExisting
    .filter((current) => (
      current.value.publisher_id === validation.value.publisher_id
      && current.value.module_id === validation.value.module_id
    ))
    .map((current) => BigInt(current.value.manifest_revision));
  if (
    moduleRevisions.length > 0
    && BigInt(validation.value.manifest_revision) < moduleRevisions.reduce((maximum, revision) => (
      revision > maximum ? revision : maximum
    ))
  ) {
    throw new ContractError("revision_conflict", "Manifest revision is lower than the module's existing maximum");
  }
  return { status: sameRevision.length > 0 ? "IDEMPOTENT" : "ACCEPTED", validation };
}

function normalizedManifestSetEntries(entries: readonly Record<string, unknown>[]): Readonly<Record<string, unknown>>[] {
  const byRevision = new Map<string, string>();
  const unique = new Map<string, Record<string, unknown>>();
  for (const entry of entries) {
    assertRevision(entry.manifest_revision);
    assertDigest(entry.manifest_digest);
    splitUrn("action", entry.action);
    const key = [entry.publisher_id, entry.module_id, entry.manifest_revision].join("\u0000");
    const previous = byRevision.get(key);
    if (previous !== undefined && previous !== entry.manifest_digest) {
      throw new ContractError("revision_conflict", "ManifestSet contains one revision with different digests");
    }
    byRevision.set(key, entry.manifest_digest as string);
    unique.set(canonicalHex(entry), entry);
  }
  const fields = ["publisher_id", "module_id", "manifest_revision", "manifest_digest", "action"] as const;
  return [...unique.values()]
    .sort((left, right) => {
      for (const field of fields) {
        const leftValue = left[field];
        const rightValue = right[field];
        if (typeof leftValue !== "string" || typeof rightValue !== "string") {
          throw invalidRequest("ManifestSet entries must contain string identity fields");
        }
        if (leftValue < rightValue) return -1;
        if (leftValue > rightValue) return 1;
      }
      return 0;
    })
    .map((entry) => entry);
}

export function validateManifestSet(value: unknown): ManifestSetValidation {
  const parsed = validateSchema<ManifestSet>(value, "ManifestSet");
  const entries = normalizedManifestSetEntries(parsed.entries as unknown as readonly Record<string, unknown>[]);
  const canonical = canonicalize(entries);
  const digest = domainSeparatedDigest(artifactsDomain("manifest_set_digest_domain"), entries);
  return { value: parsed, entries, canonical, digest };
}

export function requiredEffectiveCategory(
  action: ActionDescriptor,
  policyApprovalRequired = false,
  hookApprovalRequired = false,
): ActionCategory {
  if (typeof policyApprovalRequired !== "boolean" || typeof hookApprovalRequired !== "boolean") {
    throw invalidRequest("approval promotion flags must be booleans");
  }
  return policyApprovalRequired || hookApprovalRequired ? "CRITICAL_APPROVAL" : action.declared_category;
}

function effectiveBody(value: EffectiveActionDescriptor): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(value as unknown as Record<string, unknown>).filter(([key]) => key !== "action_descriptor_digest"),
  );
}

export function effectiveActionDigest(value: unknown): string {
  const parsed = validateSchema<EffectiveActionDescriptor>(value, "EffectiveActionDescriptor");
  return domainSeparatedDigest(artifactsDomain("effective_action_digest_domain"), normalize(effectiveBody(parsed)));
}

export function validateEffectiveAction(
  value: unknown,
  options: EffectiveActionValidationOptions,
): EffectiveActionValidation {
  const policyApprovalRequired = options.policyApprovalRequired ?? false;
  const hookApprovalRequired = options.hookApprovalRequired ?? false;
  if (typeof policyApprovalRequired !== "boolean" || typeof hookApprovalRequired !== "boolean") {
    throw invalidRequest("approval promotion flags must be booleans");
  }
  const parsed = validateSchema<EffectiveActionDescriptor>(value, "EffectiveActionDescriptor");
  const manifestValidation = validateManifest(options.manifest, options);
  const declaredActions = new Map(manifestValidation.value.actions.map((action) => [action.action, action]));
  const declared = declaredActions.get(parsed.action);
  if (declared === undefined) throw invalidRequest("EffectiveActionDescriptor references an action absent from Manifest");
  if (parsed.resource_type !== declared.resource_type) {
    throw invalidRequest("EffectiveActionDescriptor resource_type differs from declared action");
  }
  if (parsed.declared_category !== declared.declared_category) {
    throw invalidRequest("declared_category must equal the Manifest ActionDescriptor");
  }
  assertRevision(parsed.effective_revision);
  const body = normalize(effectiveBody(parsed));
  const canonical = canonicalize(body);
  const digest = domainSeparatedDigest(artifactsDomain("effective_action_digest_domain"), body);
  if (parsed.action_descriptor_digest !== digest) {
    throw new ContractError("integrity_error", "action_descriptor_digest is not the complete EffectiveActionDescriptor digest");
  }
  if (parsed.manifest_digest !== manifestValidation.digest) {
    throw new ContractError("integrity_error", "EffectiveActionDescriptor manifest_digest mismatch");
  }
  if (CATEGORY_RANK[parsed.effective_category] < CATEGORY_RANK[parsed.declared_category]) {
    throw invalidRequest("effective_category cannot lower declared risk");
  }
  const approvalHooks = manifestValidation.value.hooks.filter(
    (hook) => hook.point === "REQUIRE_APPROVAL" && hook.actions.includes(parsed.action),
  );
  const forced = policyApprovalRequired || hookApprovalRequired || approvalHooks.length > 0;
  if (forced && parsed.effective_category !== "CRITICAL_APPROVAL") {
    throw invalidRequest("policy or Hook approval requirement must promote to CRITICAL_APPROVAL");
  }
  if (parsed.effective_category !== parsed.declared_category && parsed.effective_category !== "CRITICAL_APPROVAL") {
    throw invalidRequest("non-CRITICAL category changes are not derivable in Contract 1.0");
  }
  const staleLimits: Readonly<Record<ActionCategory, number>> = {
    PUBLIC_NONSECURITY: 0,
    LOCAL_READ: 300000,
    LOCAL_WRITE: 60000,
    FRESH_SENSITIVE: 0,
    CRITICAL_APPROVAL: 0,
  };
  if (parsed.effective_max_stale_ms > staleLimits[parsed.effective_category]) {
    throw invalidRequest("effective_max_stale_ms exceeds the effective category bound");
  }
  if (parsed.effective_max_stale_ms > declared.max_stale_ms) {
    throw invalidRequest("effective_max_stale_ms cannot widen the declared action");
  }
  if (
    declared.side_effect
    && ["LOCAL_WRITE", "FRESH_SENSITIVE", "CRITICAL_APPROVAL"].includes(parsed.effective_category)
    && !declared.idempotency_required
  ) {
    throw invalidRequest("side-effecting effective action must retain idempotency_required");
  }

  const approvalFields = [
    "approval_template_id",
    "approval_template_revision",
    "oa_capability",
    "approval_request_action",
    "approval_request_field_projection",
  ] as const;
  if (parsed.effective_category === "CRITICAL_APPROVAL") {
    if (approvalFields.some((field) => parsed[field] === null)) {
      throw invalidRequest("CRITICAL_APPROVAL requires template, revision, OA capability, request action and field projection");
    }
    const bindingDiffers = (
      parsed.approval_template_id !== declared.approval_template_id
      || parsed.approval_template_revision !== declared.approval_template_revision
    );
    if (bindingDiffers && (declared.declared_category === "CRITICAL_APPROVAL" || !forced)) {
      throw invalidRequest("CRITICAL_APPROVAL must bind the declared template and revision");
    }
    if (parsed.oa_capability !== "urn:omni:capability:foundation:approval.grant") {
      throw invalidRequest("CRITICAL_APPROVAL requires the Foundation OA capability");
    }
    if (
      !manifestValidation.value.required_features.includes("approval-grant-v1")
      || !manifestValidation.value.required_capabilities.includes(parsed.oa_capability)
    ) {
      throw invalidRequest("Manifest must require approval-grant-v1 and the OA capability");
    }
    const requestAction = parsed.approval_request_action;
    if (typeof requestAction !== "string" || requestAction === parsed.action || !declaredActions.has(requestAction)) {
      throw invalidRequest("CRITICAL_APPROVAL requires an independent approval-request action");
    }
    if (declaredActions.get(requestAction)?.resource_type !== parsed.resource_type) {
      throw invalidRequest("approval request action must target the same resource type");
    }
    const hookBindings = new Set(
      approvalHooks.map((hook) => `${hook.approval_template_id}\u0000${hook.approval_template_revision}`),
    );
    if (hookBindings.size > 1) throw invalidRequest("approval hooks bind multiple templates for one action");
    if (
      hookBindings.size === 1
      && !hookBindings.has(`${parsed.approval_template_id}\u0000${parsed.approval_template_revision}`)
    ) {
      throw invalidRequest("effective approval template differs from the triggering Hook");
    }
    const projection = parsed.approval_request_field_projection;
    if (projection === null) throw invalidRequest("CRITICAL_APPROVAL requires a field projection");
    if (new Set(projection.fields).size !== projection.fields.length) {
      throw invalidRequest("approval request field projection must be unique");
    }
    if (options.approvalRequestEffective === undefined) {
      throw invalidRequest("CRITICAL_APPROVAL validation requires the request action's effective descriptor");
    }
    const requestValidation = validateEffectiveAction(options.approvalRequestEffective, {
      ...options,
      manifest: manifestValidation.value,
      policyApprovalRequired: false,
      hookApprovalRequired: false,
      approvalRequestEffective: undefined,
    });
    if (requestValidation.value.action !== requestAction) {
      throw invalidRequest("approval_request_effective names a different action");
    }
    if (requestValidation.value.effective_category !== "FRESH_SENSITIVE") {
      throw invalidRequest("approval request action must be effective FRESH_SENSITIVE");
    }
  } else if (approvalFields.some((field) => parsed[field] !== null)) {
    throw invalidRequest("non-CRITICAL effective action must not carry approval bindings");
  }
  return { value: parsed, canonical, digest };
}

export function eventSchemaDigest(schema: unknown): string {
  const parsed = validateSchema<EventSchema>(schema, "EventSchema");
  walkEventSchema(parsed);
  return domainSeparatedDigest(artifactsDomain("event_schema_digest_domain"), normalize(parsed));
}

export function validateFieldProjection(
  targetFields: readonly string[] | null,
  requestedFields: readonly string[],
): readonly string[] {
  if ((targetFields !== null && !Array.isArray(targetFields)) || !Array.isArray(requestedFields)) {
    throw invalidRequest("field projections must be null or string arrays");
  }
  const projections = targetFields === null ? [requestedFields] : [targetFields, requestedFields];
  for (const fields of projections) {
    if (!fields.every((item) => typeof item === "string" && /^[a-z][a-z0-9_]{0,63}$/.test(item))) {
      throw invalidRequest("field projections must contain canonical field names");
    }
    if (new Set(fields).size !== fields.length) throw invalidRequest("field projections must be unique");
  }
  const target = targetFields === null ? null : new Set(targetFields);
  if (target !== null && requestedFields.some((field) => !target.has(field))) {
    throw contractInvalid("approval request fields exceed the target field projection", "forbidden");
  }
  return [...requestedFields].sort();
}

export function deriveApprovalRequest(input: ApprovalRequestDerivationInput): ApprovalRequestDerivation {
  assertDigest(input.targetScopeDigest);
  splitUrn("action", input.approvalRequestAction);
  if (!isRecord(input.approvalOperation) || Object.keys(input.approvalOperation).length === 0) {
    throw invalidRequest("ApprovalOperation must be a non-empty object");
  }
  const projection = validateFieldProjection(input.targetFieldProjection, input.approvalRequestFieldProjection);
  const operation = {
    target_scope_digest: input.targetScopeDigest,
    approval_request_action: input.approvalRequestAction,
    approval_operation_digest: domainSeparatedDigest(
      artifactsDomain("approval_operation_digest_domain"),
      input.approvalOperation,
    ),
  };
  const operationCanonical = canonicalize(operation);
  const operationDigest = domainSeparatedDigest(
    artifactsDomain("approval_request_operation_digest_domain"),
    operation,
  );
  const payloadCanonical = canonicalize(input.approvalOperation);
  const payloadDigest = domainSeparatedDigest(
    artifactsDomain("approval_request_payload_digest_domain"),
    input.approvalOperation,
  );
  return { operation, operationCanonical, operationDigest, payloadCanonical, payloadDigest, fieldProjection: projection };
}
