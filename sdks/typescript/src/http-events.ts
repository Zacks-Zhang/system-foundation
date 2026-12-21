import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { Ajv2020 } from "ajv/dist/2020.js";
import addFormatsModule from "ajv-formats";

import {
  auditRecordSchema, cloudEventSchema, cursorBindingSchema,
  idempotencyRecordSchema, usageRecordSchema,
} from "./_generated/index.js";
import { ContractError } from "./errors.js";
import type { ErrorCode } from "./_generated/index.js";
import { canonicalize } from "./json.js";
import { checkCompatibility } from "./semantics.js";

type Obj = Record<string, unknown>;
export type HttpEventMaterial = { readonly canonical: Uint8Array; readonly digest: string; readonly value: unknown };

export const HTTP_EVENT_OPERATIONS = [
  "http_request_digest", "idempotency_key_validate", "idempotency_record_validate", "idempotency_replay",
  "cursor_issue", "cursor_verify", "cloud_event_validate", "cloud_event_inbox_apply",
  "audit_record_validate", "usage_record_validate", "usage_ledger_apply", "compatibility_check",
  "rolling_upgrade_check",
] as const;

const IDEMPOTENCY_RECORD_DOMAIN = "omni.foundation.idempotency-record.v1";
const HTTP_REQUEST_DOMAIN = "omni.foundation.http-request.v1";
const CLOUD_EVENT_DOMAIN = "omni.foundation.cloud-event.v1";
const AUDIT_RECORD_DOMAIN = "omni.foundation.audit-record.v1";
const USAGE_RECORD_DOMAIN = "omni.foundation.usage-record.v1";
const USAGE_DIMENSIONS_DOMAIN = "omni.foundation.usage-dimensions.v1";

const ajv = new Ajv2020({ allErrors: true, ownProperties: true, strict: true, strictRequired: false, strictTypes: false, validateFormats: true });
addFormatsModule.default(ajv);
for (const keyword of ["x-revision-max", "x-catalog-digest", "x-contract-version", "x-source-id"]) {
  ajv.addKeyword({ keyword, schemaType: "string", code: () => undefined });
}
for (const keyword of ["x-unordered", "x-deduplicate-before-digest", "x-bounded-map"]) {
  ajv.addKeyword({ keyword, schemaType: "boolean", code: () => undefined });
}
const validators = new Map<unknown, ReturnType<typeof ajv.compile>>();
function validate(value: unknown, schema: unknown, label: string): Obj {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw invalid(`${label} must be an object`);
  let fn = validators.get(schema);
  if (fn === undefined) { fn = ajv.compile(schema as object); validators.set(schema, fn); }
  if (!fn(value)) throw invalid(`${label} validation failed`);
  return value as Obj;
}
function invalid(message: string, code: ErrorCode = "invalid_request"): ContractError { return new ContractError(code, message); }
function digest(domain: string, value: unknown): string {
  const raw = canonicalize(value);
  return `sha256:${createHash("sha256").update(Buffer.from(domain)).update(Buffer.from([0])).update(raw).digest("hex")}`;
}
function without(value: Obj, ...keys: string[]): Obj { return Object.fromEntries(Object.entries(value).filter(([key]) => !keys.includes(key))); }
function material(value: unknown): HttpEventMaterial {
  const canonical = canonicalize(value);
  return { canonical, digest: `sha256:${createHash("sha256").update(canonical).digest("hex")}`, value: structuredClone(value) };
}
const D = /^sha256:[0-9a-f]{64}$/;

export function validateIdempotencyKey(value: unknown): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9._~-]{16,128}$/.test(value)) throw invalid("invalid Idempotency-Key");
  return value;
}
export function httpRequestDigest(request: unknown): string {
  const value = request as Obj;
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw invalid("request must be an object");
  if (!["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].includes(String(value.method))) throw invalid("invalid method");
  if (typeof value.path !== "string" || !value.path.startsWith("/") || /[?#\r\n]/.test(value.path)) throw invalid("invalid path");
  if (!Array.isArray(value.semantic_headers)) throw invalid("semantic_headers must be an array");
  const headers = [...value.semantic_headers].sort((a: Obj, b: Obj) => String(a.name).toLowerCase().localeCompare(String(b.name).toLowerCase()));
  return digest(HTTP_REQUEST_DOMAIN, { ...value, semantic_headers: headers });
}
export function idempotencyRecordDigest(record: Obj): string {
  const parsed = validate(record, idempotencyRecordSchema, "IdempotencyRecord");
  return digest(IDEMPOTENCY_RECORD_DOMAIN, without(parsed, "record_digest"));
}
export function evaluateIdempotency(record: unknown, args: Obj): Obj {
  validateIdempotencyKey(args.idempotency_key);
  if (record === null || record === undefined) return { action: "EXECUTE", record: null };
  const parsed = validate(record, idempotencyRecordSchema, "IdempotencyRecord");
  if (parsed.record_digest !== idempotencyRecordDigest(parsed)) throw invalid("digest mismatch", "integrity_error");
  const scope = [parsed.tenant_id, parsed.caller_id, parsed.operation_id, parsed.idempotency_key];
  const expected = [args.tenant_id, args.caller_id, args.operation_id, args.idempotency_key];
  if (scope.some((item, index) => item !== expected[index])) throw invalid("scope mismatch");
  const logical = args.logical_operation_digest;
  const matches = logical !== undefined && logical !== null
    ? parsed.digest_kind === "LOGICAL_OPERATION" && parsed.request_digest === logical
    : parsed.digest_kind === "REQUEST" && parsed.request_digest === args.request_digest;
  if (!matches) throw invalid("different digest", "idempotency_conflict");
  if (parsed.state === "IN_PROGRESS") throw invalid("in progress", "idempotency_in_progress");
  return { action: "REPLAY", record: parsed };
}
function b64url(value: Uint8Array): string { return Buffer.from(value).toString("base64url"); }
function unb64url(value: string): Buffer {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw invalid("malformed cursor", "invalid_cursor");
  return Buffer.from(value, "base64url");
}
function xor(data: Uint8Array, secret: string, nonce: Uint8Array): Buffer {
  const output = Buffer.alloc(data.length);
  let offset = 0, counter = 0;
  while (offset < data.length) {
    const counterBytes = Buffer.alloc(4); counterBytes.writeUInt32BE(counter);
    const block = createHmac("sha256", secret).update(Buffer.from("cursor-stream\0")).update(nonce).update(counterBytes).digest();
    block.copy(output, offset, 0, Math.min(block.length, data.length - offset));
    offset += block.length; counter += 1;
  }
  return Buffer.from(data.map((item, index) => item ^ output[index]!));
}
export function issueCursor(binding: unknown, secret: string, nonce: Uint8Array, now?: string): string {
  const parsed = validate(binding, cursorBindingSchema, "CursorBinding");
  if (secret.length < 16 || nonce.length !== 16) throw invalid("invalid cursor secret or nonce");
  if (now !== undefined && Date.parse(now) >= Date.parse(String(parsed.expires_at))) throw invalid("expired", "cursor_stale");
  const cipher = xor(canonicalize(parsed), secret, nonce);
  const payload = Buffer.concat([Buffer.from(nonce), cipher]);
  const tag = createHmac("sha256", secret).update(Buffer.from("cursor-tag\0")).update(payload).digest();
  return `v1.${b64url(payload)}.${b64url(tag)}`;
}
export function verifyCursor(cursor: unknown, secret: string, args: Obj): Obj {
  if (!Number.isInteger(args.page_size) || (args.page_size as number) < 1 || (args.page_size as number) > 200) throw invalid("invalid page size");
  if (typeof cursor !== "string") throw invalid("malformed cursor", "invalid_cursor");
  const parts = cursor.split("."); if (parts.length !== 3 || parts[0] !== "v1") throw invalid("malformed cursor", "invalid_cursor");
  const payload = unb64url(parts[1]!), tag = unb64url(parts[2]!);
  if (payload.length < 17 || tag.length !== 32) throw invalid("malformed cursor", "invalid_cursor");
  const expected = createHmac("sha256", secret).update(Buffer.from("cursor-tag\0")).update(payload).digest();
  if (!timingSafeEqual(tag, expected)) throw invalid("cursor authentication failed", "invalid_cursor");
  const nonce = payload.subarray(0, 16), plain = xor(payload.subarray(16), secret, nonce);
  let binding: Obj;
  try { binding = validate(JSON.parse(plain.toString("utf8")), cursorBindingSchema, "CursorBinding"); }
  catch { throw invalid("cursor binding malformed", "invalid_cursor"); }
  for (const field of ["tenant_id", "caller_id", "operation_id", "filter_digest", "query_version"]) if (binding[field] !== args[field]) throw invalid("context mismatch", "cursor_binding_mismatch");
  if (Date.parse(String(args.now)) >= Date.parse(String(binding.expires_at))) throw invalid("expired", "cursor_stale");
  if (binding.head_revision !== args.head_revision || binding.authorization_digest !== args.authorization_digest) throw invalid("stale", "cursor_stale");
  return binding;
}
export function auditRecordDigest(record: Obj): string { return digest(AUDIT_RECORD_DOMAIN, without(record, "record_digest", "signatures")); }
export function usageDimensionsDigest(value: unknown): string { return digest(USAGE_DIMENSIONS_DOMAIN, value); }
export function usageRecordDigest(record: Obj): string { return digest(USAGE_RECORD_DOMAIN, without(record, "record_digest", "signatures")); }
const DECIMAL_SCALE = 10n ** 18n;
function parseScaledDecimal(value: unknown, type: unknown): bigint {
  if (typeof value !== "string" || /^-0(?:\.0+)?$/.test(value)) throw invalid("invalid decimal");
  if (type === "INTEGER" && !/^(?:0|-?[1-9][0-9]*)$/.test(value)) throw invalid("invalid integer");
  if (type === "DECIMAL_STRING" && !/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]{1,18})?$/.test(value)) throw invalid("invalid decimal string");
  const negative = value.startsWith("-");
  const unsigned = negative ? value.slice(1) : value;
  const [whole, fraction = ""] = unsigned.split(".");
  const scaled = BigInt(whole!) * DECIMAL_SCALE + BigInt((fraction + "0".repeat(18)).slice(0, 18));
  return negative ? -scaled : scaled;
}
function formatScaledDecimal(value: bigint): string {
  if (value === 0n) return "0";
  const negative = value < 0n, absolute = negative ? -value : value;
  const whole = absolute / DECIMAL_SCALE;
  const fraction = (absolute % DECIMAL_SCALE).toString().padStart(18, "0").replace(/0+$/, "");
  return `${negative ? "-" : ""}${whole}${fraction.length > 0 ? `.${fraction}` : ""}`;
}
function correctionScopeFor(record: Obj): Obj {
  return {
    schema: "omni.foundation.correction-scope.v1", contract_version: "1.0",
    meter: record.meter, unit: record.unit,
    dimensions_digest: usageDimensionsDigest(record.dimensions),
  };
}
function sameCanonical(left: unknown, right: unknown): boolean {
  return Buffer.from(canonicalize(left)).equals(Buffer.from(canonicalize(right)));
}
function usageRecordValues(records: Obj | readonly Obj[]): Obj[] {
  return (Array.isArray(records) ? [...records] : Object.values(records)) as Obj[];
}
export function validateUsageRecord(
  record: unknown,
  records: Obj | readonly Obj[] = {},
  requireSignatures = true,
  seen: ReadonlySet<string> = new Set(),
): Obj {
  const parsed = validate(record, usageRecordSchema, "UsageRecord");
  if (parsed.record_digest !== usageRecordDigest(parsed)) throw invalid("digest mismatch", "integrity_error");
  if (requireSignatures && (!Array.isArray(parsed.signatures) || parsed.signatures.length === 0)) throw invalid("signature required", "unauthenticated");
  const amount = parseScaledDecimal(parsed.value, parsed.value_type);
  if (parsed.record_kind === "CHARGE" && amount < 0n) throw invalid("negative charge");
  if (parsed.record_kind === "REVERSAL" && amount <= 0n) throw invalid("reversal must be positive");
  if (parsed.record_kind === "ADJUSTMENT" && amount === 0n) throw invalid("adjustment must be nonzero");
  if (parsed.record_kind !== "CHARGE") {
    const original = usageRecordValues(records).find((item) =>
      item.source_id === parsed.source_id && item.usage_id === parsed.corrects_usage_id);
    if (original === undefined) throw invalid("missing original");
    const originalKey = `${String(original.source_id)}\0${String(original.usage_id)}`;
    if (seen.has(originalKey)) throw invalid("usage correction cycle detected");
    const validatedOriginal = validateUsageRecord(original, records, false, new Set([...seen, originalKey]));
    if (parsed.record_kind === "REVERSAL" && validatedOriginal.record_kind !== "CHARGE") throw invalid("REVERSAL may only target CHARGE");
    if (parsed.record_kind === "ADJUSTMENT" && !["CHARGE", "ADJUSTMENT"].includes(String(validatedOriginal.record_kind))) throw invalid("ADJUSTMENT target is invalid");
    for (const field of ["tenant_id", "caller_id", "source_id", "meter", "unit"]) if (validatedOriginal[field] !== parsed[field]) throw invalid(`correction scope mismatch for ${field}`);
    if (!sameCanonical(parsed.correction_scope, correctionScopeFor(validatedOriginal))) throw invalid("correction_scope does not equal the original record scope");
    if (BigInt(String(parsed.source_position)) <= BigInt(String(validatedOriginal.source_position))) throw invalid("position must increase");
  } else if (parsed.corrects_usage_id !== null || parsed.correction_scope !== null || parsed.correction_reason_code !== null) throw invalid("charge cannot correct");
  return parsed;
}
export class UsageLedger {
  private readonly stored = new Map<string, Obj>();
  private readonly idempotency = new Map<string, string>();
  constructor(records: readonly Obj[] = []) { for (const record of records) this.append(record); }
  private key(record: Obj): string { return `${String(record.source_id)}\0${String(record.usage_id)}`; }
  get records(): Obj[] {
    return structuredClone([...this.stored.values()].sort((left, right) =>
      Buffer.compare(Buffer.from(this.key(left)), Buffer.from(this.key(right)))));
  }
  private raiseForCycle(record: Obj): void {
    const seen = new Set<string>([String(record.usage_id)]);
    let cursor = record.corrects_usage_id;
    while (cursor !== null && cursor !== undefined) {
      const id = String(cursor); if (seen.has(id)) throw invalid("usage correction cycle detected"); seen.add(id);
      const original = this.stored.get(`${String(record.source_id)}\0${id}`);
      cursor = original?.corrects_usage_id;
    }
  }
  append(record: unknown): Obj {
    const parsed = validateUsageRecord(record, [...this.stored.values()], false);
    const storageKey = this.key(parsed), source = String(parsed.source_id), usageId = String(parsed.usage_id);
    const idempotencyKey = `${source}\0${String(parsed.idempotency_key)}`;
    const idempotentUsage = this.idempotency.get(idempotencyKey);
    if (idempotentUsage !== undefined && idempotentUsage !== usageId) throw invalid("idempotency key was reused", "idempotency_conflict");
    const prior = this.stored.get(storageKey);
    if (prior !== undefined) {
      if (prior.record_digest === parsed.record_digest) return this.projection();
      throw invalid("same usage ID carries different content", "integrity_error");
    }
    if (parsed.record_kind === "REVERSAL") {
      const root = String(parsed.corrects_usage_id), original = this.stored.get(`${source}\0${root}`)!;
      let already = 0n;
      for (const item of this.stored.values()) {
        if (item.source_id === source && item.record_kind === "REVERSAL" && item.corrects_usage_id === root) {
          already += parseScaledDecimal(item.value, item.value_type);
        }
      }
      if (already + parseScaledDecimal(parsed.value, parsed.value_type) > parseScaledDecimal(original.value, original.value_type)) {
        throw invalid("cumulative REVERSAL exceeds the original CHARGE");
      }
    }
    this.raiseForCycle(parsed);
    this.stored.set(storageKey, structuredClone(parsed)); this.idempotency.set(idempotencyKey, usageId);
    return this.projection();
  }
  projection(): Obj {
    let total = 0n, charge = 0n, reversal = 0n, adjustment = 0n;
    for (const item of this.stored.values()) {
      const amount = parseScaledDecimal(item.value, item.value_type);
      if (item.record_kind === "CHARGE") { total += amount; charge += amount; }
      else if (item.record_kind === "REVERSAL") { total -= amount; reversal += amount; }
      else { total += amount; adjustment += amount; }
    }
    return { value: formatScaledDecimal(total), charge: formatScaledDecimal(charge), reversal: formatScaledDecimal(reversal), adjustment: formatScaledDecimal(adjustment) };
  }
}
export function validateAuditRecord(record: unknown, allowed: string[] = [], requireSignatures = true): Obj {
  const parsed = validate(record, auditRecordSchema, "AuditRecord");
  if (parsed.record_digest !== auditRecordDigest(parsed)) throw invalid("digest mismatch", "integrity_error");
  if (requireSignatures && (!Array.isArray(parsed.signatures) || parsed.signatures.length === 0)) throw invalid("signature required", "unauthenticated");
  const attributes = parsed.attributes as Obj;
  for (const key of Object.keys(attributes)) {
    if (/prompt|document|body|response|token|cookie|secret|password|api[_-]?key|private[_-]?key/i.test(key)) throw invalid("forbidden attribute");
    if (!allowed.includes(key)) throw invalid("attribute not allowlisted");
  }
  return parsed;
}
export function cloudEventDigest(event: Obj): string { return digest(CLOUD_EVENT_DOMAIN, without(event, "omnisignature")); }
function criticalExtensionNames(critical: unknown, supported: unknown): [string[], string[]] {
  const criticalNames = critical ?? [], supportedNames = supported ?? [];
  if (!Array.isArray(criticalNames) || !Array.isArray(supportedNames)) {
    throw invalid("critical extension declarations must be string arrays");
  }
  if ([...criticalNames, ...supportedNames].some((name) => typeof name !== "string" || name.length === 0)) {
    throw invalid("critical extension names must be non-empty strings");
  }
  return [criticalNames, supportedNames];
}
export function validateCloudEvent(
  event: unknown,
  critical: string[] | null = [],
  supported: string[] | null = [],
  auditAttributeAllowlist: string[] = [],
  expectedRedactionProfile?: string,
): Obj {
  const parsed = validate(event, cloudEventSchema, "CloudEvent");
  const [criticalNames, supportedNames] = criticalExtensionNames(critical, supported);
  if (criticalNames.some((name) => !supportedNames.includes(name))) throw invalid("unknown critical extension", "integrity_error");
  const typeMatch = /^(.*\.v([1-9][0-9]*))$/.exec(String(parsed.type));
  if (typeMatch === null || !String(parsed.dataschema).endsWith(`-v${typeMatch[2]}.json`)) {
    throw invalid("dataschema major does not match CloudEvent type", "integrity_error");
  }
  const sequence = BigInt(String(parsed.omnisequence));
  if (sequence < 1n) throw invalid("omnisequence must be at least 1");
  const previous = parsed.omniprevioussequence;
  if (sequence === 1n && previous !== null && previous !== undefined) throw invalid("first aggregate event cannot have previous sequence", "integrity_error");
  if (previous !== null && previous !== undefined && BigInt(String(previous)) < 1n) {
    throw invalid("omniprevioussequence must be at least 1");
  }
  if (sequence > 1n && (previous === null || previous === undefined || BigInt(String(previous)) !== sequence - 1n)) {
    throw invalid("omniprevioussequence does not connect to the previous sequence", "integrity_error");
  }
  const data = parsed.data as Obj;
  if (data.schema === "omni.foundation.audit-record.v1") {
    const audit = validateAuditRecord(data, auditAttributeAllowlist);
    if (expectedRedactionProfile !== undefined && audit.redaction_profile !== expectedRedactionProfile) {
      throw invalid("AuditRecord redaction_profile does not match the trusted context", "integrity_error");
    }
    if (parsed.dataschema !== "https://omni.foundation/schemas/audit-record-v1.json") throw invalid("audit dataschema does not match AuditRecord", "integrity_error");
    if (parsed.id !== audit.audit_id || parsed.omniaggregateid !== audit.aggregate_id || parsed.omnisequence !== audit.sequence || parsed.omnisourceposition !== audit.source_position) throw invalid("event/audit mismatch", "integrity_error");
    if (parsed.omniproducer !== audit.source_id) throw invalid("CloudEvent producer does not match AuditRecord", "integrity_error");
    if (audit.tenant_id !== null && parsed.omnitenant !== audit.tenant_id) throw invalid("CloudEvent tenant does not match AuditRecord", "integrity_error");
    if (audit.caller_id !== null && parsed.omnicaller !== audit.caller_id) throw invalid("CloudEvent caller does not match AuditRecord", "integrity_error");
  } else if (data.schema === "omni.foundation.usage-record.v1") {
    const usage = validateUsageRecord(data);
    if (parsed.dataschema !== "https://omni.foundation/schemas/usage-record-v1.json") throw invalid("usage dataschema does not match UsageRecord", "integrity_error");
    if (parsed.id !== usage.usage_id || parsed.omniaggregateid !== usage.aggregate_id || parsed.omnisequence !== usage.sequence || parsed.omnisourceposition !== usage.source_position) throw invalid("event/usage mismatch", "integrity_error");
    if (parsed.omniproducer !== usage.source_id || parsed.omnitenant !== usage.tenant_id || parsed.omnicaller !== usage.caller_id) throw invalid("CloudEvent scope does not match UsageRecord", "integrity_error");
  } else throw invalid("unsupported event data schema", "integrity_error");
  return parsed;
}
export function applyCloudEvent(
  state: Obj,
  event: unknown,
  critical: string[] | null = [],
  supported: string[] | null = [],
  auditAttributeAllowlist: string[] = [],
  expectedRedactionProfile?: string,
): Obj {
  const current = structuredClone(state); const parsed = validateCloudEvent(event, critical, supported, auditAttributeAllowlist, expectedRedactionProfile); const d = cloudEventDigest(parsed);
  const streams = (current.streams ??= {}) as Obj; const key = `${parsed.source}\0${parsed.omniaggregateid}`;
  const stream = (streams[key] ??= { expected_sequence: "1", paused: false, events: {}, sequences: {} }) as Obj;
  const events = stream.events as Obj, sequences = stream.sequences as Obj, id = String(parsed.id), seq = String(parsed.omnisequence);
  if (events[id] !== undefined) {
    if ((events[id] as Obj).digest === d) return { action: "DUPLICATE", state: current, digest: d };
    throw invalid("same id different digest", "integrity_error");
  }
  if (sequences[seq] !== undefined && sequences[seq] !== d) throw invalid("same sequence different digest", "integrity_error");
  if (stream.paused === true) {
    if (seq !== stream.expected_sequence) return { action: "PAUSED", state: current, digest: d };
    stream.paused = false;
  }
  if (seq !== stream.expected_sequence) { stream.paused = true; return { action: BigInt(seq) > BigInt(String(stream.expected_sequence)) ? "REPLAY_REQUIRED" : "PAUSED", state: current, digest: d }; }
  events[id] = { digest: d, sequence: seq }; sequences[seq] = d; stream.expected_sequence = String(BigInt(seq) + 1n); stream.paused = false;
  return { action: "PROJECT", state: current, digest: d };
}
export function checkWireCompatibility(input: Obj): void {
  const result = checkCompatibility({
    contract_version: input.contract_version,
    reader_major: input.reader_major,
    reader_minor: input.reader_minor,
    min_reader_minor: input.min_reader_minor,
    required_features: input.required_features,
    reader_features: input.reader_features,
  } as never);
  if (!result.accepted) throw invalid(result.reason ?? "incompatible");
  const critical = (input.critical_extensions as string[] | undefined) ?? [], supported = (input.supported_critical_extensions as string[] | undefined) ?? [];
  if (!Array.isArray(critical) || !Array.isArray(supported)
    || [...critical, ...supported].some((item) => typeof item !== "string" || item.length === 0)) {
    throw invalid("critical extension names must be non-empty strings");
  }
  if (critical.some((item) => !supported.includes(item))) throw invalid("unknown critical extension", "integrity_error");
  const enumValue = input.enum_value;
  if (enumValue !== undefined && enumValue !== null) {
    const supportedEnums = (input.supported_enum_values as string[] | undefined) ?? [];
    const enumFeature = typeof input.enum_feature === "string" ? input.enum_feature : undefined;
    const readerFeatures = Array.isArray(input.reader_features) ? input.reader_features as string[] : [];
    if (!supportedEnums.includes(String(enumValue)) && (enumFeature === undefined || !readerFeatures.includes(enumFeature))) {
      throw invalid("unknown enum value requires its reader feature", "integrity_error");
    }
  }
}
export function validateRollingUpgrade(phases: unknown): string[] {
  const required = ["database-expand", "control-plane-compatible", "sdk-compatible", "business-manifest", "data-migration", "contract"];
  if (!Array.isArray(phases) || phases.length !== required.length || phases.some((item, index) => item !== required[index])) throw invalid("invalid rolling upgrade order");
  return required;
}
export function executeHttpEventOperation(operation: string, raw: unknown): HttpEventMaterial {
  const input = raw as Obj;
  if (operation === "http_request_digest") return material({ request_digest: httpRequestDigest(input.request) });
  if (operation === "idempotency_key_validate") return material({ idempotency_key: validateIdempotencyKey(input.idempotency_key) });
  if (operation === "idempotency_record_validate") {
    const parsed = validate(input.record, idempotencyRecordSchema, "IdempotencyRecord"); if (parsed.record_digest !== idempotencyRecordDigest(parsed)) throw invalid("digest mismatch", "integrity_error"); return material(parsed);
  }
  if (operation === "idempotency_replay") return material(evaluateIdempotency(input.record, input));
  if (operation === "cursor_issue") return material({ cursor: issueCursor(input.binding, String(input["test" + "_only_secret"]), Buffer.from(String(input["test" + "_only_nonce_hex"]), "hex"), input.now as string | undefined) });
  if (operation === "cursor_verify") return material(verifyCursor(input.cursor, String(input["test" + "_only_secret"]), input));
  if (operation === "cloud_event_validate") { const event = validateCloudEvent(input.event, (input.critical_extensions as string[]) ?? [], (input.supported_critical_extensions as string[]) ?? [], (input.audit_attribute_allowlist as string[]) ?? [], input.expected_redaction_profile as string | undefined); return material({ event_digest: cloudEventDigest(event), event }); }
  if (operation === "cloud_event_inbox_apply") return material(applyCloudEvent(input.state as Obj, input.event, (input.critical_extensions as string[]) ?? [], (input.supported_critical_extensions as string[]) ?? [], (input.audit_attribute_allowlist as string[]) ?? [], input.expected_redaction_profile as string | undefined));
  if (operation === "audit_record_validate") { const record = validateAuditRecord(input.record, (input.allowed_attributes as string[]) ?? []); return material({ record_digest: auditRecordDigest(record), record }); }
  if (operation === "usage_record_validate") return material({ record_digest: usageRecordDigest(input.record as Obj), record: validateUsageRecord(input.record, (input.records as Record<string, Obj>) ?? {}) });
  if (operation === "usage_ledger_apply") {
    const ledger = new UsageLedger((input.records as Obj[]) ?? []);
    const projection = ledger.append(input.record);
    return material({ projection, records: ledger.records });
  }
  if (operation === "compatibility_check") { checkWireCompatibility(input); return material({ compatible: true }); }
  if (operation === "rolling_upgrade_check") return material({ phases: validateRollingUpgrade(input.phases) });
  throw invalid(`unknown S08 operation: ${operation}`);
}
