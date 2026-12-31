import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { Ajv2020 } from "ajv/dist/2020.js";
import type { ValidateFunction } from "ajv";
import addFormatsModule from "ajv-formats";

import { generatedCatalog, schemasByTitle } from "./_generated/index.js";
import type { ContextEnvelope, RequestBinding } from "./_generated/index.js";
import { ContractError, invalidRequest } from "./errors.js";
import {
  fieldProjectionDigest,
  validateActorContext,
} from "./identity-context.js";
import type { IdentityMaterial } from "./identity-context.js";
import { canonicalize } from "./json.js";
import type { PrivateKeyJwk, PublicKeyJwk } from "./jws.js";
import { effectiveActionDigest } from "./manifest.js";
import { dataScopeAttenuates } from "./policy.js";
import { parseJson } from "./raw.js";
import { validateCompactShape } from "./semantics.js";

type RecordValue = Record<string, unknown>;
type SchemaTitle = keyof typeof schemasByTitle;

export interface ContextMaterial<T extends RecordValue = RecordValue> {
  readonly value: T;
  readonly canonical: Uint8Array;
  readonly digest: string;
}

export interface VerifiedAuthorizationScope {
  readonly digest: string;
}

export interface VerifiedContext {
  readonly payload: ContextEnvelope;
  readonly effectiveAction: RecordValue;
  readonly actor: ContextMaterial;
  readonly scope: ContextMaterial;
  readonly authorizationScope: VerifiedAuthorizationScope;
  readonly requestBinding: RequestBinding;
  readonly requestBindingDigest: string;
  readonly audience: string;
  readonly expiresAt: Date;
  readonly rawJws: string;
  readonly rawEnvelopeDigest: string;
  readonly payloadDigest: string;
  readonly verifiedKid: string;
}

export interface ActionInvocationValidation {
  readonly invocation: RecordValue;
  readonly scopeDigest: string;
}

export interface AsyncContextValidation {
  readonly record: RecordValue;
  readonly canonical: Uint8Array;
  readonly digest: string;
  readonly scopeDigest: string;
  readonly verifiedKids: readonly string[];
  readonly signedPayload: Uint8Array;
}

export interface ReplayRecord {
  readonly iss: string;
  readonly aud: string;
  readonly jti: string;
  readonly request_binding_digest: string;
  readonly first_consumed_at: string;
  readonly expires_at: string;
  readonly retain_until: string;
}

export interface NonceRecord {
  readonly purpose: string;
  readonly nonce: string;
  readonly consumed_at: string;
  readonly valid_until: string;
  readonly retain_until: string;
}

export interface ContextEnvelopeTrustContext {
  readonly issuer: string;
  readonly workloadId: string;
  readonly effectiveNow: Date;
}

export interface ContextEnvelopeTrustView {
  getContextEnvelopeKey(kid: string, context: ContextEnvelopeTrustContext): PublicKeyJwk;
}

export interface AsyncContextRecordTrustContext {
  readonly workloadId: string;
  readonly effectiveNow: Date;
}

export interface AsyncContextRecordTrustView {
  getAsyncContextRecordKey(kid: string, context: AsyncContextRecordTrustContext): PublicKeyJwk;
}

export interface SignContextEnvelopeOptions {
  readonly privateKeyJwk: PrivateKeyJwk;
  readonly kid: string;
}

export interface VerifyContextEnvelopeOptions {
  readonly trustView: ContextEnvelopeTrustView;
  readonly effectiveAction: unknown;
  readonly resourceDescriptor: unknown;
  readonly declaredFields: readonly string[];
  readonly expectedIssuer: string;
  readonly expectedWorkloadId: string;
  readonly expectedAudience: string;
  readonly effectiveNow: Date;
  readonly expectedResourceInstanceDigest?: string | null;
  readonly enforceTime?: boolean;
  readonly parentContext?: VerifiedContext;
}

export interface ScopeValidationOptions {
  readonly effectiveAction: unknown;
  readonly resourceDescriptor: unknown;
  readonly declaredFields: readonly string[];
  readonly expectedResourceInstanceDigest?: string | null;
}

export interface ValidateActionInvocationOptions {
  readonly verifiedScope: VerifiedAuthorizationScope;
}

export interface RequestBytes {
  readonly method: string;
  readonly uri: string;
  readonly body: HttpBody;
  readonly semanticHeaders: Readonly<Record<string, readonly string[]>>;
  readonly operationDigest: string;
}

export interface SignAsyncContextRecordOptions {
  readonly privateKeyJwk: PrivateKeyJwk;
  readonly kid: string;
}

export interface VerifyAsyncContextRecordOptions extends ScopeValidationOptions {
  readonly trustView: AsyncContextRecordTrustView;
  readonly expectedOriginalWorkloadId: string;
  readonly effectiveNow: Date;
}

export interface RestoreAsyncContextRecordOptions extends VerifyAsyncContextRecordOptions {
  readonly currentActor: unknown;
}

export interface ReplayStoreOptions {
  readonly unavailable?: boolean;
  readonly initialRecords?: readonly ReplayRecord[];
}

export interface NonceStoreOptions {
  readonly unavailable?: boolean;
  readonly initialRecords?: readonly NonceRecord[];
}

export interface ConsumeReplayInput {
  readonly iss: string;
  readonly aud: string;
  readonly jti: string;
  readonly requestBindingDigest: string;
  readonly expiresAt: Date;
  readonly effectiveNow: Date;
}

export interface ConsumeNonceInput {
  readonly purpose: string;
  readonly nonce: string;
  readonly validUntil: Date;
  readonly effectiveNow: Date;
}

const CATEGORY_RANK = {
  PUBLIC_NONSECURITY: 0,
  LOCAL_READ: 1,
  LOCAL_WRITE: 2,
  FRESH_SENSITIVE: 3,
  CRITICAL_APPROVAL: 4,
} as const;
const NONCE_PURPOSES = new Set(["ATTESTATION", "BOOTSTRAP", "FENCE", "PERMIT_ISSUE"]);
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const ID = /^[a-z][a-z0-9_-]{0,127}$/;
const METHOD = /^[A-Z][A-Z0-9!#$%&'*+.^_`|~-]{0,15}$/;
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/;
const TRACEPARENT = /^00-(?!0{32})[0-9a-f]{32}-(?!0{16})[0-9a-f]{16}-0[01]$/;
const UTC_TIME = /^(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const MAX_COMPACT_LENGTH = 16384;
const MAX_HTTP_BODY_BYTES = 16 * 1024 * 1024;
const CONTEXT_ENVELOPE_TYP = "omni-context-envelope+jws";
const ASYNC_CONTEXT_RECORD_TYP = "omni-async-context-record+jws";
const REQUIRED_HEADER = new Set(["alg", "kid", "typ", "contract_version", "digest_domain"]);
const ALLOWED_HEADER = new Set([...REQUIRED_HEADER, "b64", "crit"]);
const PUBLIC_JWK_FIELDS = ["crv", "kty", "x"] as const;
const PRIVATE_JWK_FIELDS = [...PUBLIC_JWK_FIELDS, "d"] as const;
const STRUCTURAL_KEY_PATHS = new Map([
  ["ContextEnvelope.authorization_scope", "authorization_scope"],
  ["AsyncContextRecord.authorization_scope", "authorization_scope"],
]);
const CREDENTIAL_KEY_FRAGMENTS = [
  "access_token",
  "accesstoken",
  "api_key",
  "apikey",
  "auth_token",
  "authtoken",
  "client_secret",
  "clientsecret",
  "id_token",
  "idtoken",
  "opaque_token",
  "opaquetoken",
  "private_key",
  "privatekey",
  "raw_token",
  "rawtoken",
  "refresh_token",
  "refreshtoken",
  "set_cookie",
  "setcookie",
  "user_token",
  "usertoken",
] as const;
const CREDENTIAL_KEY_WORDS = new Set([
  "authorization",
  "bearer",
  "cookie",
  "credential",
  "jwt",
  "password",
  "secret",
  "token",
]);
const verifiedContexts = new WeakSet<object>();
const verifiedAuthorizationScopes = new WeakMap<object, VerifiedAuthorizationScopeSnapshot>();
interface VerifiedFactsSnapshot {
  readonly payload: RecordValue;
  readonly effectiveAction: RecordValue;
  readonly actor: ContextMaterial;
  readonly scope: ContextMaterial;
  readonly requestBinding: RequestBinding;
  readonly requestBindingDigest: string;
  readonly audience: string;
  readonly expiresAtMs: number;
  readonly rawEnvelopeDigest: string;
}
interface VerifiedAuthorizationScopeSnapshot {
  readonly material: ContextMaterial;
  readonly effectiveAction: RecordValue;
  readonly resourceDescriptor: unknown;
  readonly declaredFields: readonly string[];
  readonly expectedResourceInstanceDigest: string | null | undefined;
}
const verifiedFacts = new WeakMap<object, VerifiedFactsSnapshot>();
const encoder = new TextEncoder();

function createVerifiedAuthorizationScope(
  material: ContextMaterial,
  options: ScopeValidationOptions,
): VerifiedAuthorizationScope {
  const seal: VerifiedAuthorizationScope = Object.freeze({ digest: material.digest });
  verifiedAuthorizationScopes.set(seal, {
    material: {
      value: structuredClone(material.value),
      canonical: new Uint8Array(material.canonical),
      digest: material.digest,
    },
    effectiveAction: structuredClone(validateEffectiveActionFact(options.effectiveAction)),
    resourceDescriptor: structuredClone(options.resourceDescriptor),
    declaredFields: Object.freeze([...options.declaredFields]),
    expectedResourceInstanceDigest: options.expectedResourceInstanceDigest,
  });
  return seal;
}

function verifiedAuthorizationScopeSnapshot(value: unknown): VerifiedAuthorizationScopeSnapshot {
  if (typeof value !== "object" || value === null) {
    throw invalidRequest("ActionInvocation requires a VerifiedAuthorizationScope provenance seal");
  }
  const snapshot = verifiedAuthorizationScopes.get(value);
  if (snapshot === undefined) {
    throw invalidRequest("ActionInvocation requires a VerifiedAuthorizationScope provenance seal");
  }
  return snapshot;
}

function isRecord(value: unknown): value is RecordValue {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function schemaFor(title: SchemaTitle): RecordValue {
  const schema: unknown = (schemasByTitle as Readonly<Record<string, unknown>>)[title];
  if (!isRecord(schema)) throw invalidRequest(`generated schema is missing: ${title}`);
  return schema;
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
for (const keyword of [
  "x-bounded-map",
  "x-contract-version",
  "x-deduplicate-before-digest",
  "x-revision-max",
  "x-source-id",
  "x-unordered",
]) {
  ajv.addKeyword({ keyword, code: () => undefined });
}

const validatorCache = new Map<string, ValidateFunction>();

function validator(title: SchemaTitle): ValidateFunction {
  const cached = validatorCache.get(title);
  if (cached !== undefined) return cached;
  const compiled = ajv.compile(schemaFor(title));
  validatorCache.set(title, compiled);
  return compiled;
}

function cloneData<T>(value: T): T {
  const parsed: unknown = value instanceof Uint8Array ? parseJson(value) : value;
  return structuredClone(parsed) as T;
}

function normalizedCredentialKey(value: string): string {
  return value
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replaceAll("-", "_")
    .replaceAll("/", "_")
    .toLowerCase();
}

function isForbiddenCredentialKey(value: string, path?: string): boolean {
  const normalized = normalizedCredentialKey(value);
  if (path !== undefined && STRUCTURAL_KEY_PATHS.get(path) === normalized) return false;
  const compact = normalized.replaceAll("_", "");
  if (
    CREDENTIAL_KEY_FRAGMENTS.some((fragment) => compact.includes(fragment.replaceAll("_", "")))
    || compact.endsWith("token")
    || compact.endsWith("secret")
    || compact.endsWith("credential")
  ) {
    return true;
  }
  const words = normalized.split("_").filter(Boolean);
  return words.some((word) => CREDENTIAL_KEY_WORDS.has(word));
}

function guardCredentials(value: unknown, path = "value", field?: string): void {
  if (Array.isArray(value)) {
    value.forEach((child, index) => guardCredentials(child, `${path}[${index}]`, field));
    return;
  }
  if (isRecord(value)) {
    for (const [key, child] of Object.entries(value)) {
      const childPath = `${path}.${key}`;
      if (isForbiddenCredentialKey(key, childPath)) {
        throw invalidRequest(`${path} contains a forbidden credential field: ${key}`);
      }
      guardCredentials(child, childPath, key);
    }
    return;
  }
  if (typeof value !== "string") return;
  const stripped = value.trim();
  const lowered = stripped.toLowerCase();
  if (
    ["bearer ", "basic ", "authorization:", "cookie:", "cookie=", "set-cookie:", "x-api-key:"]
      .some((prefix) => lowered.startsWith(prefix))
  ) {
    throw invalidRequest(`${path} contains a raw credential value`);
  }
  if (
    field !== "record_signatures"
    && field !== "signatures"
    && stripped.startsWith("eyJ")
    && stripped.split(".").length === 3
  ) {
    throw invalidRequest(`${path} contains a raw JWT`);
  }
  if (stripped.includes("-----BEGIN ") && stripped.includes("PRIVATE KEY")) {
    throw invalidRequest(`${path} contains a private key`);
  }
}

function validateSchema<T>(value: unknown, title: SchemaTitle): T {
  const raw: unknown = value instanceof Uint8Array ? parseJson(value) : value;
  if (!isRecord(raw)) throw invalidRequest(`${title} must be an object`);
  const parsed = structuredClone(raw);
  guardCredentials(parsed, title);
  canonicalize(parsed);
  const validate = validator(title);
  if (!validate(parsed)) {
    const location = validate.errors?.[0]?.instancePath || "<root>";
    throw invalidRequest(`${title} validation failed at ${location}`);
  }
  return parsed as T;
}

function digest(value: unknown, label: string): string {
  if (typeof value !== "string" || !DIGEST.test(value)) {
    throw new ContractError("integrity_error", `${label} is not a canonical SHA-256 digest`);
  }
  return value;
}

function identifier(value: unknown, label: string): string {
  if (typeof value !== "string" || !ID.test(value)) throw invalidRequest(`${label} is not a canonical id`);
  return value;
}

function uint64(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^(?:0|[1-9][0-9]*)$/.test(value) || BigInt(value) > 0xffffffffffffffffn) {
    throw invalidRequest(`${label} is not a canonical uint64 string`);
  }
  return value;
}

function parseTime(value: unknown, label: string): Date {
  if (typeof value !== "string" || !UTC_TIME.test(value)) {
    throw invalidRequest(`${label} must be exact UTC RFC 3339 with millisecond precision`);
  }
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value) {
    throw invalidRequest(`${label} is outside the representable UTC calendar`);
  }
  return parsed;
}

function requireDate(value: unknown, label: string): Date {
  if (!(value instanceof Date) || !Number.isFinite(value.getTime())) throw invalidRequest(`${label} must be a valid Date`);
  return value;
}

function numericDate(value: unknown, label: string): Date {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw invalidRequest(`${label} must be a NumericDate integer`);
  }
  const parsed = new Date(value * 1000);
  if (!Number.isFinite(parsed.getTime()) || parsed.getUTCFullYear() > 9999) {
    throw invalidRequest(`${label} is outside the four-digit UTC calendar`);
  }
  return parsed;
}

function wireTime(value: Date): string {
  return value.toISOString();
}

function domainDigest(domain: string, value: unknown): string {
  const domainBytes = utf8ToBytes(domain);
  const canonical = canonicalize(value);
  const input = new Uint8Array(domainBytes.length + 1 + canonical.length);
  input.set(domainBytes);
  input.set(canonical, domainBytes.length + 1);
  return `sha256:${bytesToHex(sha256(input))}`;
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

function canonicalEqual(left: unknown, right: unknown): boolean {
  return equalBytes(canonicalize(left), canonicalize(right));
}

function exactKeys(value: RecordValue, expected: readonly string[], label: string): void {
  const actual = Object.keys(value);
  if (
    actual.length !== expected.length
    || expected.some((key) => !Object.hasOwn(value, key))
    || actual.some((key) => !expected.includes(key))
  ) {
    throw invalidRequest(`${label} has missing or unknown members`);
  }
}

function decodeBase64url(value: unknown, label: string): Uint8Array {
  if (typeof value !== "string" || !BASE64URL.test(value) || value.length % 4 === 1) {
    throw invalidRequest(`${label} is not canonical base64url`);
  }
  const decoded = Buffer.from(value, "base64url");
  if (decoded.toString("base64url") !== value) throw invalidRequest(`${label} is not canonical base64url`);
  return decoded;
}

function encodeBase64url(value: Uint8Array): string {
  return Buffer.from(value).toString("base64url");
}

function publicKeyBytes(value: unknown): Uint8Array {
  if (!isRecord(value)) throw invalidRequest("trust key must be a closed public OKP JWK");
  exactKeys(value, PUBLIC_JWK_FIELDS, "public JWK");
  if (value.kty !== "OKP" || value.crv !== "Ed25519" || typeof value.x !== "string") {
    throw invalidRequest("trust key must be an Ed25519 OKP key");
  }
  const key = decodeBase64url(value.x, "public JWK x");
  if (key.length !== 32) throw invalidRequest("Ed25519 public key must contain 32 bytes");
  return key;
}

function privateKeyBytes(value: unknown): Uint8Array {
  if (!isRecord(value)) throw invalidRequest("signing key must be a closed private OKP JWK");
  exactKeys(value, PRIVATE_JWK_FIELDS, "private JWK");
  const publicKey = publicKeyBytes({ crv: value.crv, kty: value.kty, x: value.x });
  if (typeof value.d !== "string") throw invalidRequest("private JWK d must be a string");
  const secret = decodeBase64url(value.d, "private JWK d");
  if (secret.length !== 32) throw invalidRequest("Ed25519 private key must contain 32 bytes");
  if (bytesToHex(ed25519.getPublicKey(secret)) !== bytesToHex(publicKey)) {
    throw invalidRequest("private JWK public and private members do not match");
  }
  return secret;
}

function protectedHeader(segment: string, domain: string, expectedTyp: string): RecordValue {
  const parsed = parseJson(decodeBase64url(segment, "protected header"));
  if (!isRecord(parsed)) throw invalidRequest("protected header must be an object");
  if (Object.keys(parsed).some((key) => !ALLOWED_HEADER.has(key))) {
    throw invalidRequest("protected header contains a forbidden or unknown member");
  }
  for (const key of REQUIRED_HEADER) {
    if (!Object.hasOwn(parsed, key)) throw invalidRequest(`protected header is missing ${key}`);
  }
  if (parsed.alg !== "EdDSA") throw invalidRequest("only EdDSA is allowed");
  if (typeof parsed.kid !== "string" || !ID.test(parsed.kid)) throw invalidRequest("kid is not a canonical id");
  if (typeof parsed.typ !== "string" || parsed.typ.length === 0) throw invalidRequest("typ is invalid");
  if (parsed.contract_version !== generatedCatalog.contract_version || parsed.digest_domain !== domain) {
    throw invalidRequest("protected header contract or digest domain mismatch");
  }
  if (parsed.typ !== expectedTyp) throw invalidRequest(`protected typ must be ${expectedTyp}`);
  if (Object.hasOwn(parsed, "crit") || Object.hasOwn(parsed, "b64")) {
    if (!Array.isArray(parsed.crit) || parsed.crit.length !== 1 || parsed.crit[0] !== "b64" || parsed.b64 !== true) {
      throw invalidRequest("only registered crit=[b64] with b64=true is understood");
    }
  }
  return parsed;
}

interface DecodedSignature {
  readonly header: RecordValue;
  readonly payload: Uint8Array;
  readonly signingInput: Uint8Array;
  readonly signature: Uint8Array;
}

function decodeCompact(value: unknown, domain: string, expectedTyp: string): DecodedSignature {
  if (typeof value !== "string" || value.length > MAX_COMPACT_LENGTH || !value.isWellFormed()) {
    throw invalidRequest("signature must be an ASCII Compact JWS within the schema size limit");
  }
  validateCompactShape(value);
  const [headerSegment, payloadSegment, signatureSegment, extra] = value.split(".");
  if (headerSegment === undefined || payloadSegment === undefined || signatureSegment === undefined || extra !== undefined) {
    throw invalidRequest("signature must be a non-detached three-segment Compact JWS");
  }
  const header = protectedHeader(headerSegment, domain, expectedTyp);
  const payload = decodeBase64url(payloadSegment, "payload");
  const signature = decodeBase64url(signatureSegment, "signature");
  if (signature.length !== 64) throw invalidRequest("Ed25519 Compact JWS signature must contain 64 bytes");
  return {
    header,
    payload,
    signingInput: encoder.encode(`${headerSegment}.${payloadSegment}`),
    signature,
  };
}

function protectedHeaderSegment(kid: string, typ: string, domain: string): string {
  return encodeBase64url(canonicalize({
    alg: "EdDSA",
    contract_version: generatedCatalog.contract_version,
    digest_domain: domain,
    kid,
    typ,
  }));
}

function signCompact(payload: RecordValue, options: SignContextEnvelopeOptions, typ: string, domain: string): string {
  if (!ID.test(options.kid)) throw invalidRequest("kid is not a canonical id");
  const protectedSegment = protectedHeaderSegment(options.kid, typ, domain);
  const signingInput = encoder.encode(
    `${protectedSegment}.${encodeBase64url(canonicalize(payload))}`,
  );
  let signature: Uint8Array;
  try {
    signature = ed25519.sign(signingInput, privateKeyBytes(options.privateKeyJwk));
  } catch {
    throw invalidRequest("Ed25519 Compact JWS signing failed");
  }
  const compact = `${new TextDecoder().decode(signingInput)}.${encodeBase64url(signature)}`;
  if (compact.length > MAX_COMPACT_LENGTH || !/^[\x00-\x7f]+$/.test(compact)) {
    throw invalidRequest("Compact JWS must be ASCII within the schema size limit");
  }
  return compact;
}

function verifyCompact(item: DecodedSignature, publicJwk: unknown): void {
  let key: Uint8Array;
  try {
    key = publicKeyBytes(publicJwk);
  } catch {
    throw new ContractError("unauthenticated", "Ed25519 trust key is invalid");
  }
  let verified: boolean;
  try {
    verified = ed25519.verify(item.signature, item.signingInput, key, { zip215: false });
  } catch {
    throw new ContractError("unauthenticated", "Ed25519 Compact JWS verification failed");
  }
  if (!verified) throw new ContractError("integrity_error", "Ed25519 Compact JWS signature mismatch");
}

function trustKey<T>(lookup: () => T, label: string): T {
  try {
    return lookup();
  } catch (error) {
    if (error instanceof ContractError) throw error;
    throw new ContractError("unauthenticated", label);
  }
}

function checkContentFreeAscii(value: string, label: string): string {
  if (!value || !/^[\x00-\x7f]+$/.test(value) || [...value].some((character) => {
    const code = character.codePointAt(0)!;
    return code < 0x20 || code === 0x7f;
  })) {
    throw invalidRequest(`${label} must be non-empty ASCII without control characters`);
  }
  return value;
}

function checkPercentEncoding(value: string, label: string): void {
  for (let index = 0; index < value.length; index += 1) {
    if (value[index] === "%") {
      if (index + 2 >= value.length || !/^[0-9A-Fa-f]{2}$/.test(value.slice(index + 1, index + 3))) {
        throw invalidRequest(`${label} contains invalid percent encoding`);
      }
      index += 2;
    }
  }
}

function removeDotSegments(path: string): string {
  for (const segment of path.split("/")) {
    const decoded = segment.replaceAll(/%(?:2e|2E)/g, ".");
    if (segment.includes("%") && (decoded === "." || decoded === "..")) {
      throw invalidRequest("URI path must not contain percent-encoded dot segments");
    }
  }
  let remaining = path;
  let output = "";
  while (remaining.length > 0) {
    if (remaining.startsWith("../")) remaining = remaining.slice(3);
    else if (remaining.startsWith("./")) remaining = remaining.slice(2);
    else if (remaining.startsWith("/./")) remaining = `/${remaining.slice(3)}`;
    else if (remaining === "/.") remaining = "/";
    else if (remaining.startsWith("/../")) {
      remaining = `/${remaining.slice(4)}`;
      output = output.includes("/") ? output.slice(0, output.lastIndexOf("/")) : "";
    } else if (remaining === "/..") {
      remaining = "/";
      output = output.includes("/") ? output.slice(0, output.lastIndexOf("/")) : "";
    } else if (remaining === "." || remaining === "..") remaining = "";
    else {
      const boundary = remaining.startsWith("/") ? remaining.indexOf("/", 1) : remaining.indexOf("/");
      if (boundary === -1) {
        output += remaining;
        remaining = "";
      } else {
        output += remaining.slice(0, boundary);
        remaining = remaining.slice(boundary);
      }
    }
  }
  return output || "/";
}

function percentDecodedBytes(value: string): string {
  const bytes: number[] = [];
  for (let index = 0; index < value.length; index += 1) {
    if (value[index] === "%") {
      bytes.push(Number.parseInt(value.slice(index + 1, index + 3), 16));
      index += 2;
    } else {
      bytes.push(value.charCodeAt(index));
    }
  }
  return bytesToHex(Uint8Array.from(bytes));
}

export function normalizeRequestUri(value: unknown): string {
  if (typeof value !== "string") throw invalidRequest("request URI must be a string");
  checkContentFreeAscii(value, "request URI");
  if (value.includes("#") || value.includes("\\")) {
    throw invalidRequest("request URI must not contain fragment or backslash");
  }
  if (/\s/.test(value)) throw invalidRequest("request URI must not contain whitespace");
  checkPercentEncoding(value, "request URI");
  const parsed = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?$/.exec(value);
  if (parsed === null) throw invalidRequest("request URI must use http, https, ws or wss with an absolute host");
  const scheme = parsed[1]!.toLowerCase();
  if (!["http", "https", "ws", "wss"].includes(scheme)) {
    throw invalidRequest("request URI must use http, https, ws or wss with an absolute host");
  }
  const authority = parsed[2]!;
  const rawPath = parsed[3]!;
  const query = parsed[4];
  if (!authority || authority.includes("@")) throw invalidRequest("request URI must have an absolute host without userinfo");
  let host: string;
  let port: number | null = null;
  if (authority.startsWith("[")) {
    const ipv6 = /^\[([^\]]+)\](?::([0-9]+))?$/.exec(authority);
    if (ipv6 === null) throw invalidRequest("request URI has an invalid authority");
    host = ipv6[1]!.toLowerCase();
    if (/[,;]/.test(host)) throw invalidRequest("request URI contains an invalid IPv6 host");
    try {
      new URL(`http://[${host}]/`);
    } catch {
      throw invalidRequest("request URI contains an invalid IPv6 host");
    }
    if (ipv6[2] !== undefined) port = Number.parseInt(ipv6[2], 10);
  } else {
    const colon = authority.lastIndexOf(":");
    if (authority.indexOf(":") !== colon) throw invalidRequest("request URI must bracket an IPv6 host");
    host = (colon === -1 ? authority : authority.slice(0, colon)).toLowerCase();
    if (colon !== -1) {
      const portText = authority.slice(colon + 1);
      if (!/^[0-9]+$/.test(portText)) throw invalidRequest("request URI has an invalid authority");
      port = Number.parseInt(portText, 10);
    }
    if (!/^[a-z0-9.-]+$/.test(host) || host.split(".").some((part) => part.length === 0 || part.length > 63)) {
      throw invalidRequest("request URI host is not canonical ASCII DNS");
    }
  }
  if (port !== null && (port < 1 || port > 65535)) throw invalidRequest("request URI has an invalid authority");
  const defaultPort = ({ http: 80, https: 443, ws: 80, wss: 443 } as const)[scheme as "http" | "https" | "ws" | "wss"];
  const renderedHost = host.includes(":") ? `[${host}]` : host;
  const renderedAuthority = port === null || port === defaultPort ? renderedHost : `${renderedHost}:${port}`;
  const path = removeDotSegments(rawPath || "/");
  if (value.includes("?") && query === "") throw invalidRequest("request URI contains an ambiguous empty query");
  if (query !== undefined && query.length > 0) {
    const names = new Set<string>();
    for (const item of query.split("&")) {
      if (item.length === 0) throw invalidRequest("request URI query contains an empty ambiguous item");
      const name = percentDecodedBytes(item.split("=", 1)[0]!);
      if (names.has(name)) throw invalidRequest("request URI query repeats a field name and is ambiguous");
      names.add(name);
    }
  }
  return `${scheme}://${renderedAuthority}${path}${query === undefined ? "" : `?${query}`}`;
}

export function normalizeContentType(value: unknown): string {
  if (typeof value !== "string") throw invalidRequest("content-type must be a string");
  checkContentFreeAscii(value, "content-type");
  const pieces = value.split(";").map((piece) => piece.replace(/^[ \t]+|[ \t]+$/g, ""));
  const mediaType = pieces[0]!.toLowerCase();
  if (!/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(mediaType)) {
    throw invalidRequest("content-type media type is invalid");
  }
  const parameters = new Map<string, string>();
  for (const piece of pieces.slice(1)) {
    const equals = piece.indexOf("=");
    const name = equals < 0 ? piece : piece.slice(0, equals);
    const parameterValue = equals < 0 ? "" : piece.slice(equals + 1).replace(/^[ \t]+|[ \t]+$/g, "");
    const normalizedName = name.replace(/^[ \t]+|[ \t]+$/g, "").toLowerCase();
    if (equals < 0 || !/^[a-z0-9!#$&^_.+-]+$/.test(normalizedName) || parameterValue.length === 0) {
      throw invalidRequest("content-type parameter is invalid");
    }
    if (parameters.has(normalizedName)) throw invalidRequest("content-type repeats a parameter");
    parameters.set(normalizedName, parameterValue);
  }
  return `${mediaType}${[...parameters.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([name, parameterValue]) => `;${name}=${parameterValue}`)
    .join("")}`;
}

export function normalizeSemanticHeaders(value: unknown): Readonly<Record<string, readonly string[]>> {
  if (!isRecord(value)) throw invalidRequest("semantic headers must be an object");
  const entries = Object.entries(value);
  if (entries.length > 32) throw invalidRequest("semantic headers contain more than 32 names");
  const result: Record<string, readonly string[]> = {};
  for (const [name, rawValues] of entries) {
    if (!HEADER_NAME.test(name)) throw invalidRequest("semantic header names must be lowercase HTTP tokens");
    if (isForbiddenCredentialKey(name)) {
      throw invalidRequest("raw credential headers cannot enter semantic headers");
    }
    if (!Array.isArray(rawValues)) throw invalidRequest("semantic header values must be string arrays");
    if (rawValues.length < 1 || rawValues.length > 16) {
      throw invalidRequest("semantic header value arrays must contain 1..16 values");
    }
    const normalized: string[] = [];
    for (let index = 0; index < rawValues.length; index += 1) {
      if (!Object.hasOwn(rawValues, index) || typeof rawValues[index] !== "string") {
        throw invalidRequest("semantic header values must be strings");
      }
      const item = rawValues[index]!.replace(/^[ \t]+|[ \t]+$/g, "");
      if (item.length === 0) throw invalidRequest("semantic header values cannot be empty");
      for (const character of item) {
        const code = character.codePointAt(0)!;
        if ((code < 0x20 && character !== "\t") || code === 0x7f) {
          throw invalidRequest("semantic header values contain control characters");
        }
      }
      if (encoder.encode(item).length > 4096) throw invalidRequest("semantic header value exceeds 4096 UTF-8 bytes");
      guardCredentials(item, `semantic_headers.${name}[${index}]`);
      normalized.push(item);
    }
    if (name === "content-type" && normalized.length !== 1) {
      throw invalidRequest("content-type must have one unambiguous value");
    }
    result[name] = normalized;
  }
  return result;
}

export function semanticHeadersDigest(value: unknown): string {
  const normalized = normalizeSemanticHeaders(value);
  return domainDigest(generatedCatalog.semantic_headers_digest_domain, normalized);
}

export function httpBodyDigest(value: unknown): string {
  if (!(value instanceof Uint8Array)) throw invalidRequest("HTTP body digest requires raw bytes");
  return `sha256:${bytesToHex(sha256(concatBytes(
    utf8ToBytes("omni.foundation.http-body.v1\u0000"),
    value,
  )))}`;
}

function concatBytes(...values: readonly Uint8Array[]): Uint8Array {
  const length = values.reduce((total, value) => total + value.length, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const value of values) {
    result.set(value, offset);
    offset += value.length;
  }
  return result;
}

export class HttpBody {
  readonly #raw: Uint8Array;
  readonly contentType: string | null;
  readonly digest: string;

  private constructor(raw: Uint8Array, contentType: string | null) {
    if (!(raw instanceof Uint8Array)) throw invalidRequest("HTTP body must be supplied as raw bytes");
    if (raw.length > MAX_HTTP_BODY_BYTES) {
      throw invalidRequest("HTTP body exceeds the 16777216-byte contract limit");
    }
    const normalizedType = contentType === null ? null : normalizeContentType(contentType);
    if (normalizedType !== null && normalizedType.length > 256) {
      throw invalidRequest("normalized content-type exceeds the 256-character contract limit");
    }
    if (raw.length > 0 && normalizedType === null) throw invalidRequest("non-empty HTTP body requires content-type");
    this.#raw = new Uint8Array(raw);
    this.contentType = normalizedType;
    this.digest = httpBodyDigest(this.#raw);
    Object.freeze(this);
  }

  get byteLength(): number {
    return this.#raw.length;
  }

  toString(): string {
    return "HttpBody("
      + "byteLength=" + this.byteLength
      + ", contentType=" + JSON.stringify(this.contentType)
      + ", digest=" + JSON.stringify(this.digest)
      + ")";
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return this.toString();
  }

  static create(raw: unknown, contentType?: unknown): HttpBody {
    if (!(raw instanceof Uint8Array)) throw invalidRequest("HTTP body must be supplied as raw bytes");
    return new HttpBody(raw, contentType === undefined || contentType === null ? null : contentType as string);
  }
}

function validateResourceAttributeValue(value: unknown, declaredType: string, name: string): unknown {
  if (declaredType === "STRING") {
    if (typeof value !== "string" || encoder.encode(value).length > 16384) {
      throw invalidRequest(`resource attribute ${name} is not a bounded STRING`);
    }
    return value;
  }
  if (declaredType === "NUMBER") {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      throw invalidRequest(`resource attribute ${name} is not a finite NUMBER`);
    }
    return value;
  }
  if (declaredType === "BOOLEAN") {
    if (typeof value !== "boolean") throw invalidRequest(`resource attribute ${name} is not a BOOLEAN`);
    return value;
  }
  if (declaredType === "TIME") {
    parseTime(value, `resource attribute ${name}`);
    return value;
  }
  if (declaredType === "STRING_SET") {
    if (!Array.isArray(value) || value.length === 0 || value.some((item) => typeof item !== "string")) {
      throw invalidRequest(`resource attribute ${name} is not a non-empty STRING_SET`);
    }
    const strings = value as string[];
    if (new Set(strings).size !== strings.length) throw invalidRequest(`resource attribute ${name} STRING_SET contains duplicates`);
    if (strings.some((item) => encoder.encode(item).length > 16384)) {
      throw invalidRequest(`resource attribute ${name} STRING_SET value is too large`);
    }
    return [...strings].sort((left, right) => Buffer.compare(
      Buffer.from(canonicalize(left)),
      Buffer.from(canonicalize(right)),
    ));
  }
  throw invalidRequest(`resource attribute ${name} has an unsupported declared type`);
}

function resourceDescriptorEntries(value: unknown): readonly RecordValue[] {
  const descriptor = validateSchema<RecordValue>(value, "ResourceDescriptor");
  if (!Array.isArray(descriptor.attributes) || descriptor.attributes.some((item) => !isRecord(item))) {
    throw invalidRequest("ResourceDescriptor attributes must be objects");
  }
  return descriptor.attributes as readonly RecordValue[];
}

export function validateResourceFacts(
  value: unknown,
  options: { readonly resourceDescriptor: unknown },
): ContextMaterial {
  const facts = validateSchema<RecordValue>(value, "ResourceFacts");
  const declaredEntries = resourceDescriptorEntries(options.resourceDescriptor);
  const declared = new Map<string, RecordValue>();
  for (const attribute of declaredEntries) {
    const name = attribute.name;
    const type = attribute.type;
    if (typeof name !== "string" || typeof type !== "string") throw invalidRequest("ResourceDescriptor attribute is incomplete");
    if (declared.has(name)) throw invalidRequest("ResourceDescriptor repeats an attribute name");
    declared.set(name, attribute);
  }
  if (!isRecord(facts.attributes)) throw invalidRequest("ResourceFacts attributes must be an object");
  const attributes = facts.attributes;
  const unknown = Object.keys(attributes).filter((name) => !declared.has(name));
  if (unknown.length > 0) throw invalidRequest(`ResourceFacts contains undeclared attributes: ${unknown.sort().join(",")}`);
  const missing = [...declared.values()]
    .filter((attribute) => attribute.required === true && !Object.hasOwn(attributes, attribute.name as string))
    .map((attribute) => attribute.name as string);
  if (missing.length > 0) throw invalidRequest(`ResourceFacts omits required attributes: ${missing.sort().join(",")}`);
  identifier(facts.resource_id, "resource_facts.resource_id");
  uint64(facts.version, "resource_facts.version");
  const normalized = structuredClone(facts);
  const normalizedAttributes = normalized.attributes as RecordValue;
  for (const [name, attribute] of declared) {
    if (Object.hasOwn(normalizedAttributes, name)) {
      normalizedAttributes[name] = validateResourceAttributeValue(
        normalizedAttributes[name],
        attribute.type as string,
        name,
      );
    }
  }
  return {
    value: normalized,
    canonical: canonicalize(normalized),
    digest: domainDigest(generatedCatalog.resource_facts_digest_domain, normalized),
  };
}

export function resourceFactsDigest(value: unknown, options: { readonly resourceDescriptor: unknown }): string {
  return validateResourceFacts(value, options).digest;
}

function validateEffectiveActionFact(value: unknown): RecordValue {
  const effective = validateSchema<RecordValue>(value, "EffectiveActionDescriptor");
  if (effective.action_descriptor_digest !== effectiveActionDigest(effective)) {
    throw new ContractError("integrity_error", "EffectiveActionDescriptor self digest mismatch");
  }
  return effective;
}

export function validateAuthorizationScope(value: unknown, options: ScopeValidationOptions): ContextMaterial {
  const scope = validateSchema<RecordValue>(value, "AuthorizationScope");
  const effective = validateEffectiveActionFact(options.effectiveAction);
  const descriptor = validateSchema<RecordValue>(options.resourceDescriptor, "ResourceDescriptor");
  if (scope.action !== effective.action) throw invalidRequest("AuthorizationScope action differs from effective action");
  if (!isRecord(scope.resource)) throw invalidRequest("AuthorizationScope resource must be an object");
  if (scope.resource.resource_type !== effective.resource_type) throw invalidRequest("scope resource_type differs from effective action");
  if (scope.resource.resource_type !== descriptor.resource_type) throw invalidRequest("scope resource_type differs from ResourceDescriptor");
  if (!isRecord(scope.resource.selector)) throw invalidRequest("AuthorizationScope selector must be an object");
  const selector = scope.resource.selector;
  const expectedInstance = options.expectedResourceInstanceDigest ?? null;
  if (selector.kind === "COLLECTION") {
    if (selector.resource_instance_digest !== null) throw invalidRequest("COLLECTION selector must have a null instance digest");
    if (expectedInstance !== null) throw new ContractError("context_mismatch", "COLLECTION scope cannot replace the actual instance");
  } else {
    if (selector.resource_instance_digest === null) throw invalidRequest("INSTANCE selector requires a resource instance digest");
    if (expectedInstance === null) throw invalidRequest("INSTANCE selector requires independently derived instance facts");
    digest(expectedInstance, "expected_resource_instance_digest");
    if (selector.resource_instance_digest !== expectedInstance) {
      throw new ContractError("context_mismatch", "resource instance digest does not match the actual resource");
    }
    if (!Array.isArray(descriptor.data_scope_features) || !descriptor.data_scope_features.includes("resource-instance-digest-v1")) {
      throw invalidRequest("INSTANCE selector requires resource-instance-digest-v1");
    }
  }
  const declaredFields = options.declaredFields;
  if (!Array.isArray(declaredFields) || declaredFields.some((field) => typeof field !== "string" || !/^[a-z][a-z0-9_]{0,63}$/.test(field))) {
    throw invalidRequest("declared fields contain an invalid field name");
  }
  const projection = scope.field_projection;
  if (projection !== null) {
    if (!isRecord(projection) || !Array.isArray(projection.fields) || projection.fields.some((field) => !declaredFields.includes(field))) {
      throw invalidRequest("AuthorizationScope projects an undeclared field");
    }
  }
  if (projection === null) {
    if (scope.field_projection_digest !== null) throw invalidRequest("null field projection requires a null digest");
  } else {
    const expectedProjection = fieldProjectionDigest(projection);
    if (scope.field_projection_digest !== expectedProjection) {
      throw new ContractError("integrity_error", "field_projection_digest does not match the projection");
    }
  }
  if (CATEGORY_RANK[scope.effective_freshness_class as keyof typeof CATEGORY_RANK]
    < CATEGORY_RANK[effective.effective_category as keyof typeof CATEGORY_RANK]) {
    throw invalidRequest("AuthorizationScope lowers the effective freshness class");
  }
  if (effective.effective_category === "CRITICAL_APPROVAL" && scope.approval_required !== true) {
    throw invalidRequest("CRITICAL_APPROVAL scope must require approval");
  }
  parseTime(scope.not_after, "authorization_scope.not_after");
  for (const field of ["operation_digest", "request_payload_digest", "resource_attribute_digest"]) {
    digest(scope[field], field);
  }
  if (scope.parent_scope_digest !== null) digest(scope.parent_scope_digest, "parent_scope_digest");
  const normalized = structuredClone(scope);
  if (normalized.field_projection !== null) {
    const normalizedProjection = normalized.field_projection as RecordValue;
    normalizedProjection.fields = [...(normalizedProjection.fields as string[])].sort();
  }
  return {
    value: normalized,
    canonical: canonicalize(normalized),
    digest: domainDigest(generatedCatalog.authorization_scope_digest_domain, normalized),
  };
}

export function authorizationScopeDigest(value: unknown, options: ScopeValidationOptions): string {
  return validateAuthorizationScope(value, options).digest;
}

// §5.1.2: an AND/OR operand is ranked by the canonical JCS bytes of its
// recursively normalized copy (nested AND/OR normalized first, STRING_SET
// literal values sorted), and the declared order must already be strictly
// ascending and unique. This is the same ranking the Policy AST walker
// enforces; it mirrors the reference DataScope validation so a malformed AND
// root cannot be read as a narrowing.
function normalizedOperandForRanking(value: unknown): unknown {
  if (!isRecord(value)) throw invalidRequest("DataScope expression operand must be an object");
  if (typeof value.op === "string" && Array.isArray(value.args)) {
    const args = value.args.map((argument) => normalizedOperandForRanking(argument));
    if (value.op === "AND" || value.op === "OR") {
      const keys = args.map((argument) => canonicalize(argument));
      for (let index = 1; index < keys.length; index += 1) {
        if (Buffer.compare(Buffer.from(keys[index - 1]!), Buffer.from(keys[index]!)) >= 0) {
          throw invalidRequest(`${value.op} arguments must be sorted and unique`);
        }
      }
    }
    return { op: value.op, args };
  }
  if (
    value.kind === "LITERAL"
    && value.type === "STRING_SET"
    && Array.isArray(value.value)
    && value.value.every((item) => typeof item === "string")
  ) {
    const sorted = (value.value as string[]).slice().sort((left, right) => Buffer.compare(
      Buffer.from(canonicalize(left)),
      Buffer.from(canonicalize(right)),
    ));
    for (let index = 1; index < sorted.length; index += 1) {
      if (Buffer.compare(Buffer.from(canonicalize(sorted[index - 1]!)), Buffer.from(canonicalize(sorted[index]!))) === 0) {
        throw invalidRequest("STRING_SET literal contains duplicate elements");
      }
    }
    return { ...value, value: sorted };
  }
  return value;
}

function assertCanonicalDataScopeExpression(value: unknown, label: string): void {
  if (value === null || value === undefined) return;
  if (!isRecord(value)) return;
  if (!isRecord(value.expression)) throw invalidRequest(`${label} DataScope expression must be an object`);
  normalizedOperandForRanking(value.expression);
}

export function attenuateAuthorizationScope(
  parent: unknown,
  child: unknown,
  options: ScopeValidationOptions,
): ContextMaterial {
  const parentMaterial = validateAuthorizationScope(parent, options);
  const childMaterial = validateAuthorizationScope(child, options);
  if (childMaterial.value.parent_scope_digest !== parentMaterial.digest) {
    throw new ContractError("integrity_error", "child parent_scope_digest does not match the complete parent scope");
  }
  for (const field of [
    "action",
    "resource",
    "operation_digest",
    "request_payload_digest",
    "resource_attribute_digest",
  ]) {
    if (!canonicalEqual(childMaterial.value[field], parentMaterial.value[field])) {
      throw invalidRequest(`child scope changes ${field}`);
    }
  }
  // §5.1.2 DataScope attenuation: parent null accepts any valid DataScope;
  // otherwise the child must equal the parent or be an AND root that carries
  // exactly one canonically equal parent member plus narrower predicates.
  assertCanonicalDataScopeExpression(parentMaterial.value.data_scope, "parent");
  assertCanonicalDataScopeExpression(childMaterial.value.data_scope, "child");
  const parentDataScope = parentMaterial.value.data_scope;
  const childDataScope = childMaterial.value.data_scope;
  if (!dataScopeAttenuates(
    parentDataScope === null ? null : parentDataScope as RecordValue,
    childDataScope === null ? null : childDataScope as RecordValue,
  )) {
    throw invalidRequest("child scope widens data_scope");
  }
  const parentProjection = parentMaterial.value.field_projection;
  const childProjection = childMaterial.value.field_projection;
  if (parentProjection !== null) {
    if (
      childProjection === null
      || (childProjection as RecordValue).fields === null
      || !Array.isArray((childProjection as RecordValue).fields)
      || !((childProjection as RecordValue).fields as readonly string[])
        .every((field) => ((parentProjection as RecordValue).fields as readonly string[]).includes(field))
    ) {
      throw invalidRequest("child scope widens field projection");
    }
  }
  if (CATEGORY_RANK[childMaterial.value.effective_freshness_class as keyof typeof CATEGORY_RANK]
    < CATEGORY_RANK[parentMaterial.value.effective_freshness_class as keyof typeof CATEGORY_RANK]) {
    throw invalidRequest("child scope lowers freshness");
  }
  if (parentMaterial.value.approval_required === true && childMaterial.value.approval_required !== true) {
    throw invalidRequest("child scope removes approval requirement");
  }
  if (parseTime(childMaterial.value.not_after, "child.not_after")
    .getTime() > parseTime(parentMaterial.value.not_after, "parent.not_after").getTime()) {
    throw invalidRequest("child scope extends deadline");
  }
  return childMaterial;
}

export function validateActionInvocation(value: unknown, options: ValidateActionInvocationOptions): ActionInvocationValidation {
  const invocation = validateSchema<RecordValue>(value, "ActionInvocation");
  const scopeSnapshot = verifiedAuthorizationScopeSnapshot(options.verifiedScope);
  const scope = scopeSnapshot.material;
  for (const field of ["action", "resource", "operation_digest", "request_payload_digest"]) {
    if (!canonicalEqual(invocation[field], scope.value[field])) {
      const message = field === "action"
        ? "ActionInvocation action differs from the signed scope"
        : field === "resource"
          ? "ActionInvocation resource differs from the signed scope"
          : field === "operation_digest"
            ? "ActionInvocation operation differs from the signed scope"
            : "ActionInvocation payload differs from the signed scope";
      throw new ContractError("context_mismatch", message);
    }
  }
  const actualProjection = invocation.field_projection;
  if (actualProjection !== null) {
    if (!isRecord(actualProjection) || !Array.isArray(actualProjection.fields)
      || actualProjection.fields.some((field) => !scopeSnapshot.declaredFields.includes(field as string))) {
      throw invalidRequest("ActionInvocation projects an undeclared field");
    }
  }
  const expectedProjection = scope.value.field_projection;
  if (expectedProjection !== null) {
    if (actualProjection === null || !isRecord(actualProjection) || !Array.isArray(actualProjection.fields)
      || !actualProjection.fields.every((field) => ((expectedProjection as RecordValue).fields as readonly string[]).includes(field as string))) {
      throw new ContractError("forbidden", "ActionInvocation widens the signed field projection");
    }
  }
  const facts = validateResourceFacts(invocation.resource_facts, {
    resourceDescriptor: scopeSnapshot.resourceDescriptor,
  });
  if (facts.digest !== scope.value.resource_attribute_digest) {
    throw new ContractError("integrity_error", "ActionInvocation ResourceFacts differ from the signed scope");
  }
  return { invocation, scopeDigest: scope.digest };
}

function normalizeRequestBinding(binding: RecordValue): RecordValue {
  return {
    method: binding.method,
    uri: normalizeRequestUri(binding.uri),
    body_digest: binding.body_digest,
    semantic_headers_digest: binding.semantic_headers_digest,
    operation_digest: binding.operation_digest,
  };
}

export function requestBindingDigest(value: unknown): string {
  const binding = validateSchema<RecordValue>(value, "RequestBinding");
  if (typeof binding.method !== "string" || !METHOD.test(binding.method)) {
    throw invalidRequest("request binding method must be uppercase ASCII");
  }
  for (const field of ["body_digest", "semantic_headers_digest", "operation_digest"]) digest(binding[field], field);
  return domainDigest(generatedCatalog.request_binding_digest_domain, normalizeRequestBinding(binding));
}

function requireHttpBody(value: unknown): HttpBody {
  if (!(value instanceof HttpBody)) throw invalidRequest("request binding requires explicit HTTPBody bytes");
  return value;
}

export function buildRequestBinding(value: RequestBytes): RequestBinding {
  const body = requireHttpBody(value.body);
  if (typeof value.method !== "string" || !METHOD.test(value.method)) {
    throw invalidRequest("method must be uppercase ASCII HTTP token");
  }
  digest(value.operationDigest, "operation_digest");
  const headers = normalizeSemanticHeaders(value.semanticHeaders);
  const contentTypes = headers["content-type"];
  if (body.byteLength > 0 && contentTypes === undefined) throw invalidRequest("non-empty HTTP body requires semantic content-type");
  if (contentTypes !== undefined && body.contentType !== normalizeContentType(contentTypes[0])) {
    throw new ContractError("context_mismatch", "HTTPBody content-type differs from semantic headers");
  }
  return {
    method: value.method,
    uri: normalizeRequestUri(value.uri),
    body_digest: body.digest,
    semantic_headers_digest: semanticHeadersDigest(headers),
    operation_digest: value.operationDigest,
  };
}

export function verifyRequestBinding(binding: unknown, value: RequestBytes): string {
  const parsed = validateSchema<RecordValue>(binding, "RequestBinding");
  const actual = buildRequestBinding(value);
  if (!canonicalEqual(parsed, actual)) {
    throw new ContractError("integrity_error", "bound request bytes differ from the actual request");
  }
  return requestBindingDigest(parsed);
}

function normalizeActor(value: RecordValue): RecordValue {
  function normalize(item: unknown, field?: string): unknown {
    if (Array.isArray(item)) {
      const result = item.map((child) => normalize(child, field));
      if (field !== "org_unit_ids") return result;
      const unique = new Map<string, unknown>();
      for (const child of result) unique.set(bytesToHex(canonicalize(child)), child);
      return [...unique.entries()]
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([, child]) => child);
    }
    if (isRecord(item)) {
      return Object.fromEntries(Object.entries(item).map(([key, child]) => [key, normalize(child, key)]));
    }
    return item;
  }
  return normalize(value) as RecordValue;
}

function actorMaterial(value: unknown): ContextMaterial {
  const material: IdentityMaterial = validateActorContext(value);
  return { value: material.value, canonical: material.canonical, digest: material.digest };
}

export function contextEnvelopeDigest(value: unknown): string {
  const payload = validateSchema<RecordValue>(value, "ContextEnvelope");
  return domainDigest(generatedCatalog.context_envelope_digest_domain, payload);
}

export function rawEnvelopeDigest(value: unknown): string {
  if (typeof value !== "string" || value.length === 0 || !/^[\x00-\x7f]+$/.test(value)) {
    throw invalidRequest("raw Context Envelope must be non-empty ASCII compact JWS");
  }
  return `sha256:${bytesToHex(sha256(utf8ToBytes(value)))}`;
}

export function signContextEnvelope(value: unknown, options: SignContextEnvelopeOptions): string {
  const payload = validateSchema<RecordValue>(value, "ContextEnvelope");
  return signCompact(payload, options, CONTEXT_ENVELOPE_TYP, generatedCatalog.context_envelope_digest_domain);
}

export interface PrepareContextEnvelopeSigningOptions {
  readonly kid: string;
}

export interface ContextEnvelopeSigningInput {
  readonly protectedSegment: string;
  readonly payloadSegment: string;
  readonly signingInput: Uint8Array;
  finalize(signature: Uint8Array): string;
}

// Pure signing-input helper for KeyProvider-backed ContextEnvelope signing:
// it runs the same closed schema and credential validation as
// signContextEnvelope, builds the protected header and canonical payload
// segments, and returns immutable signing material. It never touches a private
// key and never signs. The existing signContextEnvelope output is unchanged.
export function prepareContextEnvelopeSigning(
  value: unknown,
  options: PrepareContextEnvelopeSigningOptions,
): ContextEnvelopeSigningInput {
  if (!isRecord(options)) throw invalidRequest("prepareContextEnvelopeSigning options must be an object");
  if (typeof options.kid !== "string" || !ID.test(options.kid)) throw invalidRequest("kid is not a canonical id");
  const payload = validateSchema<RecordValue>(value, "ContextEnvelope");
  const protectedSegment = protectedHeaderSegment(
    options.kid,
    CONTEXT_ENVELOPE_TYP,
    generatedCatalog.context_envelope_digest_domain,
  );
  const payloadSegment = encodeBase64url(canonicalize(payload));
  const signingInput = encoder.encode(`${protectedSegment}.${payloadSegment}`);
  return Object.freeze({
    protectedSegment,
    payloadSegment,
    signingInput: new Uint8Array(signingInput),
    finalize(signature: Uint8Array): string {
      if (!(signature instanceof Uint8Array)) {
        throw invalidRequest("Compact JWS signature must be supplied as bytes");
      }
      if (signature.length !== 64) {
        throw invalidRequest("Ed25519 Compact JWS signature must contain 64 bytes");
      }
      const compact = `${protectedSegment}.${payloadSegment}.${encodeBase64url(signature)}`;
      if (compact.length > MAX_COMPACT_LENGTH || !/^[\x00-\x7f]+$/.test(compact)) {
        throw invalidRequest("Compact JWS must be ASCII within the schema size limit");
      }
      return compact;
    },
  });
}

interface ContextPayloadValidation {
  readonly payload: RecordValue;
  readonly actor: ContextMaterial;
  readonly scope: ContextMaterial;
  readonly requestBinding: RequestBinding;
  readonly requestBindingDigest: string;
  readonly expiresAt: Date;
}

function audienceValues(value: unknown, label: string): readonly string[] {
  const values = typeof value === "string" ? [value] : value;
  if (!Array.isArray(values) || values.length === 0 || values.some((item) => typeof item !== "string" || item.length === 0)) {
    throw invalidRequest(`${label} must be a non-empty string array`);
  }
  return values as readonly string[];
}

function validateContextEnvelopePayload(
  value: unknown,
  options: VerifyContextEnvelopeOptions,
): ContextPayloadValidation {
  const payload = validateSchema<RecordValue>(value, "ContextEnvelope");
  const effective = validateEffectiveActionFact(options.effectiveAction);
  const effectiveNow = requireDate(options.effectiveNow, "effective_now");
  if (options.enforceTime !== undefined && typeof options.enforceTime !== "boolean") throw invalidRequest("enforceTime must be boolean");
  if (payload.iss !== options.expectedIssuer) throw new ContractError("unauthenticated", "ContextEnvelope issuer is not the registered issuer");
  if (payload.sub !== options.expectedWorkloadId) throw new ContractError("unauthenticated", "ContextEnvelope subject is not the registered workload");
  identifier(payload.jti, "jti");
  identifier(payload.sub, "sub");
  for (const field of ["iat", "nbf", "exp"]) {
    if (typeof payload[field] !== "number" || !Number.isSafeInteger(payload[field])) throw invalidRequest(`${field} must be a NumericDate integer`);
  }
  const iat = payload.iat as number;
  const nbf = payload.nbf as number;
  const exp = payload.exp as number;
  if (!(iat <= nbf && nbf < exp)) throw invalidRequest("ContextEnvelope requires iat <= nbf < exp");
  if (exp - iat > 120) throw invalidRequest("ContextEnvelope lifetime exceeds 120 seconds");
  const issuedAt = numericDate(iat, "ContextEnvelope iat");
  const notBefore = numericDate(nbf, "ContextEnvelope nbf");
  const expiresAt = numericDate(exp, "ContextEnvelope exp");
  const enforceTime = options.enforceTime ?? true;
  if (enforceTime && !(notBefore.getTime() <= effectiveNow.getTime() && effectiveNow.getTime() < expiresAt.getTime())) {
    throw new ContractError("unauthenticated", "ContextEnvelope is outside its validity window");
  }
  const envelopeDeadline = parseTime(payload.not_after, "ContextEnvelope.not_after");
  if (envelopeDeadline.getTime() > expiresAt.getTime() || (enforceTime && envelopeDeadline.getTime() <= effectiveNow.getTime())) {
    throw new ContractError("forbidden", "ContextEnvelope not_after is outside the active authorization window");
  }
  if (!audienceValues(payload.aud, "ContextEnvelope aud").includes(options.expectedAudience)) {
    throw new ContractError("unauthenticated", "ContextEnvelope does not contain the receiving audience");
  }
  const actor = actorMaterial(payload.actor);
  const execution = (actor.value.execution as RecordValue);
  const session = execution.session;
  if (session !== null && (!isRecord(session) || session.state !== "ACTIVE")) {
    throw new ContractError("forbidden", "ContextEnvelope session must be ACTIVE");
  }
  const delegation = execution.delegation;
  if (delegation !== null) {
    if (!isRecord(delegation) || !Array.isArray(delegation.chain_refs)
      || delegation.chain_refs.some((reference) => !isRecord(reference) || reference.state !== "ACTIVE")) {
      throw new ContractError("forbidden", "ContextEnvelope delegation chain must be ACTIVE");
    }
  }
  const reference = execution.assertion_reference;
  const expectedAssertion = isRecord(reference) ? reference.assertion_digest : null;
  if (payload.assertion_digest !== expectedAssertion) {
    throw new ContractError("integrity_error", "ContextEnvelope assertion_digest does not bind the ActorAssertion reference");
  }
  if (payload.identity_revision !== execution.identity_revision) {
    throw new ContractError("context_mismatch", "ContextEnvelope identity_revision differs from ActorContext");
  }
  const scope = validateAuthorizationScope(payload.authorization_scope, options);
  const scopeDeadline = parseTime(scope.value.not_after, "authorization_scope.not_after");
  if (scopeDeadline.getTime() > envelopeDeadline.getTime()) {
    throw invalidRequest("AuthorizationScope extends beyond ContextEnvelope.not_after");
  }
  const binding = validateSchema<RequestBinding>(payload.request_binding, "RequestBinding");
  const bindingDigest = requestBindingDigest(binding);
  if (binding.operation_digest !== scope.value.operation_digest) {
    throw new ContractError("context_mismatch", "RequestBinding operation differs from AuthorizationScope");
  }
  if (payload.hop === 0 && payload.parent_envelope_digest !== null) {
    throw invalidRequest("first-hop ContextEnvelope must have a null parent digest");
  }
  if (typeof payload.hop !== "number" || !Number.isSafeInteger(payload.hop) || payload.hop < 0) throw invalidRequest("ContextEnvelope hop is invalid");
  if (payload.hop > 0 && payload.parent_envelope_digest === null) throw invalidRequest("subsequent ContextEnvelope requires a parent digest");
  if (payload.hop === 0 && scope.value.parent_scope_digest !== null) {
    throw invalidRequest("first-hop AuthorizationScope parent_scope_digest must be null");
  }
  if (typeof payload.traceparent !== "string" || !TRACEPARENT.test(payload.traceparent)) {
    throw invalidRequest("traceparent is not canonical W3C version 00 without zero IDs");
  }
  for (const field of ["policy_revision", "trust_revision", "identity_revision"]) uint64(payload[field], field);
  if (payload.fence_epoch !== null) uint64(payload.fence_epoch, "fence_epoch");
  return {
    payload,
    actor,
    scope,
    requestBinding: binding,
    requestBindingDigest: bindingDigest,
    expiresAt,
  };
}

function validateContextContinuation(
  parent: VerifiedContext,
  child: ContextPayloadValidation,
  options: VerifyContextEnvelopeOptions,
): void {
  const parentFacts = verifiedFacts.get(parent);
  if (parentFacts === undefined) throw invalidRequest("parent context is not verified");
  if (child.payload.hop !== (parentFacts.payload.hop as number) + 1) throw invalidRequest("ContextEnvelope hop must strictly increment by one");
  if (child.payload.parent_envelope_digest !== parentFacts.rawEnvelopeDigest) {
    throw new ContractError("integrity_error", "parent_envelope_digest differs from the raw parent JWS bytes");
  }
  const parentActor = parentFacts.actor.value;
  const childActor = child.actor.value;
  if (!canonicalEqual(normalizeActor(parentActor.principal as RecordValue), normalizeActor(childActor.principal as RecordValue))) {
    throw new ContractError("forbidden", "ContextEnvelope continuation replaces principal");
  }
  const parentExecution = parentActor.execution as RecordValue;
  const childExecution = childActor.execution as RecordValue;
  if (childExecution.identity_epoch !== parentExecution.identity_epoch) throw new ContractError("forbidden", "ContextEnvelope continuation changes identity_epoch");
  if (BigInt(childExecution.identity_revision as string) < BigInt(parentExecution.identity_revision as string)) {
    throw new ContractError("forbidden", "ContextEnvelope continuation regresses identity_revision");
  }
  if (!canonicalEqual(childExecution.session, parentExecution.session)) throw new ContractError("forbidden", "ContextEnvelope continuation changes session");
  if (!canonicalEqual(childExecution.assertion_reference, parentExecution.assertion_reference)) {
    throw new ContractError("forbidden", "ContextEnvelope continuation changes assertion_reference");
  }
  const parentDelegation = parentExecution.delegation;
  const childDelegation = childExecution.delegation;
  if ((parentDelegation === null) !== (childDelegation === null)) {
    throw new ContractError("forbidden", "ContextEnvelope continuation changes delegation presence");
  }
  if (parentDelegation !== null) {
    if (!isRecord(childDelegation)) throw new ContractError("forbidden", "ContextEnvelope continuation removes delegation");
    for (const field of ["root_delegation_id", "leaf_delegation_id", "leaf_grant_digest", "chain_digest", "chain_refs"]) {
      if (!canonicalEqual(childDelegation[field], (parentDelegation as RecordValue)[field])) {
        throw new ContractError("forbidden", `ContextEnvelope continuation changes ${field}`);
      }
    }
    if ((childDelegation.remaining_depth as number) > ((parentDelegation as RecordValue).remaining_depth as number)) {
      throw new ContractError("forbidden", "ContextEnvelope continuation increases remaining depth");
    }
  }
  attenuateAuthorizationScope(parentFacts.scope.value, child.scope.value, options);
  const parentAud = new Set(audienceValues(parentFacts.payload.aud, "parent aud"));
  if (!audienceValues(child.payload.aud, "child aud").every((audience) => parentAud.has(audience))) {
    throw new ContractError("forbidden", "ContextEnvelope continuation widens audience");
  }
  if (child.expiresAt.getTime() > parentFacts.expiresAtMs) throw new ContractError("forbidden", "ContextEnvelope continuation extends exp");
}

function isVerifiedContext(value: unknown): value is VerifiedContext {
  return typeof value === "object" && value !== null && verifiedContexts.has(value);
}

export function verifyContextEnvelope(value: unknown, options: VerifyContextEnvelopeOptions): VerifiedContext {
  if (typeof value !== "string") throw invalidRequest("ContextEnvelope wire value must be one compact JWS string");
  const effectiveNow = requireDate(options.effectiveNow, "effective_now");
  const domain = generatedCatalog.context_envelope_digest_domain;
  const item = decodeCompact(value, domain, CONTEXT_ENVELOPE_TYP);
  const publicKey = trustKey(
    () => options.trustView.getContextEnvelopeKey(item.header.kid as string, {
      issuer: options.expectedIssuer,
      workloadId: options.expectedWorkloadId,
      effectiveNow,
    }),
    "ContextEnvelope trust key lookup failed",
  );
  verifyCompact(item, publicKey);
  const parsed = parseJson(item.payload);
  if (!isRecord(parsed) || !equalBytes(canonicalize(parsed), item.payload)) {
    throw new ContractError("integrity_error", "ContextEnvelope signed payload is not canonical RFC 8785 payload");
  }
  const validated = validateContextEnvelopePayload(parsed, options);
  if (validated.payload.hop === 0) {
    if (options.parentContext !== undefined) throw invalidRequest("first-hop ContextEnvelope must not receive a parent VerifiedContext");
  } else {
    if (!isVerifiedContext(options.parentContext)) throw invalidRequest("subsequent ContextEnvelope requires the verified parent context");
    validateContextContinuation(options.parentContext, validated, options);
  }
  const effectiveAction = validateEffectiveActionFact(options.effectiveAction);
  const authorizationScope = createVerifiedAuthorizationScope(validated.scope, options);
  const verified: VerifiedContext = Object.freeze({
    payload: validated.payload as ContextEnvelope,
    effectiveAction,
    actor: validated.actor,
    scope: validated.scope,
    authorizationScope,
    requestBinding: validated.requestBinding,
    requestBindingDigest: validated.requestBindingDigest,
    audience: options.expectedAudience,
    expiresAt: validated.expiresAt,
    rawJws: value,
    rawEnvelopeDigest: rawEnvelopeDigest(value),
    payloadDigest: contextEnvelopeDigest(validated.payload),
    verifiedKid: item.header.kid as string,
  });
  verifiedContexts.add(verified);
  const snapshotScope: ContextMaterial = {
    value: structuredClone(validated.scope.value),
    canonical: new Uint8Array(validated.scope.canonical),
    digest: validated.scope.digest,
  };
  const snapshotActor: ContextMaterial = {
    value: structuredClone(validated.actor.value),
    canonical: new Uint8Array(validated.actor.canonical),
    digest: validated.actor.digest,
  };
  verifiedFacts.set(verified, {
    payload: structuredClone(validated.payload),
    effectiveAction: structuredClone(verified.effectiveAction),
    actor: snapshotActor,
    scope: snapshotScope,
    requestBinding: structuredClone(validated.requestBinding),
    requestBindingDigest: validated.requestBindingDigest,
    audience: options.expectedAudience,
    expiresAtMs: validated.expiresAt.getTime(),
    rawEnvelopeDigest: rawEnvelopeDigest(value),
  });
  return verified;
}

function validateReplayRecord(value: unknown): ReplayRecord {
  const record = validateSchema<ReplayRecord>(value, "ReplayRecord");
  const consumed = parseTime(record.first_consumed_at, "first_consumed_at");
  const expires = parseTime(record.expires_at, "expires_at");
  const retain = parseTime(record.retain_until, "retain_until");
  if (consumed.getTime() >= expires.getTime() || retain.getTime() !== expires.getTime() + 120000) {
    throw invalidRequest("ReplayRecord lifetime or retain_until is inconsistent");
  }
  identifier(record.jti, "jti");
  digest(record.request_binding_digest, "request_binding_digest");
  return Object.freeze(record);
}

function validateNonceMaterial(value: unknown): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{22,43}$/.test(value)) {
    throw invalidRequest("nonce must be canonical base64url for 16..32 random bytes");
  }
  const decoded = Buffer.from(value, "base64url");
  if (decoded.length < 16 || decoded.length > 32 || decoded.toString("base64url") !== value) {
    throw invalidRequest("nonce must be canonical base64url for 16..32 random bytes");
  }
  return value;
}

function validateNonceRecord(value: unknown): NonceRecord {
  const record = validateSchema<NonceRecord>(value, "NonceRecord");
  validateNonceMaterial(record.nonce);
  const consumed = parseTime(record.consumed_at, "consumed_at");
  const validUntil = parseTime(record.valid_until, "valid_until");
  const retain = parseTime(record.retain_until, "retain_until");
  if (consumed.getTime() >= validUntil.getTime() || retain.getTime() !== validUntil.getTime() + 120000) {
    throw invalidRequest("NonceRecord lifetime or retain_until is inconsistent");
  }
  return Object.freeze(record);
}

function recordKey(record: ReplayRecord): string {
  return JSON.stringify([record.iss, record.aud, record.jti]);
}

function nonceKey(record: NonceRecord): string {
  return JSON.stringify([record.purpose, record.nonce]);
}

export class InMemoryReplayStore {
  readonly #unavailable: boolean;
  readonly #records = new Map<string, ReplayRecord>();

  constructor(options: ReplayStoreOptions = {}) {
    if (options.unavailable !== undefined && typeof options.unavailable !== "boolean") throw invalidRequest("unavailable must be boolean");
    this.#unavailable = options.unavailable === true;
    for (const raw of options.initialRecords ?? []) {
      const record = validateReplayRecord(raw);
      const key = recordKey(record);
      if (this.#records.has(key)) throw new ContractError("integrity_error", "initial ReplayStore records contain a duplicate owner key");
      this.#records.set(key, record);
    }
  }

  get records(): readonly ReplayRecord[] {
    return Object.freeze([...this.#records.values()].sort((left, right) => recordKey(left).localeCompare(recordKey(right))));
  }

  consume(value: ConsumeReplayInput): ReplayRecord {
    if (this.#unavailable) throw new ContractError("unavailable", "ReplayStore unavailable; protected request must fail closed");
    const effectiveNow = requireDate(value.effectiveNow, "effectiveNow");
    const expiresAt = requireDate(value.expiresAt, "expiresAt");
    identifier(value.jti, "jti");
    digest(value.requestBindingDigest, "request_binding_digest");
    if (effectiveNow.getTime() >= expiresAt.getTime()) throw new ContractError("unauthenticated", "context has expired");
    const record = Object.freeze({
      iss: value.iss,
      aud: value.aud,
      jti: value.jti,
      request_binding_digest: value.requestBindingDigest,
      first_consumed_at: wireTime(effectiveNow),
      expires_at: wireTime(expiresAt),
      retain_until: wireTime(new Date(expiresAt.getTime() + 120000)),
    });
    validateReplayRecord(record);
    const key = recordKey(record);
    if (this.#records.has(key)) throw new ContractError("integrity_error", "jti has already been consumed for this owner");
    this.#records.set(key, record);
    return record;
  }
}

export class ReplayGuard {
  readonly store: InMemoryReplayStore;

  constructor(store: InMemoryReplayStore) {
    if (!(store instanceof InMemoryReplayStore)) throw invalidRequest("ReplayGuard requires an in-memory ReplayStore test adapter");
    this.store = store;
  }

  consume(verified: VerifiedContext, options: { readonly effectiveNow: Date }): ReplayRecord | null {
    if (!isVerifiedContext(verified)) throw invalidRequest("ReplayGuard accepts only a VerifiedContext");
    const facts = verifiedFacts.get(verified);
    if (facts === undefined) throw invalidRequest("ReplayGuard requires verified context facts");
    const scope = facts.scope.value;
    const effective = facts.effectiveAction;
    const actor = facts.actor.value;
    const execution = actor.execution as RecordValue;
    const publicWithoutSecurityFacts = scope.effective_freshness_class === "PUBLIC_NONSECURITY"
      && effective.effective_category === "PUBLIC_NONSECURITY"
      && scope.action === effective.action
      && (scope.resource as RecordValue).resource_type === effective.resource_type
      && (actor.principal as RecordValue).actor_kind === "CALLER_ONLY"
      && execution.session === null
      && execution.delegation === null
      && execution.assertion_reference === null;
    if (publicWithoutSecurityFacts) return null;
    return this.store.consume({
      iss: facts.payload.iss as string,
      aud: facts.audience,
      jti: facts.payload.jti as string,
      requestBindingDigest: facts.requestBindingDigest,
      expiresAt: new Date(facts.expiresAtMs),
      effectiveNow: options.effectiveNow,
    });
  }
}

export class InMemoryNonceStore {
  readonly #unavailable: boolean;
  readonly #records = new Map<string, NonceRecord>();

  constructor(options: NonceStoreOptions = {}) {
    if (options.unavailable !== undefined && typeof options.unavailable !== "boolean") throw invalidRequest("unavailable must be boolean");
    this.#unavailable = options.unavailable === true;
    for (const raw of options.initialRecords ?? []) {
      const record = validateNonceRecord(raw);
      const key = nonceKey(record);
      if (this.#records.has(key)) throw new ContractError("integrity_error", "initial NonceStore records contain a duplicate owner key");
      this.#records.set(key, record);
    }
  }

  get records(): readonly NonceRecord[] {
    return Object.freeze([...this.#records.values()].sort((left, right) => nonceKey(left).localeCompare(nonceKey(right))));
  }

  consume(value: ConsumeNonceInput): NonceRecord {
    if (this.#unavailable) throw new ContractError("unavailable", "NonceStore unavailable; signing path must fail closed");
    if (!NONCE_PURPOSES.has(value.purpose)) throw invalidRequest("nonce purpose is not registered");
    const nonce = validateNonceMaterial(value.nonce);
    const effectiveNow = requireDate(value.effectiveNow, "effectiveNow");
    const validUntil = requireDate(value.validUntil, "validUntil");
    if (validUntil.getTime() <= effectiveNow.getTime()) throw invalidRequest("nonce validUntil must be later than the consumption time");
    const record = Object.freeze({
      purpose: value.purpose,
      nonce,
      consumed_at: wireTime(effectiveNow),
      valid_until: wireTime(validUntil),
      retain_until: wireTime(new Date(validUntil.getTime() + 120000)),
    });
    validateNonceRecord(record);
    const key = nonceKey(record);
    if (this.#records.has(key)) throw new ContractError("integrity_error", "nonce has already been consumed for this purpose");
    this.#records.set(key, record);
    return record;
  }
}

function asyncRecordBody(record: RecordValue): RecordValue {
  return Object.fromEntries(Object.entries(record).filter(([key]) => key !== "record_digest" && key !== "record_signatures"));
}

function normalizeAsyncRecord(record: RecordValue): RecordValue {
  const normalized = structuredClone(record);
  normalized.actor = normalizeActor(normalized.actor as RecordValue);
  const scope = normalized.authorization_scope as RecordValue;
  if (scope.field_projection !== null) {
    const projection = scope.field_projection as RecordValue;
    projection.fields = [...(projection.fields as string[])].sort();
  }
  return normalized;
}

export function asyncContextRecordDigest(value: unknown): string {
  const record = validateSchema<RecordValue>(value, "AsyncContextRecord");
  const body = asyncRecordBody(record);
  return domainDigest(generatedCatalog.async_context_record_digest_domain, normalizeAsyncRecord(body));
}

export function signAsyncContextRecord(value: unknown, options: SignAsyncContextRecordOptions): RecordValue {
  const record = validateSchema<RecordValue>(value, "AsyncContextRecord");
  if (!ID.test(options.kid)) throw invalidRequest("kid is not a canonical id");
  const expectedDigest = asyncContextRecordDigest(record);
  if (record.record_digest !== expectedDigest) {
    throw new ContractError("integrity_error", "AsyncContextRecord record_digest must be computed before signing");
  }
  const signature = signCompact(
    normalizeAsyncRecord(asyncRecordBody(record)),
    options,
    ASYNC_CONTEXT_RECORD_TYP,
    generatedCatalog.async_context_record_digest_domain,
  );
  return {
    ...structuredClone(record),
    record_signatures: [signature],
  };
}

function validateActorContinuation(recordActor: RecordValue, currentActorValue: unknown): void {
  const current = actorMaterial(currentActorValue);
  if (current.value.principal_digest !== recordActor.principal_digest) {
    throw new ContractError("forbidden", "async continuation replaces the principal");
  }
  const recordExecution = recordActor.execution as RecordValue;
  const currentExecution = current.value.execution as RecordValue;
  if (currentExecution.identity_epoch !== recordExecution.identity_epoch) {
    throw new ContractError("forbidden", "async continuation changes identity_epoch");
  }
  if (BigInt(currentExecution.identity_revision as string) < BigInt(recordExecution.identity_revision as string)) {
    throw new ContractError("forbidden", "async continuation regresses identity_revision");
  }
  if (recordExecution.session === null) {
    if (currentExecution.session !== null) {
      throw new ContractError("forbidden", "async continuation adds a session that was absent from the record");
    }
  } else {
    const currentSession = currentExecution.session;
    if (!isRecord(currentSession) || currentSession.state !== "ACTIVE") {
      throw new ContractError("forbidden", "async continuation requires the original session to remain ACTIVE");
    }
    if (!canonicalEqual(currentSession, recordExecution.session)) {
      throw new ContractError("forbidden", "async continuation changes the session");
    }
  }
  const recordDelegation = recordExecution.delegation;
  const currentDelegation = currentExecution.delegation;
  if (recordDelegation === null) {
    if (currentDelegation !== null) {
      throw new ContractError("forbidden", "async continuation adds a delegation that was absent from the record");
    }
  } else {
    if (!isRecord(currentDelegation)) throw new ContractError("forbidden", "async continuation removed delegation");
    if (!canonicalEqual(currentDelegation, recordDelegation)) {
      throw new ContractError("forbidden", "async continuation changes the delegation");
    }
  }
  if (!canonicalEqual(currentExecution.assertion_reference, recordExecution.assertion_reference)) {
    throw new ContractError("forbidden", "async continuation replaces assertion reference");
  }
}

function verifyAsyncSignatures(
  record: RecordValue,
  options: VerifyAsyncContextRecordOptions,
): { readonly kids: readonly string[]; readonly payload: Uint8Array } {
  if (!Array.isArray(record.record_signatures)) throw invalidRequest("AsyncContextRecord signatures must be an array");
  const domain = generatedCatalog.async_context_record_digest_domain;
  const kids: string[] = [];
  const payloads: Uint8Array[] = [];
  for (const signature of record.record_signatures) {
    const item = decodeCompact(signature, domain, ASYNC_CONTEXT_RECORD_TYP);
    const kid = item.header.kid as string;
    if (kids.includes(kid)) throw invalidRequest("AsyncContextRecord signature kid values must be unique");
    kids.push(kid);
    const publicKey = trustKey(
      () => options.trustView.getAsyncContextRecordKey(kid, {
        workloadId: options.expectedOriginalWorkloadId,
        effectiveNow: options.effectiveNow,
      }),
      "AsyncContextRecord trust key lookup failed",
    );
    verifyCompact(item, publicKey);
    payloads.push(item.payload);
  }
  if (payloads.length === 0) throw invalidRequest("AsyncContextRecord requires at least one signature");
  const payload = payloads[0]!;
  if (payloads.slice(1).some((candidate) => !equalBytes(candidate, payload))) {
    throw new ContractError("integrity_error", "all AsyncContextRecord signatures must cover identical payload bytes");
  }
  const expectedPayload = canonicalize(normalizeAsyncRecord(asyncRecordBody(record)));
  if (!equalBytes(payload, expectedPayload)) {
    throw new ContractError("integrity_error", "AsyncContextRecord signed payload differs from the complete record body");
  }
  return { kids, payload };
}

export function verifyAsyncContextRecord(value: unknown, options: VerifyAsyncContextRecordOptions): AsyncContextValidation {
  if (Object.hasOwn(options, "currentActor")) {
    throw invalidRequest("worker admission requires restoreAsyncContextRecord with a current actor");
  }
  const record = validateSchema<RecordValue>(value, "AsyncContextRecord");
  const effectiveNow = requireDate(options.effectiveNow, "effective_now");
  const signatures = verifyAsyncSignatures(record, { ...options, effectiveNow });
  if (record.original_workload_id !== options.expectedOriginalWorkloadId) {
    throw new ContractError("unauthenticated", "AsyncContextRecord was issued by a different workload");
  }
  const issuedAt = parseTime(record.record_issued_at, "record_issued_at");
  const originalNotAfter = parseTime(record.original_not_after, "original_not_after");
  if (issuedAt.getTime() > effectiveNow.getTime()) throw new ContractError("unauthenticated", "AsyncContextRecord was issued in the future");
  if (issuedAt.getTime() > originalNotAfter.getTime()) throw new ContractError("forbidden", "AsyncContextRecord was issued after its authorization deadline");
  if (originalNotAfter.getTime() <= effectiveNow.getTime()) throw new ContractError("forbidden", "AsyncContextRecord authorization deadline has expired");
  const actor = actorMaterial(record.actor);
  const execution = actor.value.execution as RecordValue;
  if (isRecord(execution.session) && execution.session.state !== "ACTIVE") throw new ContractError("forbidden", "AsyncContextRecord session must be ACTIVE");
  if (isRecord(execution.delegation)) {
    const refs = execution.delegation.chain_refs;
    if (!Array.isArray(refs) || refs.some((entry) => !isRecord(entry) || entry.state !== "ACTIVE")) {
      throw new ContractError("forbidden", "AsyncContextRecord delegation chain must be ACTIVE");
    }
  }
  const reference = execution.assertion_reference;
  const expectedAssertion = isRecord(reference) ? reference.assertion_digest : null;
  if (record.assertion_digest !== expectedAssertion) {
    throw new ContractError("integrity_error", "AsyncContextRecord assertion_digest mismatches actor execution");
  }
  const scope = validateAuthorizationScope(record.authorization_scope, options);
  const scopeDeadline = parseTime(scope.value.not_after, "authorization_scope.not_after");
  if (scopeDeadline.getTime() > originalNotAfter.getTime() || issuedAt.getTime() > scopeDeadline.getTime()) {
    throw invalidRequest("AsyncContextRecord scope or issue time is outside original_not_after");
  }
  digest(record.request_binding_digest, "request_binding_digest");
  if (record.record_digest !== asyncContextRecordDigest(record)) {
    throw new ContractError("integrity_error", "AsyncContextRecord record_digest mismatch");
  }
  return {
    record: structuredClone(record),
    canonical: new Uint8Array(signatures.payload),
    digest: record.record_digest as string,
    scopeDigest: scope.digest,
    verifiedKids: Object.freeze([...signatures.kids]),
    signedPayload: new Uint8Array(signatures.payload),
  };
}

export function restoreAsyncContextRecord(
  value: unknown,
  options: RestoreAsyncContextRecordOptions,
): AsyncContextValidation {
  if (options.currentActor === undefined) {
    throw invalidRequest("restoreAsyncContextRecord requires the current actor");
  }
  const { currentActor, ...verifyOptions } = options;
  const verified = verifyAsyncContextRecord(value, verifyOptions);
  const recordActor = actorMaterial(verified.record.actor);
  validateActorContinuation(recordActor.value, currentActor);
  return verified;
}
