import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { Ajv2020 } from "ajv/dist/2020.js";
import type { ValidateFunction } from "ajv";
import addFormatsModule from "ajv-formats";

import { generatedCatalog, schemasByTitle } from "./_generated/index.js";
import { ContractError, invalidRequest } from "./errors.js";
import { canonicalize } from "./json.js";
import type { PrivateKeyJwk, PublicKeyJwk } from "./jws.js";
import {
  validateDelegationConstraints,
} from "./policy.js";
import type { PolicyValueType } from "./policy.js";
import { parseJson } from "./raw.js";
import { validateCompactShape } from "./semantics.js";

type RecordValue = Record<string, unknown>;
type IdentitySchemaTitle =
  | "ActorAssertion"
  | "ActorContext"
  | "AssertionExecutionFacts"
  | "DelegationGrant"
  | "ExecutionContext"
  | "ExternalSubject"
  | "FieldProjection"
  | "PrincipalContext";

export interface IdentityMaterial<T extends RecordValue = RecordValue> {
  readonly value: T;
  readonly canonical: Uint8Array;
  readonly digest: string;
}

export interface ActorAssertionReference {
  readonly actor_issuer: string;
  readonly actor_issuer_key_thumbprint: string;
  readonly assertion_digest: string;
}

export interface ActorAssertionVerification {
  readonly assertion: RecordValue;
  readonly reference: ActorAssertionReference;
  readonly principal: RecordValue;
  readonly execution: RecordValue;
  readonly actorContext: RecordValue;
  readonly assertionDigest: string;
  readonly executionDigest: string;
  readonly actorContextDigest: string;
  readonly verifiedKid: string;
}

export interface DelegationChainProjection {
  readonly root_delegation_id: string;
  readonly leaf_delegation_id: string;
  readonly leaf_grant_digest: string;
  readonly remaining_depth: number;
  readonly chain_digest: string;
  readonly chain_refs: readonly RecordValue[];
}

export interface DelegationChainValidation {
  readonly grants: readonly RecordValue[];
  readonly projection: DelegationChainProjection;
  readonly canonical: Uint8Array;
  readonly digest: string;
}

export interface ActorAssertionTrustContext {
  readonly issuer: string;
  readonly effectiveNow: Date;
}

export interface ActorAssertionTrustView {
  getActorAssertionKey(kid: string, context: ActorAssertionTrustContext): PublicKeyJwk;
}

export interface DelegationProofTrustView {
  getDelegationProofKey(
    kid: string,
    context: { readonly issuer: string; readonly effectiveNow: Date },
  ): readonly [PublicKeyJwk, string, string];
}

export interface SignActorAssertionOptions {
  readonly privateKeyJwk: PrivateKeyJwk;
  readonly kid: string;
  readonly typ: string;
}

export interface VerifyActorAssertionOptions {
  readonly trustView: ActorAssertionTrustView;
  readonly expectedIssuer: string;
  readonly expectedAudiences: readonly string[];
  readonly effectiveNow: Date;
}

export interface SignDelegationOptions {
  readonly privateKeyJwk: PrivateKeyJwk;
  readonly kid: string;
  readonly typ: string;
  readonly resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>> | undefined;
}

export interface ValidateDelegationChainOptions {
  readonly trustView: DelegationProofTrustView;
  readonly expectedAudiences: readonly string[];
  readonly currentStates: readonly RecordValue[];
  readonly principalBindings: Readonly<Record<string, RecordValue>>;
  readonly effectiveNow: Date;
  readonly revokedDelegationIds?: readonly string[];
  readonly resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>> | undefined;
}

const UTC_TIME = /^(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const DIGEST = /^(?!.*[\r\n])sha256:[0-9a-f]{64}$/;
const THUMBPRINT = /^(?!.*[\r\n])[A-Za-z0-9_-]{43}$/;
const ID = /^(?!.*[\r\n])[a-z][a-z0-9_-]{0,127}$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const UNORDERED_FIELDS = new Set([
  "org_unit_ids",
  "audience",
  "allowed_actions",
  "allowed_resource_types",
  "fields",
]);
const OPAQUE_FIELDS = new Set(["extensions", "evidence_extensions"]);
const FORBIDDEN_KEY_PARTS = [
  "access_token",
  "api_key",
  "apikey",
  "authorization",
  "bearer",
  "client_secret",
  "cookie",
  "id_token",
  "jwt",
  "password",
  "private_key",
  "refreshtoken",
  "user_token",
] as const;
const REQUIRED_HEADER = new Set(["alg", "kid", "typ", "contract_version", "digest_domain"]);
const ALLOWED_HEADER = new Set([...REQUIRED_HEADER, "b64", "crit"]);
const PUBLIC_JWK_FIELDS = ["crv", "kty", "x"] as const;
const PRIVATE_JWK_FIELDS = [...PUBLIC_JWK_FIELDS, "d"] as const;
const MAX_COMPACT_LENGTH = 16384;
const encoder = new TextEncoder();

function isRecord(value: unknown): value is RecordValue {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function cloneRecord(value: unknown, label: string): RecordValue {
  const parsed = value instanceof Uint8Array ? parseJson(value) : value;
  if (!isRecord(parsed)) throw invalidRequest(`${label} must be an object`);
  return structuredClone(parsed);
}

function schemaFor(title: IdentitySchemaTitle): RecordValue {
  const schema: unknown = schemasByTitle[title];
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
  "x-catalog-digest",
  "x-contract-version",
  "x-deduplicate-before-digest",
  "x-revision-max",
  "x-source-id",
  "x-unordered",
]) {
  ajv.addKeyword({ keyword, code: () => undefined });
}

const validatorCache = new Map<string, ValidateFunction>();

function validator(schema: RecordValue, label: string): ValidateFunction {
  const cached = validatorCache.get(label);
  if (cached !== undefined) return cached;
  const compiled = ajv.compile(schema);
  validatorCache.set(label, compiled);
  return compiled;
}

function validateSchema(value: unknown, title: IdentitySchemaTitle): RecordValue {
  const parsed = cloneRecord(value, title);
  const validate = validator(schemaFor(title), title);
  if (!validate(parsed)) {
    const location = validate.errors?.[0]?.instancePath || "<root>";
    throw invalidRequest(`${title} validation failed at ${location}`);
  }
  return parsed;
}

function bodySchema(title: IdentitySchemaTitle, removed: ReadonlySet<string>): RecordValue {
  const schema = structuredClone(schemaFor(title));
  delete schema.$id;
  if (Array.isArray(schema.required)) {
    schema.required = schema.required.filter((field) => typeof field === "string" && !removed.has(field));
  }
  if (isRecord(schema.properties)) {
    for (const field of removed) delete schema.properties[field];
  }
  return schema;
}

function validateBody(value: unknown, title: IdentitySchemaTitle, removed: ReadonlySet<string>): RecordValue {
  const body = cloneRecord(value, `${title} body`);
  const validate = validator(
    bodySchema(title, removed),
    `${title}:without:${[...removed].sort().join(",")}`,
  );
  if (!validate(body)) {
    const location = validate.errors?.[0]?.instancePath || "<root>";
    throw invalidRequest(`${title} body validation failed at ${location}`);
  }
  return body;
}

function normalize(value: unknown, field?: string, opaque = false): unknown {
  if (Array.isArray(value)) {
    const children = value.map((item) => normalize(item, field, opaque));
    if (opaque || field === undefined || !UNORDERED_FIELDS.has(field)) return children;
    const unique = new Map<string, unknown>();
    for (const child of children) {
      unique.set(Buffer.from(canonicalize(child)).toString("hex"), child);
    }
    return [...unique.entries()]
      .sort(([left], [right]) => Buffer.compare(
        Buffer.from(left, "hex"),
        Buffer.from(right, "hex"),
      ))
      .map(([, child]) => child);
  }
  if (isRecord(value)) {
    return Object.fromEntries(Object.entries(value).map(([key, child]) => [
      key,
      normalize(child, key, opaque || OPAQUE_FIELDS.has(key)),
    ]));
  }
  return value;
}

function domainDigest(domain: string, value: unknown): string {
  const domainBytes = utf8ToBytes(domain);
  const canonical = canonicalize(normalize(value));
  const input = new Uint8Array(domainBytes.length + 1 + canonical.length);
  input.set(domainBytes);
  input[domainBytes.length] = 0;
  input.set(canonical, domainBytes.length + 1);
  return `sha256:${bytesToHex(sha256(input))}`;
}

function guardSecrets(value: unknown, path = "extensions"): void {
  if (Array.isArray(value)) {
    value.forEach((child, index) => guardSecrets(child, `${path}[${index}]`));
    return;
  }
  if (isRecord(value)) {
    for (const [key, child] of Object.entries(value)) {
      const normalized = key.toLowerCase().replaceAll("-", "_").replaceAll("/", "_");
      if (
        normalized !== "token_id_digest"
        && FORBIDDEN_KEY_PARTS.some((part) => normalized.includes(part))
      ) {
        throw invalidRequest(`${path} contains a forbidden credential field: ${key}`);
      }
      guardSecrets(child, `${path}.${key}`);
    }
    return;
  }
  if (typeof value === "string") {
    const stripped = value.trim();
    const lowered = stripped.toLowerCase();
    if (
      lowered.startsWith("bearer ")
      || lowered.startsWith("basic ")
      || lowered.startsWith("cookie=")
      || /^(?:authorization|cookie|set-cookie|x-api-key)\s*:/.test(lowered)
    ) {
      throw invalidRequest(`${path} contains a raw credential value`);
    }
    if (stripped.startsWith("eyJ") && stripped.split(".").length === 3) {
      throw invalidRequest(`${path} contains a raw JWT`);
    }
    if (stripped.includes("-----BEGIN ") && stripped.includes("PRIVATE KEY")) {
      throw invalidRequest(`${path} contains private key material`);
    }
  }
}

function guardIdentityExtensions(value: RecordValue): void {
  for (const key of ["extensions", "evidence_extensions"]) {
    if (value[key] !== undefined && value[key] !== null) guardSecrets(value[key], key);
  }
  if (isRecord(value.actor)) {
    if (isRecord(value.actor.principal) && value.actor.principal.extensions !== null) {
      guardSecrets(value.actor.principal.extensions, "actor.principal.extensions");
    }
    if (isRecord(value.actor.execution_facts) && value.actor.execution_facts.extensions !== null) {
      guardSecrets(value.actor.execution_facts.extensions, "actor.execution_facts.extensions");
    }
  }
}

function material(
  value: unknown,
  title: IdentitySchemaTitle,
  domain: string,
): IdentityMaterial {
  const parsed = validateSchema(value, title);
  guardIdentityExtensions(parsed);
  const normalized = normalize(parsed);
  return {
    value: parsed,
    canonical: canonicalize(normalized),
    digest: domainDigest(domain, parsed),
  };
}

function validatePrincipal(value: unknown): RecordValue {
  const principal = validateSchema(value, "PrincipalContext");
  guardIdentityExtensions(principal);
  if (principal.actor_kind === "CALLER_ONLY" && principal.end_user !== null) {
    throw invalidRequest("CALLER_ONLY principal cannot carry end_user");
  }
  if (principal.actor_kind === "END_USER" && principal.end_user === null) {
    throw invalidRequest("END_USER principal requires end_user");
  }
  return principal;
}

function validateExecutionContext(value: unknown): RecordValue {
  const execution = validateSchema(value, "ExecutionContext");
  guardIdentityExtensions(execution);
  return execution;
}

export function principalContextMaterial(value: unknown): IdentityMaterial {
  return material(value, "PrincipalContext", generatedCatalog.principal_context_digest_domain);
}

export function principalContextDigest(value: unknown): string {
  return principalContextMaterial(value).digest;
}

export function executionContextMaterial(value: unknown): IdentityMaterial {
  return material(value, "ExecutionContext", generatedCatalog.execution_context_digest_domain);
}

export function executionContextDigest(value: unknown): string {
  return executionContextMaterial(value).digest;
}

export function externalSubjectMaterial(value: unknown): IdentityMaterial {
  const result = material(value, "ExternalSubject", generatedCatalog.external_subject_digest_domain);
  guardSecrets(result.value, "ExternalSubject");
  return result;
}

export function externalSubjectDigest(value: unknown): string {
  return externalSubjectMaterial(value).digest;
}

export function fieldProjectionMaterial(value: unknown): IdentityMaterial {
  return material(value, "FieldProjection", generatedCatalog.field_projection_digest_domain);
}

export function fieldProjectionDigest(value: unknown): string {
  return fieldProjectionMaterial(value).digest;
}

export function validateActorContext(value: unknown): IdentityMaterial {
  const actor = validateSchema(value, "ActorContext");
  guardIdentityExtensions(actor);
  const principal = validatePrincipal(actor.principal);
  const execution = validateExecutionContext(actor.execution);
  const principalDigest = principalContextDigest(principal);
  const executionDigest = executionContextDigest(execution);
  if (actor.principal_digest !== principalDigest || execution.principal_digest !== principalDigest) {
    throw new ContractError(
      "integrity_error",
      "ActorContext principal digest does not match the stable principal",
    );
  }
  if (actor.execution_context_digest !== executionDigest) {
    throw new ContractError(
      "integrity_error",
      "ActorContext execution digest does not match the complete execution",
    );
  }
  if (principal.actor_kind === "END_USER" && execution.session === null) {
    throw invalidRequest("END_USER execution requires a session reference");
  }
  if (principal.actor_kind === "CALLER_ONLY" && (execution.session !== null || execution.delegation !== null)) {
    throw invalidRequest("CALLER_ONLY execution cannot carry session or delegation");
  }
  const projection = { principal, execution };
  const normalized = normalize(projection);
  return {
    value: actor,
    canonical: canonicalize(normalized),
    digest: domainDigest(generatedCatalog.actor_context_digest_domain, projection),
  };
}

function assertionBody(value: unknown): RecordValue {
  const full = validateSchema(value, "ActorAssertion");
  const { signatures: _signatures, ...body } = full;
  validateBody(body, "ActorAssertion", new Set(["signatures"]));
  guardIdentityExtensions(body);
  if (!isRecord(body.actor) || !isRecord(body.actor.principal) || !isRecord(body.actor.execution_facts)) {
    throw invalidRequest("ActorAssertion requires AssertionActorContext");
  }
  const principal = validatePrincipal(body.actor.principal);
  const facts = validateSchema(body.actor.execution_facts, "AssertionExecutionFacts");
  if (principal.actor_kind === "CALLER_ONLY") {
    throw invalidRequest("CALLER_ONLY is not represented by ActorAssertion in S03");
  }
  const principalDigest = principalContextDigest(principal);
  if (body.actor.principal_digest !== principalDigest || facts.principal_digest !== principalDigest) {
    throw invalidRequest("ActorAssertion principal_digest does not match its unique principal");
  }
  const factFields = new Set([
    "schema",
    "contract_version",
    "principal_digest",
    "session",
    "delegation",
    "identity_revision",
    "identity_epoch",
    "extensions",
  ]);
  if (Object.keys(facts).length !== factFields.size || Object.keys(facts).some((key) => !factFields.has(key))) {
    throw invalidRequest("AssertionExecutionFacts must not duplicate assertion reference or execution digest");
  }
  if (principal.actor_kind === "CALLER_ONLY" && (facts.session !== null || facts.delegation !== null)) {
    throw invalidRequest("CALLER_ONLY assertion facts cannot carry session or delegation");
  }
  return body;
}

export function actorAssertionMaterial(value: unknown): IdentityMaterial {
  const body = assertionBody(value);
  const normalized = normalize(body);
  return {
    value: body,
    canonical: canonicalize(normalized),
    digest: domainDigest(generatedCatalog.actor_assertion_digest_domain, body),
  };
}

export function actorAssertionDigest(value: unknown): string {
  return actorAssertionMaterial(value).digest;
}

function assertExactKeys(value: RecordValue, expected: readonly string[], label: string): void {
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
  if (
    typeof value !== "string"
    || !BASE64URL.test(value)
    || value.length % 4 === 1
  ) {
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
  assertExactKeys(value, PUBLIC_JWK_FIELDS, "public JWK");
  if (value.kty !== "OKP" || value.crv !== "Ed25519" || typeof value.x !== "string") {
    throw invalidRequest("trust key must be an Ed25519 OKP key");
  }
  const key = decodeBase64url(value.x, "public JWK x");
  if (key.length !== 32) throw invalidRequest("Ed25519 public key must contain 32 bytes");
  return key;
}

function privateKeyBytes(value: unknown): Uint8Array {
  if (!isRecord(value)) throw invalidRequest("signing key must be a closed private OKP JWK");
  assertExactKeys(value, PRIVATE_JWK_FIELDS, "private JWK");
  const publicKey = publicKeyBytes({ crv: value.crv, kty: value.kty, x: value.x });
  if (typeof value.d !== "string") throw invalidRequest("private JWK d must be a string");
  const secret = decodeBase64url(value.d, "private JWK d");
  if (secret.length !== 32) throw invalidRequest("Ed25519 private key must contain 32 bytes");
  if (bytesToHex(ed25519.getPublicKey(secret)) !== bytesToHex(publicKey)) {
    throw invalidRequest("private JWK public and private members do not match");
  }
  return secret;
}

function protectedHeader(segment: string, domain: string): RecordValue {
  const parsed = parseJson(decodeBase64url(segment, "protected header"));
  if (!isRecord(parsed)) throw invalidRequest("protected header must be an object");
  if (Object.keys(parsed).some((key) => !ALLOWED_HEADER.has(key))) {
    throw invalidRequest("protected header contains a forbidden or unknown member");
  }
  for (const key of REQUIRED_HEADER) {
    if (!Object.hasOwn(parsed, key)) throw invalidRequest(`protected header is missing ${key}`);
  }
  if (parsed.alg !== "EdDSA") throw invalidRequest("only EdDSA is allowed");
  if (typeof parsed.kid !== "string" || ID.exec(parsed.kid)?.[0] !== parsed.kid) {
    throw invalidRequest("kid is not a canonical id");
  }
  if (typeof parsed.typ !== "string" || parsed.typ.length === 0) throw invalidRequest("typ is invalid");
  if (parsed.contract_version !== generatedCatalog.contract_version || parsed.digest_domain !== domain) {
    throw invalidRequest("protected header contract or digest domain mismatch");
  }
  if (Object.hasOwn(parsed, "crit") || Object.hasOwn(parsed, "b64")) {
    if (
      !Array.isArray(parsed.crit)
      || parsed.crit.length !== 1
      || parsed.crit[0] !== "b64"
      || parsed.b64 !== true
    ) {
      throw invalidRequest("only registered crit=[b64] with b64=true is understood");
    }
  }
  return parsed;
}

interface DecodedSignature {
  readonly payload: Uint8Array;
  readonly signingInput: Uint8Array;
  readonly signature: Uint8Array;
  readonly header: RecordValue;
}

function decodeCompact(value: unknown, domain: string): DecodedSignature {
  if (typeof value !== "string" || value.length > MAX_COMPACT_LENGTH) {
    throw invalidRequest("signature must be an ASCII Compact JWS within the schema size limit");
  }
  validateCompactShape(value);
  const [headerSegment, payloadSegment, signatureSegment, extra] = value.split(".");
  if (
    headerSegment === undefined
    || payloadSegment === undefined
    || signatureSegment === undefined
    || extra !== undefined
  ) {
    throw invalidRequest("signature must be a non-detached three-segment Compact JWS");
  }
  const header = protectedHeader(headerSegment, domain);
  const payload = decodeBase64url(payloadSegment, "payload");
  const signature = decodeBase64url(signatureSegment, "signature");
  if (signature.length !== 64) throw invalidRequest("Ed25519 Compact JWS signature must contain 64 bytes");
  return {
    payload,
    signingInput: encoder.encode(`${headerSegment}.${payloadSegment}`),
    signature,
    header,
  };
}

function signCompact(payload: RecordValue, privateKeyJwk: PrivateKeyJwk, kid: string, typ: string, domain: string): string {
  if (!ID.test(kid) || typeof typ !== "string" || typ.length === 0) {
    throw invalidRequest("Compact JWS kid or typ is invalid");
  }
  const protectedBytes = canonicalize({
    alg: "EdDSA",
    contract_version: generatedCatalog.contract_version,
    digest_domain: domain,
    kid,
    typ,
  });
  const signingInput = encoder.encode(
    `${encodeBase64url(protectedBytes)}.${encodeBase64url(canonicalize(normalize(payload)))}`,
  );
  let signature: Uint8Array;
  try {
    signature = ed25519.sign(signingInput, privateKeyBytes(privateKeyJwk));
  } catch {
    throw invalidRequest("Ed25519 Compact JWS signing failed");
  }
  const compact = `${new TextDecoder().decode(signingInput)}.${encodeBase64url(signature)}`;
  if (!/^[\x00-\x7F]+$/.test(compact) || compact.length > MAX_COMPACT_LENGTH) {
    throw invalidRequest("signature must be an ASCII Compact JWS within the schema size limit");
  }
  return compact;
}

function verifyCompact(item: DecodedSignature, publicJwk: unknown): void {
  let verified: boolean;
  try {
    verified = ed25519.verify(item.signature, item.signingInput, publicKeyBytes(publicJwk), { zip215: false });
  } catch {
    throw new ContractError("unauthenticated", "Ed25519 Compact JWS verification failed");
  }
  if (!verified) throw new ContractError("integrity_error", "Ed25519 Compact JWS signature mismatch");
}

function thumbprint(publicJwk: unknown): string {
  const key = publicKeyBytes(publicJwk);
  const canonical = canonicalize({ crv: "Ed25519", kty: "OKP", x: encodeBase64url(key) });
  return encodeBase64url(sha256(canonical));
}

function parseTime(value: unknown): Date {
  if (typeof value !== "string" || !UTC_TIME.test(value)) {
    throw invalidRequest("time must be exact UTC RFC 3339 with millisecond precision");
  }
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value) {
    throw invalidRequest("time is outside the representable UTC calendar");
  }
  return parsed;
}

function expectedAudiences(value: unknown, label: string): readonly string[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw invalidRequest(`${label} must be a non-empty string array`);
  }
  for (let index = 0; index < value.length; index += 1) {
    if (!Object.hasOwn(value, index) || typeof value[index] !== "string" || value[index].length === 0) {
      throw invalidRequest(`${label} must contain only own non-empty strings`);
    }
  }
  return value as readonly string[];
}

export function signActorAssertion(body: unknown, options: SignActorAssertionOptions): RecordValue {
  const value = cloneRecord(body, "ActorAssertion body");
  if (Object.hasOwn(value, "signatures")) throw invalidRequest("ActorAssertion signing input cannot contain signatures");
  validateBody(value, "ActorAssertion", new Set(["signatures"]));
  const signature = signCompact(
    value,
    options.privateKeyJwk,
    options.kid,
    options.typ,
    generatedCatalog.actor_assertion_digest_domain,
  );
  const assertion = { ...structuredClone(value), signatures: [signature] };
  assertionBody(assertion);
  return assertion;
}

export function verifyActorAssertion(
  value: unknown,
  options: VerifyActorAssertionOptions,
): ActorAssertionVerification {
  const assertion = validateSchema(value, "ActorAssertion");
  const body = assertionBody(assertion);
  if (typeof options.expectedIssuer !== "string" || options.expectedIssuer.length === 0) {
    throw invalidRequest("expectedIssuer must be a non-empty string");
  }
  const audiences = expectedAudiences(options.expectedAudiences, "expectedAudiences");
  if (assertion.issuer !== options.expectedIssuer) {
    throw new ContractError("integrity_error", "ActorAssertion issuer does not match the registered actor issuer");
  }
  if (!Array.isArray(assertion.audience)) throw invalidRequest("ActorAssertion audience must be an array");
  const assertionAudiences = assertion.audience;
  for (const audience of audiences) {
    if (!assertionAudiences.includes(audience)) {
      throw new ContractError("integrity_error", "ActorAssertion audience does not match the current receiver");
    }
  }
  if (!(options.effectiveNow instanceof Date) || !Number.isFinite(options.effectiveNow.getTime())) {
    throw invalidRequest("effectiveNow must be a valid Date");
  }
  const issuedAt = parseTime(assertion.issued_at);
  const notBefore = parseTime(assertion.not_before);
  const expiresAt = parseTime(assertion.expires_at);
  if (issuedAt.getTime() > options.effectiveNow.getTime() + 5000) {
    throw invalidRequest("ActorAssertion issued_at is too far in the future");
  }
  if (notBefore.getTime() > options.effectiveNow.getTime()) {
    throw invalidRequest("ActorAssertion is not yet valid");
  }
  if (
    options.effectiveNow.getTime() >= expiresAt.getTime()
    || expiresAt.getTime() - issuedAt.getTime() > 120000
  ) {
    throw invalidRequest("ActorAssertion validity window expired or exceeds 120000ms");
  }
  if (!Array.isArray(assertion.signatures) || assertion.signatures.length !== 1) {
    throw invalidRequest("ActorAssertion requires exactly one first-hop signature in this slice");
  }
  const compact = decodeCompact(assertion.signatures[0], generatedCatalog.actor_assertion_digest_domain);
  if (typeof compact.header.kid !== "string") throw invalidRequest("ActorAssertion kid is invalid");
  const publicJwk = options.trustView.getActorAssertionKey(compact.header.kid, {
    issuer: options.expectedIssuer,
    effectiveNow: options.effectiveNow,
  });
  verifyCompact(compact, publicJwk);
  if (Buffer.compare(Buffer.from(compact.payload), Buffer.from(canonicalize(normalize(body)))) !== 0) {
    throw new ContractError("integrity_error", "ActorAssertion signature payload is not the exact canonical assertion body");
  }
  const assertionDigest = domainDigest(generatedCatalog.actor_assertion_digest_domain, body);
  const reference: ActorAssertionReference = {
    actor_issuer: options.expectedIssuer,
    actor_issuer_key_thumbprint: thumbprint(publicJwk),
    assertion_digest: assertionDigest,
  };
  if (!THUMBPRINT.test(reference.actor_issuer_key_thumbprint) || !DIGEST.test(reference.assertion_digest)) {
    throw new ContractError("integrity_error", "ActorAssertion reference is not canonical");
  }
  if (!isRecord(body.actor)) throw invalidRequest("ActorAssertion actor must be an object");
  const facts = validateSchema(body.actor.execution_facts, "AssertionExecutionFacts");
  const execution = {
    schema: "omni.foundation.execution-context.v1",
    contract_version: generatedCatalog.contract_version,
    principal_digest: facts.principal_digest,
    session: structuredClone(facts.session),
    delegation: structuredClone(facts.delegation),
    assertion_reference: reference,
    identity_revision: facts.identity_revision,
    identity_epoch: facts.identity_epoch,
    extensions: structuredClone(facts.extensions),
  };
  validateExecutionContext(execution);
  const principal = validatePrincipal(body.actor.principal);
  const principalDigest = principalContextDigest(principal);
  const executionDigest = executionContextDigest(execution);
  const actorContext = {
    schema: "omni.foundation.actor-context.v1",
    contract_version: generatedCatalog.contract_version,
    principal,
    execution,
    principal_digest: principalDigest,
    execution_context_digest: executionDigest,
  };
  const actorMaterial = validateActorContext(actorContext);
  return {
    assertion,
    reference,
    principal,
    execution,
    actorContext,
    assertionDigest,
    executionDigest,
    actorContextDigest: actorMaterial.digest,
    verifiedKid: compact.header.kid,
  };
}

export function delegationBodyDigest(
  value: unknown,
  options: { readonly resourceAttributeTypes?: Readonly<Record<string, PolicyValueType>> | undefined } = {},
): string {
  const grant = validateSchema(value, "DelegationGrant");
  const [resourceConstraints, dataScope] = validateDelegationConstraints(
    grant.resource_constraints,
    grant.data_scope,
    grant.data_scope_digest,
    { resourceAttributeTypes: options.resourceAttributeTypes },
  );
  grant.resource_constraints = resourceConstraints;
  grant.data_scope = dataScope;
  const projection = grant.field_projection;
  if (projection === null) {
    if (grant.field_projection_digest !== null) {
      throw new ContractError("integrity_error", "null field projection requires a null digest");
    }
  } else if (grant.field_projection_digest !== fieldProjectionDigest(projection)) {
    throw new ContractError(
      "integrity_error",
      "field_projection_digest does not match the field projection",
    );
  }
  const body = Object.fromEntries(
    Object.entries(grant).filter(([key]) => key !== "grant_digest" && key !== "proofs"),
  );
  const digest = domainDigest(generatedCatalog.delegation_grant_digest_domain, body);
  if (grant.grant_digest !== digest) {
    throw new ContractError("integrity_error", "DelegationGrant grant_digest does not match its full body");
  }
  return digest;
}

export function delegationChainDigest(grantDigests: unknown): string {
  if (
    !Array.isArray(grantDigests)
    || grantDigests.length < 1
    || grantDigests.length > 33
    || grantDigests.some((digest) => typeof digest !== "string" || !DIGEST.test(digest))
  ) {
    throw invalidRequest("DelegationChain must contain 1..33 canonical grant digests");
  }
  return domainDigest(generatedCatalog.delegation_chain_digest_domain, grantDigests);
}

export function signDelegation(body: unknown, options: SignDelegationOptions): RecordValue {
  const value = cloneRecord(body, "DelegationGrant body");
  if (Object.hasOwn(value, "grant_digest") || Object.hasOwn(value, "proofs")) {
    throw invalidRequest("DelegationGrant signing input cannot contain grant_digest or proofs");
  }
  validateBody(value, "DelegationGrant", new Set(["grant_digest", "proofs"]));
  const [resourceConstraints, dataScope] = validateDelegationConstraints(
    value.resource_constraints,
    value.data_scope,
    value.data_scope_digest,
    { resourceAttributeTypes: options.resourceAttributeTypes },
  );
  value.resource_constraints = resourceConstraints;
  value.data_scope = dataScope;
  const grantDigest = domainDigest(generatedCatalog.delegation_grant_digest_domain, value);
  const proof = signCompact(
    value,
    options.privateKeyJwk,
    options.kid,
    options.typ,
    generatedCatalog.delegation_grant_digest_domain,
  );
  const grant = { ...structuredClone(value), grant_digest: grantDigest, proofs: [proof] };
  delegationBodyDigest(grant, { resourceAttributeTypes: options.resourceAttributeTypes });
  return grant;
}

function verifyGrantProofs(
  grant: RecordValue,
  trustView: DelegationProofTrustView,
  effectiveNow: Date,
  expectedSignerWorkloadId: string | undefined,
): void {
  if (!Array.isArray(grant.proofs) || grant.proofs.length < 1 || grant.proofs.length > 8) {
    throw invalidRequest("DelegationGrant requires 1..8 proofs");
  }
  const body = Object.fromEntries(
    Object.entries(grant).filter(([key]) => key !== "grant_digest" && key !== "proofs"),
  );
  const expectedPayload = Buffer.from(canonicalize(normalize(body)));
  const kids = new Set<string>();
  const signerPrincipals = new Set<string>();
  for (const proof of grant.proofs) {
    const decoded = decodeCompact(proof, generatedCatalog.delegation_grant_digest_domain);
    const kid = decoded.header.kid;
    if (typeof kid !== "string" || kids.has(kid)) throw invalidRequest("DelegationGrant proof kids must be unique");
    kids.add(kid);
    const [publicJwk, signerPrincipal, signerWorkloadId] = trustView.getDelegationProofKey(kid, {
      issuer: stringField(grant, "issuer"),
      effectiveNow,
    });
    if (
      typeof signerPrincipal !== "string"
      || !DIGEST.test(signerPrincipal)
      || typeof signerWorkloadId !== "string"
      || !ID.test(signerWorkloadId)
    ) {
      throw invalidRequest(
        "Delegation proof trust must return a canonical principal digest and exact workload ID",
      );
    }
    if (expectedSignerWorkloadId !== undefined && signerWorkloadId !== expectedSignerWorkloadId) {
      throw new ContractError(
        "integrity_error",
        "DelegationGrant proof signer workload does not match the parent delegate",
      );
    }
    verifyCompact(decoded, publicJwk);
    if (Buffer.compare(Buffer.from(decoded.payload), expectedPayload) !== 0) {
      throw new ContractError("integrity_error", "DelegationGrant proof does not cover the exact grant body");
    }
    signerPrincipals.add(signerPrincipal);
  }
  if (signerPrincipals.size !== 1 || !signerPrincipals.has(grant.grantor_principal_digest as string)) {
    throw new ContractError(
      "integrity_error",
      "DelegationGrant proof signer does not match grantor principal",
    );
  }
}

function sortedStringSet(value: unknown, label: string): Set<string> {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
    throw invalidRequest(`${label} must be a string array`);
  }
  return new Set(value);
}

function stringField(value: RecordValue, field: string): string {
  const item = value[field];
  if (typeof item !== "string") throw invalidRequest(`${field} must be a string`);
  return item;
}

export function validateDelegationChain(
  value: unknown,
  options: ValidateDelegationChainOptions,
): DelegationChainValidation {
  if (!Array.isArray(value) || value.length < 1 || value.length > 33) {
    throw invalidRequest("DelegationChain must contain 1..33 grants");
  }
  const audiences = expectedAudiences(options.expectedAudiences, "expectedAudiences");
  if (!(options.effectiveNow instanceof Date) || !Number.isFinite(options.effectiveNow.getTime())) {
    throw invalidRequest("effectiveNow must be a valid Date");
  }
  const parsed: RecordValue[] = [];
  const digests: string[] = [];
  const ids = new Set<string>();
  for (let index = 0; index < value.length; index += 1) {
    const grant = validateSchema(value[index], "DelegationGrant");
    const digest = delegationBodyDigest(grant, {
      resourceAttributeTypes: options.resourceAttributeTypes,
    });
    verifyGrantProofs(
      grant,
      options.trustView,
      options.effectiveNow,
      index === 0 ? undefined : stringField(parsed[index - 1]!, "delegate_workload_id"),
    );
    const delegationId = stringField(grant, "delegation_id");
    if (ids.has(delegationId)) throw invalidRequest("DelegationChain contains a cycle or duplicate delegation id");
    ids.add(delegationId);
    if (index === 0 && grant.parent_delegation_id !== null) {
      throw invalidRequest("DelegationChain root parent must be null");
    }
    if (index > 0 && grant.parent_delegation_id !== parsed[index - 1]?.delegation_id) {
      throw invalidRequest("DelegationChain parent link is broken");
    }
    if (index > 0 && parsed[index - 1]?.delegate_workload_id === grant.delegate_workload_id) {
      throw invalidRequest("DelegationChain hop must delegate to a different workload");
    }
    if (
      index > 0
      && (grant.tenant_id !== parsed[0]?.tenant_id || grant.caller_id !== parsed[0]?.caller_id)
    ) {
      throw invalidRequest("DelegationChain cannot change tenant or caller");
    }
    const audience = sortedStringSet(grant.audience, "DelegationGrant audience");
    for (const expectedAudience of audiences) {
      if (!audience.has(expectedAudience)) {
        throw new ContractError("integrity_error", "DelegationGrant audience does not match the current receiver");
      }
    }
    const notBefore = parseTime(grant.not_before);
    const expiresAt = parseTime(grant.expires_at);
    if (notBefore.getTime() > options.effectiveNow.getTime() || options.effectiveNow.getTime() >= expiresAt.getTime()) {
      throw invalidRequest("DelegationGrant is outside its validity window");
    }
    if (
      typeof grant.max_remaining_depth !== "number"
      || !Number.isInteger(grant.max_remaining_depth)
    ) {
      throw invalidRequest("DelegationGrant max_remaining_depth must be an integer");
    }
    const parentGrant = index === 0 ? null : parsed[index - 1]!;
    const [resourceConstraints, dataScope] = validateDelegationConstraints(
      grant.resource_constraints,
      grant.data_scope,
      grant.data_scope_digest,
      {
        parentResourceConstraints: parentGrant?.resource_constraints,
        parentDataScope: parentGrant?.data_scope,
        resourceAttributeTypes: options.resourceAttributeTypes,
      },
    );
    grant.resource_constraints = resourceConstraints;
    grant.data_scope = dataScope;
    const principalBinding = (principalDigest: string): RecordValue => {
      const candidate = options.principalBindings[principalDigest];
      if (
        !isRecord(candidate)
        || Object.keys(candidate).length !== 2
        || !Object.hasOwn(candidate, "actor_kind")
        || !Object.hasOwn(candidate, "end_user_binding_digest")
        || (candidate.actor_kind !== "CALLER_ONLY" && candidate.actor_kind !== "END_USER")
      ) {
        throw invalidRequest("every DelegationGrant principal endpoint requires a verified binding");
      }
      if (candidate.actor_kind === "END_USER") {
        if (
          typeof candidate.end_user_binding_digest !== "string"
          || !DIGEST.test(candidate.end_user_binding_digest)
        ) {
          throw invalidRequest("END_USER binding digest is not canonical SHA-256");
        }
      } else if (candidate.end_user_binding_digest !== null) {
        throw invalidRequest("CALLER_ONLY delegation cannot add an end user");
      }
      return candidate;
    };
    const grantorBinding = principalBinding(stringField(grant, "grantor_principal_digest"));
    const binding = principalBinding(stringField(grant, "delegate_principal_digest"));
    if (
      binding.actor_kind !== grantorBinding.actor_kind
      || binding.end_user_binding_digest !== grantorBinding.end_user_binding_digest
    ) {
      throw invalidRequest("DelegationGrant cannot add or replace the end user");
    }
    if (index > 0) {
      const parent = parsed[index - 1]!;
      const parentDigest = stringField(parent, "delegate_principal_digest");
      const parentBinding = principalBinding(parentDigest);
      if (
        binding.actor_kind !== parentBinding.actor_kind
        || binding.end_user_binding_digest !== parentBinding.end_user_binding_digest
      ) {
        throw invalidRequest("DelegationGrant cannot add or replace the end user");
      }
      const actions = sortedStringSet(grant.allowed_actions, "allowed_actions");
      const parentActions = sortedStringSet(parent.allowed_actions, "allowed_actions");
      if ([...actions].some((item) => !parentActions.has(item))) {
        throw invalidRequest("DelegationGrant cannot expand actions");
      }
      const resources = sortedStringSet(grant.allowed_resource_types, "allowed_resource_types");
      const parentResources = sortedStringSet(parent.allowed_resource_types, "allowed_resource_types");
      if ([...resources].some((item) => !parentResources.has(item))) {
        throw invalidRequest("DelegationGrant cannot expand resource types");
      }
      const parentAudience = sortedStringSet(parent.audience, "audience");
      if ([...audience].some((item) => !parentAudience.has(item))) {
        throw invalidRequest("DelegationGrant cannot expand audience");
      }
      if ((grant.max_remaining_depth as number) >= (parent.max_remaining_depth as number)) {
        throw invalidRequest("DelegationGrant depth must strictly decrease");
      }
      if (notBefore.getTime() < parseTime(parent.not_before).getTime() || expiresAt.getTime() > parseTime(parent.expires_at).getTime()) {
        throw invalidRequest("DelegationGrant cannot extend its parent validity window");
      }
      if (grant.grantor_principal_digest !== parent.delegate_principal_digest) {
        throw invalidRequest("DelegationGrant child grantor must be the parent delegate");
      }
      const childFields = grant.field_projection === null
        ? new Set<string>()
        : sortedStringSet((grant.field_projection as RecordValue).fields, "field_projection.fields");
      const parentFieldProjection = parent.field_projection as RecordValue | null;
      if (parentFieldProjection !== null && grant.field_projection === null) {
        throw invalidRequest("DelegationGrant cannot remove a parent field projection");
      }
      const parentFields = parentFieldProjection === null
        ? null
        : sortedStringSet(parentFieldProjection.fields, "field_projection.fields");
      if (parentFields !== null && [...childFields].some((item) => !parentFields.has(item))) {
        throw invalidRequest("DelegationGrant cannot expand field projection");
      }
    }
    parsed.push(grant);
    digests.push(digest);
  }

  const stateIds = new Set<string>();
  const refs: RecordValue[] = [];
  const revoked = new Set(options.revokedDelegationIds ?? []);
  for (const state of options.currentStates) {
    if (!isRecord(state)) throw invalidRequest("current delegation state must be an object");
    const keys = Object.keys(state).sort();
    if (keys.join("\0") !== ["delegation_id", "delegation_revision", "state"].sort().join("\0")) {
      throw invalidRequest("current delegation state must be a closed three-field reference");
    }
    const stateId = stringField(state, "delegation_id");
    const revision = state.delegation_revision;
    if (
      typeof revision !== "string"
      || !/^(?:0|[1-9][0-9]*)$/.test(revision)
      || BigInt(revision) > 18446744073709551615n
    ) {
      throw invalidRequest("current delegation revision is invalid");
    }
    if (stateIds.has(stateId)) throw invalidRequest("current delegation states contain duplicates");
    if (!["ACTIVE", "REVOKED", "DISABLED"].includes(String(state.state))) {
      throw invalidRequest("current delegation state is invalid");
    }
    if (state.state !== "ACTIVE" || revoked.has(stateId)) {
      throw new ContractError("forbidden", "DelegationChain contains a revoked or inactive hop");
    }
    stateIds.add(stateId);
    refs.push(structuredClone(state));
  }
  if (stateIds.size !== ids.size || [...stateIds].some((id) => !ids.has(id))) {
    throw invalidRequest("current delegation states do not cover exactly the chain");
  }
  const expectedOrder = parsed.map((grant) => stringField(grant, "delegation_id"));
  if (refs.some((ref, index) => ref.delegation_id !== expectedOrder[index])) {
    throw invalidRequest("current delegation states must preserve root-to-leaf order");
  }
  const chainDigest = delegationChainDigest(digests);
  const projection: DelegationChainProjection = {
    root_delegation_id: stringField(parsed[0]!, "delegation_id"),
    leaf_delegation_id: stringField(parsed.at(-1)!, "delegation_id"),
    leaf_grant_digest: digests.at(-1)!,
    remaining_depth: parsed.at(-1)!.max_remaining_depth as number,
    chain_digest: chainDigest,
    chain_refs: refs,
  };
  return {
    grants: parsed,
    projection,
    canonical: canonicalize(digests),
    digest: chainDigest,
  };
}
