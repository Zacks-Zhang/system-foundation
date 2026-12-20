import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { Ajv2020 } from "ajv/dist/2020.js";
import type { ValidateFunction } from "ajv";
import addFormatsModule from "ajv-formats";

import { generatedCatalog, schemasByTitle } from "./_generated/index.js";
import type { ErrorCode } from "./_generated/index.js";
import { ContractError, invalidRequest } from "./errors.js";
import { canonicalize } from "./json.js";
import { manifestDigest } from "./manifest.js";
import { executePolicyOperation } from "./policy.js";
import { parseJson } from "./raw.js";
import { descriptorDigest, validateCompactShape } from "./semantics.js";

/** Trust / Identity / Registration / Snapshot semantics for Contract 1.0 (Wire 6.2-6.6). */

type RecordValue = Record<string, unknown>;
type SnapshotSchemaTitle =
  | "AttestationRequest"
  | "BootstrapRequest"
  | "IdentitySnapshot"
  | "Manifest"
  | "MicrofrontendDescriptor"
  | "PolicyAttestation"
  | "PolicyScope"
  | "RegistrationSnapshot"
  | "Revocation"
  | "RevocationPage"
  | "RootRotationProof"
  | "SnapshotContent"
  | "SnapshotHead"
  | "TrustBundle"
  | "WorkloadRegistrationDescriptor";

export const TRUST_BUNDLE_DOMAIN = "omni.foundation.trust-bundle.v1";
export const POLICY_BUNDLE_DOMAIN = "omni.foundation.policy-bundle.v1";
export const TRUST_ROOT_PIN_DOMAIN = "omni.foundation.trust-root-pin.v1";
export const ROOT_ROTATION_DOMAIN = "omni.foundation.root-rotation-proof.v1";
export const BOOTSTRAP_REQUEST_DOMAIN = "omni.foundation.bootstrap-request.v1";
export const IDENTITY_SNAPSHOT_DOMAIN = "omni.foundation.identity-snapshot.v1";
export const ORG_UNIT_RECORD_DOMAIN = "omni.foundation.org-unit-record.v1";
export const REVOCATION_DOMAIN = "omni.foundation.revocation.v1";
export const REVOCATION_PAGE_DOMAIN = "omni.foundation.revocation-page.v1";
export const REGISTRATION_SNAPSHOT_DOMAIN = "omni.foundation.registration-snapshot.v1";
export const REGISTRATION_COVERAGE_DOMAIN = "omni.foundation.registration-coverage.v1";
export const SNAPSHOT_HEAD_DOMAIN = "omni.foundation.snapshot-head.v1";
export const SNAPSHOT_CONTENT_DOMAIN = "omni.foundation.snapshot-content.v1";
export const ATTESTATION_REQUEST_DOMAIN = "omni.foundation.attestation-request.v1";
export const POLICY_ATTESTATION_DOMAIN = "omni.foundation.policy-attestation.v1";

const TRUST_BUNDLE_TYP = "omni-trust-bundle+jws";
const POLICY_BUNDLE_TYP = "omni-policy-bundle+jws";
const IDENTITY_SNAPSHOT_TYP = "omni-identity-snapshot+jws";
const REVOCATION_TYP = "omni-revocation+jws";
const REVOCATION_PAGE_TYP = "omni-revocation-page+jws";
const REGISTRATION_SNAPSHOT_TYP = "omni-registration-snapshot+jws";
const SNAPSHOT_HEAD_TYP = "omni-snapshot-head+jws";
const POLICY_ATTESTATION_TYP = "omni-policy-attestation+jws";
const ROTATION_POSSESSION_TYP = "omni-root-rotation-possession+jws";
const ROTATION_APPROVAL_TYP = "omni-root-rotation-approval+jws";

const ROOT_USAGES = new Set(["CONTENT", "ATTESTATION", "FENCE_ATTESTATION", "WORKLOAD", "ACTOR", "APPROVAL", "RESTORE"]);
const PIN_FIELDS = ["trust_domain", "root_id", "min_root_revision", "root_digest", "public_key_jwk", "public_key_thumbprint"];
const SNAPSHOT_CONTENT_FIELDS = ["policy_bundle", "trust_bundle", "identity_snapshot", "registration_snapshot", "revocation_page"];
const COMPONENT_DIGEST_FIELDS = ["policy_bundle_digest", "trust_bundle_digest", "identity_snapshot_digest", "registration_snapshot_digest", "revocation_page_digest"];
const COVERAGE_FIELDS = ["requesting_workload_id", "required_subjects_digest", "policy_manifest_count", "workload_count", "portal_view_count"];
const PERSISTED_STATE_FIELDS = ["highest_policy_revision", "highest_policy_head_revision", "highest_identity_revision", "highest_identity_epoch", "highest_trust_revision", "highest_registration_revision", "highest_revocation_cursor", "highest_revocation_digest"];
const DIGEST_ADDRESSED_SUBJECTS = new Set(["MANIFEST", "WORKLOAD", "MICROFRONTEND"]);
const REGISTRATION_DESCRIPTOR_TYPES: Record<string, string> = {
  MANIFEST: "Manifest",
  WORKLOAD: "WorkloadRegistrationDescriptor",
  MICROFRONTEND: "MicrofrontendDescriptor",
};
const UTC_TIME = /^(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;
const DIGEST = /^(?!.*[\r\n])sha256:[0-9a-f]{64}$/;
const THUMBPRINT = /^[A-Za-z0-9_-]{43}$/;
const ID = /^[a-z][a-z0-9_-]{0,127}$/;
const REVISION = /^(?:0|[1-9][0-9]{0,19})$/;
const CURSOR = /^rev:(global|tenant:[a-z][a-z0-9-]{0,55}|caller:[a-z][a-z0-9-]{0,55}:[a-z][a-z0-9_-]{0,127}):([1-9][0-9]*)$/;
const UINT64_MAX = 18446744073709551615n;
const FUTURE_SKEW_MS = 5000;
const REVOCATION_EFFECTIVE_AT_SKEW_MS = 5000;
const JWS_HEADER_FIELDS = new Set(["alg", "kid", "typ", "contract_version", "digest_domain"]);
const FORBIDDEN_HEADER_FIELDS = new Set(["jku", "x5u", "jwk", "crit", "b64"]);
const DESCRIPTOR_PREIMAGE_FIELDS = ["schema", "contract_version", "workload_id", "registration_revision", "manifest_digest", "workload_key_thumbprint"] as const;
const encoder = new TextEncoder();

export interface SnapshotMaterial {
  readonly canonical: Uint8Array | null;
  readonly digest: string | null;
  readonly verifiedKid: string | null;
  readonly nextCursor: string | null;
}

export interface SnapshotLoad {
  readonly canonical: Uint8Array;
  readonly digest: string;
  readonly head: RecordValue;
  readonly revocationCursor: string;
  readonly gap: boolean;
}

export const SNAPSHOT_OPERATIONS: ReadonlySet<string> = new Set([
  "trust_root_digest", "trust_bundle_validate", "bootstrap_pin_validate", "bootstrap_request_digest",
  "attestation_request_digest", "root_rotation_verify", "identity_org_unit_match", "identity_snapshot_validate",
  "revocation_validate", "revocation_page_apply", "registration_coverage_digest", "registration_snapshot_validate",
  "snapshot_content_digest", "snapshot_head_validate", "policy_attestation_validate", "snapshot_load",
]);

function isRecord(value: unknown): value is RecordValue {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(code: ErrorCode, message: string): ContractError {
  return new ContractError(code, message);
}

function sameBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

function same(left: unknown, right: unknown): boolean {
  return sameBytes(canonicalize(left), canonicalize(right));
}

function without(value: RecordValue, ...keys: string[]): RecordValue {
  return Object.fromEntries(Object.entries(value).filter(([key]) => !keys.includes(key)));
}

function domainDigest(domain: string, value: unknown): string {
  const domainBytes = utf8ToBytes(domain);
  const canonical = canonicalize(value);
  const input = new Uint8Array(domainBytes.length + 1 + canonical.length);
  input.set(domainBytes);
  input[domainBytes.length] = 0;
  input.set(canonical, domainBytes.length + 1);
  return `sha256:${bytesToHex(sha256(input))}`;
}

const ajv = new Ajv2020({ allErrors: true, ownProperties: true, strict: true, strictRequired: false, validateFormats: true });
addFormatsModule.default(ajv);
for (const keyword of ["x-bounded-map", "x-catalog-digest", "x-contract-version", "x-deduplicate-before-digest", "x-revision-max", "x-source-id", "x-unordered"]) {
  ajv.addKeyword({ keyword, code: () => undefined });
}
const validatorCache = new Map<string, ValidateFunction>();

function validate(value: unknown, title: SnapshotSchemaTitle): RecordValue {
  const parsed = value instanceof Uint8Array ? parseJson(value) : value;
  if (!isRecord(parsed)) throw invalidRequest(`${title} must be an object`);
  let validator = validatorCache.get(title);
  if (validator === undefined) {
    const schema: unknown = schemasByTitle[title];
    if (!isRecord(schema)) throw invalidRequest(`generated schema is missing: ${title}`);
    validator = ajv.compile(schema);
    validatorCache.set(title, validator);
  }
  if (!validator(parsed)) {
    const location = validator.errors?.[0]?.instancePath || "<root>";
    throw invalidRequest(`${title} validation failed at ${location}`);
  }
  return parsed;
}

function checkDigest(value: unknown, label: string): string {
  if (typeof value !== "string" || !DIGEST.test(value)) throw invalidRequest(`${label} is not a sha256 digest`);
  return value;
}

function revision(value: unknown, label: string): bigint {
  if (typeof value !== "string" || !REVISION.test(value) || BigInt(value) > UINT64_MAX) {
    throw invalidRequest(`${label} is outside the canonical uint64 string grammar`);
  }
  return BigInt(value);
}

export function parseSnapshotTime(value: unknown, label = "time"): Date {
  if (typeof value !== "string" || !UTC_TIME.test(value)) {
    throw invalidRequest(`${label} must use YYYY-MM-DDTHH:mm:ss.sssZ`);
  }
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value) {
    throw invalidRequest(`${label} is outside the representable UTC calendar`);
  }
  return parsed;
}

function encodeBase64url(value: Uint8Array): string {
  let text = "";
  for (const byte of value) text += String.fromCharCode(byte);
  return Buffer.from(text, "binary").toString("base64url");
}

function decodeBase64url(segment: string, label: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(segment) || segment.length % 4 === 1) throw invalidRequest(`${label} is not canonical base64url`);
  const decoded = Buffer.from(segment, "base64url");
  if (encodeBase64url(new Uint8Array(decoded)) !== segment) throw invalidRequest(`${label} is not canonical base64url`);
  return new Uint8Array(decoded);
}

function publicKeyBytes(value: unknown): Uint8Array {
  if (!isRecord(value) || Object.keys(value).length !== 3 || value.kty !== "OKP" || value.crv !== "Ed25519" || typeof value.x !== "string") {
    throw invalidRequest("trust key must be a closed three-member Ed25519 OKP JWK");
  }
  const raw = decodeBase64url(value.x, "public JWK x");
  if (raw.length !== 32) throw invalidRequest("Ed25519 public key must contain 32 bytes");
  return raw;
}

function thumbprint(publicJwk: unknown): string {
  const key = publicKeyBytes(publicJwk);
  return encodeBase64url(sha256(canonicalize({ crv: "Ed25519", kty: "OKP", x: encodeBase64url(key) })));
}

function cursor(value: unknown, label = "cursor"): { scopeKey: string; sequence: bigint } {
  if (typeof value !== "string") throw invalidRequest(`${label} is not a canonical rev:<scope_key>:<sequence> cursor`);
  const match = CURSOR.exec(value);
  if (match === null || match[1] === undefined || match[2] === undefined) {
    throw invalidRequest(`${label} is not a canonical rev:<scope_key>:<sequence> cursor`);
  }
  return { scopeKey: match[1], sequence: BigInt(match[2]) };
}

function scopeKey(scope: RecordValue): string {
  return String(scope.scope_key);
}

function requireValidScope(scope: RecordValue): RecordValue {
  const kind = scope.scope_type;
  const tenant = scope.tenant_id;
  const caller = scope.caller_id;
  if (kind === "GLOBAL") {
    if (tenant !== null || caller !== null || scope.scope_key !== "global") {
      throw invalidRequest("GLOBAL PolicyScope fields and scope_key are inconsistent");
    }
  } else if (kind === "TENANT") {
    if (typeof tenant !== "string" || caller !== null || scope.scope_key !== `tenant:${tenant}`) {
      throw invalidRequest("TENANT PolicyScope fields and scope_key are inconsistent");
    }
  } else if (kind === "CALLER") {
    if (typeof tenant !== "string" || typeof caller !== "string" || scope.scope_key !== `caller:${tenant}:${caller}`) {
      throw invalidRequest("CALLER PolicyScope fields and scope_key are inconsistent");
    }
  } else {
    throw invalidRequest("PolicyScope type is not supported");
  }
  return scope;
}

function unique(values: unknown, key: string, label: string): Map<string, RecordValue> {
  if (!Array.isArray(values)) throw invalidRequest(`${label} must be an array`);
  const seen = new Map<string, RecordValue>();
  for (const item of values) {
    if (!isRecord(item) || typeof item[key] !== "string") throw invalidRequest(`${label} entries must carry a string ${key}`);
    if (seen.has(item[key])) throw fail("integrity_error", `duplicate ${label} ${key}: ${String(item[key])}`);
    seen.set(item[key], item);
  }
  return seen;
}

function window(now: Date, notBefore: unknown, validUntil: unknown, label: string, code: ErrorCode = "snapshot_stale"): void {
  const start = parseSnapshotTime(notBefore, `${label} not_before`);
  const end = parseSnapshotTime(validUntil, `${label} valid_until`);
  if (start >= end) throw fail("integrity_error", `${label} validity window is empty`);
  if (now < start || now >= end) throw fail(code, `${label} is outside its validity window at effective_now`);
}

function checkAge(now: Date, issuedAt: unknown, maxStaleMs: unknown, label: string): void {
  const issued = parseSnapshotTime(issuedAt, `${label} issued_at`);
  if (issued > now && issued.getTime() - now.getTime() > FUTURE_SKEW_MS) {
    throw fail("snapshot_stale", `${label} issued_at is in the future`);
  }
  const age = Math.max(0, now.getTime() - issued.getTime());
  if (typeof maxStaleMs !== "number" || !Number.isInteger(maxStaleMs) || maxStaleMs < 0) {
    throw invalidRequest(`${label} max_stale_ms must be a non-negative integer`);
  }
  if (age >= maxStaleMs) throw fail("snapshot_stale", `${label} exceeds max_stale_ms at effective_now`);
}

// ---- JWS ---------------------------------------------------------------------
function parseHeader(segment: string): RecordValue {
  let header: unknown;
  try {
    header = parseJson(decodeBase64url(segment, "protected header"));
  } catch (error) {
    if (error instanceof ContractError && error.error_code !== "invalid_request") throw error;
    throw invalidRequest("JWS protected header is not canonical JSON");
  }
  if (!isRecord(header)) throw invalidRequest("JWS protected header must be an object");
  return header;
}

export function verifyCompactJws(
  signature: unknown,
  options: { payload: Uint8Array; domain: string; typ: string; kid: string; publicJwk: unknown; extra?: RecordValue },
): void {
  const { payload, domain, typ, kid, publicJwk, extra = {} } = options;
  if (typeof signature !== "string" || signature.split(".").length !== 3) {
    throw invalidRequest("signature is not three-segment compact base64url");
  }
  validateCompactShape(signature);
  const [headerSegment, payloadSegment, signatureSegment] = signature.split(".") as [string, string, string];
  const header = parseHeader(headerSegment);
  const required = new Set([...JWS_HEADER_FIELDS, ...Object.keys(extra)]);
  if (Object.keys(header).length !== required.size || Object.keys(header).some((key) => !required.has(key) || FORBIDDEN_HEADER_FIELDS.has(key))) {
    throw fail("unauthenticated", "JWS protected header members are not the allowlisted closed set");
  }
  if (header.alg !== "EdDSA" || header.contract_version !== "1.0" || header.digest_domain !== domain) {
    throw fail("unauthenticated", "JWS alg/contract_version/digest_domain is not allowlisted");
  }
  if (header.typ !== typ || header.kid !== kid) {
    throw fail("unauthenticated", "JWS typ/kid does not match the signing purpose");
  }
  for (const [key, expected] of Object.entries(extra)) {
    if (!same(header[key], expected)) throw fail("unauthenticated", `JWS protected header ${key} does not match the signed object`);
  }
  if (!sameBytes(decodeBase64url(payloadSegment, "payload"), payload)) {
    throw fail("integrity_error", "JWS payload is not the canonical digest preimage");
  }
  const signatureBytes = decodeBase64url(signatureSegment, "signature");
  if (signatureBytes.length !== 64) throw fail("unauthenticated", "Ed25519 signature must contain 64 bytes");
  const verified = ed25519.verify(signatureBytes, encoder.encode(`${headerSegment}.${payloadSegment}`), publicKeyBytes(publicJwk), { zip215: false });
  if (!verified) throw fail("unauthenticated", "Ed25519 Compact JWS signature mismatch");
}

// ---- trust -------------------------------------------------------------------
export function trustRootDigest(value: unknown): string {
  if (!isRecord(value) || Object.keys(value).length !== 4 || !("trust_domain" in value) || !("root_id" in value) || !("usages" in value) || !("public_key_jwk" in value)) {
    throw invalidRequest("trust root digest preimage must be the closed four-member descriptor");
  }
  if (typeof value.trust_domain !== "string" || !ID.test(value.trust_domain)) throw invalidRequest("trust_domain is not an id");
  if (typeof value.root_id !== "string" || !ID.test(value.root_id)) throw invalidRequest("root_id is not an id");
  const usages = value.usages;
  if (!Array.isArray(usages) || usages.length === 0 || new Set(usages).size !== usages.length || usages.some((item) => typeof item !== "string" || !ROOT_USAGES.has(item))) {
    throw invalidRequest("root usages must be a non-empty unique subset of the allowlist");
  }
  publicKeyBytes(value.public_key_jwk);
  return domainDigest(TRUST_ROOT_PIN_DOMAIN, value);
}

function checkRoot(root: RecordValue, trustDomain: string): void {
  revision(root.root_revision, "root_revision");
  const recomputed = trustRootDigest({ trust_domain: trustDomain, root_id: root.root_id, usages: root.usages, public_key_jwk: root.public_key_jwk });
  if (recomputed !== root.root_digest) throw fail("integrity_error", "root_digest does not match the trust-root-pin preimage");
}

function resolveKey(kid: unknown, usage: string, keys: readonly RecordValue[], roots: Map<string, RecordValue>, now: Date): RecordValue {
  if (typeof kid !== "string") throw fail("unauthenticated", "JWS kid is not a string");
  const matches = keys.filter((key) => key.kid === kid);
  if (matches.length !== 1) throw fail("unauthenticated", `JWS kid ${kid} does not resolve to exactly one trust key`);
  const key = matches[0]!;
  const root = roots.get(String(key.root_id));
  const keyUsages = key.usages;
  if (root === undefined || !Array.isArray(keyUsages) || !keyUsages.includes(usage) || !Array.isArray(root.usages) || !root.usages.includes(usage)) {
    throw fail("unauthenticated", `trust key ${kid} is not authorized for ${usage}`);
  }
  if (usage === "ATTESTATION" && (keyUsages.length !== 1 || keyUsages[0] !== "ATTESTATION")) {
    throw fail("unauthenticated", `trust key ${kid} is not dedicated to ATTESTATION`);
  }
  if (key.state !== "ACTIVE" || root.state === "REVOKED") throw fail("unauthenticated", `trust key ${kid} or its root is not active`);
  window(now, key.not_before, key.valid_until, `key ${kid}`, "unauthenticated");
  return key;
}

function verifyBundleSignatures(
  signatures: unknown,
  options: { payload: Uint8Array; domain: string; typ: string; usage: string; keys: readonly RecordValue[]; roots: Map<string, RecordValue>; now: Date; extra?: RecordValue },
): string {
  const { payload, domain, typ, usage, keys, roots, now, extra } = options;
  if (!Array.isArray(signatures) || signatures.length === 0) throw fail("unauthenticated", "at least one content signature is required");
  const failures: string[] = [];
  for (const signature of signatures) {
    try {
      if (typeof signature !== "string" || signature.split(".").length !== 3) throw fail("unauthenticated", "signature is not compact");
      const kid = parseHeader(signature.split(".")[0]!).kid;
      const key = resolveKey(kid, usage, keys, roots, now);
      verifyCompactJws(signature, { payload, domain, typ, kid: String(kid), publicJwk: key.public_key_jwk, ...(extra === undefined ? {} : { extra }) });
      return String(kid);
    } catch (error) {
      if (!(error instanceof ContractError) || (error.error_code !== "unauthenticated" && error.error_code !== "integrity_error")) throw error;
      failures.push(error.message);
    }
  }
  throw fail("unauthenticated", `no trust key verified the signature: ${failures.join("; ")}`);
}

function verifyRotationProof(proof: RecordValue, roots: Map<string, RecordValue>, oldRoot?: RecordValue, newRoot?: RecordValue): void {
  validate(proof, "RootRotationProof");
  const body = without(proof, "new_root_possession_proof", "old_root_signature", "rotation_digest");
  if (domainDigest(ROOT_ROTATION_DOMAIN, body) !== proof.rotation_digest) throw fail("integrity_error", "rotation_digest does not match the rotation preimage");
  if (revision(proof.new_root_revision, "new_root_revision") <= revision(proof.old_root_revision, "old_root_revision")) {
    throw fail("integrity_error", "root rotation must strictly advance root_revision");
  }
  const old = oldRoot ?? roots.get(String(proof.old_root_id));
  const next = newRoot ?? roots.get(String(proof.new_root_id));
  if (old === undefined || next === undefined) throw fail("unauthenticated", "rotation proof references an unknown root");
  if (old.root_digest !== proof.old_root_digest || next.root_digest !== proof.new_root_digest) {
    throw fail("integrity_error", "rotation proof digests do not match the referenced roots");
  }
  if (revision(next.root_revision, "root_revision") !== revision(proof.new_root_revision, "new_root_revision")) {
    throw fail("integrity_error", "rotation new_root_revision differs from the referenced root");
  }
  if (revision(proof.old_root_revision, "old_root_revision") !== revision(old.root_revision, "old_root_revision")) {
    throw fail("integrity_error", "rotation old_root_revision differs from the referenced root");
  }
  const payload = canonicalize({ ...body, rotation_digest: proof.rotation_digest });
  const extra = { rotation_digest: proof.rotation_digest };
  verifyCompactJws(proof.new_root_possession_proof, { payload, domain: ROOT_ROTATION_DOMAIN, typ: ROTATION_POSSESSION_TYP, kid: String(proof.new_root_id), publicJwk: next.public_key_jwk, extra });
  verifyCompactJws(proof.old_root_signature, { payload, domain: ROOT_ROTATION_DOMAIN, typ: ROTATION_APPROVAL_TYP, kid: String(proof.old_root_id), publicJwk: old.public_key_jwk, extra });
}

export function verifyRootRotation(value: unknown, options: { oldRootPublicJwk: unknown; newRootPublicJwk: unknown; effectiveNow: Date }): SnapshotMaterial {
  const proof = validate(value, "RootRotationProof");
  const oldPublic = publicKeyBytes(options.oldRootPublicJwk);
  const newPublic = publicKeyBytes(options.newRootPublicJwk);
  const body = without(proof, "new_root_possession_proof", "old_root_signature", "rotation_digest");
  if (domainDigest(ROOT_ROTATION_DOMAIN, body) !== proof.rotation_digest) throw fail("integrity_error", "rotation_digest does not match the rotation preimage");
  if (revision(proof.new_root_revision, "new_root_revision") <= revision(proof.old_root_revision, "old_root_revision")) {
    throw fail("integrity_error", "root rotation must strictly advance root_revision");
  }
  const payload = canonicalize({ ...body, rotation_digest: proof.rotation_digest });
  const extra = { rotation_digest: proof.rotation_digest };
  verifyCompactJws(proof.new_root_possession_proof, { payload, domain: ROOT_ROTATION_DOMAIN, typ: ROTATION_POSSESSION_TYP, kid: String(proof.new_root_id), publicJwk: { kty: "OKP", crv: "Ed25519", x: encodeBase64url(newPublic) }, extra });
  verifyCompactJws(proof.old_root_signature, { payload, domain: ROOT_ROTATION_DOMAIN, typ: ROTATION_APPROVAL_TYP, kid: String(proof.old_root_id), publicJwk: { kty: "OKP", crv: "Ed25519", x: encodeBase64url(oldPublic) }, extra });
  return { canonical: canonicalize(body), digest: String(proof.rotation_digest), verifiedKid: String(proof.new_root_id), nextCursor: null };
}

export function validateTrustBundle(value: unknown, options: { effectiveNow: Date }): SnapshotMaterial {
  const bundle = validate(value, "TrustBundle");
  const now = options.effectiveNow;
  if ((bundle.trust_scope === "TENANT") !== (bundle.tenant_id !== null)) throw invalidRequest("TENANT trust scope requires tenant_id and GLOBAL requires null");
  const roots = unique(bundle.roots, "root_id", "root");
  for (const root of bundle.roots as RecordValue[]) {
    checkRoot(root, String(bundle.trust_domain));
    window(now, root.not_before, root.valid_until, `root ${String(root.root_id)}`);
  }
  const keys = (bundle.keys as RecordValue[]).slice();
  unique(bundle.keys, "kid", "signing key");
  for (const key of keys) {
    const root = roots.get(String(key.root_id));
    if (root === undefined) throw fail("integrity_error", `signing key ${String(key.kid)} references a missing root`);
    if (!Array.isArray(key.usages) || !Array.isArray(root.usages) || !key.usages.every((usage) => (root.usages as unknown[]).includes(usage))) {
      throw fail("integrity_error", `signing key ${String(key.kid)} usages exceed its root`);
    }
    revision(key.key_revision, "key_revision");
    window(now, key.not_before, key.valid_until, `key ${String(key.kid)}`);
  }
  unique(bundle.issuer_trusts, "issuer", "issuer trust");
  for (const proof of bundle.root_rotation_proofs as RecordValue[]) verifyRotationProof(proof, roots);
  const body = without(bundle, "content_digest", "content_signatures");
  if (domainDigest(TRUST_BUNDLE_DOMAIN, body) !== bundle.content_digest) throw fail("integrity_error", "content_digest does not match the TrustBundle preimage");
  const payload = canonicalize(body);
  const verifiedKid = verifyBundleSignatures(bundle.content_signatures, { payload, domain: TRUST_BUNDLE_DOMAIN, typ: TRUST_BUNDLE_TYP, usage: "CONTENT", keys, roots, now });
  window(now, bundle.not_before, bundle.valid_until, "trust bundle");
  checkAge(now, bundle.issued_at, bundle.max_stale_ms, "trust bundle");
  return { canonical: payload, digest: String(bundle.content_digest), verifiedKid, nextCursor: null };
}

function rootAuthorized(rootId: string, pinned: RecordValue, proofs: readonly RecordValue[], roots: Map<string, RecordValue>): boolean {
  if (rootId === pinned.root_id) return true;
  const frontier = new Map<string, bigint>([[String(pinned.root_id), revision(pinned.root_revision, "root_revision")]]);
  for (let round = 0; round <= proofs.length; round += 1) {
    let advanced = false;
    for (const proof of proofs) {
      const oldId = String(proof.old_root_id);
      const newId = String(proof.new_root_id);
      if (!frontier.has(oldId) || frontier.has(newId)) continue;
      if (revision(proof.old_root_revision, "old_root_revision") !== frontier.get(oldId)) continue;
      const oldRoot = roots.get(oldId);
      const newRoot = roots.get(newId);
      if (oldRoot === undefined || newRoot === undefined) return false;
      verifyRotationProof(proof, roots, oldRoot, newRoot);
      frontier.set(newId, revision(proof.new_root_revision, "new_root_revision"));
      advanced = true;
      if (newId === rootId) return true;
    }
    if (!advanced) break;
  }
  return frontier.has(rootId);
}

export function validateBootstrapPin(pin: unknown, options: { trustBundle: unknown; effectiveNow: Date }): SnapshotMaterial {
  if (!isRecord(pin) || Object.keys(pin).length !== PIN_FIELDS.length || PIN_FIELDS.some((field) => !(field in pin))) {
    throw invalidRequest("BootstrapTrustPin must carry exactly the six self-contained members; digest-only pins are rejected");
  }
  for (const field of ["trust_domain", "root_id"] as const) {
    if (typeof pin[field] !== "string" || !ID.test(pin[field])) throw invalidRequest(`${field} is not an id`);
  }
  revision(pin.min_root_revision, "min_root_revision");
  checkDigest(pin.root_digest, "root_digest");
  publicKeyBytes(pin.public_key_jwk);
  if (typeof pin.public_key_thumbprint !== "string" || !THUMBPRINT.test(pin.public_key_thumbprint)) {
    throw invalidRequest("public_key_thumbprint is not a canonical RFC 7638 thumbprint");
  }
  if (thumbprint(pin.public_key_jwk) !== pin.public_key_thumbprint) throw invalidRequest("public_key_thumbprint does not match public_key_jwk");
  const bundle = validate(options.trustBundle, "TrustBundle");
  const material = validateTrustBundle(bundle, { effectiveNow: options.effectiveNow });
  if (bundle.trust_domain !== pin.trust_domain) throw fail("unauthenticated", "trust_domain differs from the pinned trust domain");
  const roots = new Map((bundle.roots as RecordValue[]).map((root) => [String(root.root_id), root]));
  const pinned = roots.get(String(pin.root_id));
  if (pinned === undefined) throw fail("unauthenticated", "pinned root is absent from the TrustBundle; self-signed, unknown or fixture roots are rejected");
  if (revision(pinned.root_revision, "root_revision") < revision(pin.min_root_revision, "min_root_revision")) {
    throw fail("revision_conflict", "pinned root revision is below min_root_revision");
  }
  const recomputed = trustRootDigest({ trust_domain: bundle.trust_domain, root_id: pinned.root_id, usages: pinned.usages, public_key_jwk: pinned.public_key_jwk });
  if (recomputed !== pin.root_digest || pinned.root_digest !== pin.root_digest) {
    throw fail("integrity_error", "pin root_digest differs from the root descriptor recomputed with the response usages");
  }
  if (thumbprint(pinned.public_key_jwk) !== pin.public_key_thumbprint || !same(pinned.public_key_jwk, pin.public_key_jwk)) {
    throw fail("integrity_error", "pinned root public key differs from the pin");
  }
  const keys = new Map((bundle.keys as RecordValue[]).map((key) => [String(key.kid), key]));
  const signer = keys.get(String(material.verifiedKid));
  if (signer === undefined) throw fail("unauthenticated", "content signer is not a bundle key");
  if (!rootAuthorized(String(signer.root_id), pinned, bundle.root_rotation_proofs as RecordValue[], roots)) {
    throw fail("unauthenticated", "content signer root is neither pinned nor authorized by a complete rotation chain");
  }
  return { canonical: canonicalize(pin), digest: String(pin.root_digest), verifiedKid: material.verifiedKid, nextCursor: null };
}

export function bootstrapRequestDigest(value: unknown): SnapshotMaterial {
  const request = validate(value, "BootstrapRequest");
  return { canonical: canonicalize(request), digest: domainDigest(BOOTSTRAP_REQUEST_DOMAIN, request), verifiedKid: null, nextCursor: null };
}

export function attestationRequestDigest(value: unknown): SnapshotMaterial {
  const request = validate(value, "AttestationRequest");
  return { canonical: canonicalize(request), digest: domainDigest(ATTESTATION_REQUEST_DOMAIN, request), verifiedKid: null, nextCursor: null };
}

// ---- identity ----------------------------------------------------------------
function orgUnits(snapshot: RecordValue): Map<string, RecordValue> {
  const seen = new Map<string, RecordValue>();
  for (const unit of snapshot.org_units as RecordValue[]) {
    const key = `${String(unit.tenant_id)}\u0000${String(unit.org_unit_id)}`;
    if (seen.has(key)) throw fail("integrity_error", "duplicate OrgUnitRecord");
    seen.set(key, unit);
  }
  return seen;
}

function identityChecks(snapshot: RecordValue): Map<string, RecordValue> {
  for (const [label, key] of [["clients", "mapping_id"], ["callers", "caller_id"], ["users", "user_id"], ["memberships", "membership_id"], ["sessions", "session_id"], ["delegations", "delegation_id"]] as const) {
    unique(snapshot[label], key, label);
  }
  const units = orgUnits(snapshot);
  for (const membership of snapshot.memberships as RecordValue[]) {
    for (const unitId of membership.org_unit_ids as unknown[]) {
      const key = `${String((snapshot.scope as RecordValue).tenant_id)}\u0000${String(unitId)}`;
      if (!units.has(key)) throw fail("integrity_error", `membership ${String(membership.membership_id)} references a missing org unit`);
    }
  }
  return units;
}

export function validateIdentitySnapshot(value: unknown, options: { trustBundle: unknown; effectiveNow: Date }): SnapshotMaterial {
  const snapshot = validate(value, "IdentitySnapshot");
  requireValidScope(snapshot.scope as RecordValue);
  identityChecks(snapshot);
  const bundle = validate(options.trustBundle, "TrustBundle");
  const roots = new Map((bundle.roots as RecordValue[]).map((root) => [String(root.root_id), root]));
  const body = without(snapshot, "content_digest", "content_signatures");
  if (domainDigest(IDENTITY_SNAPSHOT_DOMAIN, body) !== snapshot.content_digest) throw fail("integrity_error", "content_digest does not match the IdentitySnapshot preimage");
  const payload = canonicalize(body);
  const verifiedKid = verifyBundleSignatures(snapshot.content_signatures, { payload, domain: IDENTITY_SNAPSHOT_DOMAIN, typ: IDENTITY_SNAPSHOT_TYP, usage: "CONTENT", keys: bundle.keys as RecordValue[], roots, now: options.effectiveNow });
  window(options.effectiveNow, snapshot.not_before, snapshot.valid_until, "identity snapshot");
  checkAge(options.effectiveNow, snapshot.issued_at, snapshot.max_stale_ms, "identity snapshot");
  return { canonical: payload, digest: String(snapshot.content_digest), verifiedKid, nextCursor: null };
}

export function matchOrgUnit(value: unknown, options: { membershipId: unknown; orgUnitIds: unknown; tenantId: unknown; effectiveNow: Date }): SnapshotMaterial {
  const snapshot = validate(value, "IdentitySnapshot");
  requireValidScope(snapshot.scope as RecordValue);
  const units = identityChecks(snapshot);
  if (typeof options.membershipId !== "string" || typeof options.tenantId !== "string") throw invalidRequest("membership_id and tenant_id must be strings");
  if (!Array.isArray(options.orgUnitIds) || options.orgUnitIds.length === 0 || !options.orgUnitIds.every((item) => typeof item === "string")) {
    throw invalidRequest("org_unit_ids must be a non-empty string array");
  }
  if ((snapshot.scope as RecordValue).tenant_id !== options.tenantId) {
    throw fail("forbidden", "org unit tenant differs from the identity snapshot scope");
  }
  const membership = (snapshot.memberships as RecordValue[]).find((item) => item.membership_id === options.membershipId);
  if (membership === undefined) throw fail("forbidden", "membership is absent from the identity snapshot");
  const selectorWindow = (notBefore: unknown, validUntil: unknown, label: string) => {
    try {
      window(options.effectiveNow, notBefore, validUntil, label);
    } catch (error) {
      if (error instanceof ContractError && error.error_code === "snapshot_stale") throw fail("forbidden", `${label} is outside its validity window; the selector does not match`);
      throw error;
    }
  };
  if (membership.state !== "ACTIVE" || !Array.isArray(membership.org_unit_ids) || !options.orgUnitIds.every((unitId) => (membership.org_unit_ids as unknown[]).includes(unitId))) {
    throw fail("forbidden", "membership is not active for the requested org units");
  }
  selectorWindow(membership.not_before, membership.valid_until, "membership");
  let matched: RecordValue | undefined;
  for (const unitId of options.orgUnitIds as string[]) {
    const unit = units.get(`${options.tenantId}\u0000${unitId}`);
    if (unit === undefined || unit.state !== "ACTIVE") throw fail("forbidden", `org unit ${unitId} is missing, cross-tenant or not active`);
    selectorWindow(unit.not_before, unit.valid_until, `org unit ${unitId}`);
    if (matched === undefined) matched = unit;
  }
  if (matched === undefined) throw fail("forbidden", "no org unit matched");
  return { canonical: canonicalize(matched), digest: domainDigest(ORG_UNIT_RECORD_DOMAIN, matched), verifiedKid: null, nextCursor: null };
}

// ---- revocation --------------------------------------------------------------
function checkSubject(record: RecordValue): void {
  const subjectType = String(record.subject_type);
  const digest = record.subject_digest;
  if (DIGEST_ADDRESSED_SUBJECTS.has(subjectType)) {
    if (digest === null) throw invalidRequest(`${subjectType} revocation requires subject_digest`);
  } else if (digest !== null) {
    throw invalidRequest(`${subjectType} revocation must carry a null subject_digest`);
  }
  if (DIGEST_ADDRESSED_SUBJECTS.has(subjectType) && record.subject_revision === null) throw invalidRequest(`${subjectType} revocation requires subject_revision`);
  if (subjectType !== "SESSION" && subjectType !== "DELEGATION" && record.subject_epoch !== null) throw invalidRequest(`${subjectType} revocation must carry a null subject_epoch`);
  if (subjectType === "MANIFEST" && record.subject_id !== `manifest-${String(digest).slice(7)}`) throw invalidRequest("MANIFEST subject_id must be manifest- plus the digest hex");
  if (subjectType === "MICROFRONTEND" && record.subject_id !== `view-${String(digest).slice(7)}`) throw invalidRequest("MICROFRONTEND subject_id must be view- plus the digest hex");
  const position = cursor(record.cursor);
  if (position.scopeKey !== scopeKey(record.scope as RecordValue)) throw invalidRequest("cursor scope differs from the revocation scope");
  if ((position.sequence === 1n) !== (record.previous_cursor === null)) throw invalidRequest("genesis revocation must have a null previous_cursor and later ones a cursor");
  if (record.previous_cursor !== null) {
    const previous = cursor(record.previous_cursor, "previous_cursor");
    if (previous.scopeKey !== position.scopeKey) throw invalidRequest("previous_cursor must carry the same scope as the revocation");
    if (previous.sequence !== position.sequence - 1n) throw fail("integrity_error", "previous_cursor must be the immediately preceding cursor of the same scope");
  }
}

export function validateRevocation(value: unknown, options: { expectedScope: unknown; trustBundle: unknown; effectiveNow: Date }): SnapshotMaterial {
  const record = validate(value, "Revocation");
  requireValidScope(record.scope as RecordValue);
  const expectedScope = requireValidScope(validate(options.expectedScope, "PolicyScope"));
  checkSubject(record);
  if (!same(record.scope, expectedScope)) throw invalidRequest("revocation scope differs from the expected scope");
  const body = without(record, "revocation_digest", "signatures");
  if (domainDigest(REVOCATION_DOMAIN, body) !== record.revocation_digest) throw fail("integrity_error", "revocation_digest does not match the revocation preimage");
  const bundle = validate(options.trustBundle, "TrustBundle");
  const roots = new Map((bundle.roots as RecordValue[]).map((root) => [String(root.root_id), root]));
  const payload = canonicalize(body);
  const verifiedKid = verifyBundleSignatures(record.signatures, {
    payload, domain: REVOCATION_DOMAIN, typ: REVOCATION_TYP, usage: "CONTENT", keys: bundle.keys as RecordValue[], roots, now: options.effectiveNow,
  });
  const recordedAt = parseSnapshotTime(record.recorded_at, "revocation recorded_at").getTime();
  const effectiveAt = parseSnapshotTime(record.effective_at, "revocation effective_at").getTime();
  if (effectiveAt > recordedAt + REVOCATION_EFFECTIVE_AT_SKEW_MS) {
    throw fail("integrity_error", "revocation effective_at exceeds recorded_at by more than the fixed 5000ms window");
  }
  return { canonical: payload, digest: String(record.revocation_digest), verifiedKid, nextCursor: null };
}

function validatePage(page: RecordValue, bundle: RecordValue, now: Date): void {
  requireValidScope(page.scope as RecordValue);
  const roots = new Map((bundle.roots as RecordValue[]).map((root) => [String(root.root_id), root]));
  const body = without(page, "page_digest", "signatures");
  if (domainDigest(REVOCATION_PAGE_DOMAIN, body) !== page.page_digest) throw fail("integrity_error", "page_digest does not match the RevocationPage preimage");
  const key = scopeKey(page.scope as RecordValue);
  const from = cursor(page.from_cursor, "from_cursor");
  const next = cursor(page.next_cursor, "next_cursor");
  if (from.scopeKey !== key || next.scopeKey !== key) throw fail("integrity_error", "page cursors must carry the page scope");
  const entries = page.entries as RecordValue[];
  let previous: string | null = from.sequence > 1n ? `rev:${key}:${from.sequence - 1n}` : null;
  let expected = from.sequence;
  for (const entry of entries) {
    validateRevocation(entry, { expectedScope: page.scope, trustBundle: bundle, effectiveNow: now });
    const position = cursor(entry.cursor);
    if (position.sequence !== expected || entry.previous_cursor !== previous) throw fail("integrity_error", "revocation page entries are not continuous from from_cursor");
    previous = String(entry.cursor);
    expected += 1n;
  }
  if (entries.length > 0) {
    if (next.sequence !== expected - 1n) throw fail("integrity_error", "next_cursor must be the last returned cursor");
  } else if (page.next_cursor !== page.from_cursor) {
    throw fail("integrity_error", "an empty page must return from_cursor as next_cursor");
  }
  verifyBundleSignatures(page.signatures, { payload: canonicalize(body), domain: REVOCATION_PAGE_DOMAIN, typ: REVOCATION_PAGE_TYP, usage: "CONTENT", keys: bundle.keys as RecordValue[], roots, now });
}

export function applyRevocationPage(value: unknown, options: { highestCursor: unknown; highestDigest: unknown; trustBundle: unknown; effectiveNow: Date }): SnapshotMaterial {
  const page = validate(value, "RevocationPage");
  const bundle = validate(options.trustBundle, "TrustBundle");
  validatePage(page, bundle, options.effectiveNow);
  if ((options.highestCursor === null) !== (options.highestDigest === null)) {
    throw fail("integrity_error", "highest_cursor and highest_digest must be null together");
  }
  if (options.highestDigest !== null && (typeof options.highestDigest !== "string" || !DIGEST.test(options.highestDigest))) {
    throw fail("integrity_error", "highest_digest must be a sha256 digest");
  }
  const key = scopeKey(page.scope as RecordValue);
  const fromSequence = cursor(page.from_cursor).sequence;
  const nextSequence = cursor(page.next_cursor).sequence;
  const entries = page.entries as RecordValue[];
  if (page.gap === true) {
    // A gap page is never applied, but a conflicting replayed entry is an integrity
    // failure even when the page also declares a gap.
    if (typeof options.highestCursor === "string" && typeof options.highestDigest === "string" && DIGEST.test(options.highestDigest) && entries.length > 0) {
      try {
        const highest = cursor(options.highestCursor);
        if (highest.scopeKey === key && entries.some((entry) => (
          cursor(entry.cursor).sequence === highest.sequence && entry.revocation_digest !== options.highestDigest
        ))) {
          throw fail("integrity_error", "replayed revocation carries a different digest");
        }
      } catch (error) {
        if (error instanceof ContractError && error.error_code === "integrity_error") throw error;
      }
    }
    throw fail("revocation_gap", "revocation page declares a gap; entries are not applied after the local cursor");
  }
  if (options.highestCursor === null) {
    if (options.highestDigest !== null) throw fail("integrity_error", "highest_digest without highest_cursor");
    if (fromSequence !== 1n) throw fail("revocation_gap", "revocation page does not start at genesis");
    return { canonical: null, digest: null, verifiedKid: null, nextCursor: entries.length > 0 ? String(page.next_cursor) : String(page.from_cursor) };
  }
  if (options.highestDigest !== null && (typeof options.highestDigest !== "string" || !DIGEST.test(options.highestDigest))) {
    throw fail("integrity_error", "highest_digest must be a sha256 digest");
  }
  const highest = cursor(options.highestCursor, "highest_cursor");
  if (highest.scopeKey !== key) throw fail("integrity_error", "page scope differs from the local highest cursor scope");
  if (entries.length === 0) {
    if (fromSequence === highest.sequence || fromSequence === highest.sequence + 1n) {
      return { canonical: null, digest: null, verifiedKid: null, nextCursor: String(options.highestCursor) };
    }
    throw fail("cursor_stale", "an empty page from a cursor other than the local position leaves the local cursor stale");
  }
  // Wire 6.5: an entry at the locally stored highest sequence must carry the locally
  // recorded digest, including when the page starts earlier and advances past it.
  if (options.highestDigest !== null) {
    for (const entry of entries) {
      if (cursor(entry.cursor).sequence === highest.sequence && entry.revocation_digest !== options.highestDigest) {
        throw fail("integrity_error", "replayed revocation carries a different digest");
      }
    }
  }
  if (nextSequence <= highest.sequence) {
    return { canonical: null, digest: null, verifiedKid: null, nextCursor: String(options.highestCursor) };
  }
  if (fromSequence > highest.sequence + 1n) throw fail("revocation_gap", "revocation page skips sequences after the local cursor");
  return { canonical: null, digest: null, verifiedKid: null, nextCursor: String(page.next_cursor) };
}

// ---- registration ------------------------------------------------------------
export function registrationCoverageDigest(value: unknown): SnapshotMaterial {
  if (!Array.isArray(value) || value.length === 0) throw invalidRequest("coverage subjects must be a non-empty array");
  const seen = new Set<string>();
  for (const subject of value) {
    if (!isRecord(subject) || Object.keys(subject).length !== 3 || !("subject_type" in subject) || !("subject_id" in subject) || !("subject_digest" in subject)) {
      throw invalidRequest("coverage subjects must be closed (subject_type,subject_id,subject_digest) records");
    }
    if (typeof subject.subject_type !== "string" || !DIGEST_ADDRESSED_SUBJECTS.has(subject.subject_type) || typeof subject.subject_id !== "string") {
      throw invalidRequest("coverage subject type or id is invalid");
    }
    checkDigest(subject.subject_digest, "subject_digest");
    const key = canonicalize(subject);
    const hex = bytesToHex(key);
    if (seen.has(hex)) throw invalidRequest("coverage subjects contain a duplicate");
    seen.add(hex);
  }
  const ordered = [...(value as RecordValue[])].sort((left, right) => Buffer.compare(Buffer.from(canonicalize(left)), Buffer.from(canonicalize(right))));
  return { canonical: canonicalize(ordered), digest: domainDigest(REGISTRATION_COVERAGE_DOMAIN, ordered), verifiedKid: null, nextCursor: null };
}

function entryDigestMatches(entry: RecordValue): boolean {
  const descriptor = entry.descriptor;
  if (!isRecord(descriptor)) return false;
  if (entry.subject_type === "MANIFEST") {
    if (descriptor.schema !== "omni.foundation.manifest.v1") return false;
    if (descriptor.manifest_digest !== entry.subject_digest) return false;
    try {
      return manifestDigest(descriptor) === entry.subject_digest;
    } catch {
      return false;
    }
  }
  if (entry.subject_type === "MICROFRONTEND") return !("schema" in descriptor) && descriptor.artifact_digest === entry.subject_digest;
  if (descriptor.descriptor_digest !== entry.subject_digest) return false;
  if (descriptor.schema !== "omni.foundation.workload-registration-descriptor.v1") return false;
  const preimage = Object.fromEntries(DESCRIPTOR_PREIMAGE_FIELDS.map((field) => [field, descriptor[field]]));
  try {
    return descriptorDigest(preimage) === entry.subject_digest;
  } catch {
    return false;
  }
}

function requireRegistrationDescriptorVariants(value: unknown): void {
  if (!isRecord(value) || !Array.isArray(value.entries)) return;
  for (const entry of value.entries) {
    if (!isRecord(entry) || typeof entry.subject_type !== "string") continue;
    const expected = REGISTRATION_DESCRIPTOR_TYPES[entry.subject_type];
    const descriptor = entry.descriptor;
    if (expected === undefined || !isRecord(descriptor)) continue;
    let actual: string | undefined;
    for (const candidate of new Set(Object.values(REGISTRATION_DESCRIPTOR_TYPES))) {
      try {
        validate(descriptor, candidate as SnapshotSchemaTitle);
      } catch {
        continue;
      }
      actual = candidate;
      break;
    }
    if (actual !== undefined && actual !== expected) {
      throw fail("integrity_error", `${entry.subject_type} descriptor must be ${expected}, not ${actual}`);
    }
  }
}

function registrationRevision(entry: RecordValue): bigint {
  const descriptor = entry.descriptor as RecordValue;
  if (entry.subject_type === "MANIFEST") return revision(descriptor.manifest_revision, "manifest_revision");
  if (entry.subject_type === "WORKLOAD") return revision(descriptor.registration_revision, "registration_revision");
  return revision(entry.revision, "RegistrationStateRecord revision");
}

function checkRegistrationRevocationBinding(entries: RecordValue[], page: RecordValue): void {
  const bySubject = new Map(entries.map((entry) => [`${String(entry.subject_type)}\u0000${String(entry.subject_id)}`, entry]));
  for (const revocation of page.entries as RecordValue[]) {
    if (!DIGEST_ADDRESSED_SUBJECTS.has(String(revocation.subject_type))) continue;
    const current = bySubject.get(`${String(revocation.subject_type)}\u0000${String(revocation.subject_id)}`);
    if (current === undefined) continue;
    const currentRevision = registrationRevision(current);
    const revocationRevision = revision(revocation.subject_revision, "revocation subject_revision");
    if (revocationRevision > currentRevision) throw fail("integrity_error", "revocation references a future registration revision");
    if (revocation.subject_digest !== current.subject_digest) {
      if (revocation.subject_type === "WORKLOAD" && revocationRevision < currentRevision) continue;
      throw fail("integrity_error", "revocation subject_digest conflicts with the current registration subject");
    }
    if (revocationRevision === currentRevision) {
      if (current.state !== "REVOKED") throw fail("integrity_error", "current registration state conflicts with a revocation");
    } else if (revocation.subject_type !== "MICROFRONTEND") {
      throw fail("integrity_error", "revocation revision and digest conflict with the current registration subject");
    }
  }
}

export function validateRegistrationSnapshot(value: unknown, options: {
  requestingWorkloadId: unknown; manifestDigests: unknown; viewArtifactDigests: unknown; trustBundle: unknown; effectiveNow: Date; revocationPage?: unknown;
}): SnapshotMaterial {
  requireRegistrationDescriptorVariants(value);
  const snapshot = validate(value, "RegistrationSnapshot");
  requireValidScope(snapshot.scope as RecordValue);
  if (typeof options.requestingWorkloadId !== "string" || !ID.test(options.requestingWorkloadId)) throw invalidRequest("requesting_workload_id is not an id");
  const manifestDigests = options.manifestDigests as unknown[];
  const viewDigests = options.viewArtifactDigests as unknown[];
  if (!Array.isArray(manifestDigests) || !Array.isArray(viewDigests)) throw invalidRequest("manifest_digests and view_artifact_digests must be arrays");
  for (const digest of [...manifestDigests, ...viewDigests]) checkDigest(digest, "required subject digest");
  const bundle = validate(options.trustBundle, "TrustBundle");
  const roots = new Map((bundle.roots as RecordValue[]).map((root) => [String(root.root_id), root]));
  const body = without(snapshot, "snapshot_digest", "signatures");
  if (domainDigest(REGISTRATION_SNAPSHOT_DOMAIN, body) !== snapshot.snapshot_digest) throw fail("integrity_error", "snapshot_digest does not match the RegistrationSnapshot preimage");
  const payload = canonicalize(body);
  const verifiedKid = verifyBundleSignatures(snapshot.signatures, { payload, domain: REGISTRATION_SNAPSHOT_DOMAIN, typ: REGISTRATION_SNAPSHOT_TYP, usage: "ATTESTATION", keys: bundle.keys as RecordValue[], roots, now: options.effectiveNow });
  const coverage = snapshot.coverage;
  if (!isRecord(coverage) || Object.keys(coverage).length !== COVERAGE_FIELDS.length || COVERAGE_FIELDS.some((field) => !(field in coverage))) {
    throw invalidRequest("coverage must be the closed five-member object");
  }
  for (const field of ["policy_manifest_count", "workload_count", "portal_view_count"] as const) {
    if (typeof coverage[field] !== "number" || !Number.isInteger(coverage[field]) || coverage[field] < 0) throw invalidRequest(`coverage ${field} must be a non-negative integer`);
  }
  if (coverage.requesting_workload_id !== options.requestingWorkloadId) throw fail("integrity_error", "coverage requesting_workload_id differs from the request");
  const required = new Map<string, string>();
  for (const digest of manifestDigests as string[]) required.set(`MANIFEST\u0000manifest-${digest.slice(7)}`, digest);
  required.set(`WORKLOAD\u0000${options.requestingWorkloadId}`, "");
  for (const digest of viewDigests as string[]) required.set(`MICROFRONTEND\u0000view-${digest.slice(7)}`, digest);
  const present = new Map<string, RecordValue>();
  const entries = snapshot.entries as RecordValue[];
  for (const entry of entries) {
    const key = `${String(entry.subject_type)}\u0000${String(entry.subject_id)}`;
    if (present.has(key)) throw fail("integrity_error", "RegistrationSnapshot contains a duplicate subject");
    present.set(key, entry);
    if (!entryDigestMatches(entry)) throw fail("integrity_error", `entry ${String(entry.subject_id)} subject_digest differs from its descriptor`);
  }
  for (const [key, digest] of required) {
    const entry = present.get(key);
    if (entry === undefined) throw fail("integrity_error", `RegistrationSnapshot coverage is missing required subject ${key.replace("\u0000", ":")}`);
    if (digest !== "" && entry.subject_digest !== digest) throw fail("integrity_error", `required subject ${key.replace("\u0000", ":")} carries a different digest`);
    if (key.startsWith("WORKLOAD\u0000")) {
      for (const other of entries) {
        if (other.subject_type === "WORKLOAD" && other.subject_id !== options.requestingWorkloadId) throw fail("integrity_error", "RegistrationSnapshot carries a workload outside the coverage");
      }
    }
  }
  for (const key of present.keys()) {
    if (!required.has(key)) throw fail("integrity_error", `RegistrationSnapshot carries an extra subject ${key.replace("\u0000", ":")} outside the coverage`);
  }
  const subjects = entries.map((entry) => ({ subject_type: entry.subject_type, subject_id: entry.subject_id, subject_digest: entry.subject_digest }));
  const orderedSubjects = [...subjects].sort((left, right) => Buffer.compare(Buffer.from(canonicalize(left)), Buffer.from(canonicalize(right))));
  if (domainDigest(REGISTRATION_COVERAGE_DOMAIN, orderedSubjects) !== coverage.required_subjects_digest) {
    throw fail("integrity_error", "coverage required_subjects_digest differs from the recomputed subject set");
  }
  if (coverage.policy_manifest_count !== new Set(manifestDigests).size || coverage.workload_count !== 1 || coverage.portal_view_count !== new Set(viewDigests).size) {
    throw fail("integrity_error", "coverage counts differ from the recomputed subject set");
  }
  const manifestSet = new Set(manifestDigests as string[]);
  for (const entry of entries) {
    if (entry.subject_type !== "WORKLOAD") continue;
    const descriptor = entry.descriptor as RecordValue;
    if (descriptor.workload_id !== options.requestingWorkloadId || descriptor.workload_id !== entry.subject_id) {
      throw fail("integrity_error", "WORKLOAD descriptor workload_id differs from the requested/entry identity");
    }
    if (!manifestSet.has(String(descriptor.manifest_digest))) {
      throw fail("integrity_error", "WORKLOAD descriptor manifest_digest is outside the covered Manifest set");
    }
  }
  for (const entry of entries) {
    if ((entry.subject_type === "MANIFEST" || entry.subject_type === "WORKLOAD") && entry.state !== "ACTIVE") {
      throw fail("integrity_error", `RegistrationSnapshot ${String(entry.subject_type)} ${String(entry.subject_id)} is not ACTIVE`);
    }
  }
  if (options.revocationPage !== undefined) {
    const page = validate(options.revocationPage, "RevocationPage");
    requireValidScope(page.scope as RecordValue);
    for (const entry of page.entries as RecordValue[]) requireValidScope(entry.scope as RecordValue);
    checkRegistrationRevocationBinding(entries, page);
  }
  return { canonical: payload, digest: String(snapshot.snapshot_digest), verifiedKid, nextCursor: null };
}

// ---- snapshot ----------------------------------------------------------------
export function snapshotContentDigest(value: unknown): SnapshotMaterial {
  if (isRecord(value)) requireRegistrationDescriptorVariants(value.registration_snapshot);
  const content = validate(value, "SnapshotContent");
  const policy = content.policy_bundle as RecordValue;
  requireValidScope(policy.scope as RecordValue);
  for (const dependency of policy.policy_dependencies as RecordValue[]) requireValidScope(dependency.scope as RecordValue);
  requireValidScope((content.identity_snapshot as RecordValue).scope as RecordValue);
  requireValidScope((content.registration_snapshot as RecordValue).scope as RecordValue);
  const page = content.revocation_page as RecordValue;
  requireValidScope(page.scope as RecordValue);
  for (const entry of page.entries as RecordValue[]) requireValidScope(entry.scope as RecordValue);
  return { canonical: canonicalize(content), digest: domainDigest(SNAPSHOT_CONTENT_DOMAIN, content), verifiedKid: null, nextCursor: null };
}

export function componentDigests(content: RecordValue): RecordValue {
  snapshotContentDigest(content);
  const policy = content.policy_bundle as RecordValue;
  const trust = content.trust_bundle as RecordValue;
  const identity = content.identity_snapshot as RecordValue;
  const registration = content.registration_snapshot as RecordValue;
  const page = content.revocation_page as RecordValue;
  return {
    policy_bundle_digest: policy.content_digest,
    trust_bundle_digest: trust.content_digest,
    identity_snapshot_digest: identity.content_digest,
    registration_snapshot_digest: registration.snapshot_digest,
    revocation_page_digest: page.page_digest,
  };
}

function checkHeadBinding(head: RecordValue, content: RecordValue): void {
  const policy = content.policy_bundle as RecordValue;
  const identity = content.identity_snapshot as RecordValue;
  const registration = content.registration_snapshot as RecordValue;
  const page = content.revocation_page as RecordValue;
  const expectations: RecordValue = {
    registration_snapshot_digest: registration.snapshot_digest,
    policy_composition_digest: policy.composition_digest,
    snapshot_digest: domainDigest(SNAPSHOT_CONTENT_DOMAIN, content),
    manifest_set_digest: policy.manifest_set_digest,
    identity_revision: identity.identity_revision,
    identity_epoch: identity.identity_epoch,
    policy_revision: policy.policy_revision,
    trust_revision: (content.trust_bundle as RecordValue).trust_revision,
    registration_revision: registration.registration_revision,
    revocation_cursor: page.next_cursor,
    scope: identity.scope,
  };
  for (const [field, expected] of Object.entries(expectations)) {
    if (!same(head[field], expected)) throw fail("integrity_error", `SnapshotHead ${field} differs from SnapshotContent`);
  }
  if (!same(head.scope, policy.scope) || !same(head.scope, registration.scope) || !same(head.scope, page.scope)) {
    throw fail("integrity_error", "SnapshotHead scope differs from the PolicyBundle, registration, or revocation scope");
  }
  if (!same(head.policy_dependencies, policy.policy_dependencies)) throw fail("integrity_error", "SnapshotHead policy_dependencies differ from the PolicyBundle");
}

function checkPersisted(head: RecordValue, persisted: unknown): void {
  if (persisted === null || persisted === undefined) return;
  if (!isRecord(persisted)) throw invalidRequest("persisted head must be an object");
  for (const field of ["identity_revision", "identity_epoch", "policy_revision", "policy_head_revision", "trust_revision", "registration_revision"] as const) {
    if (persisted[field] !== undefined && persisted[field] !== null && revision(head[field], field) < revision(persisted[field], field)) {
      throw fail("snapshot_stale", `SnapshotHead ${field} regresses below the persisted head`);
    }
  }
  if (persisted.revocation_cursor !== undefined && persisted.revocation_cursor !== null) {
    if (cursor(head.revocation_cursor).sequence < cursor(persisted.revocation_cursor).sequence) {
      throw fail("snapshot_stale", "SnapshotHead revocation_cursor regresses below the persisted head");
    }
  }
  if (persisted.snapshot_id === head.snapshot_id && typeof persisted.head_digest === "string" && persisted.head_digest !== head.head_digest) {
    throw fail("integrity_error", "snapshot_id was reused for different head bytes");
  }
}

export function validateSnapshotHead(value: unknown, options: { snapshotContent: unknown; trustBundle: unknown; effectiveNow: Date; persistedHead?: unknown }): SnapshotMaterial {
  const head = validate(value, "SnapshotHead");
  requireValidScope(head.scope as RecordValue);
  const content = options.snapshotContent;
  snapshotContentDigest(content);
  const bundle = validate(options.trustBundle, "TrustBundle");
  const roots = new Map((bundle.roots as RecordValue[]).map((root) => [String(root.root_id), root]));
  const body = without(head, "head_digest", "head_signatures");
  if (domainDigest(SNAPSHOT_HEAD_DOMAIN, body) !== head.head_digest) throw fail("integrity_error", "head_digest does not match the SnapshotHead preimage");
  checkHeadBinding(head, content as RecordValue);
  const payload = canonicalize(body);
  const verifiedKid = verifyBundleSignatures(head.head_signatures, { payload, domain: SNAPSHOT_HEAD_DOMAIN, typ: SNAPSHOT_HEAD_TYP, usage: "ATTESTATION", keys: bundle.keys as RecordValue[], roots, now: options.effectiveNow });
  checkPersisted(head, options.persistedHead ?? null);
  return { canonical: payload, digest: String(head.head_digest), verifiedKid, nextCursor: null };
}

export function validatePolicyAttestation(value: unknown, options: {
  attestationRequest: unknown; snapshotContent: unknown; trustBundle: unknown; effectiveNow: Date; previousAttestation?: unknown; persistedHead?: unknown;
}): SnapshotMaterial {
  const attestation = validate(value, "PolicyAttestation");
  requireValidScope(attestation.scope as RecordValue);
  const request = validate(options.attestationRequest, "AttestationRequest");
  const content = options.snapshotContent as RecordValue;
  snapshotContentDigest(content);
  const bundle = validate(options.trustBundle, "TrustBundle");
  const roots = new Map((bundle.roots as RecordValue[]).map((root) => [String(root.root_id), root]));
  const body = without(attestation, "attestation_digest", "signatures");
  if (domainDigest(POLICY_ATTESTATION_DOMAIN, body) !== attestation.attestation_digest) throw fail("integrity_error", "attestation_digest does not match the PolicyAttestation preimage");
  const components = attestation.component_digests;
  if (!isRecord(components) || Object.keys(components).length !== COMPONENT_DIGEST_FIELDS.length || COMPONENT_DIGEST_FIELDS.some((field) => components[field] === null || components[field] === undefined)) {
    throw invalidRequest("component_digests must carry exactly the five component digests");
  }
  const payload = canonicalize(body);
  const verifiedKid = verifyBundleSignatures(attestation.signatures, {
    payload, domain: POLICY_ATTESTATION_DOMAIN, typ: POLICY_ATTESTATION_TYP, usage: "ATTESTATION", keys: bundle.keys as RecordValue[], roots, now: options.effectiveNow,
    extra: { attestation_id: attestation.attestation_id },
  });
  for (const field of ["request_id", "workload_id", "nonce", "snapshot_id"] as const) {
    if (!same(attestation[field], request[field])) throw fail("context_mismatch", `attestation ${field} does not bind the AttestationRequest`);
  }
  if (attestation.request_digest !== domainDigest(ATTESTATION_REQUEST_DOMAIN, request)) {
    throw fail("context_mismatch", "attestation request_digest differs from the recomputed AttestationRequest digest");
  }
  if (!same(components, componentDigests(content))) throw fail("integrity_error", "attestation component_digests differ from SnapshotContent");
  if (attestation.content_digest !== domainDigest(SNAPSHOT_CONTENT_DOMAIN, content)) {
    throw fail("context_mismatch", "attestation content_digest binds a different SnapshotContent");
  }
  validateSnapshotHead(attestation.head, { snapshotContent: content, trustBundle: bundle, effectiveNow: options.effectiveNow, persistedHead: options.persistedHead ?? null });
  if (attestation.snapshot_id !== (attestation.head as RecordValue).snapshot_id || !same(attestation.scope, (attestation.head as RecordValue).scope)) {
    throw fail("integrity_error", "attestation snapshot identity differs from its head");
  }
  const now = options.effectiveNow;
  const issued = parseSnapshotTime(attestation.issued_at, "attestation issued_at");
  const notBefore = parseSnapshotTime(attestation.not_before, "attestation not_before");
  const validUntil = parseSnapshotTime(attestation.valid_until, "attestation valid_until");
  if (notBefore >= validUntil || issued > now || issued.getTime() - now.getTime() > FUTURE_SKEW_MS) {
    throw fail("snapshot_stale", "attestation time window is empty or issued in the future");
  }
  if (now < notBefore || now >= validUntil) throw fail("snapshot_stale", "attestation is outside its validity window at effective_now");
  const age = Math.max(0, now.getTime() - issued.getTime());
  if (typeof attestation.max_stale_ms !== "number" || age >= attestation.max_stale_ms) throw fail("snapshot_stale", "attestation exceeds max_stale_ms at effective_now");
  if (options.previousAttestation !== undefined && options.previousAttestation !== null) {
    const previous = validate(options.previousAttestation, "PolicyAttestation");
    if (previous.snapshot_id === attestation.snapshot_id) {
      if (
        previous.content_digest !== attestation.content_digest
        || !same(previous.head, attestation.head)
        || !same(previous.scope, attestation.scope)
        || !same(previous.component_digests, attestation.component_digests)
      ) {
        throw fail("integrity_error", "snapshot_id was reused for different content or head bytes");
      }
      if (previous.attestation_id === attestation.attestation_id) throw fail("snapshot_stale", "an attestation_id was reused for the same snapshot revision");
      if (parseSnapshotTime(previous.issued_at, "previous issued_at") >= issued) throw fail("snapshot_stale", "a refreshed attestation must advance issued_at for the same snapshot revision");
    }
  }
  return { canonical: payload, digest: String(attestation.attestation_digest), verifiedKid, nextCursor: null };
}

function validatePolicyBundle(bundle: unknown, options: {
  trustBundle: RecordValue; attestation: RecordValue; effectiveNow: Date;
}): void {
  const result = executePolicyOperation(canonicalize({ operation: "policy_bundle_self_validate", value: bundle }));
  if (!result.accepted) {
    const code = result.error_code === "invalid_request" || result.error_code === "integrity_error" ? result.error_code : "integrity_error";
    throw fail(code, "PolicyBundle failed S05 self-validation");
  }
  if (typeof result.canonical_hex !== "string" || !/^(?:[0-9a-f]{2})*$/.test(result.canonical_hex)) {
    throw fail("integrity_error", "PolicyBundle self-validation returned no canonical preimage");
  }
  const normalized = parseJson(Uint8Array.from(Buffer.from(result.canonical_hex, "hex")));
  if (!isRecord(normalized) || !isRecord(bundle)) {
    throw fail("integrity_error", "normalized PolicyBundle is not an object");
  }
  const body = without(normalized, "content_digest", "content_signatures");
  if (domainDigest(POLICY_BUNDLE_DOMAIN, body) !== bundle.content_digest) {
    throw fail("integrity_error", "content_digest does not match the PolicyBundle preimage");
  }
  const roots = new Map((options.trustBundle.roots as RecordValue[]).map((root) => [String(root.root_id), root]));
  verifyBundleSignatures(bundle.content_signatures, {
    payload: canonicalize(body), domain: POLICY_BUNDLE_DOMAIN, typ: POLICY_BUNDLE_TYP, usage: "CONTENT",
    keys: options.trustBundle.keys as RecordValue[], roots, now: options.effectiveNow,
  });
  window(options.effectiveNow, bundle.not_before, bundle.valid_until, "policy bundle");
  const issued = parseSnapshotTime(options.attestation.issued_at, "attestation issued_at");
  const age = Math.max(0, options.effectiveNow.getTime() - issued.getTime());
  const budget = Math.min(Number(options.attestation.max_stale_ms), Number(bundle.max_stale_ms));
  if (age >= budget) throw fail("snapshot_stale", "attestation age reaches the effective policy freshness budget");
}

export function loadSnapshot(options: {
  snapshotHead: unknown; snapshotContent: unknown; policyAttestation: unknown; attestationRequest: unknown; persistedState: unknown;
  trustBundle: unknown; effectiveNow: Date; process: unknown;
}): SnapshotLoad {
  const process = options.process;
  if (!isRecord(process) || Object.keys(process).length !== 2 || typeof process.restarted !== "boolean" || typeof process.monotonic_anchor !== "boolean") {
    throw invalidRequest("process must carry exactly restarted and monotonic_anchor");
  }
  if (process.monotonic_anchor !== true) throw fail("snapshot_stale", "a trusted monotonic anchor of the current process is required before readiness");
  const persisted = options.persistedState;
  if (!isRecord(persisted) || Object.keys(persisted).length !== PERSISTED_STATE_FIELDS.length || PERSISTED_STATE_FIELDS.some((field) => !(field in persisted))) {
    throw invalidRequest("persisted_state must carry exactly the eight highest watermarks");
  }
  const persistedCursor = persisted.highest_revocation_cursor;
  const persistedDigest = persisted.highest_revocation_digest;
  if (persistedCursor === null) {
    if (persistedDigest !== null) throw fail("integrity_error", "highest_revocation_digest requires highest_revocation_cursor");
  } else {
    cursor(persistedCursor, "highest_revocation_cursor");
    if (typeof persistedDigest !== "string" || !DIGEST.test(persistedDigest)) {
      throw fail("integrity_error", "highest_revocation_cursor requires a sha256 highest_revocation_digest");
    }
  }
  const request = validate(options.attestationRequest, "AttestationRequest");
  const content = options.snapshotContent as RecordValue;
  snapshotContentDigest(content);
  // The externally supplied TrustBundle is validated first and must be the very same trust
  // material as the snapshot's own bundle before it is used to verify anything.
  validateTrustBundle(options.trustBundle, { effectiveNow: options.effectiveNow });
  if (!same(options.trustBundle, content.trust_bundle)) {
    throw fail("integrity_error", "external TrustBundle differs from SnapshotContent.trust_bundle");
  }
  // A restarted process becomes ready only through the fresh attestation validated at effectiveNow.
  validatePolicyAttestation(options.policyAttestation, { attestationRequest: request, snapshotContent: content, trustBundle: options.trustBundle, effectiveNow: options.effectiveNow });
  const headMaterial = validateSnapshotHead(options.snapshotHead, { snapshotContent: content, trustBundle: options.trustBundle, effectiveNow: options.effectiveNow });
  if (!same((options.policyAttestation as RecordValue).head, options.snapshotHead)) {
    throw fail("integrity_error", "PolicyAttestation head differs from the supplied SnapshotHead");
  }
  const head = options.snapshotHead as RecordValue;
  validatePolicyBundle(content.policy_bundle, {
    trustBundle: options.trustBundle as RecordValue, attestation: options.policyAttestation as RecordValue,
    effectiveNow: options.effectiveNow,
  });
  validateIdentitySnapshot(content.identity_snapshot, { trustBundle: options.trustBundle, effectiveNow: options.effectiveNow });
  const page = validate(content.revocation_page, "RevocationPage");
  validatePage(page, content.trust_bundle as RecordValue, options.effectiveNow);
  const registration = content.registration_snapshot as RecordValue;
  validateRegistrationSnapshot(registration, {
    requestingWorkloadId: request.workload_id,
    manifestDigests: [...new Set(((content.policy_bundle as RecordValue).effective_actions as RecordValue[]).map((action) => String(action.manifest_digest)))].sort(),
    viewArtifactDigests: [...new Set((registration.entries as RecordValue[])
      .filter((entry) => entry.subject_type === "MANIFEST")
      .flatMap((entry) => ((entry.descriptor as RecordValue).microfrontends as RecordValue[]).map((view) => String(view.artifact_digest))))].sort(),
    trustBundle: options.trustBundle,
    effectiveNow: options.effectiveNow,
    revocationPage: page,
  });
  let revocationCursor = String(page.next_cursor);
  if (persisted.highest_revocation_cursor !== null) {
    const persistedPosition = cursor(persisted.highest_revocation_cursor);
    const pagePosition = cursor(page.next_cursor);
    const headPosition = cursor(head.revocation_cursor);
    if (
      (pagePosition.scopeKey === persistedPosition.scopeKey && pagePosition.sequence < persistedPosition.sequence)
      || (headPosition.scopeKey === persistedPosition.scopeKey && headPosition.sequence < persistedPosition.sequence)
    ) {
      throw fail("snapshot_stale", "revocation page or head cursor regresses below the persisted watermark");
    }
    const applied = applyRevocationPage(page, {
      highestCursor: persisted.highest_revocation_cursor, highestDigest: persisted.highest_revocation_digest,
      trustBundle: options.trustBundle, effectiveNow: options.effectiveNow,
    });
    if (applied.nextCursor === null) throw fail("integrity_error", "warm-start revocation page returned no local cursor");
    revocationCursor = applied.nextCursor;
  }
  // Cold start: a gap tail page is recorded for replay; current state comes from the complete RegistrationSnapshot.
  const watermarks: readonly (readonly [string, string])[] = [
    ["highest_policy_revision", "policy_revision"], ["highest_policy_head_revision", "policy_head_revision"], ["highest_identity_revision", "identity_revision"],
    ["highest_identity_epoch", "identity_epoch"], ["highest_trust_revision", "trust_revision"], ["highest_registration_revision", "registration_revision"],
  ];
  for (const [watermark, field] of watermarks) {
    if (persisted[watermark] !== null && revision(head[field], field) < revision(persisted[watermark], watermark)) {
      throw fail("snapshot_stale", `SnapshotHead ${field} regresses below the persisted watermark`);
    }
  }
  return { canonical: headMaterial.canonical!, digest: headMaterial.digest!, head, revocationCursor, gap: page.gap === true };
}

export function executeSnapshotOperation(operation: string, input: unknown): SnapshotMaterial {
  if (!SNAPSHOT_OPERATIONS.has(operation)) throw invalidRequest(`unsupported snapshot operation: ${operation}`);
  if (!isRecord(input)) throw invalidRequest("snapshot operation input must be an object");
  const now = input.effective_now === undefined ? undefined : parseSnapshotTime(input.effective_now, "effective_now");
  const value = input.value;
  const bundle = () => {
    if (now === undefined) throw invalidRequest("effective_now is required");
    return { trustBundle: input.trust_bundle, effectiveNow: now };
  };
  switch (operation) {
    case "trust_root_digest": {
      const digest = trustRootDigest(value);
      return { canonical: canonicalize(value), digest, verifiedKid: null, nextCursor: null };
    }
    case "trust_bundle_validate":
      return validateTrustBundle(value, { effectiveNow: now! });
    case "bootstrap_pin_validate":
      return validateBootstrapPin(value, bundle());
    case "bootstrap_request_digest":
      return bootstrapRequestDigest(value);
    case "attestation_request_digest":
      return attestationRequestDigest(value);
    case "root_rotation_verify":
      return verifyRootRotation(value, { oldRootPublicJwk: input.old_root_public_jwk, newRootPublicJwk: input.new_root_public_jwk, effectiveNow: now! });
    case "identity_org_unit_match":
      return matchOrgUnit(value, { membershipId: input.membership_id, orgUnitIds: input.org_unit_ids, tenantId: input.tenant_id, effectiveNow: now! });
    case "identity_snapshot_validate":
      return validateIdentitySnapshot(value, bundle());
    case "revocation_validate":
      return validateRevocation(value, { expectedScope: input.expected_scope, trustBundle: input.trust_bundle, effectiveNow: now! });
    case "revocation_page_apply":
      if (Object.keys(input).sort().join("\u0000") !== ["effective_now", "highest_cursor", "highest_digest", "trust_bundle", "value"].sort().join("\u0000")) {
        throw invalidRequest("revocation_page_apply requires exactly value, highest_cursor, highest_digest, trust_bundle, effective_now");
      }
      return applyRevocationPage(value, { highestCursor: input.highest_cursor, highestDigest: input.highest_digest, trustBundle: input.trust_bundle, effectiveNow: now! });
    case "registration_coverage_digest":
      return registrationCoverageDigest(value);
    case "registration_snapshot_validate":
      if (Object.hasOwn(input, "revocation_page") && input.revocation_page === null) {
        throw invalidRequest("revocation_page must be omitted rather than null");
      }
      return validateRegistrationSnapshot(value, {
        requestingWorkloadId: input.requesting_workload_id, manifestDigests: input.manifest_digests, viewArtifactDigests: input.view_artifact_digests,
        trustBundle: input.trust_bundle, effectiveNow: now!, revocationPage: input.revocation_page,
      });
    case "snapshot_content_digest":
      return snapshotContentDigest(value);
    case "snapshot_head_validate":
      return validateSnapshotHead(value, { snapshotContent: input.snapshot_content, trustBundle: input.trust_bundle, effectiveNow: now!, persistedHead: input.persisted_head ?? null });
    case "policy_attestation_validate":
      return validatePolicyAttestation(value, {
        attestationRequest: input.attestation_request, snapshotContent: input.snapshot_content, trustBundle: input.trust_bundle, effectiveNow: now!,
        previousAttestation: input.previous_attestation ?? null, persistedHead: input.persisted_head ?? null,
      });
    default: {
      const loaded = loadSnapshot({
        snapshotHead: input.snapshot_head, snapshotContent: input.snapshot_content, policyAttestation: input.policy_attestation,
        attestationRequest: input.attestation_request, persistedState: input.persisted_state, trustBundle: input.trust_bundle,
        effectiveNow: now!, process: input.process,
      });
      return { canonical: loaded.canonical, digest: loaded.digest, verifiedKid: null, nextCursor: null };
    }
  }
}

export const snapshotDomains = {
  trustBundle: TRUST_BUNDLE_DOMAIN,
  trustRootPin: TRUST_ROOT_PIN_DOMAIN,
  rootRotation: ROOT_ROTATION_DOMAIN,
  bootstrapRequest: BOOTSTRAP_REQUEST_DOMAIN,
  identitySnapshot: IDENTITY_SNAPSHOT_DOMAIN,
  revocation: REVOCATION_DOMAIN,
  revocationPage: REVOCATION_PAGE_DOMAIN,
  registrationSnapshot: REGISTRATION_SNAPSHOT_DOMAIN,
  registrationCoverage: REGISTRATION_COVERAGE_DOMAIN,
  snapshotHead: SNAPSHOT_HEAD_DOMAIN,
  snapshotContent: SNAPSHOT_CONTENT_DOMAIN,
  attestationRequest: ATTESTATION_REQUEST_DOMAIN,
  policyAttestation: POLICY_ATTESTATION_DOMAIN,
} as const;

export { generatedCatalog as snapshotCatalog };
