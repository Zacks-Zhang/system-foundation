import { constants, closeSync, fstatSync, openSync, readSync, statSync } from "node:fs";
import { createPrivateKey, createPublicKey } from "node:crypto";
import type { KeyObject } from "node:crypto";

import {
  canonicalize,
  effectiveActionDigest,
  manifestDigest,
  parseJson,
  validateEffectiveAction,
  validateManifest,
  validateResourceFacts,
} from "@foundation/sdk-core";
import {
  BootstrapTrustPin,
  VerifiedContextMaterial,
  publicKeyThumbprint,
} from "@foundation/sdk-node";

const CANONICAL_ID = /^[a-z][a-z0-9_-]{0,127}$/;
const UINT64 = /^(?:0|[1-9][0-9]{0,19})$/;
const MAX_UINT64 = 18446744073709551615n;
const BASE64URL_32 = /^[A-Za-z0-9_-]{43}$/;
const FIELD_NAME = /^[a-z][a-z0-9_]{0,63}$/;
const PLACEHOLDER = /(?:change[_-]?me|replace[_-]?me|placeholder|^<.*>$)/i;
const CONTROL = /[\x00-\x1f\x7f]/;
const MATERIAL_KEYS = new Set([
  "schema",
  "manifest",
  "effective_action",
  "resource_descriptor",
  "declared_fields",
  "policy_revision",
  "trust_revision",
]);

function fail(label: string, message: string): never {
  throw new Error(`${label}: ${message}`);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function decodeBase64url32(value: unknown, label: string): string {
  if (typeof value !== "string" || !BASE64URL_32.test(value)) {
    fail(label, "must be canonical unpadded base64url for 32 bytes");
  }
  const raw = Buffer.from(value, "base64url");
  if (raw.length !== 32 || raw.toString("base64url") !== value) {
    fail(label, "must be canonical unpadded base64url for 32 bytes");
  }
  return value;
}

export function loadProtectedFile(path: string, label: string, maxBytes = 1_048_576): string {
  if (typeof path !== "string" || !path.startsWith("/") || CONTROL.test(path)) {
    fail(label, "path must be absolute");
  }
  let descriptor: number;
  try {
    descriptor = openSync(
      path,
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    );
  } catch {
    fail(label, "file is unavailable or is a symbolic link");
  }
  try {
    let metadata;
    try {
      metadata = fstatSync(descriptor);
    } catch {
      fail(label, "file metadata is unavailable");
    }
    if (!metadata.isFile()) fail(label, "must be a regular file");
    if ((metadata.mode & 0o777) !== 0o600) fail(label, "must have mode 0600");
    if (metadata.size <= 0 || metadata.size > maxBytes) fail(label, "file size is outside the allowed range");
    const chunks: Buffer[] = [];
    let remaining = maxBytes + 1;
    while (remaining > 0) {
      const buffer = Buffer.alloc(Math.min(65_536, remaining));
      let read = 0;
      try {
        read = readSync(descriptor, buffer, 0, buffer.length, null);
      } catch {
        fail(label, "file cannot be read");
      }
      if (read === 0) break;
      chunks.push(buffer.subarray(0, read));
      remaining -= read;
    }
    const bytes = Buffer.concat(chunks);
    if (bytes.length === 0 || bytes.length > maxBytes) fail(label, "file size is outside the allowed range");
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      fail(label, "file must be valid UTF-8");
    }
    return text;
  } finally {
    closeSync(descriptor);
  }
}

export function loadProtectedJson(path: string, label: string, maxBytes = 1_048_576): Record<string, unknown> {
  const text = loadProtectedFile(path, label, maxBytes);
  let parsed: unknown;
  try {
    parsed = parseJson(Buffer.from(text, "utf8"));
  } catch {
    fail(label, "file must contain strict JSON");
  }
  if (!isRecord(parsed)) fail(label, "file must contain a JSON object");
  return parsed;
}

export function loadBootstrapPinFile(path: string): BootstrapTrustPin {
  const document = loadProtectedJson(path, "root pin file", 16_384);
  for (const value of Object.values(document)) {
    if (typeof value === "string" && PLACEHOLDER.test(value)) fail("root pin file", "contains a placeholder value");
  }
  try {
    return BootstrapTrustPin.fromMapping(document);
  } catch (error) {
    fail("root pin file", error instanceof Error ? error.message : "pin is invalid");
  }
}

export interface ProtectedSigningKey {
  readonly privateKeyJwk: { readonly kty: "OKP"; readonly crv: "Ed25519"; readonly x: string; readonly d: string };
  readonly publicJwk: { readonly kty: "OKP"; readonly crv: "Ed25519"; readonly x: string };
  readonly thumbprint: string;
  readonly privateKey: KeyObject;
}

export function loadEd25519PrivateKeyFile(path: string, label: string): ProtectedSigningKey {
  const document = loadProtectedJson(path, label, 4096);
  const keys = Object.keys(document).sort();
  if (keys.length !== 4 || keys.join(",") !== "crv,d,kty,x") {
    fail(label, "must contain exactly kty, crv, x and d");
  }
  if (document.kty !== "OKP" || document.crv !== "Ed25519") fail(label, "must be an Ed25519 OKP JWK");
  const x = decodeBase64url32(document.x, label);
  const d = decodeBase64url32(document.d, label);
  let privateKey: KeyObject;
  let publicJwk: { kty: "OKP"; crv: "Ed25519"; x: string };
  let thumbprint: string;
  try {
    privateKey = createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", x, d }, format: "jwk" });
    const derived = createPublicKey(privateKey).export({ format: "jwk" });
    if (derived.kty !== "OKP" || derived.crv !== "Ed25519" || derived.x !== x) {
      fail(label, "private key public member does not match");
    }
    publicJwk = { kty: "OKP", crv: "Ed25519", x };
    thumbprint = publicKeyThumbprint(publicJwk);
  } catch (error) {
    if (error instanceof Error && error.message.startsWith(label)) throw error;
    fail(label, "private key material is invalid");
  }
  return Object.freeze({
    privateKeyJwk: Object.freeze({ kty: "OKP" as const, crv: "Ed25519" as const, x, d }),
    publicJwk: Object.freeze(publicJwk),
    thumbprint,
    privateKey,
  });
}

export function loadClientSecretFile(path: string): string {
  const text = loadProtectedFile(path, "client secret file", 1024).replace(/\r?\n$/, "");
  if (text.length === 0 || text.length > 1024 || CONTROL.test(text) || PLACEHOLDER.test(text)) {
    fail("client secret file", "must contain one non-placeholder single-line secret");
  }
  return text;
}

export interface LoadedManifest {
  readonly manifest: Record<string, unknown>;
  readonly manifestBytes: Uint8Array;
  readonly manifestRevision: string;
  readonly manifestDigest: string;
  readonly requiredCapabilities: ReadonlySet<string>;
  readonly workloadId: string;
  readonly workloadIssuer: string;
}

export function loadManifestFile(
  path: string,
  options: {
    readonly label: string;
    readonly expectedModuleId: string;
    readonly expectedWorkloadId: string;
    readonly expectedWorkloadIssuer: string;
    readonly expectedAudience?: string;
  },
): LoadedManifest {
  const document = loadProtectedJson(path, options.label, 1_048_576);
  let validation;
  try {
    validation = validateManifest(document);
  } catch (error) {
    fail(options.label, error instanceof Error ? error.message : "manifest validation failed");
  }
  const manifest = validation.value as unknown as Record<string, unknown>;
  if (manifest.module_id !== options.expectedModuleId) {
    fail(options.label, "manifest module_id differs from the configured service id");
  }
  const workload = manifest.workload as Record<string, unknown> | undefined;
  if (!isRecord(workload)) fail(options.label, "manifest workload is missing");
  if (workload.workload_id !== options.expectedWorkloadId) {
    fail(options.label, "manifest workload_id differs from the configured workload id");
  }
  if (workload.issuer !== options.expectedWorkloadIssuer) {
    fail(options.label, "manifest workload issuer differs from the configured workload issuer");
  }
  const defaultAudiences = workload.default_audiences as unknown[];
  if (options.expectedAudience !== undefined && !defaultAudiences.includes(options.expectedAudience)) {
    fail(options.label, "manifest workload default_audiences omits the configured audience");
  }
  return Object.freeze({
    manifest,
    manifestBytes: canonicalize(manifest),
    manifestRevision: String(manifest.manifest_revision),
    manifestDigest: validation.digest,
    requiredCapabilities: new Set(manifest.required_capabilities as string[]),
    workloadId: String(workload.workload_id),
    workloadIssuer: String(workload.issuer),
  });
}

export interface LoadedPortalMaterial {
  readonly manifest: Record<string, unknown>;
  readonly effectiveAction: Record<string, unknown>;
  readonly resourceDescriptor: Record<string, unknown>;
  readonly declaredFields: readonly string[];
  readonly policyRevision: string;
  readonly trustRevision: string;
  readonly manifestDigest: string;
  readonly effectiveActionDigest: string;
}

function requireUint64(value: unknown, label: string): string {
  if (typeof value !== "string" || !UINT64.test(value) || BigInt(value) > MAX_UINT64) {
    fail(label, "must be a canonical uint64 string");
  }
  return value;
}

export function loadPortalMaterialFile(
  path: string,
  options: { readonly expectedTrustRevision?: string } = {},
): LoadedPortalMaterial {
  const document = loadProtectedJson(path, "portal view material", 1_048_576);
  const keys = Object.keys(document);
  if (keys.length !== MATERIAL_KEYS.size || keys.some((key) => !MATERIAL_KEYS.has(key))) {
    fail("portal view material", "must contain exactly the closed material members");
  }
  if (document.schema !== "portal-bff.material.v1") fail("portal view material", "schema must be portal-bff.material.v1");
  if (!isRecord(document.manifest) || !isRecord(document.effective_action) || !isRecord(document.resource_descriptor)) {
    fail("portal view material", "manifest, effective_action and resource_descriptor must be objects");
  }
  let manifestValidation;
  let effectiveValidation;
  try {
    manifestValidation = validateManifest(document.manifest);
    effectiveValidation = validateEffectiveAction(document.effective_action, { manifest: document.manifest });
  } catch (error) {
    fail("portal view material", error instanceof Error ? error.message : "manifest or effective action is invalid");
  }
  const manifest = manifestValidation.value as unknown as Record<string, unknown>;
  const effectiveAction = effectiveValidation.value as unknown as Record<string, unknown>;
  const resourceDescriptor = document.resource_descriptor;
  if (effectiveAction.effective_category !== "LOCAL_READ") {
    fail("portal view material", "effective_category must be LOCAL_READ");
  }
  if (effectiveAction.declared_category !== "LOCAL_READ") {
    fail("portal view material", "declared_category must be LOCAL_READ");
  }
  if (typeof effectiveAction.effective_max_stale_ms !== "number" || effectiveAction.effective_max_stale_ms < 0 || effectiveAction.effective_max_stale_ms > 300_000) {
    fail("portal view material", "effective_max_stale_ms is outside the LOCAL_READ bound");
  }
  if (effectiveAction.manifest_digest !== manifestValidation.digest) {
    fail("portal view material", "effective_action manifest_digest mismatch");
  }
  if (effectiveAction.action_descriptor_digest !== effectiveValidation.digest) {
    fail("portal view material", "effective_action self digest mismatch");
  }
  if (resourceDescriptor.resource_type !== effectiveAction.resource_type) {
    fail("portal view material", "resource_descriptor resource_type differs from effective_action");
  }
  const attributes = resourceDescriptor.attributes;
  if (!Array.isArray(attributes)) fail("portal view material", "resource_descriptor attributes must be an array");
  const declaredAttributeNames = new Set<string>();
  for (const attribute of attributes) {
    if (!isRecord(attribute) || typeof attribute.name !== "string") {
      fail("portal view material", "resource_descriptor attribute is malformed");
    }
    declaredAttributeNames.add(attribute.name);
  }
  if (!Array.isArray(document.declared_fields)) fail("portal view material", "declared_fields must be an array");
  const declaredFields: string[] = [];
  for (const field of document.declared_fields) {
    if (typeof field !== "string" || !FIELD_NAME.test(field) || !declaredAttributeNames.has(field)) {
      fail("portal view material", "declared_fields must reference declared resource attributes");
    }
    if (declaredFields.includes(field)) fail("portal view material", "declared_fields must be unique");
    declaredFields.push(field);
  }
  const policyRevision = requireUint64(document.policy_revision, "portal view material policy_revision");
  const trustRevision = requireUint64(document.trust_revision, "portal view material trust_revision");
  if (options.expectedTrustRevision !== undefined && trustRevision !== options.expectedTrustRevision) {
    fail("portal view material", "trust_revision differs from the current TrustBundle");
  }
  try {
    validateResourceFacts(
      { resource_id: "portal-view-identity", version: "1", attributes: {} },
      { resourceDescriptor },
    );
  } catch (error) {
    fail("portal view material", error instanceof Error ? error.message : "resource descriptor is invalid");
  }
  return Object.freeze({
    manifest,
    effectiveAction,
    resourceDescriptor,
    declaredFields: Object.freeze(declaredFields),
    policyRevision,
    trustRevision,
    manifestDigest: manifestValidation.digest,
    effectiveActionDigest: effectiveValidation.digest,
  });
}

export function buildVerifiedContextMaterial(
  loaded: LoadedPortalMaterial,
  trustBundle: unknown,
  options: { readonly effectiveNow: Date; readonly expectedTrustRevision: string },
): VerifiedContextMaterial {
  const revision = requireUint64(loaded.trustRevision, "portal view material trust_revision");
  if (revision !== options.expectedTrustRevision) {
    fail("portal view material", "trust_revision differs from the active TrustBundle");
  }
  const bundle = isRecord(trustBundle) ? trustBundle : null;
  if (bundle === null || typeof bundle.trust_revision !== "string" || bundle.trust_revision !== revision) {
    fail("portal view material", "trust_revision differs from the active TrustBundle");
  }
  try {
    return new VerifiedContextMaterial({
      trustBundle,
      effectiveAction: loaded.effectiveAction,
      resourceDescriptor: loaded.resourceDescriptor,
      declaredFields: loaded.declaredFields,
      policyRevision: loaded.policyRevision,
      trustRevision: revision,
      expectedResourceInstanceDigest: null,
    });
  } catch (error) {
    fail("portal view material", error instanceof Error ? error.message : "VerifiedContextMaterial rejected the material");
  }
}

export function assertStateDir(path: string): void {
  let metadata;
  try {
    metadata = statSync(path);
  } catch {
    fail("state directory", "is missing");
  }
  if (!metadata.isDirectory()) fail("state directory", "must be a directory");
  if ((metadata.mode & 0o777) !== 0o700) fail("state directory", "must have mode 0700");
}

export { manifestDigest, effectiveActionDigest, CANONICAL_ID };
