import assert from "node:assert/strict";
import { readFileSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

import { generatedCatalog } from "./_generated/index.js";
import { ContractError, invalidRequest } from "./errors.js";
import {
  checkManifestSubmission,
  deriveApprovalRequest,
  effectiveActionDigest,
  validateEffectiveAction,
  validateManifest,
  validateManifestSet,
  validateNamespaceOwnership,
  validateUrn,
} from "./manifest.js";
import {
  actorAssertionDigest,
  actorAssertionMaterial,
  executionContextDigest,
  executionContextMaterial,
  externalSubjectDigest,
  externalSubjectMaterial,
  fieldProjectionDigest,
  fieldProjectionMaterial,
  principalContextDigest,
  principalContextMaterial,
  validateActorContext,
  validateDelegationChain,
  verifyActorAssertion,
} from "./identity-context.js";
import type {
  ActorAssertionTrustView,
  DelegationProofTrustView,
} from "./identity-context.js";
import type { OwnershipKind, UrnKind } from "./manifest.js";
import {
  signWorkloadRegistrationDescriptor,
  verifyWorkloadRegistrationDescriptor,
} from "./jws.js";
import type {
  SignWorkloadRegistrationOptions,
  VerifyWorkloadRegistrationOptions,
} from "./jws.js";
import { canonicalHex, canonicalize } from "./json.js";
import { parseJson } from "./raw.js";
import {
  checkCompatibility,
  descriptorDigest,
  mapError,
  projectDescriptorPreimage,
  validateDescriptor,
} from "./semantics.js";
import type { CompatibilityInput, MapErrorInput } from "./semantics.js";
import { parseTestTime, TestOnlyTrustView } from "./test-only-trust.js";
import { registrationFactsDigest, validateRegistrationFacts } from "./index.js";

interface Expected {
  readonly accepted: boolean;
  readonly error_code: string | null;
  readonly canonical_hex?: string;
  readonly digest?: string;
  readonly digest_not_equal?: string;
  readonly jws?: readonly string[];
  readonly operation_digest?: string;
  readonly payload_digest?: string;
  readonly status?: string;
  readonly verified_kids?: readonly string[];
  readonly actor_assertion_reference?: Readonly<Record<string, string>>;
  readonly actor_context_digest?: string;
  readonly chain_digest?: string;
  readonly chain_refs?: readonly Readonly<Record<string, unknown>>[];
  readonly execution_digest?: string;
  readonly remaining_depth?: number;
  readonly verified_kid?: string;
}

interface Vector {
  readonly vector_id: string;
  readonly operation: string;
  readonly form?: string;
  readonly domain?: string;
  readonly input: Record<string, unknown>;
  readonly expected: Expected;
  readonly forbidden_side_effects: readonly string[];
}

export interface ProbeResult {
  readonly vector_id: string;
  readonly canonical_hex: string | null;
  readonly digest: string | null;
  readonly accepted: boolean;
  readonly error_code: string | null;
  readonly jws?: readonly string[] | null;
  readonly operation_digest?: string | null;
  readonly payload_digest?: string | null;
  readonly status?: string | null;
  readonly verified_kids?: readonly string[] | null;
  readonly actor_assertion_reference?: Readonly<Record<string, string>> | null;
  readonly actor_context_digest?: string | null;
  readonly chain_digest?: string | null;
  readonly chain_refs?: readonly Readonly<Record<string, unknown>>[] | null;
  readonly execution_digest?: string | null;
  readonly remaining_depth?: number | null;
  readonly verified_kid?: string | null;
}

interface OperationDefinition {
  readonly extraFields: readonly string[];
  readonly execute: (vector: Vector) => ProbeResult;
}

const BASE_FIELDS = ["vector_id", "canonical_hex", "digest", "accepted", "error_code"] as const;
const JWS_FIELDS = ["jws", "verified_kids"] as const;
const APPROVAL_FIELDS = ["operation_digest", "payload_digest"] as const;
const SUBMISSION_FIELDS = ["status"] as const;
const ACTOR_CONTEXT_FIELDS = ["actor_context_digest", "execution_digest"] as const;
const ACTOR_ASSERTION_FIELDS = [
  "actor_assertion_reference",
  "actor_context_digest",
  "execution_digest",
  "verified_kid",
] as const;
const DELEGATION_FIELDS = ["chain_digest", "chain_refs", "remaining_depth"] as const;
const FORBIDDEN_SIDE_EFFECTS = [
  "business_write",
  "grant_consumption",
  "permit_issuance",
  "success_audit",
  "external_send",
] as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asVector(value: unknown): Vector {
  if (
    !isRecord(value)
    || typeof value.vector_id !== "string"
    || typeof value.operation !== "string"
    || !isRecord(value.input)
    || !isRecord(value.expected)
    || typeof value.expected.accepted !== "boolean"
    || !(typeof value.expected.error_code === "string" || value.expected.error_code === null)
    || !Array.isArray(value.forbidden_side_effects)
    || value.forbidden_side_effects.length !== FORBIDDEN_SIDE_EFFECTS.length
    || value.forbidden_side_effects.some((item, index) => item !== FORBIDDEN_SIDE_EFFECTS[index])
  ) {
    throw invalidRequest("invalid vector shape");
  }
  return value as unknown as Vector;
}

function decodeBase64(value: unknown): Uint8Array {
  if (
    typeof value !== "string"
    || value.length % 4 !== 0
    || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
  ) {
    throw invalidRequest("vector raw_base64 is invalid");
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.toString("base64") !== value) throw invalidRequest("vector raw_base64 is not canonical");
  return decoded;
}

function vectorInput(vector: Vector): unknown {
  const hasValue = Object.hasOwn(vector.input, "value");
  const hasRaw = Object.hasOwn(vector.input, "raw_base64");
  if (hasValue === hasRaw) throw invalidRequest("vector requires exactly one input representation");
  return hasValue ? vector.input.value : parseJson(decodeBase64(vector.input.raw_base64));
}

function arrayInput(value: unknown, field: string): readonly unknown[] {
  if (!Array.isArray(value)) throw invalidRequest(`${field} must be an array`);
  return value;
}

function stringArrayInput(value: unknown, field: string): readonly string[] {
  const values = arrayInput(value, field);
  if (!values.every((item) => typeof item === "string")) throw invalidRequest(`${field} must be a string array`);
  return values as readonly string[];
}

function stringInput(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0) throw invalidRequest(`${field} must be a non-empty string`);
  return value;
}

function accepted(
  vector: Vector,
  canonical: Uint8Array | null,
  digest: string | null,
  extra: Readonly<Record<string, unknown>> = {},
): ProbeResult {
  return {
    vector_id: vector.vector_id,
    canonical_hex: canonical === null ? null : bytesToHex(canonical),
    digest,
    accepted: true,
    error_code: null,
    ...extra,
  };
}

function rejected(vector: Vector, error: ContractError, definition: OperationDefinition): ProbeResult {
  const extra = Object.fromEntries(definition.extraFields.map((field) => [field, null]));
  return {
    vector_id: vector.vector_id,
    canonical_hex: null,
    digest: null,
    accepted: false,
    error_code: error.error_code,
    ...extra,
  };
}

function expectedResultFields(definition: OperationDefinition): ReadonlySet<string> {
  return new Set([...BASE_FIELDS, ...definition.extraFields]);
}

function assertExpected(result: ProbeResult, expected: Expected, definition: OperationDefinition): void {
  if (result.accepted !== expected.accepted || result.error_code !== expected.error_code) {
    throw new Error(`vector acceptance or error mismatch: ${result.vector_id}`);
  }
  const actual = result as unknown as Record<string, unknown>;
  const expectedRecord = expected as unknown as Record<string, unknown>;
  const compared = expectedResultFields(definition);
  for (const [field, value] of Object.entries(expectedRecord)) {
    if (field === "digest_not_equal") {
      if (actual.digest === value) throw new Error(`vector digest unexpectedly equal: ${result.vector_id}`);
    } else if (compared.has(field)) {
      assert.deepEqual(actual[field], value, `vector field mismatch: ${result.vector_id}:${field}`);
    }
  }
  const actualFields = Object.keys(actual).sort();
  const expectedFields = [...compared].sort();
  assert.deepEqual(actualFields, expectedFields, `vector result projection is not closed: ${result.vector_id}`);
  for (const field of definition.extraFields) {
    if (!result.accepted && actual[field] !== null) {
      throw new Error(`rejected vector retained ${field}: ${result.vector_id}`);
    }
  }
}

function runOperation(vector: Vector): ProbeResult {
  const definition = VECTOR_OPERATIONS[vector.operation];
  if (definition === undefined) throw invalidRequest(`untested vector operation: ${vector.operation}`);
  try {
    const result = definition.execute(vector);
    assertExpected(result, vector.expected, definition);
    return result;
  } catch (error) {
    if (error instanceof ContractError) {
      const result = rejected(vector, error, definition);
      assertExpected(result, vector.expected, definition);
      return result;
    }
    throw error;
  }
}

const legacyOperations: Readonly<Record<string, OperationDefinition>> = {
  jcs: {
    extraFields: [],
    execute: (vector) => accepted(vector, canonicalize(vectorInput(vector)), null),
  },
  descriptor: {
    extraFields: [],
    execute: (vector) => {
      const full = vector.form === "full";
      const validated = full
        ? validateDescriptor(vectorInput(vector), { full: true })
        : validateDescriptor(vectorInput(vector));
      const preimage = projectDescriptorPreimage(validated as unknown as Record<string, unknown>);
      return accepted(vector, canonicalize(preimage), descriptorDigest(preimage));
    },
  },
  digest: {
    extraFields: [],
    execute: (vector) => {
      const value = vectorInput(vector);
      const digest = descriptorDigest(value, vector.domain === undefined ? {} : { domain: vector.domain });
      return accepted(vector, canonicalize(value), digest);
    },
  },
  digest_without_separator: {
    extraFields: [],
    execute: (vector) => {
      const value = vectorInput(vector);
      validateDescriptor(value);
      const canonical = canonicalize(value);
      const domain = utf8ToBytes(generatedCatalog.workload_digest_domain);
      const input = new Uint8Array(domain.length + canonical.length);
      input.set(domain);
      input.set(canonical, domain.length);
      const wrongDigest = `sha256:${bytesToHex(sha256(input))}`;
      if (wrongDigest === vector.expected.digest_not_equal) {
        throw new Error(`missing domain separator was not detected: ${vector.vector_id}`);
      }
      throw new ContractError("integrity_error", "domain separator is required");
    },
  },
  compatibility: {
    extraFields: [],
    execute: (vector) => {
      const compatibility = checkCompatibility(vector.input as unknown as CompatibilityInput);
      if (compatibility.accepted) return accepted(vector, null, null);
      throw new ContractError("invalid_request", compatibility.reason ?? "incompatible");
    },
  },
  problem: {
    extraFields: [],
    execute: (vector) => {
      mapError(vector.input as unknown as MapErrorInput);
      return accepted(vector, null, null);
    },
  },
  registration_facts_read: {
    extraFields: [],
    execute: (vector) => registrationFacts(vector, false),
  },
  registration_facts_execute: {
    extraFields: [],
    execute: (vector) => registrationFacts(vector, true),
  },
  workload_jws_sign: {
    extraFields: JWS_FIELDS,
    execute: (vector) => {
      const descriptor = signWorkloadRegistrationDescriptor(vectorInput(vector), {
        privateKeyJwk: vector.input.test_only_private_jwk,
        kid: vector.input.kid,
        typ: vector.input.typ,
      } as SignWorkloadRegistrationOptions);
      return accepted(
        vector,
        canonicalize(projectDescriptorPreimage(descriptor)),
        descriptor.descriptor_digest,
        { jws: descriptor.signatures, verified_kids: null },
      );
    },
  },
  workload_jws_verify: {
    extraFields: JWS_FIELDS,
    execute: (vector) => {
      const verified = verifyWorkloadRegistrationDescriptor(vectorInput(vector), {
        trustView: new TestOnlyTrustView(vector.input.test_only_trust),
        issuer: vector.input.issuer,
        effectiveNow: parseTestTime(vector.input.effective_now),
      } as VerifyWorkloadRegistrationOptions);
      return accepted(vector, verified.payload, verified.descriptorDigest, {
        jws: verified.descriptor.signatures,
        verified_kids: verified.verifiedKids,
      });
    },
  },
};

function registrationFacts(vector: Vector, executable: boolean): ProbeResult {
  const facts = validateRegistrationFacts(vectorInput(vector), {
    expectedManifestDigest: vector.input.expected_manifest_digest as string,
    expectedWorkloadId: vector.input.expected_workload_id as string,
    registrationFactsDigest: vector.input.registration_facts_digest as string,
    executable,
  });
  return accepted(vector, canonicalize(facts), registrationFactsDigest(facts));
}

function testOnlyKeys(value: unknown, label: string): readonly Record<string, unknown>[] {
  if (!isRecord(value) || value.test_only !== true) {
    throw invalidRequest(`${label} must be an explicit test-only fixture`);
  }
  if (typeof value.warning !== "string" || !value.warning.includes("not a production TrustBundle")) {
    throw invalidRequest(`${label} must state that it is not a production TrustBundle`);
  }
  if (isRecord(value.keys)) {
    const entries = Object.entries(value.keys).map(([kid, key]) => {
      if (!isRecord(key)) throw invalidRequest(`${label} key must be an object: ${kid}`);
      return { ...key, kid, test_only: true };
    });
    if (entries.length === 0) throw invalidRequest(`${label} keys must be non-empty`);
    return entries;
  }
  if (Array.isArray(value.keys) && value.keys.length > 0 && value.keys.every(isRecord)) {
    return value.keys;
  }
  if (typeof value.kid === "string" && isRecord(value.public_key_jwk)) {
    return [value];
  }
  throw invalidRequest(`${label} keys must be a non-empty array, map or one flat key`);
}

function activeTestKey(
  entries: readonly Record<string, unknown>[],
  kid: string,
  effectiveNow: Date,
  issuer?: string,
): Record<string, unknown> {
  const entry = entries.find((candidate) => candidate.kid === kid);
  if (
    entry === undefined
    || entry.test_only !== true
    || (issuer !== undefined && entry.issuer !== issuer)
    || (entry.state !== undefined && entry.state !== "ACTIVE")
  ) {
    throw new ContractError("unauthenticated", "unknown or ineligible local test-only actor key");
  }
  for (const field of ["not_before", "valid_until"]) {
    if (entry[field] === undefined) continue;
    const parsed = parseTestTime(entry[field]);
    const active = field === "not_before"
      ? parsed.getTime() <= effectiveNow.getTime()
      : effectiveNow.getTime() < parsed.getTime();
    if (!active) {
      throw new ContractError("unauthenticated", "local test-only actor key is outside its validity window");
    }
  }
  return entry;
}

class TestOnlyActorTrust implements ActorAssertionTrustView {
  readonly #keys: readonly Record<string, unknown>[];

  constructor(value: unknown) {
    this.#keys = testOnlyKeys(value, "test_only_trust");
  }

  getActorAssertionKey(
    kid: string,
    context: { readonly issuer: string; readonly effectiveNow: Date },
  ) {
    const entry = activeTestKey(this.#keys, kid, context.effectiveNow, context.issuer);
    const key = entry.public_key_jwk;
    if (!isRecord(key)) throw invalidRequest("test-only actor key public_key_jwk is missing");
    return key as { readonly kty: "OKP"; readonly crv: "Ed25519"; readonly x: string };
  }
}

class TestOnlyDelegationTrust implements DelegationProofTrustView {
  readonly #keys: readonly Record<string, unknown>[];

  constructor(value: unknown) {
    this.#keys = testOnlyKeys(value, "test_only_proof_trust");
  }

  getDelegationProofKey(
    kid: string,
    context: { readonly issuer: string; readonly effectiveNow: Date },
  ) {
    const entry = activeTestKey(this.#keys, kid, context.effectiveNow, context.issuer);
    const key = entry.public_key_jwk;
    const signer = entry.signer_principal_digest ?? entry.grantor_principal_digest;
    const signerWorkload = entry.signer_workload_id;
    if (!isRecord(key) || typeof signer !== "string" || typeof signerWorkload !== "string") {
      throw invalidRequest("test-only delegation key is missing its key, principal or workload");
    }
    return [
      key as { readonly kty: "OKP"; readonly crv: "Ed25519"; readonly x: string },
      signer,
      signerWorkload,
    ] as const;
  }
}

const manifestOperations: Readonly<Record<string, OperationDefinition>> = {
  manifest_validate: {
    extraFields: [],
    execute: (vector) => {
      const validation = validateManifest(vector.input.value, {
        registeredExtensionNamespaces: stringArrayInput(vector.input.registered_extension_namespaces ?? [], "registered_extension_namespaces"),
        namespaceOwnerships: arrayInput(vector.input.namespace_ownerships ?? [], "namespace_ownerships"),
        effectiveNow: vector.input.effective_now as string | null | undefined,
      });
      return accepted(vector, validation.canonical, validation.digest);
    },
  },
  manifest_submission: {
    extraFields: SUBMISSION_FIELDS,
    execute: (vector) => {
      const submission = checkManifestSubmission(
        vector.input.value,
        arrayInput(vector.input.existing, "existing"),
      );
      return accepted(vector, null, null, { status: submission.status });
    },
  },
  manifest_set_validate: {
    extraFields: [],
    execute: (vector) => {
      const validation = validateManifestSet(vector.input.value);
      return accepted(vector, validation.canonical, validation.digest);
    },
  },
  effective_action_validate: {
    extraFields: [],
    execute: (vector) => {
      const validation = validateEffectiveAction(vector.input.value, {
        manifest: vector.input.manifest,
        policyApprovalRequired: vector.input.policy_approval_required as boolean | undefined,
        hookApprovalRequired: vector.input.hook_approval_required as boolean | undefined,
        approvalRequestEffective: vector.input.approval_request_effective,
        registeredExtensionNamespaces: stringArrayInput(vector.input.registered_extension_namespaces ?? [], "registered_extension_namespaces"),
        namespaceOwnerships: arrayInput(vector.input.namespace_ownerships ?? [], "namespace_ownerships"),
        effectiveNow: vector.input.effective_now as string | null | undefined,
      });
      return accepted(vector, validation.canonical, validation.digest);
    },
  },
  approval_request_derive: {
    extraFields: APPROVAL_FIELDS,
    execute: (vector) => {
      const derivation = deriveApprovalRequest({
        targetScopeDigest: vector.input.target_scope_digest as string,
        approvalRequestAction: vector.input.approval_request_action as string,
        approvalOperation: vector.input.approval_operation,
        targetFieldProjection: vector.input.target_field_projection === null
          ? null
          : stringArrayInput(vector.input.target_field_projection, "target_field_projection"),
        approvalRequestFieldProjection: stringArrayInput(vector.input.approval_request_field_projection, "approval_request_field_projection"),
      });
      return accepted(vector, derivation.operationCanonical, derivation.operationDigest, {
        operation_digest: derivation.operationDigest,
        payload_digest: derivation.payloadDigest,
      });
    },
  },
  urn_validate: {
    extraFields: [],
    execute: (vector) => {
      const value = validateUrn(vector.input.kind as UrnKind, vector.input.value);
      return accepted(vector, utf8ToBytes(value), null);
    },
  },
  namespace_validate: {
    extraFields: [],
    execute: (vector) => {
      const ownership = validateNamespaceOwnership(vector.input.ownership, {
        kind: vector.input.kind as OwnershipKind,
        value: vector.input.value as string,
        effectiveNow: vector.input.effective_now as string,
      });
      return accepted(vector, utf8ToBytes(ownership.namespace), null);
    },
  },
};

const identityOperations: Readonly<Record<string, OperationDefinition>> = {
  principal_context_digest: {
    extraFields: [],
    execute: (vector) => {
      const value = principalContextMaterial(vectorInput(vector));
      return accepted(vector, value.canonical, value.digest);
    },
  },
  execution_context_digest: {
    extraFields: [],
    execute: (vector) => {
      const value = executionContextMaterial(vectorInput(vector));
      return accepted(vector, value.canonical, value.digest);
    },
  },
  external_subject_digest: {
    extraFields: [],
    execute: (vector) => {
      const value = externalSubjectMaterial(vectorInput(vector));
      return accepted(vector, value.canonical, value.digest);
    },
  },
  field_projection_digest: {
    extraFields: [],
    execute: (vector) => {
      const value = fieldProjectionMaterial(vectorInput(vector));
      return accepted(vector, value.canonical, value.digest);
    },
  },
  actor_assertion_digest: {
    extraFields: [],
    execute: (vector) => {
      const value = actorAssertionMaterial(vectorInput(vector));
      return accepted(vector, value.canonical, value.digest);
    },
  },
  actor_context_validate: {
    extraFields: ACTOR_CONTEXT_FIELDS,
    execute: (vector) => {
      const material = validateActorContext(vectorInput(vector));
      const execution = (material.value.execution as Record<string, unknown>);
      return accepted(vector, material.canonical, material.digest, {
        actor_context_digest: material.digest,
        execution_digest: executionContextDigest(execution),
      });
    },
  },
  actor_assertion_verify: {
    extraFields: ACTOR_ASSERTION_FIELDS,
    execute: (vector) => {
      const verified = verifyActorAssertion(vector.input.value, {
        trustView: new TestOnlyActorTrust(vector.input.test_only_trust),
        expectedIssuer: stringInput(vector.input.expected_issuer, "expected_issuer"),
        expectedAudiences: stringArrayInput(vector.input.expected_audiences, "expected_audiences"),
        effectiveNow: new Date(vector.input.effective_now as string),
      });
      return accepted(vector, null, verified.assertionDigest, {
        actor_assertion_reference: verified.reference,
        actor_context_digest: verified.actorContextDigest,
        execution_digest: verified.executionDigest,
        verified_kid: verified.verifiedKid,
      });
    },
  },
  delegation_validate: {
    extraFields: DELEGATION_FIELDS,
    execute: (vector) => {
      const validation = validateDelegationChain(vector.input.grants, {
        trustView: new TestOnlyDelegationTrust(vector.input.test_only_proof_trust),
        expectedAudiences: stringArrayInput(vector.input.expected_audiences, "expected_audiences"),
        currentStates: arrayInput(vector.input.current_states, "current_states") as readonly Record<string, unknown>[],
        principalBindings: vector.input.principal_bindings as Readonly<Record<string, Record<string, unknown>>>,
        effectiveNow: new Date(vector.input.effective_now as string),
        ...(vector.input.revoked_delegation_ids === undefined
          ? {}
          : { revokedDelegationIds: stringArrayInput(vector.input.revoked_delegation_ids, "revoked_delegation_ids") }),
      });
      return accepted(vector, validation.canonical, validation.digest, {
        chain_digest: validation.projection.chain_digest,
        chain_refs: validation.projection.chain_refs,
        remaining_depth: validation.projection.remaining_depth,
      });
    },
  },
};

export const VECTOR_OPERATIONS: Readonly<Record<string, OperationDefinition>> = Object.freeze({
  ...legacyOperations,
  ...manifestOperations,
  ...identityOperations,
});

export function runVector(value: unknown): ProbeResult {
  return runOperation(asVector(value));
}

export function runVectorDocument(value: unknown): ProbeResult[] {
  if (!isRecord(value) || !Array.isArray(value.vectors)) throw invalidRequest("vector document must contain vectors");
  return value.vectors.map((vector) => runVector(vector));
}

function verifyCatalog(catalogPath: string, vectorPath: string, vectorBytes: Uint8Array): Record<string, unknown> {
  const catalog = parseJson(readFileSync(catalogPath));
  if (!isRecord(catalog) || canonicalHex(catalog) !== canonicalHex(generatedCatalog)) {
    throw invalidRequest("catalog identity does not match the generated contract");
  }
  const artifacts = catalog.artifacts;
  if (!Array.isArray(artifacts)) throw invalidRequest("catalog artifacts must be an array");
  const matches = artifacts.filter(
    (entry) => isRecord(entry)
      && entry.kind === "vectors"
      && typeof entry.path === "string"
      && resolve(dirname(catalogPath), entry.path) === vectorPath,
  );
  if (matches.length !== 1) throw invalidRequest("vector artifact identity is not unique");
  const artifact = matches[0]!;
  if (artifact.sha256 !== `sha256:${bytesToHex(sha256(vectorBytes))}`) {
    throw invalidRequest("vector artifact identity or digest mismatch");
  }
  return artifact;
}

function argumentsOf(argv: readonly string[]): { catalog: string; vector: string } {
  if (argv.length !== 4) throw invalidRequest("usage: conformance.js --catalog <path> --vector <path>");
  const values = new Map<string, string>();
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if ((flag !== "--catalog" && flag !== "--vector") || value === undefined || values.has(flag)) {
      throw invalidRequest("usage: conformance.js --catalog <path> --vector <path>");
    }
    values.set(flag, value);
  }
  const catalog = values.get("--catalog");
  const vector = values.get("--vector");
  if (catalog === undefined || vector === undefined) {
    throw invalidRequest("usage: conformance.js --catalog <path> --vector <path>");
  }
  return { catalog, vector };
}

function main(): ProbeResult[] {
  const args = argumentsOf(process.argv.slice(2));
  const catalogPath = resolve(args.catalog);
  const vectorPath = resolve(args.vector);
  const vectorBytes = readFileSync(vectorPath);
  const artifact = verifyCatalog(catalogPath, vectorPath, vectorBytes);
  const payload = parseJson(vectorBytes);
  if (
    !isRecord(payload)
    || payload.catalog_digest !== generatedCatalog.catalog_digest
    || payload.contract_version !== generatedCatalog.contract_version
    || payload.vector_version !== generatedCatalog.vector_version
    || payload.source_id !== artifact.source_id
    || !Array.isArray(payload.vectors)
  ) {
    throw invalidRequest("vector envelope does not match the catalog");
  }
  const hasJws = payload.vectors.some(
    (item) => isRecord(item) && typeof item.operation === "string" && item.operation.startsWith("workload_jws_"),
  );
  if (hasJws && (payload.test_only !== true || payload.production_trust_bundle !== "UNCOVERED")) {
    throw invalidRequest("JWS vectors must be explicitly test-only with production trust uncovered");
  }
  return runVectorDocument(payload);
}

function isMainModule(): boolean {
  const invokedPath = process.argv[1];
  if (invokedPath === undefined) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(resolve(invokedPath));
  } catch {
    return false;
  }
}

const invoked = isMainModule();
if (invoked) {
  try {
    const results = main();
    process.stdout.write(`${new TextDecoder().decode(canonicalize(results))}\n`);
  } catch (error) {
    process.stderr.write(`conformance: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}
